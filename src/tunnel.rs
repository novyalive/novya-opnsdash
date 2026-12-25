//! Tunnel connection (ADR 0004).
//!
//! WireGuard in userspace (boringtun) and TCP in userspace (smoltcp), in a dedicated thread: no
//! TUN, no network privileges. The firewalls open the Tunnel towards the UDP port of the dashboard.
//! For each firewall the module opens a forward on `127.0.0.1:<port>` to `address:gui_port` inside
//! the Tunnel, so the HTTP client is the same as in the Direct connection and checks the
//! fingerprint as usual.
//!
//! Security rules:
//! - no state for unknown senders: first the MACs (rate limiter of boringtun), then the handshake
//!   is only assigned to a registered key;
//! - from a peer, only packets with its address as source and the dashboard as destination are
//!   accepted: no forwarding between peers;
//! - on the Tunnel side a single listening socket, if enabled with `Tunnel::receive`: the port on
//!   which the firewall scripts deliver the credentials (ADR 0005). Each accepted connection goes
//!   to a loopback service, which knows which peer it comes from (`Tunnel::connection_peer`); at
//!   most `MAX_INBOUND` at once and `MAX_INBOUND_PER_PEER` per firewall;
//! - random seed for smoltcp, otherwise sequence numbers and ports are predictable.

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult, handshake::parse_handshake_anon};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Packet};
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};
use std::{fmt, str::FromStr};

/// X25519 key (private or public), 32 bytes.
pub type Key = [u8; 32];

const MTU: usize = 1420;
/// Above this number of handshakes per second boringtun answers with cookies (like `device`).
const LIMIT_HANDSHAKE: u64 = 100;
const BUFFER_TCP: usize = 64 * 1024;
/// A connection that does not open or stays silent for this long is closed.
const TIMEOUT_TCP: Duration = Duration::from_secs(60);
/// A connection that does not open within this time is aborted: the client that asked for it (the
/// poller, timeout 10 s) has already given up, and every connection holds 128 KB of buffers.
const TIMEOUT_OPENING: Duration = Duration::from_secs(10);
/// Maximum duration of an inbound connection, whatever happens: the script waits 60 s for the
/// response.
const INBOUND_DURATION: Duration = Duration::from_secs(90);
const TIMER_STEP: Duration = Duration::from_millis(250);
/// Simultaneous inbound connections on the port of `Tunnel::receive`; beyond that, SYNs get a RST
/// and the script retries.
pub const MAX_INBOUND: usize = 8;
/// Of these, for the same firewall: a script needs just one, the second is for a retry. This way a
/// single firewall does not take the place of the others.
pub const MAX_INBOUND_PER_PEER: usize = 2;

pub fn generate_key() -> Key {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("system random generator not available");
    StaticSecret::from(k).to_bytes()
}

pub fn public_key(private: &Key) -> Key {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

pub fn key_in_text(k: &Key) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(k)
}

pub fn key_from_text(s: &str) -> Option<Key> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.decode(s.trim()).ok()?.try_into().ok()
}

/// Network of the Tunnel: the dashboard takes the first address, each firewall a `/32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    base: Ipv4Addr,
    prefix: u8,
}

impl Network {
    pub fn new(base: Ipv4Addr, prefix: u8) -> Option<Self> {
        if !(8..=30).contains(&prefix) {
            return None;
        }
        let mask = u32::MAX << (32 - prefix);
        (u32::from(base) & !mask == 0).then_some(Self { base, prefix })
    }
    pub fn prefix(&self) -> u8 {
        self.prefix
    }
    pub fn dashboard(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) + 1)
    }
    /// Address that can be assigned to a firewall: in the network, and not the network, broadcast
    /// or dashboard address.
    pub fn assignable(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX << (32 - self.prefix);
        let (b, i) = (u32::from(self.base), u32::from(ip));
        i & mask == b && i != b && i != b | !mask && ip != self.dashboard()
    }
    /// The assignable addresses, in order.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        let b = u32::from(self.base);
        (b + 2..b | !(u32::MAX << (32 - self.prefix))).map(Ipv4Addr::from)
    }
}

impl FromStr for Network {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, p) = s
            .split_once('/')
            .ok_or("missing prefix, e.g. 10.254.0.0/16")?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| format!("address not valid: {ip}"))?;
        let p: u8 = p.parse().map_err(|_| format!("prefix not valid: {p}"))?;
        Network::new(ip, p).ok_or_else(|| {
            "network not valid: prefix between 8 and 30 and a network address (e.g. 10.254.0.0/16)".into()
        })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// A firewall with a Tunnel connection.
#[derive(Clone, Debug)]
pub struct Peer {
    /// WireGuard public key of the firewall.
    pub key: Key,
    pub address: Ipv4Addr,
    pub gui_port: u16,
    /// Last known endpoint: if present, the dashboard starts the handshake (restart).
    pub endpoint: Option<SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct PeerState {
    pub address: Ipv4Addr,
    /// Local forward to the GUI of the firewall.
    pub local: SocketAddr,
    pub endpoint: Option<SocketAddr>,
    pub last_handshake: Option<SystemTime>,
    /// Packets decrypted but dropped (wrong source or destination, IPv6).
    pub dropped: u64,
}

#[derive(Debug)]
pub enum TunnelError {
    Io(io::Error),
    AddressNotAssignable(Ipv4Addr),
    AddressInUse(Ipv4Addr),
    KeyInUse,
    /// The key of the firewall is the same as the one of the dashboard.
    DashboardKey,
    Stopped,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::AddressNotAssignable(ip) => {
                write!(
                    f,
                    "the address {ip} cannot be assigned in the Tunnel network"
                )
            }
            Self::AddressInUse(ip) => {
                write!(f, "the address {ip} is already used by another firewall")
            }
            Self::KeyInUse => write!(f, "the WireGuard key is already used by another firewall"),
            Self::DashboardKey => write!(f, "the WireGuard key is the one of the dashboard"),
            Self::Stopped => write!(f, "the Tunnel is stopped"),
        }
    }
}

impl std::error::Error for TunnelError {}

impl From<io::Error> for TunnelError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

enum Command {
    Add(Peer, TcpListener),
    Receive(u16, SocketAddr),
    Remove(Key),
    Stop,
    #[cfg(test)]
    Panic,
}

/// The running Tunnel. It stops when it is dropped.
pub struct Tunnel {
    commands: mpsc::Sender<Command>,
    state: Arc<Mutex<HashMap<Key, PeerState>>>,
    inbound_peers: InboundPeers,
    public: Key,
    network: Network,
    udp: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl Tunnel {
    /// Opens the UDP port and starts the thread. Peers are added afterwards.
    pub fn start(listen: SocketAddr, network: Network, private: &Key) -> io::Result<Self> {
        let udp = UdpSocket::bind(listen)?;
        udp.set_nonblocking(true)?;
        let udp_address = udp.local_addr()?;
        let (tx, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new(HashMap::new()));
        let inbound_peers: InboundPeers = Arc::default();
        let worker = Worker::new(
            udp,
            network,
            private,
            rx,
            state.clone(),
            inbound_peers.clone(),
        );
        let thread = std::thread::Builder::new()
            .name("tunnel".into())
            .spawn(move || worker.run())?;
        Ok(Self {
            commands: tx,
            state,
            inbound_peers,
            public: public_key(private),
            network,
            udp: udp_address,
            thread: Some(thread),
        })
    }

    pub fn public_key(&self) -> Key {
        self.public
    }

    pub fn network(&self) -> Network {
        self.network
    }

    /// Actual UDP address (useful with port 0).
    pub fn udp_address(&self) -> SocketAddr {
        self.udp
    }

    /// Adds a firewall and returns the address of its local forward.
    pub fn add_peer(&self, peer: Peer) -> Result<SocketAddr, TunnelError> {
        if !self.network.assignable(peer.address) {
            return Err(TunnelError::AddressNotAssignable(peer.address));
        }
        if peer.key == self.public {
            return Err(TunnelError::DashboardKey);
        }
        let mut state = self.state.lock().unwrap();
        if state.contains_key(&peer.key) {
            return Err(TunnelError::KeyInUse);
        }
        if state.values().any(|s| s.address == peer.address) {
            return Err(TunnelError::AddressInUse(peer.address));
        }
        // Loopback only: otherwise whoever shares the network space of the dashboard would reach
        // the GUI of the firewall.
        let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listen.set_nonblocking(true)?;
        let local = listen.local_addr()?;
        state.insert(
            peer.key,
            PeerState {
                address: peer.address,
                local,
                endpoint: peer.endpoint,
                last_handshake: None,
                dropped: 0,
            },
        );
        if self
            .commands
            .send(Command::Add(peer.clone(), listen))
            .is_err()
        {
            state.remove(&peer.key);
            return Err(TunnelError::Stopped);
        }
        Ok(local)
    }

    /// Removes a firewall: the Tunnel closes and the local forward stops listening.
    pub fn remove_peer(&self, key: &Key) {
        if self.state.lock().unwrap().remove(key).is_some() {
            let _ = self.commands.send(Command::Remove(*key));
        }
    }

    /// Accepts connections from the firewalls on `port` of the dashboard address in the Tunnel and
    /// hands them to the service listening on `to` (loopback).
    pub fn receive(&self, port: u16, to: SocketAddr) -> Result<(), TunnelError> {
        self.commands
            .send(Command::Receive(port, to))
            .map_err(|_| TunnelError::Stopped)
    }

    /// The peer behind a connection accepted with `receive`: `client` is the address from which the
    /// loopback service sees it coming.
    pub fn connection_peer(&self, client: SocketAddr) -> Option<Key> {
        self.inbound_peers.lock().unwrap().get(&client).copied()
    }

    pub fn state(&self, key: &Key) -> Option<PeerState> {
        self.state.lock().unwrap().get(key).cloned()
    }

    /// `false` if the thread has ended (for example because of a panic): the firewalls in Tunnel
    /// can no longer be reached and the process must be restarted.
    pub fn alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub fn peer(&self) -> Vec<(Key, PeerState)> {
        let s = self.state.lock().unwrap();
        s.iter().map(|(k, v)| (*k, v.clone())).collect()
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// --- smoltcp device: two queues of IP packets ---

#[derive(Default)]
struct Queue {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
}

// --- the thread ---

struct ActivePeer {
    tunn: Tunn,
    index: u32,
    address: Ipv4Addr,
    gui_port: u16,
    endpoint: Option<SocketAddr>,
    listen: TcpListener,
    dropped: u64,
}

struct Conn {
    local: TcpStream,
    handle: SocketHandle,
    peer: Key,
    local_closed: bool,
    /// Since when the local connection is closed: the firewall has `TIMEOUT_CLOSING` to close its
    /// own.
    closed_at: Option<Instant>,
    open_at: Instant,
    write_closed: bool,
    inbound: Option<Inbound>,
}

struct Inbound {
    /// The local address with which it reaches the loopback service.
    local: SocketAddr,
    /// Who opened it. A RST before the connection is established puts the smoltcp socket back in
    /// listening, where another firewall can enter: then this connection is over.
    remote: IpEndpoint,
}

/// How long to wait for the firewall to close its side. A compromised firewall may never do it and
/// keep the connection alive: each poll would leave more of them, until file descriptors run out.
const TIMEOUT_CLOSING: Duration = Duration::from_secs(10);

/// Simultaneous outbound connections to the same firewall. A poll uses about twenty.
const MAX_OUTBOUND: usize = 64;

/// A connection that did not open in time, or inbound for too long.
fn timed_out(
    state: tcp::State,
    age: Duration,
    inbound: bool,
    closed_for: Option<Duration>,
) -> bool {
    let opening = matches!(state, tcp::State::SynSent | tcp::State::SynReceived);
    (opening && age > TIMEOUT_OPENING)
        || (inbound && age > INBOUND_DURATION)
        || closed_for.is_some_and(|d| d > TIMEOUT_CLOSING)
}

/// Inbound connections in progress: address with which they reach the service → peer.
type InboundPeers = Arc<Mutex<HashMap<SocketAddr, Key>>>;

struct Receiver {
    port: u16,
    to: SocketAddr,
    /// Listening socket; `None` when there are already `MAX_INBOUND` inbound connections.
    listen: Option<SocketHandle>,
}

fn remote_closed(s: tcp::State) -> bool {
    use tcp::State::*;
    matches!(s, CloseWait | LastAck | Closing | TimeWait)
}

struct Worker {
    udp: UdpSocket,
    network: Network,
    private: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    commands: mpsc::Receiver<Command>,
    state: Arc<Mutex<HashMap<Key, PeerState>>>,
    peer: HashMap<Key, ActivePeer>,
    by_index: HashMap<u32, Key>,
    by_ip: HashMap<Ipv4Addr, Key>,
    next_index: u32,
    next_port: u16,
    dev: Queue,
    iface: Interface,
    socks: SocketSet<'static>,
    conn: Vec<Conn>,
    receiver: Option<Receiver>,
    inbound_peers: InboundPeers,
    buf: Vec<u8>,
    out: Vec<u8>,
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system random generator not available");
    u64::from_le_bytes(b)
}

fn smoltcp_now() -> smoltcp::time::Instant {
    smoltcp::time::Instant::now()
}

impl Worker {
    fn new(
        udp: UdpSocket,
        network: Network,
        private: &Key,
        commands: mpsc::Receiver<Command>,
        state: Arc<Mutex<HashMap<Key, PeerState>>>,
        inbound_peers: InboundPeers,
    ) -> Self {
        let private = StaticSecret::from(*private);
        let public = PublicKey::from(&private);
        let mut dev = Queue::default();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = random_u64();
        let mut iface = Interface::new(cfg, &mut dev, smoltcp_now());
        iface.update_ip_addrs(|v| {
            v.push(IpCidr::new(
                IpAddress::Ipv4(network.dashboard()),
                network.prefix(),
            ))
            .expect("a single address")
        });
        let r = random_u64();
        Self {
            udp,
            network,
            limiter: Arc::new(RateLimiter::new(&public, LIMIT_HANDSHAKE)),
            private,
            public,
            commands,
            state,
            peer: HashMap::new(),
            by_index: HashMap::new(),
            by_ip: HashMap::new(),
            next_index: (r as u32) & 0x00FF_FFFF,
            next_port: 49152 + ((r >> 32) as u16 % 16000),
            dev,
            iface,
            socks: SocketSet::new(vec![]),
            conn: vec![],
            receiver: None,
            inbound_peers,
            buf: vec![0; 65536],
            out: vec![0; 65536 + 64],
        }
    }

    fn run(mut self) {
        let mut last_timer = Instant::now();
        let mut last_reset = Instant::now();
        loop {
            let mut work = false;
            loop {
                match self.commands.try_recv() {
                    Ok(Command::Add(p, l)) => {
                        self.add(p, l);
                        work = true;
                    }
                    Ok(Command::Remove(k)) => self.remove(&k),
                    Ok(Command::Receive(port, to)) => {
                        if let Some(r) = self.receiver.take()
                            && let Some(h) = r.listen
                        {
                            self.socks.remove(h);
                        }
                        self.receiver = Some(Receiver {
                            port,
                            to,
                            listen: None,
                        });
                    }
                    Ok(Command::Stop) | Err(mpsc::TryRecvError::Disconnected) => return,
                    #[cfg(test)]
                    Ok(Command::Panic) => panic!("test panic"),
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
            work |= self.receive_udp();
            work |= self.accept();
            self.iface
                .poll(smoltcp_now(), &mut self.dev, &mut self.socks);
            // First free the places of finished connections, then accept new ones: together in the
            // same round, the finished ones would still count towards the limit.
            work |= self.pump();
            work |= self.accept_from_tunnel();
            self.iface
                .poll(smoltcp_now(), &mut self.dev, &mut self.socks);
            work |= self.send_from_stack();
            if last_timer.elapsed() >= TIMER_STEP {
                last_timer = Instant::now();
                self.timer();
            }
            if last_reset.elapsed() >= Duration::from_secs(1) {
                last_reset = Instant::now();
                self.limiter.reset_count();
            }
            if !work {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    fn send(&self, packet: &[u8], a: SocketAddr) {
        if let Err(e) = self.udp.send_to(packet, a) {
            tracing::debug!("tunnel: UDP send to {a} failed: {e}");
        }
    }

    fn add(&mut self, p: Peer, listen: TcpListener) {
        self.remove(&p.key);
        let index = loop {
            let i = self.next_index;
            self.next_index = (i + 1) & 0x00FF_FFFF;
            if !self.by_index.contains_key(&i) {
                break i;
            }
        };
        let mut tunn = Tunn::new(
            self.private.clone(),
            PublicKey::from(p.key),
            None,
            None,
            index,
            Some(self.limiter.clone()),
        );
        // Restart: with the saved endpoint the dashboard starts the handshake, without waiting for
        // the next attempt of the firewall.
        if let Some(ep) = p.endpoint
            && let TunnResult::WriteToNetwork(w) =
                tunn.format_handshake_initiation(&mut self.out, false)
        {
            let w = w.to_vec();
            self.send(&w, ep);
        }
        self.by_index.insert(index, p.key);
        self.by_ip.insert(p.address, p.key);
        self.peer.insert(
            p.key,
            ActivePeer {
                tunn,
                index,
                address: p.address,
                gui_port: p.gui_port,
                endpoint: p.endpoint,
                listen,
                dropped: 0,
            },
        );
    }

    fn remove(&mut self, key: &Key) {
        if let Some(p) = self.peer.remove(key) {
            self.by_index.remove(&p.index);
            // The address may already belong to another firewall.
            if self.by_ip.get(&p.address) == Some(key) {
                self.by_ip.remove(&p.address);
            }
        }
        let socks = &mut self.socks;
        let inbound_peers = &self.inbound_peers;
        self.conn.retain(|c| {
            if &c.peer == key {
                socks.get_mut::<tcp::Socket>(c.handle).abort();
                socks.remove(c.handle);
                let _ = c.local.shutdown(Shutdown::Both);
                if let Some(e) = &c.inbound {
                    inbound_peers.lock().unwrap().remove(&e.local);
                }
                false
            } else {
                true
            }
        });
        // Packets already produced by the stack for that peer are dropped on the way out.
    }

    /// UDP from the network → right peer → stack.
    fn receive_udp(&mut self) -> bool {
        let mut work = false;
        for _ in 0..256 {
            let (n, src) = match self.udp.recv_from(&mut self.buf) {
                Ok(x) => x,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                // On Windows an ICMP "port unreachable" shows up as a recv error.
                Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                Err(e) => {
                    tracing::warn!("tunnel: UDP receive: {e}");
                    break;
                }
            };
            work = true;
            let data = self.buf[..n].to_vec();
            let Some(key) = self.assign(&data, src) else {
                continue;
            };
            self.decrypt(key, &data, src);
        }
        work
    }

    /// Which peer the datagram belongs to, without creating state for unknown ones.
    fn assign(&mut self, data: &[u8], src: SocketAddr) -> Option<Key> {
        let packet = match self
            .limiter
            .verify_packet(Some(src.ip()), data, &mut self.out)
        {
            Ok(p) => p,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                let cookie = cookie.to_vec();
                self.send(&cookie, src);
                return None;
            }
            Err(_) => return None,
        };
        match packet {
            Packet::HandshakeInit(p) => parse_handshake_anon(&self.private, &self.public, &p)
                .ok()
                .map(|h| h.peer_static_public)
                .filter(|k| self.peer.contains_key(k)),
            Packet::HandshakeResponse(p) => self.by_index.get(&(p.receiver_idx >> 8)).copied(),
            Packet::PacketCookieReply(p) => self.by_index.get(&(p.receiver_idx >> 8)).copied(),
            Packet::PacketData(p) => self.by_index.get(&(p.receiver_idx >> 8)).copied(),
        }
    }

    fn decrypt(&mut self, key: Key, data: &[u8], src: SocketAddr) {
        let dashboard = self.network.dashboard();
        let Some(p) = self.peer.get_mut(&key) else {
            return;
        };
        let mut reply: Vec<Vec<u8>> = vec![];
        // A cookie (type 3), received or sent, does not prove who the sender is: no roaming.
        let mut valid = data.first() != Some(&3);
        match p.tunn.decapsulate(Some(src.ip()), data, &mut self.out) {
            TunnResult::Done => {}
            TunnResult::Err(e) => {
                tracing::debug!("tunnel: packet from {src} refused: {e:?}");
                valid = false;
            }
            TunnResult::WriteToNetwork(w) => {
                valid &= w.first() != Some(&3);
                reply.push(w.to_vec());
                // Packets queued while waiting for the handshake.
                while let TunnResult::WriteToNetwork(w) =
                    p.tunn.decapsulate(None, &[], &mut self.out)
                {
                    reply.push(w.to_vec());
                }
            }
            TunnResult::WriteToTunnelV4(pkt, origin) => {
                let ok = origin == p.address
                    && Ipv4Packet::new_checked(&*pkt).is_ok_and(|ip| ip.dst_addr() == dashboard);
                if ok {
                    self.dev.rx.push_back(pkt.to_vec());
                } else if !pkt.is_empty() {
                    p.dropped += 1;
                }
            }
            TunnResult::WriteToTunnelV6(pkt, _) => {
                if !pkt.is_empty() {
                    p.dropped += 1;
                }
            }
        }
        if valid {
            // Roaming: the endpoint follows the last authenticated packet.
            p.endpoint = Some(src);
        }
        for w in reply {
            self.send(&w, src);
        }
    }

    /// New connections on the local forwards → TCP sockets in the Tunnel.
    fn accept(&mut self) -> bool {
        let mut work = false;
        let mut fresh = vec![];
        for (k, p) in &self.peer {
            let mut open = self
                .conn
                .iter()
                .filter(|c| c.peer == *k && c.inbound.is_none())
                .count();
            // Beyond the limit the others wait in the queue.
            while open < MAX_OUTBOUND {
                open += 1;
                match p.listen.accept() {
                    Ok((s, _)) => fresh.push((*k, s, p.address, p.gui_port)),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => {
                        tracing::warn!("tunnel: accept on the forward of {}: {e}", p.address);
                        break;
                    }
                }
            }
        }
        for (k, s, ip, port) in fresh {
            work = true;
            if s.set_nonblocking(true).is_err() {
                continue;
            }
            let _ = s.set_nodelay(true);
            let mut t = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER_TCP]),
                tcp::SocketBuffer::new(vec![0; BUFFER_TCP]),
            );
            t.set_timeout(Some(smoltcp::time::Duration::from_secs(
                TIMEOUT_TCP.as_secs(),
            )));
            self.next_port = if self.next_port >= 65000 {
                49152
            } else {
                self.next_port + 1
            };
            if let Err(e) = t.connect(
                self.iface.context(),
                (IpAddress::Ipv4(ip), port),
                self.next_port,
            ) {
                tracing::warn!("tunnel: connection to {ip}:{port}: {e}");
                continue;
            }
            let handle = self.socks.add(t);
            self.conn.push(Conn {
                local: s,
                handle,
                peer: k,
                local_closed: false,
                closed_at: None,
                write_closed: false,
                open_at: Instant::now(),
                inbound: None,
            });
        }
        work
    }

    fn new_listen(&mut self, port: u16) -> Option<SocketHandle> {
        let mut t = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; BUFFER_TCP]),
            tcp::SocketBuffer::new(vec![0; BUFFER_TCP]),
        );
        t.set_timeout(Some(smoltcp::time::Duration::from_secs(
            TIMEOUT_TCP.as_secs(),
        )));
        match t.listen(port) {
            Ok(()) => Some(self.socks.add(t)),
            Err(e) => {
                tracing::error!("tunnel: listening on port {port}: {e}");
                None
            }
        }
    }

    /// Connections from the firewalls on the port of `Tunnel::receive` → loopback service.
    fn accept_from_tunnel(&mut self) -> bool {
        let Some(r) = &self.receiver else {
            return false;
        };
        let (port, to, listen) = (r.port, r.to, r.listen);
        let in_progress = self.conn.iter().filter(|c| c.inbound.is_some()).count();
        let Some(h) = listen else {
            if in_progress < MAX_INBOUND {
                let fresh = self.new_listen(port);
                if let Some(r) = &mut self.receiver {
                    r.listen = fresh;
                }
            }
            return false;
        };
        let t = self.socks.get_mut::<tcp::Socket>(h);
        if t.state() == tcp::State::Listen {
            return false;
        }
        // The socket received a SYN: it becomes the connection, and a new listening one is needed.
        let remote = t.remote_endpoint();
        let fresh = if in_progress + 1 < MAX_INBOUND {
            self.new_listen(port)
        } else {
            None
        };
        if let Some(r) = &mut self.receiver {
            r.listen = fresh;
        }
        let peer = remote.and_then(|e| match e.addr {
            IpAddress::Ipv4(ip) => self.by_ip.get(&ip).map(|k| (*k, e)),
            #[allow(unreachable_patterns)]
            _ => None,
        });
        let own = peer.map_or(0, |(k, _)| {
            self.conn
                .iter()
                .filter(|c| c.inbound.is_some() && c.peer == k)
                .count()
        });
        if own >= MAX_INBOUND_PER_PEER {
            self.socks.get_mut::<tcp::Socket>(h).abort();
            self.socks.remove(h);
            return true;
        }
        let local = TcpStream::connect_timeout(&to, Duration::from_secs(1))
            .and_then(|s| s.set_nonblocking(true).map(|()| s))
            .and_then(|s| s.local_addr().map(|a| (s, a)));
        match (peer, local) {
            (Some((peer, remote)), Ok((s, a))) => {
                let _ = s.set_nodelay(true);
                self.inbound_peers.lock().unwrap().insert(a, peer);
                self.conn.push(Conn {
                    local: s,
                    handle: h,
                    peer,
                    local_closed: false,
                    closed_at: None,
                    write_closed: false,
                    open_at: Instant::now(),
                    inbound: Some(Inbound { local: a, remote }),
                });
            }
            (peer, local) => {
                if let Err(e) = local {
                    tracing::warn!("tunnel: receiving service on {to}: {e}");
                } else if peer.is_none() {
                    tracing::debug!("tunnel: inbound connection from an address without a peer");
                }
                self.socks.get_mut::<tcp::Socket>(h).abort();
                self.socks.remove(h);
            }
        }
        true
    }

    /// Bytes between the local connections and the sockets in the Tunnel.
    fn pump(&mut self) -> bool {
        let mut work = false;
        let socks = &mut self.socks;
        let inbound_peers = &self.inbound_peers;
        self.conn.retain_mut(|c| {
            let t = socks.get_mut::<tcp::Socket>(c.handle);
            let taken_over = t.state() != tcp::State::Closed
                && c.inbound
                    .as_ref()
                    .is_some_and(|e| t.remote_endpoint() != Some(e.remote));
            if c.local_closed && c.closed_at.is_none() {
                c.closed_at = Some(Instant::now());
            }
            if taken_over
                || timed_out(
                    t.state(),
                    c.open_at.elapsed(),
                    c.inbound.is_some(),
                    c.closed_at.map(|i| i.elapsed()),
                )
            {
                // Whoever entered the socket in its place repeats the SYN and finds a listening
                // one.
                t.abort();
            }
            // Tunnel → local.
            while t.can_recv() {
                match t.recv(|d| match c.local.write(d) {
                    Ok(n) => (n, n),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => (0, 0),
                    Err(_) => (0, usize::MAX),
                }) {
                    Ok(usize::MAX) => {
                        t.abort();
                        break;
                    }
                    Ok(0) | Err(_) => break,
                    Ok(_) => work = true,
                }
            }
            // Local → Tunnel, without reading more than the socket can accept.
            if !c.local_closed && t.may_send() {
                let space = t.send_capacity() - t.send_queue();
                if space > 0 {
                    let mut b = [0u8; 16384];
                    let max = space.min(b.len());
                    match c.local.read(&mut b[..max]) {
                        Ok(0) => {
                            c.local_closed = true;
                            t.close();
                            work = true;
                        }
                        Ok(n) => {
                            let _ = t.send_slice(&b[..n]);
                            work = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(_) => {
                            c.local_closed = true;
                            t.abort();
                        }
                    }
                }
            }
            // The firewall closed its side (FIN received and everything read): pass it on to the
            // local connection. Do not look at `may_recv`, which is false in SynSent too.
            if !c.write_closed && remote_closed(t.state()) && !t.can_recv() {
                c.write_closed = true;
                let _ = c.local.shutdown(Shutdown::Write);
            }
            // A finished inbound connection frees its place at once: waiting for TimeWait (10 s)
            // would keep the next attempt out.
            let finished =
                c.inbound.is_some() && t.state() == tcp::State::TimeWait && !t.can_recv();
            if t.state() == tcp::State::Closed || finished {
                let _ = c.local.shutdown(Shutdown::Both);
                socks.remove(c.handle);
                if let Some(e) = &c.inbound {
                    inbound_peers.lock().unwrap().remove(&e.local);
                }
                return false;
            }
            true
        });
        work
    }

    /// Packets of the stack → encrypted to the peer of the destination.
    fn send_from_stack(&mut self) -> bool {
        let mut work = false;
        while let Some(pkt) = self.dev.tx.pop_front() {
            work = true;
            let Ok(ip) = Ipv4Packet::new_checked(&pkt[..]) else {
                continue;
            };
            let dst = ip.dst_addr();
            let Some(p) = self.by_ip.get(&dst).and_then(|k| self.peer.get_mut(k)) else {
                continue;
            };
            let Some(ep) = p.endpoint else {
                continue;
            };
            if let TunnResult::WriteToNetwork(w) = p.tunn.encapsulate(&pkt, &mut self.out) {
                let w = w.to_vec();
                if let Err(e) = self.udp.send_to(&w, ep) {
                    tracing::debug!("tunnel: UDP send to {ep} failed: {e}");
                }
            }
        }
        work
    }

    fn timer(&mut self) {
        let mut to_send = vec![];
        for p in self.peer.values_mut() {
            if let TunnResult::WriteToNetwork(w) = p.tunn.update_timers(&mut self.out)
                && let Some(ep) = p.endpoint
            {
                to_send.push((w.to_vec(), ep));
            }
        }
        for (w, ep) in to_send {
            self.send(&w, ep);
        }
        let mut state = self.state.lock().unwrap();
        let now = SystemTime::now();
        for (k, p) in &self.peer {
            if let Some(s) = state.get_mut(k) {
                s.endpoint = p.endpoint;
                // When the sessions expire boringtun forgets it: the last one seen stays.
                if let Some(d) = p.tunn.stats().0 {
                    s.last_handshake = now.checked_sub(d);
                }
                s.dropped = p.dropped;
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn network() {
        let r: Network = "10.254.0.0/16".parse().unwrap();
        assert_eq!(r.dashboard(), Ipv4Addr::new(10, 254, 0, 1));
        assert!(r.assignable(Ipv4Addr::new(10, 254, 0, 2)));
        assert!(r.assignable(Ipv4Addr::new(10, 254, 255, 254)));
        assert!(!r.assignable(Ipv4Addr::new(10, 254, 0, 1)), "dashboard");
        assert!(!r.assignable(Ipv4Addr::new(10, 254, 0, 0)), "network");
        assert!(!r.assignable(Ipv4Addr::new(10, 254, 255, 255)), "broadcast");
        assert!(
            !r.assignable(Ipv4Addr::new(10, 253, 0, 7)),
            "outside the network"
        );
        assert_eq!(r.addresses().next(), Some(Ipv4Addr::new(10, 254, 0, 2)));
        assert_eq!(r.addresses().count(), 65534 - 1);
        assert!(
            "10.254.0.1/16".parse::<Network>().is_err(),
            "not a network address"
        );
        assert!("10.254.0.0/31".parse::<Network>().is_err());
        assert!("10.254.0.0".parse::<Network>().is_err());
        let p: Network = "192.168.77.0/30".parse().unwrap();
        assert_eq!(
            p.addresses().collect::<Vec<_>>(),
            vec![Ipv4Addr::new(192, 168, 77, 2)]
        );
    }

    #[test]
    fn timed_out_connections() {
        use tcp::State::*;
        let s = Duration::from_secs;
        assert!(timed_out(SynSent, s(11), false, None));
        assert!(timed_out(SynReceived, s(11), true, None));
        assert!(!timed_out(SynReceived, s(9), true, None));
        assert!(
            !timed_out(Established, s(80), true, None),
            "the script waits up to 60 s"
        );
        assert!(timed_out(Established, s(91), true, None));
        assert!(
            !timed_out(Established, s(600), false, None),
            "forwards to the GUI have no maximum duration"
        );
        assert!(!timed_out(CloseWait, s(600), false, Some(s(9))));
        assert!(
            timed_out(FinWait2, s(600), false, Some(s(11))),
            "the firewall does not close its side"
        );
    }

    #[test]
    fn a_panic_of_the_thread_is_noticed() {
        let t = Tunnel::start(
            "127.0.0.1:0".parse().unwrap(),
            "10.254.0.0/16".parse().unwrap(),
            &generate_key(),
        )
        .unwrap();
        assert!(t.alive());
        t.commands.send(Command::Panic).unwrap();
        let started = Instant::now();
        while t.alive() {
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(
            t.add_peer(Peer {
                key: generate_key(),
                address: Ipv4Addr::new(10, 254, 0, 2),
                gui_port: 443,
                endpoint: None,
            }),
            Err(TunnelError::Stopped)
        ));
    }

    /// With the Tunnel down boringtun deletes expired sessions and with them the handshake time:
    /// the page would say "no handshake from the firewall", which is false.
    #[test]
    fn the_last_handshake_stays_when_the_session_expires() {
        let firewall_private = generate_key();
        let key = public_key(&firewall_private);
        let state = Arc::new(Mutex::new(HashMap::from([(
            key,
            PeerState {
                address: Ipv4Addr::new(10, 254, 0, 2),
                local: "127.0.0.1:1".parse().unwrap(),
                endpoint: None,
                last_handshake: None,
                dropped: 0,
            },
        )])));
        let (_tx, rx) = mpsc::channel();
        let mut l = Worker::new(
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            "10.254.0.0/16".parse().unwrap(),
            &generate_key(),
            rx,
            state.clone(),
            Arc::default(),
        );
        l.add(
            Peer {
                key,
                address: Ipv4Addr::new(10, 254, 0, 2),
                gui_port: 443,
                endpoint: None,
            },
            TcpListener::bind("127.0.0.1:0").unwrap(),
        );
        let seen = || state.lock().unwrap()[&key].last_handshake;
        l.timer();
        assert_eq!(seen(), None, "no handshake yet");

        // Complete handshake: initiation of the firewall, response, first data (keepalive).
        let new_tunn = |private: StaticSecret, other: PublicKey| {
            Tunn::new(private, other, None, None, 7, None)
        };
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let source = udp.local_addr().unwrap();
        let mut fw = new_tunn(StaticSecret::from(firewall_private), l.public);
        let mut out = vec![0; 2048];
        let TunnResult::WriteToNetwork(w) = fw.format_handshake_initiation(&mut out, false) else {
            panic!("no handshake");
        };
        let w = w.to_vec();
        l.decrypt(key, &w, source);
        let mut response = [0; 2048];
        let n = udp.recv(&mut response).unwrap();
        let TunnResult::WriteToNetwork(w) = fw.decapsulate(None, &response[..n], &mut out) else {
            panic!("response not valid");
        };
        let w = w.to_vec();
        l.decrypt(key, &w, source);
        l.timer();
        let done = seen().expect("handshake done");

        // A Tunn without sessions, as boringtun leaves it when they expire.
        l.peer.get_mut(&key).unwrap().tunn = new_tunn(l.private.clone(), PublicKey::from(key));
        l.timer();
        assert_eq!(seen(), Some(done));
    }

    /// Under load boringtun answers with a cookie before authenticating the packet: whoever replays
    /// a captured handshake from another address must not move the endpoint of the firewall.
    #[test]
    fn a_cookie_does_not_move_the_endpoint() {
        let private = generate_key();
        let firewall_private = generate_key();
        let key = public_key(&firewall_private);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_tx, rx) = mpsc::channel();
        let mut l = Worker::new(
            udp,
            "10.254.0.0/16".parse().unwrap(),
            &private,
            rx,
            Arc::default(),
            Arc::default(),
        );
        l.add(
            Peer {
                key,
                address: Ipv4Addr::new(10, 254, 0, 2),
                gui_port: 443,
                endpoint: None,
            },
            TcpListener::bind("127.0.0.1:0").unwrap(),
        );
        let mut fw = Tunn::new(
            StaticSecret::from(firewall_private),
            PublicKey::from(public_key(&private)),
            None,
            None,
            7,
            None,
        );
        let mut out = vec![0; 2048];
        let TunnResult::WriteToNetwork(w) = fw.format_handshake_initiation(&mut out, false) else {
            panic!("no handshake");
        };
        let handshake = w.to_vec();
        let real: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let spoofed: SocketAddr = "127.0.0.2:40002".parse().unwrap();
        l.decrypt(key, &handshake, real);
        assert_eq!(l.peer[&key].endpoint, Some(real));
        // The threshold triggers between assignment and decryption.
        for _ in 0..LIMIT_HANDSHAKE {
            let _ = l
                .limiter
                .verify_packet(Some(spoofed.ip()), &handshake, &mut l.out);
        }
        l.decrypt(key, &handshake, spoofed);
        assert_eq!(l.peer[&key].endpoint, Some(real));

        // The other way round: the cookie with which the firewall answers a handshake of the
        // dashboard can be captured and sent again from another address.
        let TunnResult::WriteToNetwork(w) = l
            .peer
            .get_mut(&key)
            .unwrap()
            .tunn
            .format_handshake_initiation(&mut out, true)
        else {
            panic!("no handshake from the dashboard");
        };
        let initiation = w.to_vec();
        let under_load = RateLimiter::new(&PublicKey::from(key), 0);
        let mut out = vec![0; 2048];
        let Err(TunnResult::WriteToNetwork(cookie)) =
            under_load.verify_packet(Some(real.ip()), &initiation, &mut out)
        else {
            panic!("no cookie from the firewall");
        };
        assert_eq!(cookie[0], 3);
        l.decrypt(key, cookie, spoofed);
        assert_eq!(l.peer[&key].endpoint, Some(real));
    }

    #[test]
    fn keys() {
        let k = generate_key();
        let p = public_key(&k);
        assert_eq!(key_from_text(&key_in_text(&p)), Some(p));
        assert_ne!(generate_key(), k);
        assert_eq!(key_from_text("not base64!"), None);
        assert_eq!(key_from_text("AAAA"), None, "wrong length");
    }
}
