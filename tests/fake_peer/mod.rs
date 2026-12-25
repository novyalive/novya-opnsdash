#![allow(dead_code)] // shared module: each test file uses a part of it
//! A fake firewall with a Tunnel connection: it opens the WireGuard Tunnel towards the dashboard,
//! as OPNsense does, and inside the Tunnel accepts TCP connections on the GUI port, which it hands
//! to a local TCP server (for example `fake_opnsense`). It is an implementation independent of
//! `opnsdash::tunnel`, using boringtun and smoltcp directly.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber,
};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub type Key = [u8; 32];

pub struct Options {
    pub private: Key,
    pub dashboard: Key,
    pub dashboard_udp: SocketAddr,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gui_port: u16,
    /// Where the connections accepted on the GUI port end up.
    pub destination: SocketAddr,
    /// The firewall starts the handshake right away (like OPNsense with the endpoint configured).
    pub start: bool,
    pub keepalive: Option<u16>,
}

type IncomingRequest = (u16, Vec<u8>, mpsc::Sender<Result<Vec<u8>, String>>);

pub struct FakePeer {
    pub public: Key,
    pub address: Ipv4Addr,
    pub udp: SocketAddr,
    handshake: Arc<AtomicBool>,
    /// Non-empty IP packets received from the Tunnel.
    pub received: Arc<AtomicU64>,
    /// If true, incoming IP packets are thrown away: after sending a SYN it no longer answers.
    pub deaf: Arc<AtomicBool>,
    raw: mpsc::Sender<Vec<u8>>,
    requests: mpsc::Sender<IncomingRequest>,
    origins: mpsc::Sender<UdpSocket>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FakePeer {
    pub fn handshake_done(&self) -> bool {
        self.handshake.load(Ordering::SeqCst)
    }

    /// From now on the firewall goes out from another address and port, as with a new public IP or
    /// a NAT that lost its state; nobody answers on the previous ones any more.
    pub fn change_origin(&self) -> SocketAddr {
        let udp = UdpSocket::bind("127.0.0.2:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let fresh = udp.local_addr().unwrap();
        self.origins.send(udp).unwrap();
        fresh
    }

    /// Encrypts and sends any IP packet to the dashboard (for the confinement tests).
    pub fn send_ip(&self, packet: Vec<u8>) {
        self.raw.send(packet).unwrap();
    }

    /// Opens a TCP connection inside the Tunnel to `port` of the dashboard, sends `data` and
    /// returns everything it receives until the close (like curl in the script on the firewall).
    /// Error if the connection is refused or does not end within 30 s.
    pub fn request(&self, port: u16, data: &[u8]) -> Result<Vec<u8>, String> {
        let (tx, rx) = mpsc::channel();
        self.requests.send((port, data.to_vec(), tx)).unwrap();
        rx.recv_timeout(Duration::from_secs(35))
            .map_err(|_| "no response from the thread of the fake firewall".to_string())?
    }

    /// A minimal HTTP POST request in the Tunnel; returns status and body of the response.
    pub fn post(&self, port: u16, path: &str, body: &str) -> Result<(u16, String), String> {
        let r = self.request(
            port,
            format!(
                "POST {path} HTTP/1.1\r\nHost: dashboard\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )?;
        let text = String::from_utf8_lossy(&r).into_owned();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| format!("non-HTTP response: {text:?}"))?;
        let state = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| format!("non-HTTP response: {head:?}"))?;
        Ok((state, body.to_owned()))
    }
}

impl Drop for FakePeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub fn key() -> Key {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).unwrap();
    k
}

pub fn public(private: &Key) -> Key {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

/// A minimal IPv4/UDP packet, with the header checksum.
pub fn packet_udp(origin: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0u8; 28];
    let mut p = Ipv4Packet::new_unchecked(&mut b[..]);
    p.set_version(4);
    p.set_header_len(20);
    p.set_total_len(28);
    p.set_hop_limit(64);
    p.set_next_header(IpProtocol::Udp);
    p.set_src_addr(origin);
    p.set_dst_addr(destination);
    p.fill_checksum();
    b[20..22].copy_from_slice(&40000u16.to_be_bytes());
    b[22..24].copy_from_slice(&9u16.to_be_bytes());
    b[24..26].copy_from_slice(&8u16.to_be_bytes());
    b
}

/// A SYN with nothing behind it: the stack of the fake firewall does not know it, so it answers the
/// SYN-ACK of the dashboard with a RST (unless it is `deaf`).
pub fn packet_syn(origin: Ipv4Addr, destination: Ipv4Addr, source: u16, to: u16) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    let mut p = Ipv4Packet::new_unchecked(&mut b[..]);
    p.set_version(4);
    p.set_header_len(20);
    p.set_total_len(40);
    p.set_hop_limit(64);
    p.set_next_header(IpProtocol::Tcp);
    p.set_src_addr(origin);
    p.set_dst_addr(destination);
    p.fill_checksum();
    let mut t = TcpPacket::new_unchecked(&mut b[20..]);
    t.set_src_port(source);
    t.set_dst_port(to);
    t.set_seq_number(TcpSeqNumber(1000));
    t.set_header_len(20);
    t.set_syn(true);
    t.set_window_len(64000);
    t.fill_checksum(&origin.into(), &destination.into());
    b
}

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
        c.max_transmission_unit = 1420;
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

struct Outbound {
    handle: SocketHandle,
    to_send: Vec<u8>,
    sent: usize,
    received: Vec<u8>,
    write_closed: bool,
    established: bool,
    response: mpsc::Sender<Result<Vec<u8>, String>>,
    started: Instant,
}

struct Bridge {
    handle: SocketHandle,
    external: Option<TcpStream>,
    external_closed: bool,
}

// The OPNsense client opens many connections in parallel (privilege checks, polls).
const LISTENING: usize = 32;

fn new_listen(socks: &mut SocketSet<'static>, port: u16) -> SocketHandle {
    let mut t = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 65536]),
        tcp::SocketBuffer::new(vec![0; 65536]),
    );
    t.listen(port).unwrap();
    socks.add(t)
}

/// Starts the fake firewall on a new local UDP port.
pub fn start(o: Options) -> FakePeer {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let udp_address = udp.local_addr().unwrap();
    let handshake = Arc::new(AtomicBool::new(false));
    let received = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let (rtx, rrx) = mpsc::channel::<IncomingRequest>();
    let (stx, srx) = mpsc::channel::<UdpSocket>();
    let public_fw = public(&o.private);
    let address = o.address;
    let deaf = Arc::new(AtomicBool::new(false));
    let (h, r, f, s) = (
        handshake.clone(),
        received.clone(),
        stop.clone(),
        deaf.clone(),
    );
    let thread = std::thread::spawn(move || run(o, udp, h, r, f, s, rx, rrx, srx));
    FakePeer {
        public: public_fw,
        address,
        udp: udp_address,
        handshake,
        received,
        deaf,
        raw: tx,
        requests: rtx,
        origins: stx,
        stop,
        thread: Some(thread),
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    o: Options,
    mut udp: UdpSocket,
    handshake: Arc<AtomicBool>,
    received: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    deaf: Arc<AtomicBool>,
    raw: mpsc::Receiver<Vec<u8>>,
    requests: mpsc::Receiver<IncomingRequest>,
    origins: mpsc::Receiver<UdpSocket>,
) {
    let mask = u32::MAX << (32 - o.prefix);
    let dashboard_ip = Ipv4Addr::from((u32::from(o.address) & mask) + 1);
    let mut outbound: Vec<Outbound> = vec![];
    let mut next_port: u16 = 50000;
    let mut tunn = Tunn::new(
        StaticSecret::from(o.private),
        PublicKey::from(o.dashboard),
        None,
        o.keepalive,
        7,
        None,
    );
    let mut dev = Queue::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    let mut seed = [0u8; 8];
    getrandom::fill(&mut seed).unwrap();
    cfg.random_seed = u64::from_le_bytes(seed);
    let mut iface = Interface::new(cfg, &mut dev, smoltcp::time::Instant::now());
    iface.update_ip_addrs(|v| {
        v.push(IpCidr::new(IpAddress::Ipv4(o.address), o.prefix))
            .unwrap()
    });
    let mut socks = SocketSet::new(vec![]);
    let mut bridges: Vec<Bridge> = (0..LISTENING)
        .map(|_| Bridge {
            handle: new_listen(&mut socks, o.gui_port),
            external: None,
            external_closed: false,
        })
        .collect();
    let mut buf = vec![0u8; 65536];
    let mut out = vec![0u8; 65536 + 64];
    if o.start
        && let TunnResult::WriteToNetwork(w) = tunn.format_handshake_initiation(&mut out, false)
    {
        let _ = udp.send_to(w, o.dashboard_udp);
    }
    let mut last_timer = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        if let Ok(fresh) = origins.try_recv() {
            udp = fresh;
        }
        loop {
            let (n, src) = match udp.recv_from(&mut buf) {
                Ok(x) => x,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => continue,
            };
            match tunn.decapsulate(Some(src.ip()), &buf[..n], &mut out) {
                TunnResult::WriteToNetwork(w) => {
                    let _ = udp.send_to(w, o.dashboard_udp);
                    while let TunnResult::WriteToNetwork(w) = tunn.decapsulate(None, &[], &mut out)
                    {
                        let _ = udp.send_to(w, o.dashboard_udp);
                    }
                }
                TunnResult::WriteToTunnelV4(p, _) if !p.is_empty() => {
                    received.fetch_add(1, Ordering::SeqCst);
                    if !deaf.load(Ordering::SeqCst) {
                        dev.rx.push_back(p.to_vec());
                    }
                }
                _ => {}
            }
        }
        while let Ok(p) = raw.try_recv() {
            if let TunnResult::WriteToNetwork(w) = tunn.encapsulate(&p, &mut out) {
                let _ = udp.send_to(w, o.dashboard_udp);
            }
        }
        while let Ok((port, data, response)) = requests.try_recv() {
            let mut t = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 65536]),
                tcp::SocketBuffer::new(vec![0; 65536]),
            );
            next_port = if next_port >= 60000 {
                50000
            } else {
                next_port + 1
            };
            match t.connect(
                iface.context(),
                (IpAddress::Ipv4(dashboard_ip), port),
                next_port,
            ) {
                Ok(()) => outbound.push(Outbound {
                    handle: socks.add(t),
                    to_send: data,
                    sent: 0,
                    received: vec![],
                    write_closed: false,
                    established: false,
                    response,
                    started: Instant::now(),
                }),
                Err(e) => {
                    let _ = response.send(Err(format!("connect: {e}")));
                }
            }
        }
        iface.poll(smoltcp::time::Instant::now(), &mut dev, &mut socks);
        outbound.retain_mut(|u| {
            let t = socks.get_mut::<tcp::Socket>(u.handle);
            if t.state() == tcp::State::Established {
                u.established = true;
            }
            if t.may_send()
                && u.sent < u.to_send.len()
                && let Ok(n) = t.send_slice(&u.to_send[u.sent..])
            {
                u.sent += n;
            }
            while t.can_recv() {
                let _ = t.recv(|d| {
                    u.received.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            use tcp::State::*;
            if !u.write_closed && matches!(t.state(), CloseWait) && !t.can_recv() {
                u.write_closed = true;
                t.close();
            }
            let end = match t.state() {
                Closed | TimeWait | LastAck if !t.can_recv() => Some(if u.established {
                    Ok(std::mem::take(&mut u.received))
                } else {
                    Err("connection refused".to_string())
                }),
                _ if u.started.elapsed() > Duration::from_secs(30) => {
                    t.abort();
                    Some(Err("timeout".to_string()))
                }
                _ => None,
            };
            match end {
                Some(outcome) => {
                    let _ = u.response.send(outcome);
                    if t.state() == Closed {
                        socks.remove(u.handle);
                    } else {
                        // TimeWait/LastAck: the stack finishes by itself; the socket stays in the
                        // set.
                    }
                    false
                }
                None => true,
            }
        });
        // Bridges between the connections accepted in the Tunnel and the destination.
        for p in &mut bridges {
            let t = socks.get_mut::<tcp::Socket>(p.handle);
            if p.external.is_none() && t.state() == tcp::State::Established {
                match TcpStream::connect(o.destination) {
                    Ok(s) => {
                        s.set_nonblocking(true).unwrap();
                        p.external = Some(s);
                    }
                    Err(_) => t.abort(),
                }
            }
            let Some(s) = p.external.as_mut() else {
                continue;
            };
            while t.can_recv() {
                match t.recv(|d| match s.write(d) {
                    Ok(n) => (n, n),
                    Err(_) => (0, 0),
                }) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            if !p.external_closed && t.may_send() {
                let space = t.send_capacity() - t.send_queue();
                let mut b = [0u8; 16384];
                let max = space.min(b.len());
                if max > 0 {
                    match s.read(&mut b[..max]) {
                        Ok(0) => {
                            p.external_closed = true;
                            t.close();
                        }
                        Ok(n) => {
                            let _ = t.send_slice(&b[..n]);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(_) => {
                            p.external_closed = true;
                            t.abort();
                        }
                    }
                }
            }
            use tcp::State::*;
            if matches!(t.state(), CloseWait | LastAck | Closing | TimeWait) && !t.can_recv() {
                let _ = s.shutdown(Shutdown::Write);
            }
        }
        // Closed connections make room for a new listening socket.
        for p in &mut bridges {
            let closed = socks.get::<tcp::Socket>(p.handle).state() == tcp::State::Closed;
            if closed {
                socks.remove(p.handle);
                if let Some(s) = p.external.take() {
                    let _ = s.shutdown(Shutdown::Both);
                }
                p.external_closed = false;
                p.handle = new_listen(&mut socks, o.gui_port);
            }
        }
        iface.poll(smoltcp::time::Instant::now(), &mut dev, &mut socks);
        while let Some(p) = dev.tx.pop_front() {
            if let TunnResult::WriteToNetwork(w) = tunn.encapsulate(&p, &mut out) {
                let _ = udp.send_to(w, o.dashboard_udp);
            }
        }
        if last_timer.elapsed() >= Duration::from_millis(250) {
            last_timer = Instant::now();
            if let TunnResult::WriteToNetwork(w) = tunn.update_timers(&mut out) {
                let _ = udp.send_to(w, o.dashboard_udp);
            }
            handshake.store(tunn.stats().0.is_some(), Ordering::SeqCst);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
