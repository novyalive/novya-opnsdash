//! The `tunnel` module against in-process fake firewalls.

mod fake_opnsense;
mod fake_peer;

use fake_peer::{FakePeer, Options};
use opnsdash::opnsense::Client;
use opnsdash::tunnel::{self, Network, Peer, Tunnel, TunnelError};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn network() -> Network {
    "10.254.0.0/16".parse().unwrap()
}

fn start_tunnel(private: &tunnel::Key) -> Tunnel {
    Tunnel::start("127.0.0.1:0".parse().unwrap(), network(), private).unwrap()
}

/// TCP server that writes its name on every connection and closes.
fn server_name(name: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            use std::io::Write;
            let _ = s.write_all(name.as_bytes());
        }
    });
    a
}

fn firewall(t: &Tunnel, private: tunnel::Key, last: u8, dest: SocketAddr, start: bool) -> FakePeer {
    fake_peer::start(Options {
        private,
        dashboard: t.public_key(),
        dashboard_udp: t.udp_address(),
        address: Ipv4Addr::new(10, 254, 0, last),
        prefix: 16,
        gui_port: 443,
        destination: dest,
        start,
        keepalive: None,
    })
}

fn peer(private: &tunnel::Key, last: u8) -> Peer {
    Peer {
        key: tunnel::public_key(private),
        address: Ipv4Addr::new(10, 254, 0, last),
        gui_port: 443,
        endpoint: None,
    }
}

fn wait(what: &str, max: Duration, mut f: impl FnMut() -> bool) {
    let started = Instant::now();
    while !f() {
        assert!(
            started.elapsed() < max,
            "{what}: did not happen within {max:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn read(local: SocketAddr) -> String {
    let mut s = TcpStream::connect(local).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    text
}

#[test]
fn two_peers_each_with_its_own_forward() {
    let t = start_tunnel(&tunnel::generate_key());
    let (k1, k2) = (fake_peer::key(), fake_peer::key());
    let l1 = t.add_peer(peer(&k1, 2)).unwrap();
    let l2 = t.add_peer(peer(&k2, 3)).unwrap();
    assert!(
        l1.ip().is_loopback() && l2.ip().is_loopback(),
        "forwards only on 127.0.0.1"
    );
    let _f1 = firewall(&t, k1, 2, server_name("firewall-one"), true);
    let _f2 = firewall(&t, k2, 3, server_name("firewall-two"), true);
    wait("handshake of the two peers", Duration::from_secs(5), || {
        t.peer().iter().all(|(_, s)| s.last_handshake.is_some())
    });
    for _ in 0..3 {
        assert_eq!(read(l1), "firewall-one");
        assert_eq!(read(l2), "firewall-two");
    }
    let s1 = t.state(&tunnel::public_key(&k1)).unwrap();
    assert_eq!(s1.endpoint, Some(_f1.udp));
    assert_eq!(s1.dropped, 0);
}

#[test]
fn the_forward_works_even_before_the_handshake() {
    // The firewall has not sent anything yet, but the dashboard knows its endpoint.
    let t = start_tunnel(&tunnel::generate_key());
    let k = fake_peer::key();
    let f = firewall(&t, k, 2, server_name("data"), false);
    let l = t
        .add_peer(Peer {
            endpoint: Some(f.udp),
            ..peer(&k, 2)
        })
        .unwrap();
    assert_eq!(read(l), "data");
}

#[test]
fn an_unknown_peer_does_not_get_in_and_leaves_no_state() {
    let t = start_tunnel(&tunnel::generate_key());
    let k = fake_peer::key();
    t.add_peer(peer(&k, 2)).unwrap();
    let foreign = firewall(&t, fake_peer::key(), 9, server_name("x"), true);
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        !foreign.handshake_done(),
        "no response to an unregistered key"
    );
    let peer = t.peer();
    assert_eq!(peer.len(), 1);
    assert!(peer[0].1.endpoint.is_none() && peer[0].1.last_handshake.is_none());
}

#[test]
fn wrong_source_and_forwarding_between_peers_are_dropped() {
    let t = start_tunnel(&tunnel::generate_key());
    let (k1, k2) = (fake_peer::key(), fake_peer::key());
    t.add_peer(peer(&k1, 2)).unwrap();
    t.add_peer(peer(&k2, 3)).unwrap();
    let f1 = firewall(&t, k1, 2, server_name("one"), true);
    let f2 = firewall(&t, k2, 3, server_name("two"), true);
    wait("handshake", Duration::from_secs(5), || {
        f1.handshake_done() && f2.handshake_done()
    });
    let dashboard = network().dashboard();
    // Firewall 1 pretends to be firewall 2.
    f1.send_ip(fake_peer::packet_udp(
        Ipv4Addr::new(10, 254, 0, 3),
        dashboard,
    ));
    // Firewall 1 tries to reach firewall 2 through the dashboard.
    f1.send_ip(fake_peer::packet_udp(
        Ipv4Addr::new(10, 254, 0, 2),
        f2.address,
    ));
    let s = tunnel::public_key(&k1);
    wait("two packets dropped", Duration::from_secs(3), || {
        t.state(&s).unwrap().dropped == 2
    });
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(f2.received.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(t.state(&tunnel::public_key(&k2)).unwrap().dropped, 0);
}

#[test]
fn removing_a_peer_closes_its_forward() {
    let t = start_tunnel(&tunnel::generate_key());
    let k = fake_peer::key();
    let l = t.add_peer(peer(&k, 2)).unwrap();
    let _f = firewall(&t, k, 2, server_name("hello"), true);
    assert_eq!(read(l), "hello");
    // The state is refreshed every 250 ms: right after the first answer it may still be empty.
    let mut endpoint = None;
    wait("endpoint in the state", Duration::from_secs(3), || {
        endpoint = t.state(&tunnel::public_key(&k)).unwrap().endpoint;
        endpoint.is_some()
    });
    t.remove_peer(&tunnel::public_key(&k));
    assert!(t.state(&tunnel::public_key(&k)).is_none());
    wait("forward closed", Duration::from_secs(2), || {
        TcpStream::connect(l).is_err()
    });
    // It can be added again on the fly. The fake firewall has no keepalive, so the known endpoint
    // is needed for the dashboard to reopen the Tunnel.
    let l = t
        .add_peer(Peer {
            endpoint,
            ..peer(&k, 2)
        })
        .unwrap();
    assert_eq!(read(l), "hello");
}

#[test]
fn refused_additions() {
    let private = tunnel::generate_key();
    let t = start_tunnel(&private);
    let k = fake_peer::key();
    t.add_peer(peer(&k, 2)).unwrap();
    assert!(matches!(
        t.add_peer(peer(&k, 3)),
        Err(TunnelError::KeyInUse)
    ));
    assert!(matches!(
        t.add_peer(peer(&fake_peer::key(), 2)),
        Err(TunnelError::AddressInUse(_))
    ));
    assert!(matches!(
        t.add_peer(peer(&fake_peer::key(), 1)),
        Err(TunnelError::AddressNotAssignable(_))
    ));
    assert!(matches!(
        t.add_peer(peer(&private, 4)),
        Err(TunnelError::DashboardKey)
    ));
}

#[test]
fn after_a_restart_the_dashboard_reopens_the_tunnel_with_the_saved_endpoint() {
    let private = tunnel::generate_key();
    let t = start_tunnel(&private);
    let udp_port = t.udp_address();
    let k = fake_peer::key();
    t.add_peer(peer(&k, 2)).unwrap();
    // The fake firewall has no keepalive: after the first handshake it sends nothing by itself.
    let f = firewall(&t, k, 2, server_name("after the restart"), true);
    let pk = tunnel::public_key(&k);
    wait("first handshake", Duration::from_secs(5), || {
        t.state(&pk).unwrap().last_handshake.is_some()
    });
    let endpoint = t.state(&pk).unwrap().endpoint;
    assert_eq!(endpoint, Some(f.udp));
    drop(t);

    // Without a saved endpoint the Tunnel stays down: the firewall does not know that the dashboard
    // restarted.
    let t = Tunnel::start(udp_port, network(), &private).unwrap();
    t.add_peer(peer(&k, 2)).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(t.state(&pk).unwrap().last_handshake.is_none());
    drop(t);

    // With the saved endpoint the dashboard starts the handshake.
    let t = Tunnel::start(udp_port, network(), &private).unwrap();
    let l = t
        .add_peer(Peer {
            endpoint,
            ..peer(&k, 2)
        })
        .unwrap();
    wait(
        "handshake after the restart",
        Duration::from_secs(3),
        || t.state(&pk).unwrap().last_handshake.is_some(),
    );
    assert_eq!(read(l), "after the restart");
}

/// A new public IP or a NAT that lost its state: one packet of the firewall from the new source is
/// enough (on a real firewall the keepalive, every 25 s), without a new handshake.
#[test]
fn the_tunnel_follows_a_firewall_that_changes_address_and_port() {
    let t = start_tunnel(&tunnel::generate_key());
    let k = fake_peer::key();
    let pk = tunnel::public_key(&k);
    let l = t.add_peer(peer(&k, 2)).unwrap();
    let f = firewall(&t, k, 2, server_name("still here"), true);
    assert_eq!(read(l), "still here");
    wait("initial endpoint", Duration::from_secs(3), || {
        let s = t.state(&pk).unwrap();
        s.endpoint == Some(f.udp) && s.last_handshake.is_some()
    });
    let before = t.state(&pk).unwrap();
    // A handshake repeated after the change would be noticed: it would be a second more recent.
    std::thread::sleep(Duration::from_secs(1));

    let fresh = f.change_origin();
    f.send_ip(fake_peer::packet_udp(f.address, network().dashboard()));
    wait("new endpoint", Duration::from_secs(3), || {
        t.state(&pk).unwrap().endpoint == Some(fresh)
    });
    assert_eq!(read(l), "still here");
    let after = t.state(&pk).unwrap().last_handshake.unwrap();
    let offset = after.duration_since(before.last_handshake.unwrap());
    assert!(
        offset.unwrap_or_default() < Duration::from_millis(500),
        "the session is no longer the same as before"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_opnsense_client_works_inside_the_tunnel() {
    let fake = fake_opnsense::start("25.7.11_9", fake_opnsense::Behavior::default()).await;
    let t = start_tunnel(&tunnel::generate_key());
    let k = fake_peer::key();
    let l = t.add_peer(peer(&k, 2)).unwrap();
    let _f = firewall(&t, k, 2, fake.address, true);
    let c = Client::new(
        &format!("https://{l}"),
        fake_opnsense::KEY,
        fake_opnsense::SECRET,
        Some(fake.fingerprint.clone()),
        Duration::from_secs(10),
    )
    .unwrap();
    let info = c.info().await.unwrap();
    assert!(!info.version.is_empty());
    assert_eq!(c.seen_fingerprint(), Some(fake.fingerprint.clone()));
    // Wrong fingerprint: the client stops before sending the credentials.
    let c = Client::new(
        &format!("https://{l}"),
        fake_opnsense::KEY,
        fake_opnsense::SECRET,
        Some("00".repeat(32)),
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(c.info().await.is_err());
}

#[test]
fn a_connection_that_does_not_open_is_closed_within_10_s() {
    // Firewall registered but never connected: no endpoint, the SYN does not leave.
    let t = start_tunnel(&tunnel::generate_key());
    let l = t.add_peer(peer(&fake_peer::key(), 2)).unwrap();
    let mut s = TcpStream::connect(l).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let started = Instant::now();
    let mut b = [0u8; 16];
    let outcome = s.read(&mut b);
    assert!(
        matches!(outcome, Ok(0))
            || outcome.is_err_and(|e| e.kind() != std::io::ErrorKind::WouldBlock
                && e.kind() != std::io::ErrorKind::TimedOut),
        "the local connection must close instead of hanging"
    );
    let duration = started.elapsed();
    assert!(
        (Duration::from_secs(9)..Duration::from_secs(13)).contains(&duration),
        "{duration:?}"
    );
}

/// Loopback service behind `Tunnel::receive`: it answers with the key of the peer that opened the
/// connection, as `connection_peer` sees it. It keeps connections open for `hold` before answering.
fn receiving_service(t: std::sync::Arc<Tunnel>, hold: Duration) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let t = t.clone();
            std::thread::spawn(move || {
                use std::io::Write;
                let client = s.peer_addr().unwrap();
                let mut b = [0u8; 4096];
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let _ = s.read(&mut b);
                std::thread::sleep(hold);
                let who = t
                    .connection_peer(client)
                    .map(|k| tunnel::key_in_text(&k))
                    .unwrap_or_else(|| "none".into());
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{who}",
                    who.len()
                );
            });
        }
    });
    a
}

#[test]
fn firewalls_deliver_to_the_dashboard_which_knows_who_they_are() {
    let key = tunnel::generate_key();
    let t = std::sync::Arc::new(start_tunnel(&key));
    let service = receiving_service(t.clone(), Duration::ZERO);
    t.receive(8080, service).unwrap();
    let gui = server_name("gui");
    let (ka, kb) = (fake_peer::key(), fake_peer::key());
    t.add_peer(peer(&ka, 2)).unwrap();
    t.add_peer(peer(&kb, 3)).unwrap();
    let a = firewall(&t, ka, 2, gui, true);
    let b = firewall(&t, kb, 3, gui, true);
    wait("handshake", Duration::from_secs(10), || {
        a.handshake_done() && b.handshake_done()
    });

    let (state, body) = a.post(8080, "/credentials", "{}").unwrap();
    assert_eq!(state, 200);
    assert_eq!(body, tunnel::key_in_text(&a.public));
    let (_, body) = b.post(8080, "/credentials", "{}").unwrap();
    assert_eq!(
        body,
        tunnel::key_in_text(&b.public),
        "each with its own peer"
    );

    // Nobody listens on another port.
    assert!(a.request(8081, b"GET / HTTP/1.1\r\n\r\n").is_err());
    // The forward to the GUI keeps working next to the receiver.
    assert_eq!(read(t.state(&a.public).unwrap().local), "gui");
}

/// A firewall opens a connection to the receiver and refuses it at once (SYN, then RST): the place
/// it leaves must not make the delivery of another firewall look like its own.
#[test]
fn an_abandoned_syn_does_not_steal_the_delivery_of_another() {
    let t = std::sync::Arc::new(start_tunnel(&tunnel::generate_key()));
    let service = receiving_service(t.clone(), Duration::ZERO);
    t.receive(8080, service).unwrap();
    let gui = server_name("gui");
    let (ka, kb) = (fake_peer::key(), fake_peer::key());
    t.add_peer(peer(&ka, 2)).unwrap();
    t.add_peer(peer(&kb, 3)).unwrap();
    let a = firewall(&t, ka, 2, gui, true);
    let b = firewall(&t, kb, 3, gui, true);
    wait("handshake", Duration::from_secs(10), || {
        a.handshake_done() && b.handshake_done()
    });
    for round in 0..10u16 {
        let before = a.received.load(std::sync::atomic::Ordering::SeqCst);
        a.send_ip(fake_peer::packet_syn(
            a.address,
            t.network().dashboard(),
            41000 + round,
            8080,
        ));
        wait("SYN-ACK to A", Duration::from_secs(5), || {
            a.received.load(std::sync::atomic::Ordering::SeqCst) > before
        });
        // The RST of A is on its way.
        std::thread::sleep(Duration::from_millis(50));
        let (state, body) = b.post(8080, "/credentials", "{}").unwrap();
        assert_eq!(state, 200);
        assert_eq!(
            body,
            tunnel::key_in_text(&b.public),
            "round {round}: the delivery of B assigned to another peer"
        );
    }
}

/// A single firewall does not take all the places of the receiver.
#[test]
fn a_firewall_does_not_prevent_others_from_delivering() {
    let t = std::sync::Arc::new(start_tunnel(&tunnel::generate_key()));
    let service = receiving_service(t.clone(), Duration::from_secs(3));
    t.receive(8080, service).unwrap();
    let gui = server_name("gui");
    let (ka, kb) = (fake_peer::key(), fake_peer::key());
    t.add_peer(peer(&ka, 2)).unwrap();
    t.add_peer(peer(&kb, 3)).unwrap();
    let a = std::sync::Arc::new(firewall(&t, ka, 2, gui, true));
    let b = firewall(&t, kb, 3, gui, true);
    wait("handshake", Duration::from_secs(10), || {
        a.handshake_done() && b.handshake_done()
    });
    let handles: Vec<_> = (0..tunnel::MAX_INBOUND)
        .map(|_| {
            let a = a.clone();
            let f = std::thread::spawn(move || a.post(8080, "/x", "{}"));
            // One at a time: in a burst most of them would find the listening socket busy.
            std::thread::sleep(Duration::from_millis(100));
            f
        })
        .collect();
    let (state, body) = b
        .post(8080, "/credentials", "{}")
        .expect("B cannot deliver");
    assert_eq!((state, body), (200, tunnel::key_in_text(&b.public)));
    let from_a = handles
        .into_iter()
        .map(|f| f.join().unwrap())
        .filter(|e| e.is_ok())
        .count();
    assert!(
        (1..=tunnel::MAX_INBOUND_PER_PEER).contains(&from_a),
        "{from_a} connections of A"
    );
}

/// SYN with no follow-up: the connection to the service closes within `TIMEOUT_OPENING`, not after
/// the minute of the TCP stack.
#[test]
fn an_inbound_connection_that_does_not_open_is_closed() {
    let t = std::sync::Arc::new(start_tunnel(&tunnel::generate_key()));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    t.receive(8080, l.local_addr().unwrap()).unwrap();
    let k = fake_peer::key();
    t.add_peer(peer(&k, 2)).unwrap();
    let a = firewall(&t, k, 2, server_name("gui"), true);
    wait("handshake", Duration::from_secs(10), || a.handshake_done());
    a.deaf.store(true, std::sync::atomic::Ordering::SeqCst);
    a.send_ip(fake_peer::packet_syn(
        a.address,
        t.network().dashboard(),
        41000,
        8080,
    ));
    let (mut s, _) = l.accept().unwrap();
    let started = Instant::now();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut b = [0u8; 1];
    let _ = s.read(&mut b);
    assert!(
        started.elapsed() < Duration::from_secs(14),
        "still open after {:?}",
        started.elapsed()
    );
}

#[test]
fn inbound_connections_are_limited() {
    let t = std::sync::Arc::new(start_tunnel(&tunnel::generate_key()));
    let service = receiving_service(t.clone(), Duration::from_secs(3));
    t.receive(8080, service).unwrap();
    let k = fake_peer::key();
    t.add_peer(peer(&k, 2)).unwrap();
    let a = std::sync::Arc::new(firewall(&t, k, 2, server_name("gui"), true));
    wait("handshake", Duration::from_secs(10), || a.handshake_done());
    let handles: Vec<_> = (0..tunnel::MAX_INBOUND + 4)
        .map(|_| {
            let a = a.clone();
            std::thread::spawn(move || a.post(8080, "/x", "{}"))
        })
        .collect();
    let outcomes: Vec<_> = handles.into_iter().map(|f| f.join().unwrap()).collect();
    let succeeded = outcomes.iter().filter(|e| e.is_ok()).count();
    assert!(
        (1..=tunnel::MAX_INBOUND).contains(&succeeded),
        "{succeeded} succeeded out of {}: {outcomes:?}",
        outcomes.len()
    );
    // Once the places are free, it receives again.
    let (state, _) = a.post(8080, "/x", "{}").unwrap();
    assert_eq!(state, 200);
}
