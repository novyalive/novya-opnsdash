//! Registration with a Tunnel connection and a registration link (ADR 0005): one-time link, public
//! key to the link, peer, credentials inside the Tunnel, checks, poll through the local forward,
//! restart, rotation and removal.
//!
//! The firewall is `fake_peer` in front of `fake_opnsense`; the steps of the script are those of
//! `acl/register-tunnel.sh`: GET of the link, POST of the key, Tunnel, POST of the credentials.

mod fake_opnsense;
mod fake_peer;

use fake_opnsense::{Behavior, KEY, SECRET};
use fake_peer::{FakePeer, Options};
use opnsdash::{
    cipher::Encryptor,
    clock,
    config::ConfigTunnel,
    db,
    firewall::RegistrationError,
    key::MasterKey,
    link::{self, LinkRefusal, RECEIVER_PORT},
    opnsense::Url,
    poller::Poller,
    published_names, sites,
    transport::{self, ActiveTunnel},
    tunnel,
};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};

const NOW: i64 = 1_794_758_400;

struct Bench {
    db: sqlx::SqlitePool,
    cipher: Encryptor,
    site: i64,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let db = db::open(&dir.path().join("t.db")).await.unwrap();
    let site = sites::create(&db, 1, "alice", "Office")
        .await
        .unwrap()
        .unwrap();
    Bench {
        db,
        cipher: Encryptor::new(&MasterKey::generate()),
        site,
        _dir: dir,
    }
}

/// The system chooses the UDP port.
const ANY_PORT: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn config(listen: std::net::SocketAddr, waiting: Duration) -> ConfigTunnel {
    ConfigTunnel {
        listen,
        endpoint: "dash.example.com:51820".into(),
        network: "10.254.0.0/16".parse().unwrap(),
        link: "https://dash.example.com".into(),
        link_listen: "127.0.0.1:0".parse().unwrap(),
        credentials_timeout: waiting,
    }
}

/// The token inside the command `fetch -qo- https://…/r/<token> | sh`.
fn token(command: &str) -> String {
    let (_, after) = command.split_once("/r/").unwrap();
    let t = after.split_whitespace().next().unwrap().to_owned();
    assert!(link::valid_token(&t), "{command}");
    assert_eq!(
        command,
        format!("fetch -qo- https://dash.example.com/r/{t} | sh")
    );
    t
}

fn credentials(fingerprint: &str) -> String {
    format!(
        r#"{{"format":1,"opnsense":"26.7.7","key":"{KEY}","secret":"{SECRET}","fingerprint":"{fingerprint}"}}"#
    )
}

impl Bench {
    async fn tunnel(&self, listen: std::net::SocketAddr) -> Arc<ActiveTunnel> {
        self.tunnel_with(listen, Duration::from_secs(20)).await
    }

    async fn tunnel_with(
        &self,
        listen: std::net::SocketAddr,
        waiting: Duration,
    ) -> Arc<ActiveTunnel> {
        transport::start(&self.db, &self.cipher, &config(listen, waiting), NOW)
            .await
            .unwrap()
    }

    fn poller(&self, t: &Arc<ActiveTunnel>) -> Poller {
        let mut p = Poller::new(
            self.db.clone(),
            self.cipher.clone(),
            Arc::new(clock::System),
        )
        .with_tunnel(Some(t.clone()));
        p.timeout = Duration::from_secs(4);
        p
    }

    /// Step 1: reserves the address and creates the link. Returns the pending registration, the
    /// last byte of the reserved address and the token.
    async fn prepare(&self, t: &ActiveTunnel, name: &str) -> (i64, u8, String) {
        let (s, l) = transport::prepare(&self.db, t, NOW, "alice", name, self.site)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s.state, "waiting");
        assert_eq!(s.link_expires_at, Some(NOW + link::LINK_DURATION));
        let ip: Ipv4Addr = s.address.parse().unwrap();
        (s.id, ip.octets()[3], token(&l.command))
    }

    async fn deliver(
        &self,
        t: &Arc<ActiveTunnel>,
        token: &str,
        private: &tunnel::Key,
    ) -> Result<(), LinkRefusal> {
        link::deliver_key(
            &self.db,
            &self.cipher,
            t,
            NOW,
            token,
            &tunnel::key_in_text(&tunnel::public_key(private)),
            443,
        )
        .await
        .unwrap()
    }

    /// The script on the firewall: downloads the script from the link, sends the public key, opens
    /// the Tunnel and delivers the credentials. Returns the fake firewall and the response of the
    /// dashboard to the script.
    async fn script(
        &self,
        t: &Arc<ActiveTunnel>,
        token: &str,
        private: tunnel::Key,
        gui: std::net::SocketAddr,
        fingerprint: &str,
    ) -> (Arc<FakePeer>, (u16, String)) {
        let s = link::script(&self.db, t, NOW, token)
            .await
            .unwrap()
            .expect("the script of the link");
        let ip: Ipv4Addr = s
            .split("--address '")
            .nth(1)
            .and_then(|r| r.split('\'').next())
            .unwrap()
            .parse()
            .unwrap();
        self.deliver(t, token, &private).await.unwrap();
        let fw = Arc::new(firewall(t, private, ip.octets()[3], gui));
        let response = deliver_credentials(&fw, &credentials(fingerprint)).await;
        (fw, response)
    }

    /// Version and last error after a poll through the Tunnel.
    async fn poll(&self, t: &Arc<ActiveTunnel>, id: i64) -> (Option<String>, Option<String>) {
        sqlx::query("UPDATE firewall SET version = NULL, last_error = NULL WHERE id = ?")
            .bind(id)
            .execute(&self.db)
            .await
            .unwrap();
        self.poller(t).poll_immediately(id).await;
        sqlx::query_as("SELECT version, last_error FROM firewall WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    async fn id(&self, name: &str) -> i64 {
        sqlx::query_scalar("SELECT id FROM firewall WHERE name = ?")
            .bind(name)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    async fn key_in_db(&self, id: i64) -> String {
        sqlx::query_scalar("SELECT tunnel_key FROM firewall WHERE id = ?")
            .bind(id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    async fn count(&self, table_name: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table_name}"
        )))
        .fetch_one(&self.db)
        .await
        .unwrap()
    }

    /// A firewall registered with the full flow: id, last byte of the address, firewall.
    async fn registered(
        &self,
        t: &Arc<ActiveTunnel>,
        name: &str,
        private: tunnel::Key,
        fake: &fake_opnsense::Fake,
    ) -> (i64, u8, Arc<FakePeer>) {
        let (_, ip, tok) = self.prepare(t, name).await;
        let (fw, (state, body)) = self
            .script(t, &tok, private, fake.address, &fake.fingerprint)
            .await;
        assert_eq!(state, 200, "{body}");
        (self.id(name).await, ip, fw)
    }
}

/// The firewall after the script: Tunnel configured towards the dashboard.
fn firewall(
    t: &ActiveTunnel,
    private: tunnel::Key,
    last: u8,
    dest: std::net::SocketAddr,
) -> FakePeer {
    fake_peer::start(Options {
        private,
        dashboard: t.tunnel.public_key(),
        dashboard_udp: t.tunnel.udp_address(),
        address: Ipv4Addr::new(10, 254, 0, last),
        prefix: 16,
        gui_port: 443,
        destination: dest,
        start: true,
        keepalive: None,
    })
}

/// `curl --data-binary @cred http://10.254.0.1:8080/credentials` of the script, after the
/// handshake.
async fn deliver_credentials(fw: &Arc<FakePeer>, body: &str) -> (u16, String) {
    let (fw, body) = (fw.clone(), body.to_owned());
    tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        while !fw.handshake_done() {
            assert!(started.elapsed() < Duration::from_secs(10), "no handshake");
            std::thread::sleep(Duration::from_millis(20));
        }
        fw.post(RECEIVER_PORT, "/credentials", &body).unwrap()
    })
    .await
    .unwrap()
}

async fn wait(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let started = std::time::Instant::now();
    while !f().await {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "{what}: did not happen"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_poll_and_restart() {
    let b = bench().await;
    // A freshly installed firewall: it has never checked for updates.
    let behavior = Behavior::default();
    behavior
        .bodies
        .lock()
        .unwrap()
        .insert("api/core/firmware/status".into(), "{}".into());
    let fake = fake_opnsense::start("26.7.7", behavior).await;
    let t = b.tunnel(ANY_PORT).await;
    // For the restarts: the same port.
    let udp = t.tunnel.udp_address();
    let k = fake_peer::key();
    let (s, ip, tok) = b.prepare(&t, "fw-tunnel").await;
    assert_eq!(ip, 2, "the first address after the one of the dashboard");

    // The script served by the link: parameters inside, body in functions called by the last line.
    let script = link::script(&b.db, &t, NOW, &tok).await.unwrap().unwrap();
    assert!(script.contains("--address '10.254.0.2'"), "{script}");
    assert!(script.contains("--dashboard 'dash.example.com:51820'"));
    assert!(script.contains(&format!("--link 'https://dash.example.com/r/{tok}'")));
    assert!(script.ends_with("\nopnsdash_main \"$@\"\n"));
    script_options(&script);

    let (fw, (state, body)) = b.script(&t, &tok, k, fake.address, &fake.fingerprint).await;
    assert_eq!(state, 200, "{body}");
    assert!(
        body.starts_with("Registered in the dashboard as fw-tunnel (OPNsense 26.7.7"),
        "{body}"
    );
    // The outcome of every check reaches whoever ran the command.
    for title in [
        "Certificate",
        "Version",
        "Polling privilege",
        "Devices privilege",
        "HAProxy privilege",
        "Last update check",
    ] {
        assert!(
            body.contains(&format!("] {title}: ")),
            "missing {title}: {body}"
        );
    }
    // The script already created cron job and group: the hints for the Direct connection are wrong
    // here.
    assert!(body.contains("[warning] Last update check"), "{body}");
    assert!(!body.contains("add the \"Firmware"), "{body}");
    assert_eq!(b.count("pending_registration").await, 0, "it is used up");
    assert_eq!(
        b.count("link_tunnel").await,
        0,
        "the link goes away with it"
    );
    assert!(transport::pending(&b.db, NOW, s).await.unwrap().is_none());
    let id = b.id("fw-tunnel").await;

    // In the DB: connection, address in the Tunnel, encrypted secret. No trace of the token.
    let (connection, url, tunnel_address, key, secret, endpoint, fingerprint): (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT transport, url, tunnel_address, tunnel_key, api_secret, tunnel_endpoint,
                approved_fingerprint
           FROM firewall WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert_eq!(connection, "tunnel");
    assert_eq!(url, "https://10.254.0.2:443");
    assert_eq!(tunnel_address, "10.254.0.2");
    assert_eq!(key, tunnel::key_in_text(&fw.public));
    assert_ne!(secret, SECRET);
    assert_eq!(endpoint, Some(fw.udp.to_string()));
    assert_eq!(fingerprint, fake.fingerprint);
    let (user, details): (Option<String>, String) = sqlx::query_as(
        "SELECT user, details FROM audit_actions WHERE action = 'registered_firewall'",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert_eq!(
        user.as_deref(),
        Some("alice"),
        "the author is whoever created the link"
    );
    assert!(details.contains("Tunnel connection"), "{details}");
    let all: Vec<String> = sqlx::query_scalar("SELECT COALESCE(details, '') FROM audit_actions")
        .fetch_all(&b.db)
        .await
        .unwrap();
    let all = all.join("\n");
    assert!(!all.contains(SECRET) && !all.contains(&tok), "{all}");

    // Poll through the local forward.
    let (version, error) = b.poll(&t, id).await;
    assert_eq!(version.as_deref(), Some("26.7.7"), "{error:?}");

    // Dashboard restart: the firewall sends nothing by itself (no keepalive), but the Tunnel comes
    // back because the dashboard starts the handshake to the saved endpoint.
    drop(t);
    let t = b.tunnel(udp).await;
    let (version, error) = b.poll(&t, id).await;
    assert_eq!(version.as_deref(), Some("26.7.7"), "{error:?}");

    // Firewall off and dashboard restarted: the poll fails with "Tunnel not active", not with a TLS
    // error.
    drop(fw);
    drop(t);
    let t = b.tunnel(udp).await;
    b.poller(&t).poll_immediately(id).await;
    let (error, failed): (Option<String>, i64) =
        sqlx::query_as("SELECT last_error, failed_polls FROM firewall WHERE id = ?")
            .bind(id)
            .fetch_one(&b.db)
            .await
            .unwrap();
    let error = error.unwrap();
    assert!(error.contains("Tunnel not active"), "{error}");
    assert_eq!(failed, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_link_works_only_once_and_then_always_answers_404() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (_, _, tok) = b.prepare(&t, "fw-one").await;
    // Only the hash in the DB.
    let hash: String = sqlx::query_scalar("SELECT hash FROM link_tunnel")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(hash, link::hash_token(&tok));
    assert_ne!(hash, tok);

    // Two parallel POSTs with the same token: only one wins.
    let (k1, k2) = (fake_peer::key(), fake_peer::key());
    let (a, c) = tokio::join!(b.deliver(&t, &tok, &k1), b.deliver(&t, &tok, &k2));
    let outcomes = [a, c];
    assert_eq!(
        outcomes.iter().filter(|e| e.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&Err(LinkRefusal::NotFound)));
    assert_eq!(t.tunnel.peer().len(), 1);
    let s = transport::list_pending(&b.db, NOW).await.unwrap();
    assert_eq!(s[0].state, "in_progress");
    // Used: neither the script nor another key.
    assert!(link::script(&b.db, &t, NOW, &tok).await.unwrap().is_none());
    assert_eq!(
        b.deliver(&t, &tok, &fake_peer::key()).await,
        Err(LinkRefusal::NotFound)
    );
    // The link of another registration, expired: like an unknown one.
    let (_, _, expired) = b.prepare(&t, "fw-two").await;
    let after = NOW + link::LINK_DURATION;
    assert!(
        link::script(&b.db, &t, after, &expired)
            .await
            .unwrap()
            .is_none()
    );
    let e = link::deliver_key(
        &b.db,
        &b.cipher,
        &t,
        after,
        &expired,
        &tunnel::key_in_text(&tunnel::public_key(&fake_peer::key())),
        443,
    )
    .await
    .unwrap();
    assert_eq!(e, Err(LinkRefusal::NotFound));
    let s = transport::list_pending(&b.db, after).await.unwrap();
    assert_eq!(s[1].state, "expired_link");
    for spoofed in [
        "0".repeat(64),
        "zz".into(),
        format!("{tok}/../x"),
        String::new(),
    ] {
        assert!(
            link::script(&b.db, &t, NOW, &spoofed)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            b.deliver(&t, &spoofed, &fake_peer::key()).await,
            Err(LinkRefusal::NotFound)
        );
    }
    // A key that is not valid does not use up the link.
    let (_, _, three) = b.prepare(&t, "fw-three").await;
    let e = link::deliver_key(&b.db, &b.cipher, &t, NOW, &three, "short", 443)
        .await
        .unwrap();
    assert!(matches!(e, Err(LinkRefusal::Error(_))), "{e:?}");
    assert!(
        link::script(&b.db, &t, NOW, &three)
            .await
            .unwrap()
            .is_some()
    );
    // Nor does the key that another firewall has already sent.
    let winner = if outcomes[0].is_ok() { &k1 } else { &k2 };
    let e = b.deliver(&t, &three, winner).await;
    assert!(matches!(e, Err(LinkRefusal::Error(_))), "{e:?}");
    assert!(
        link::script(&b.db, &t, NOW, &three)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn credentials_that_never_arrive_remove_the_peer_and_a_new_link_is_needed() {
    let b = bench().await;
    let t = b.tunnel_with(ANY_PORT, Duration::from_secs(2)).await;
    let (s, ip, tok) = b.prepare(&t, "fw-silent").await;
    b.deliver(&t, &tok, &fake_peer::key()).await.unwrap();
    assert_eq!(t.tunnel.peer().len(), 1);
    // No new link while the dashboard is waiting.
    let e = link::new_link(&b.db, &t, NOW, "alice", s)
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(e, RegistrationError::LinkInUse), "{e}");

    wait("peer removed", async || t.tunnel.peer().is_empty()).await;
    wait("registration failed", async || {
        transport::pending(&b.db, NOW, s)
            .await
            .unwrap()
            .unwrap()
            .state
            == "failed"
    })
    .await;
    let current = transport::pending(&b.db, NOW, s).await.unwrap().unwrap();
    assert!(
        current
            .error
            .as_deref()
            .unwrap()
            .contains("did not deliver the credentials"),
        "{current:?}"
    );
    assert_eq!(
        current.address,
        format!("10.254.0.{ip}"),
        "the address stays reserved"
    );

    // New link: try again, and the old one is no longer valid.
    let l = link::new_link(&b.db, &t, NOW, "alice", s)
        .await
        .unwrap()
        .unwrap();
    let fresh = token(&l.command);
    assert_ne!(fresh, tok);
    assert!(link::script(&b.db, &t, NOW, &tok).await.unwrap().is_none());
    let current = transport::pending(&b.db, NOW, s).await.unwrap().unwrap();
    assert_eq!((current.state, current.error), ("waiting", None));
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let (_, (state, body)) = b
        .script(
            &t,
            &fresh,
            fake_peer::key(),
            fake.address,
            &fake.fingerprint,
        )
        .await;
    assert_eq!(state, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_different_fingerprint_or_wrong_credentials_are_reported_to_the_script() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let (s, _, tok) = b.prepare(&t, "fw-x").await;
    let other = vec!["AB"; 32].join(":");
    let (_fw, (state, body)) = b
        .script(&t, &tok, fake_peer::key(), fake.address, &other)
        .await;
    // The response reaches the script before the peer is removed.
    assert_eq!(state, 422);
    assert!(body.contains("different certificate"), "{body}");
    wait("peer removed", async || t.tunnel.peer().is_empty()).await;
    assert_eq!(b.count("firewall").await, 0);
    let current = transport::pending(&b.db, NOW, s).await.unwrap().unwrap();
    assert_eq!(current.state, "failed");
    assert!(current.error.unwrap().contains("different certificate"));

    // Unreadable credentials: same treatment, and the message does not contain the secret.
    let (_, ip, tok2) = b.prepare(&t, "fw-y").await;
    let k = fake_peer::key();
    b.deliver(&t, &tok2, &k).await.unwrap();
    let fw = Arc::new(firewall(&t, k, ip, fake.address));
    let (state, body) = deliver_credentials(
        &fw,
        &credentials(&fake.fingerprint).replace(SECRET, "secret with spaces"),
    )
    .await;
    assert_eq!(state, 422);
    assert!(
        body.contains("API key or secret not valid") && !body.contains("secret with spaces"),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_firewall_that_used_the_link_delivers_the_credentials() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    // An already registered firewall tries to deliver credentials for the registration of another.
    let (_, _, intruder) = b
        .registered(&t, "fw-already", fake_peer::key(), &fake)
        .await;
    let (s, ip, tok) = b.prepare(&t, "new-fw").await;
    let k = fake_peer::key();
    b.deliver(&t, &tok, &k).await.unwrap();
    let (state, body) = deliver_credentials(&intruder, &credentials(&fake.fingerprint)).await;
    assert_eq!(state, 404, "{body}");
    let current = transport::pending(&b.db, NOW, s).await.unwrap().unwrap();
    assert_eq!(
        current.state, "in_progress",
        "the real registration is not affected"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let fw = Arc::new(firewall(&t, k, ip, fake.address));
    let (state, body) = deliver_credentials(&fw, &credentials(&fake.fingerprint)).await;
    assert_eq!(state, 200, "{body}");
    // The time in the audit log is the one of the registration, not the one when the link was used:
    // minutes can go by between the two.
    let ts: i64 = sqlx::query_scalar(
        "SELECT at FROM audit_actions WHERE action = 'registered_firewall' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert!(ts > NOW, "{ts}");
    // A second delivery from the same firewall: the dashboard is no longer waiting for anything.
    let (state, _) = deliver_credentials(&fw, &credentials(&fake.fingerprint)).await;
    assert_eq!(state, 404);
    assert_eq!(b.count("firewall").await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_cancelled_or_dashboard_restarted_halfway() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (s, ip, tok) = b.prepare(&t, "fw-cancelled").await;
    let k = fake_peer::key();
    b.deliver(&t, &tok, &k).await.unwrap();
    assert!(transport::cancel(&b.db, Some(&t), s).await.unwrap());
    wait("peer removed", async || t.tunnel.peer().is_empty()).await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let fw = Arc::new(firewall(&t, k, ip, fake.address));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!fw.handshake_done(), "the cancelled peer opens the Tunnel");

    // Dashboard restarted while waiting for the credentials: the registration goes back to no key.
    let (s, _, tok) = b.prepare(&t, "fw-reboot").await;
    b.deliver(&t, &tok, &fake_peer::key()).await.unwrap();
    // The waiting task keeps the old Tunnel alive: the "new" dashboard listens elsewhere.
    let t = b.tunnel(ANY_PORT).await;
    assert!(t.tunnel.peer().is_empty());
    let current = transport::pending(&b.db, NOW, s).await.unwrap().unwrap();
    assert_eq!(current.state, "failed");
    assert!(current.error.unwrap().contains("restarted"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dashboard_restarted_during_a_rotation_keeps_the_old_key_and_gives_a_new_link() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let (id, ip, _fw1) = b.registered(&t, "fw-rotate", fake_peer::key(), &fake).await;
    let public1 = b.key_in_db(id).await;
    let l = link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap();
    b.deliver(&t, &token(&l.command), &fake_peer::key())
        .await
        .unwrap();

    // The waiting task keeps the old Tunnel alive: the "new" dashboard listens elsewhere.
    let t = b.tunnel(ANY_PORT).await;
    let st = link::rotation_state(&b.db, NOW, id).await.unwrap().unwrap();
    assert_eq!(st.state, "failed");
    assert!(st.error.unwrap().contains("restarted"));
    let peer = t.tunnel.peer();
    assert_eq!(peer.len(), 1);
    assert_eq!(tunnel::key_in_text(&peer[0].0), public1);
    assert_eq!(peer[0].1.address, Ipv4Addr::new(10, 254, 0, ip));
    assert_eq!(b.key_in_db(id).await, public1);
    // A new link at once, not in an hour; and with it the rotation succeeds.
    let (_fw2, (state, body)) =
        rotate(&b, &t, id, fake_peer::key(), &fake, &fake.fingerprint).await;
    assert_eq!(state, 200, "{body}");
    assert_ne!(b.key_in_db(id).await, public1);
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_during_a_rotation_does_not_leave_the_new_peer() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let (id, ip, _fw1) = b.registered(&t, "fw-gone", fake_peer::key(), &fake).await;
    let l = link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap();
    let fresh = fake_peer::key();
    b.deliver(&t, &token(&l.command), &fresh).await.unwrap();
    assert_eq!(t.tunnel.peer()[0].0, tunnel::public_key(&fresh));

    transport::remove(&b.db, Some(&t), NOW, "alice", id, "fw-gone")
        .await
        .unwrap()
        .unwrap();
    assert!(t.tunnel.peer().is_empty(), "{:?}", t.tunnel.peer());
    // The freed address goes to a new firewall, without a second peer.
    let (_, again, tok) = b.prepare(&t, "new-fw").await;
    assert_eq!(again, ip);
    b.deliver(&t, &tok, &fake_peer::key()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(t.tunnel.peer().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_reservations_do_not_get_the_same_address() {
    let b = Arc::new(bench().await);
    let t = b.tunnel(ANY_PORT).await;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..12 {
        let (b, t) = (b.clone(), t.clone());
        tasks.spawn(async move {
            transport::prepare(&b.db, &t, NOW, "alice", &format!("fw-{i}"), b.site)
                .await
                .unwrap()
                .unwrap()
                .0
                .address
        });
    }
    let mut addresses = std::collections::HashSet::new();
    while let Some(ip) = tasks.join_next().await {
        assert!(addresses.insert(ip.unwrap()), "address assigned twice");
    }
    assert_eq!(addresses.len(), 12);
    // Not the same name twice: either resume or cancel the existing one.
    let e = transport::prepare(&b.db, &t, NOW, "alice", "fw-3", b.site)
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(e, RegistrationError::AlreadyPending), "{e}");
    assert_eq!(transport::list_pending(&b.db, NOW).await.unwrap().len(), 12);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_registration_expires_or_is_cancelled_and_frees_the_address() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (_, ip, _) = b.prepare(&t, "old-fw").await;
    let (_, ip2, _) = b.prepare(&t, "fw-second").await;
    assert_ne!(ip, ip2);

    // After 24 h it is no longer listed and the address is free again.
    let after = NOW + transport::PENDING_DURATION;
    let list = transport::list_pending(&b.db, after).await.unwrap();
    assert!(list.is_empty(), "{list:?}");
    let (fresh, _) = transport::prepare(&b.db, &t, after, "alice", "new-fw", b.site)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fresh.address, format!("10.254.0.{ip}"));
    assert_eq!(
        b.count("pending_registration").await,
        1,
        "expired ones are deleted"
    );

    // Cancelled: the address is free again at once, and the link is no longer valid.
    assert!(transport::cancel(&b.db, Some(&t), fresh.id).await.unwrap());
    assert!(!transport::cancel(&b.db, Some(&t), fresh.id).await.unwrap());
    assert_eq!(b.count("link_tunnel").await, 0);
    let (_, again, _) = b.prepare(&t, "new-fw").await;
    assert_eq!(again, ip);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_dashboard_key_stays_and_the_network_does_not_change_silently() {
    let b = bench().await;
    let one = b.tunnel(ANY_PORT).await.tunnel.public_key();
    let two = b.tunnel(ANY_PORT).await.tunnel.public_key();
    assert_eq!(one, two, "the key is generated only once");
    let private: String = sqlx::query_scalar("SELECT private FROM tunnel_key")
        .fetch_one(&b.db)
        .await
        .unwrap();
    // Encrypted with the master key: it only decrypts in its own context, and is not there in clear
    // text.
    let plain: tunnel::Key = b
        .cipher
        .decrypt("tunnel:private_key", &private)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(tunnel::public_key(&plain), one);
    assert!(!private.contains(&tunnel::key_in_text(&plain)));

    // With a firewall registered in Tunnel the network cannot be changed.
    sqlx::query(
        "INSERT INTO firewall (name, site_id, url, api_key, api_secret, approved_fingerprint,
                               created_at, transport, tunnel_address, tunnel_key, tunnel_gui_port)
         VALUES ('x', ?, 'https://10.254.0.2:443', 'k', 's', 'i', 0, 'tunnel', '10.254.0.2', 'c', 443)",
    )
    .bind(b.site)
    .execute(&b.db)
    .await
    .unwrap();
    let mut cfg = config(ANY_PORT, Duration::from_secs(1));
    cfg.network = "10.200.0.0/16".parse().unwrap();
    let e = transport::start(&b.db, &b.cipher, &cfg, NOW)
        .await
        .err()
        .unwrap();
    assert!(e.to_string().contains("10.254.0.0/16"), "{e}");
}

/// Regenerate credentials with the link: the script run again on the firewall generates a new key
/// and API key. Returns the new fake firewall and the response to the script.
async fn rotate(
    b: &Bench,
    t: &Arc<ActiveTunnel>,
    id: i64,
    private: tunnel::Key,
    fake: &fake_opnsense::Fake,
    fingerprint: &str,
) -> (Arc<FakePeer>, (u16, String)) {
    let l = link::rotation_link(&b.db, t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap();
    let tok = token(&l.command);
    let st = link::rotation_state(&b.db, NOW, id).await.unwrap().unwrap();
    assert_eq!(st.state, "waiting");
    b.script(t, &tok, private, fake.address, fingerprint).await
}

#[tokio::test(flavor = "multi_thread")]
async fn regenerate_credentials_replaces_the_key_and_the_old_one_no_longer_opens_the_tunnel() {
    let b = bench().await;
    let conf = serde_json::json!({ "response": "" }).to_string();
    let behavior = Behavior {
        bodies: Arc::new(std::sync::Mutex::new(
            [(Url::HaproxyConfig.path().to_owned(), conf)].into(),
        )),
        ..Default::default()
    };
    let fake = fake_opnsense::start("26.7.7", behavior).await;
    let t = b.tunnel(ANY_PORT).await;
    // For the restarts: the same port.
    let udp = t.tunnel.udp_address();
    let k1 = fake_peer::key();
    let (id, ip, fw1) = b.registered(&t, "fw-rotate", k1, &fake).await;

    // The script run again with the same address: new key, the old Tunnel disappears from the
    // firewall.
    drop(fw1);
    let k2 = fake_peer::key();
    let (fw2, (state, body)) = rotate(&b, &t, id, k2, &fake, &fake.fingerprint).await;
    assert_eq!(state, 200, "{body}");
    assert!(
        body.starts_with("Credentials replaced in the dashboard for fw-rotate"),
        "{body}"
    );
    let st = link::rotation_state(&b.db, NOW, id).await.unwrap().unwrap();
    assert_eq!(st.state, "succeeded");
    assert_eq!(b.key_in_db(id).await, tunnel::key_in_text(&fw2.public));
    let peer = t.tunnel.peer();
    assert_eq!(peer.len(), 1);
    assert_eq!(peer[0].0, fw2.public);
    assert_eq!(peer[0].1.address, Ipv4Addr::new(10, 254, 0, ip));
    let endpoint: Option<String> =
        sqlx::query_scalar("SELECT tunnel_endpoint FROM firewall WHERE id = ?")
            .bind(id)
            .fetch_one(&b.db)
            .await
            .unwrap();
    assert_eq!(endpoint, Some(fw2.udp.to_string()));
    // Published names are read again at once: the rotation may have changed the privilege.
    let mut c = b.db.acquire().await.unwrap();
    assert!(published_names::from_read(&mut c, id, NOW).await.unwrap());
    drop(c);
    let (version, error) = b.poll(&t, id).await;
    assert_eq!(version.as_deref(), Some("26.7.7"), "{error:?}");

    // The old key no longer opens the Tunnel.
    let old = firewall(&t, k1, ip, fake.address);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!old.handshake_done(), "the old key opened the Tunnel");
    drop(old);

    // Audit log: the rotation is there, the secret is not.
    let (action, details): (String, String) =
        sqlx::query_as("SELECT action, details FROM audit_actions ORDER BY id DESC LIMIT 1")
            .fetch_one(&b.db)
            .await
            .unwrap();
    assert_eq!(action, "credentials_tunnel_regenerated");
    assert!(!details.contains(SECRET), "{details}");
    assert!(
        details.ends_with("Full access, published names enabled"),
        "{details}"
    );

    // After a restart the dashboard loads the new key from the DB.
    drop(t);
    let t = b.tunnel(udp).await;
    assert_eq!(t.tunnel.peer()[0].0, fw2.public);
    let (version, error) = b.poll(&t, id).await;
    assert_eq!(version.as_deref(), Some("26.7.7"), "{error:?}");
}

/// The old peer comes back even when the DB does not answer: if the firewall then turns out to have
/// been removed, it must leave the Tunnel again.
#[tokio::test(flavor = "multi_thread")]
async fn the_restored_peer_leaves_if_the_firewall_is_gone() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel_with(ANY_PORT, Duration::from_secs(3)).await;
    let (id, _, _fw) = b.registered(&t, "fw-gone", fake_peer::key(), &fake).await;
    let public = b.key_in_db(id).await;
    let l = link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap();
    b.deliver(&t, &token(&l.command), &fake_peer::key())
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER fault BEFORE UPDATE OF outcome ON link_tunnel
         BEGIN SELECT RAISE(ABORT, 'test fault'); END",
    )
    .execute(&b.db)
    .await
    .unwrap();
    wait("old peer", async || {
        let peer = t.tunnel.peer();
        peer.len() == 1 && tunnel::key_in_text(&peer[0].0) == public
    })
    .await;
    // The removal as seen by the DB only, as if it had removed the peers before this one came back.
    sqlx::query("DELETE FROM firewall WHERE id = ?")
        .bind(id)
        .execute(&b.db)
        .await
        .unwrap();
    wait("orphan peer removed", async || t.tunnel.peer().is_empty()).await;
}

/// If the DB does not accept the outcome (full disk, long lock) it is retried: otherwise the
/// rotation would stay "in progress", with no new link possible, until the dashboard restarts.
#[tokio::test(flavor = "multi_thread")]
async fn the_rotation_outcome_is_saved_as_soon_as_the_database_is_back() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel_with(ANY_PORT, Duration::from_secs(3)).await;
    let (id, _, _fw) = b
        .registered(&t, "fw-remains", fake_peer::key(), &fake)
        .await;
    let public = b.key_in_db(id).await;
    let l = link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap();
    let fresh = fake_peer::key();
    b.deliver(&t, &token(&l.command), &fresh).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER fault BEFORE UPDATE OF outcome ON link_tunnel
         BEGIN SELECT RAISE(ABORT, 'test fault'); END",
    )
    .execute(&b.db)
    .await
    .unwrap();
    let old_peer_is_back = || {
        let peer = t.tunnel.peer();
        peer.len() == 1 && tunnel::key_in_text(&peer[0].0) == public
    };
    wait("old peer", async || old_peer_is_back()).await;
    let state = async || {
        link::rotation_state(&b.db, NOW, id)
            .await
            .unwrap()
            .unwrap()
            .state
    };
    assert_eq!(state().await, "in_progress");
    sqlx::query("DROP TRIGGER fault")
        .execute(&b.db)
        .await
        .unwrap();
    wait("outcome saved", async || state().await == "failed").await;
    assert!(old_peer_is_back());
    link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .expect("it can be retried with a new link");
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_regenerate_credentials_restores_the_old_peer() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel_with(ANY_PORT, Duration::from_secs(3)).await;
    let k1 = fake_peer::key();
    let (id, ip, _fw1) = b.registered(&t, "fw-remains", k1, &fake).await;
    let public1 = b.key_in_db(id).await;
    let nothing_changed = |t: &Arc<ActiveTunnel>| {
        let peer = t.tunnel.peer();
        assert_eq!(peer.len(), 1, "{peer:?}");
        assert_eq!(tunnel::key_in_text(&peer[0].0), public1);
        assert_eq!(peer[0].1.address, Ipv4Addr::new(10, 254, 0, ip));
    };

    // The firewall sends the new key but does not deliver the credentials (interrupted script).
    let l = link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap();
    b.deliver(&t, &token(&l.command), &fake_peer::key())
        .await
        .unwrap();
    assert_eq!(
        link::rotation_state(&b.db, NOW, id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "in_progress"
    );
    let e = link::rotation_link(&b.db, &t, NOW, "alice", id)
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(e, RegistrationError::LinkInUse), "{e}");
    wait("rotation finished", async || {
        link::rotation_state(&b.db, NOW, id)
            .await
            .unwrap()
            .unwrap()
            .state
            == "failed"
    })
    .await;
    nothing_changed(&t);
    assert_eq!(b.key_in_db(id).await, public1);
    let (version, error) = b.poll(&t, id).await;
    assert_eq!(
        version.as_deref(),
        Some("26.7.7"),
        "the firewall is still reachable with the old key: {error:?}"
    );

    // Wrong fingerprint: the script gets the error, the old peer comes back.
    let (_fw3, (state, body)) = rotate(
        &b,
        &t,
        id,
        fake_peer::key(),
        &fake,
        &vec!["AB"; 32].join(":"),
    )
    .await;
    assert_eq!(state, 422, "{body}");
    wait("old peer", async || {
        t.tunnel
            .peer()
            .first()
            .is_some_and(|p| tunnel::key_in_text(&p.0) == public1)
    })
    .await;
    nothing_changed(&t);
    let st = link::rotation_state(&b.db, NOW, id).await.unwrap().unwrap();
    assert_eq!(st.state, "failed");
    assert!(st.error.unwrap().contains("different certificate"));

    // Link for a firewall that does not exist or is Direct.
    let e = link::rotation_link(&b.db, &t, NOW, "alice", id + 100)
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(e, RegistrationError::FirewallNotFound), "{e}");
    sqlx::query(
        "INSERT INTO firewall (name, site_id, url, api_key, api_secret, approved_fingerprint, created_at)
         VALUES ('direct', ?, 'https://192.0.2.1', 'k', 's', 'i', 0)",
    )
    .bind(b.site)
    .execute(&b.db)
    .await
    .unwrap();
    let e = link::rotation_link(&b.db, &t, NOW, "alice", b.id("direct").await)
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(e, RegistrationError::NotInTunnel), "{e}");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_actions WHERE action = 'credentials_tunnel_regenerated'",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn regenerate_credentials_with_a_new_fingerprint_approves_and_records_it() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let (id, _, fw1) = b.registered(&t, "fw-cert", fake_peer::key(), &fake).await;
    // The GUI certificate changed (renewed): the firewall is blocked with an event.
    let old = vec!["AB"; 32].join(":");
    sqlx::query("UPDATE firewall SET approved_fingerprint = ?, seen_fingerprint = ? WHERE id = ?")
        .bind(&old)
        .bind(&fake.fingerprint)
        .bind(id)
        .execute(&b.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO event (firewall_id, kind, severity, opened_at) VALUES (?, 'changed_fingerprint', 'critical', ?)",
    )
    .bind(id)
    .bind(NOW)
    .execute(&b.db)
    .await
    .unwrap();
    drop(fw1);
    let (_fw2, (state, body)) =
        rotate(&b, &t, id, fake_peer::key(), &fake, &fake.fingerprint).await;
    assert_eq!(state, 200, "{body}");
    let (approved, seen, open): (String, Option<String>, i64) = sqlx::query_as(
        "SELECT approved_fingerprint, seen_fingerprint,
                (SELECT COUNT(*) FROM event WHERE firewall_id = f.id AND closed_at IS NULL)
           FROM firewall f WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert_eq!(approved, fake.fingerprint);
    assert_eq!(seen, None);
    assert_eq!(open, 0);
    let details: String = sqlx::query_scalar(
        "SELECT details FROM audit_actions WHERE action = 'credentials_tunnel_regenerated'",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert!(
        details.contains(&old) && details.contains("sent by the script on the firewall"),
        "{details}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_removal_closes_the_tunnel_and_gives_the_link_for_the_firewall() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let k = fake_peer::key();
    let (id, ip, fw) = b.registered(&t, "fw-gone", k, &fake).await;
    let (version, error) = b.poll(&t, id).await;
    assert_eq!(version.as_deref(), Some("26.7.7"), "{error:?}");
    let local = t.tunnel.state(&fw.public).unwrap().local;
    let measurements = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM raw_measurement WHERE firewall_id = ?")
            .bind(id)
            .fetch_one(&b.db)
            .await
            .unwrap()
    };
    assert!(measurements().await > 0);

    let e = transport::remove(&b.db, Some(&t), NOW, "alice", id, "wrong-fw")
        .await
        .unwrap();
    assert!(e.is_err(), "wrong confirmation");
    assert_eq!(
        t.tunnel.peer().len(),
        1,
        "with the wrong confirmation the peer stays"
    );
    let (name, l) = transport::remove(&b.db, Some(&t), NOW, "alice", id, "fw-gone")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(name, "fw-gone");
    assert!(t.tunnel.peer().is_empty(), "the peer is removed at once");
    assert_eq!(measurements().await, 0, "ON DELETE CASCADE");

    // The removal link serves the script with --remove for 24 h, several times, and accepts no
    // keys.
    let l = l.unwrap();
    assert_eq!(l.expires_at, NOW + link::REMOVAL_LINK_DURATION);
    let tok = token(&l.command);
    for _ in 0..2 {
        let s = link::script(&b.db, &t, NOW, &tok).await.unwrap().unwrap();
        assert!(
            s.contains(&format!(
                "opnsdash_register --remove --key '{}'",
                tunnel::key_in_text(&t.tunnel.public_key())
            )),
            "{s}"
        );
        assert!(
            !s.contains("opnsdash_acl() {"),
            "the removal does not install the ACL"
        );
    }
    assert_eq!(b.deliver(&t, &tok, &k).await, Err(LinkRefusal::NotFound));
    let after = NOW + link::REMOVAL_LINK_DURATION;
    assert!(
        link::script(&b.db, &t, after, &tok)
            .await
            .unwrap()
            .is_none()
    );

    // The local forward no longer listens and the firewall does not reopen the Tunnel.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        tokio::net::TcpStream::connect(local).await.is_err(),
        "the local forward is still listening"
    );
    drop(fw);
    let again = firewall(&t, k, ip, fake.address);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !again.handshake_done(),
        "the removed firewall reopens the Tunnel"
    );
}

/// The removal and its link are one thing: if the link cannot be created, the firewall stays
/// (otherwise the user would no longer have the command to clean it up).
#[tokio::test(flavor = "multi_thread")]
async fn without_a_removal_link_the_firewall_stays() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let (id, _, _fw) = b
        .registered(&t, "fw-remains", fake_peer::key(), &fake)
        .await;
    sqlx::query("ALTER TABLE link_tunnel RENAME TO link_gone")
        .execute(&b.db)
        .await
        .unwrap();
    let e = transport::remove(&b.db, Some(&t), NOW, "alice", id, "fw-remains").await;
    assert!(e.is_err(), "{e:?}");
    assert_eq!(b.count("firewall").await, 1);
    assert_eq!(t.tunnel.peer().len(), 1);
}

/// An expired pending registration is not reopened by a link that is still valid (requested in the
/// last hour): its address may already belong to another.
#[tokio::test(flavor = "multi_thread")]
async fn the_link_does_not_outlive_the_pending_registration() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (s, _, _) = b.prepare(&t, "fw-late").await;
    let expires = NOW + transport::PENDING_DURATION;
    let l = link::new_link(&b.db, &t, expires - 60, "alice", s)
        .await
        .unwrap()
        .unwrap();
    let e = link::deliver_key(
        &b.db,
        &b.cipher,
        &t,
        expires + 60,
        &token(&l.command),
        &tunnel::key_in_text(&tunnel::public_key(&fake_peer::key())),
        443,
    )
    .await
    .unwrap();
    assert_eq!(e, Err(LinkRefusal::NotFound));
    assert!(t.tunnel.peer().is_empty());
}

/// The rotation repeats the registration checks, version included.
#[tokio::test(flavor = "multi_thread")]
async fn the_rotation_refuses_an_unsupported_version() {
    let b = bench().await;
    let bodies = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let fake = fake_opnsense::start(
        "26.7.7",
        Behavior {
            bodies: bodies.clone(),
            ..Default::default()
        },
    )
    .await;
    let t = b.tunnel(ANY_PORT).await;
    let (id, _, _fw) = b.registered(&t, "old-fw", fake_peer::key(), &fake).await;
    let before = b.key_in_db(id).await;
    bodies.lock().unwrap().insert(
        "api/diagnostics/system/system_information".to_owned(),
        r#"{"name":"fw","versions":["OPNsense 25.1.12-amd64"]}"#.to_owned(),
    );
    let (_fw2, (state, body)) =
        rotate(&b, &t, id, fake_peer::key(), &fake, &fake.fingerprint).await;
    assert_eq!(state, 422, "{body}");
    assert!(body.contains("25.1.12"), "{body}");
    assert_eq!(b.key_in_db(id).await, before);
}

/// An interrupted download runs nothing: the body is in functions that only the last line calls.
/// Tested with a real `sh`, cutting the script at many points (skipped if there is no `sh`).
#[tokio::test(flavor = "multi_thread")]
async fn a_truncated_script_runs_nothing() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (_, _, tok) = b.prepare(&t, "fw").await;
    let script = link::script(&b.db, &t, NOW, &tok).await.unwrap().unwrap();
    assert!(script.contains("  exec </dev/null\n"));
    // Trust in the link relies on TLS (ADR 0005): there is no way to skip its verification.
    for forbidden in [
        "--insecure",
        "--no-verify",
        "curl -k",
        "-sk",
        "http://$LINK",
    ] {
        assert!(!script.contains(forbidden), "{forbidden}");
    }
    let last = script.trim_end().rsplit('\n').next().unwrap();
    assert_eq!(last, "opnsdash_main \"$@\"");
    // Outside the functions there is nothing else to run.
    let mut outside = vec![];
    let mut inside_function = false;
    let mut heredoc: Option<&str> = None;
    for r in script.lines() {
        if let Some(end) = heredoc {
            if r == end {
                heredoc = None;
            }
            continue;
        }
        if let Some((_, after)) = r.split_once("<<'") {
            heredoc = after.split('\'').next();
        }
        if !inside_function && !r.trim().is_empty() && !r.starts_with('#') {
            outside.push(r);
        }
        if !inside_function && r.ends_with("() {") {
            inside_function = true;
        } else if inside_function && r == "}" {
            inside_function = false;
        }
    }
    assert_eq!(
        outside,
        [
            "opnsdash_acl() {",
            "opnsdash_register() {",
            "opnsdash_main() {",
            last
        ],
        "only function definitions and the final call"
    );

    let Some(sh) = shell() else {
        no_shell();
        return;
    };
    // Cuts before the end of the function name in the last line: after that, the script is whole.
    let started = script.rfind(last).unwrap();
    let limit = started + "opnsdash_main".len() - 1;
    let steps: Vec<usize> = (1..60)
        .map(|i| limit * i / 60)
        .chain(started - 3..=limit)
        .collect();
    for n in steps {
        let mut p = std::process::Command::new(&sh)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        p.stdin
            .take()
            .unwrap()
            .write_all(&script.as_bytes()[..n])
            .unwrap();
        let o = p.wait_with_output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.is_empty(), "cut at {n}: it wrote {out:?}");
        // Before the last line the script either does not parse (open function) or only defines
        // functions: it may even exit with 0, but it runs nothing. Inside the last line the name is
        // incomplete and the command does not exist.
        if n > started {
            assert!(!o.status.success(), "cut at {n}: it succeeded");
        }
    }
}

/// Without `sh` the tests with a real shell are skipped, but not in CI: there they must run.
fn no_shell() {
    assert!(std::env::var_os("CI").is_none(), "sh is required in CI");
    eprintln!("sh not found: skipping the test with a real shell");
}

/// Runs the served script with a real `sh` and fake OPNsense commands: shell functions that write
/// `RAN <command>` and answer as the test needs.
fn run_with_fakes(sh: &str, script: &str, fakes: &str) -> (bool, String) {
    use std::io::Write;
    let base = r#"
# A file in the PATH: a function cannot have a hyphen in its name.
printf '#!/bin/sh\necho "${VERSION:-26.7.7}"\n' > opnsense-version
chmod +x opnsense-version
PATH="$PWD:$PATH"
mkdir() { echo "RAN mkdir" >&2; return 1; }
mv() { echo "RAN mv" >&2; }
chmod() { :; }
sha256() { echo fake; }
openssl() { echo "sha256 Fingerprint=AB:CD"; }
configctl() { echo '{"privkey":"x","pubkey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}'; }
pfctl() { echo "RAN pfctl" >&2; }
php() { echo "RAN php phase $F_PHASE" >&2; if [ "$F_PHASE" = 0 ]; then echo "port: 443"; fi; }
curl() { echo "RAN curl" >&2; printf 200; }
"#;
    let dir = tempfile::tempdir().unwrap();
    let mut p = std::process::Command::new(sh)
        .current_dir(&dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let all = format!("{base}\n{fakes}\n{script}");
    p.stdin.take().unwrap().write_all(all.as_bytes()).unwrap();
    let o = p.wait_with_output().unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

/// API key and secret only leave through the WireGuard interface of the script: if the route to the
/// dashboard goes elsewhere (Tunnel not up) or there is a proxy, whoever is in between would read
/// them.
#[tokio::test(flavor = "multi_thread")]
async fn the_script_delivers_the_credentials_only_in_the_tunnel() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (_, _, tok) = b.prepare(&t, "fw").await;
    let script = link::script(&b.db, &t, NOW, &tok).await.unwrap().unwrap();
    // The ACL file cannot be written here: the other test covers it.
    assert!(script.contains("\n( set -e; opnsdash_acl )\n"));
    let script = script.replace("\n( set -e; opnsdash_acl )\n", "\n");
    let Some(sh) = shell() else {
        no_shell();
        return;
    };
    let base = r#"
sleep() { :; }
date() { n=$(cat clock 2>/dev/null || echo 0); n=$((n + 40)); echo $n > clock; echo $n; }
mktemp() { n=$(cat file 2>/dev/null || echo 0); n=$((n + 1)); echo $n > file; : > "tmp.$n"; echo "tmp.$n"; }
php() {
  case "$F_PHASE" in
    0) echo "port: 443";;
    1) echo '{"cuuid":"u"}';;
    2) echo '{"key":"fake-key","secret":"fake-secret","gui_port":"443","uid":"2000","interface":"wg7"}';;
  esac
}
route() { echo "   route to: 10.254.0.1"; echo "  interface: $ROUTE"; }
curl() {
  case "$*" in
    *credentials*) echo "Registered (fake) with curl $*" > tmp.2;;
  esac
  printf 200
}
"#;
    let (ok, out) = run_with_fakes(&sh, &script, &format!("{base}\nROUTE=wg7"));
    assert!(ok && out.contains("Registered (fake)"), "{out}");
    assert!(out.contains("--noproxy *"), "no proxy: {out}");
    assert!(!out.contains("fake-secret"), "{out}");
    let (ok, out) = run_with_fakes(&sh, &script, &format!("{base}\nROUTE=em0"));
    assert!(
        !ok && !out.contains("Registered"),
        "credentials outside the Tunnel\n{out}"
    );
    assert!(
        out.contains("the Tunnel to the dashboard did not open"),
        "{out}"
    );

    // Interrupted halfway through the delivery (Ctrl+C, SSH dropped): the credentials file is not
    // left behind.
    for signal in ["HUP", "INT", "TERM"] {
        let interrupted = format!(
            "{base}\nROUTE=wg7\nrm() {{ echo \"REMOVED $*\" >&2; }}\n\
             curl() {{ case \"$*\" in *credentials*) kill -{signal} $$;; esac; printf 200; }}"
        );
        let (_, out) = run_with_fakes(&sh, &script, &interrupted);
        assert!(
            out.contains("REMOVED -f tmp.1 tmp.2 tmp.3"),
            "{signal}: {out}"
        );
    }
}

/// "No changes made" must be true: the ACL file is only installed after the checks and after the
/// dashboard accepted the key, and if it cannot be installed the script stops.
#[tokio::test(flavor = "multi_thread")]
async fn the_script_does_not_touch_the_firewall_before_the_link_is_accepted() {
    let b = bench().await;
    let t = b.tunnel(ANY_PORT).await;
    let (_, _, tok) = b.prepare(&t, "fw").await;
    let script = link::script(&b.db, &t, NOW, &tok).await.unwrap().unwrap();
    let Some(sh) = shell() else {
        no_shell();
        return;
    };
    let cases = [
        (
            "preliminary check failed",
            r#"php() { echo "RAN php phase $F_PHASE" >&2; echo "port: 443"; echo "error: instances"; }"#,
            "No changes made",
        ),
        (
            "link not valid",
            "curl() { printf 404; }",
            "No changes made",
        ),
        (
            "unsupported version",
            "export VERSION=25.1.12",
            "25.7 or later is required",
        ),
        (
            "unsupported version with a revision",
            "export VERSION=25.1_4",
            "25.7 or later is required",
        ),
    ];
    for (case, fakes, expected) in cases {
        let (ok, out) = run_with_fakes(&sh, &script, fakes);
        assert!(!ok, "{case}: {out}");
        assert!(out.contains(expected), "{case}: {out}");
        assert!(
            !out.contains("RAN mkdir") && !out.contains("RAN mv"),
            "{case}: it touched the ACL file\n{out}"
        );
        assert!(!out.contains("php phase 1"), "{case}: {out}");
    }
    // Unsupported version: not even the link is used up.
    let (_, out) = run_with_fakes(&sh, &script, "export VERSION=25.1.12");
    assert!(!out.contains("RAN curl"), "{out}");
    // The ACL file cannot be installed (mkdir fails): the script stops there.
    let (ok, out) = run_with_fakes(&sh, &script, "");
    assert!(!ok && out.contains("RAN mkdir"), "{out}");
    assert!(
        !out.contains("opnsdash ACL installed") && !out.contains("php phase 1"),
        "it goes on without the ACL file\n{out}"
    );
    // But the link is already used up: running the same command again is not enough, and it says
    // so.
    assert!(out.contains("generate a new link"), "{out}");
}

fn shell() -> Option<String> {
    ["sh", "C:\\Program Files\\Git\\usr\\bin\\sh.exe"]
        .into_iter()
        .find(|c| {
            std::process::Command::new(c)
                .args(["-c", "exit 0"])
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .map(str::to_owned)
}

/// Drives `f` for at most `steps` suspensions and then drops it, as the HTTP server does when the
/// client closes the connection. `true` if it had already finished.
async fn abandon<F: Future>(f: F, steps: usize) -> bool {
    let mut f = Box::pin(f);
    let mut n = 0;
    std::future::poll_fn(move |cx| {
        if f.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(true);
        }
        n += 1;
        if n > steps {
            std::task::Poll::Ready(false)
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_key_post_does_not_leave_the_rotation_hanging() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel_with(ANY_PORT, Duration::from_secs(20)).await;
    let (id, _, _fw) = b
        .registered(&t, "fw-halfway", fake_peer::key(), &fake)
        .await;
    let old = b.key_in_db(id).await;
    // For the rotations, a dashboard that waits only a short time for the credentials.
    drop(t);
    let t = b.tunnel_with(ANY_PORT, Duration::from_millis(300)).await;
    for steps in 0..40 {
        let l = link::rotation_link(&b.db, &t, NOW, "alice", id)
            .await
            .unwrap()
            .unwrap();
        let tok = token(&l.command);
        let finished = abandon(b.deliver(&t, &tok, &fake_peer::key()), steps).await;
        // Credentials never delivered: in the end the peer is the old one and it can be tried
        // again.
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let st = link::rotation_state(&b.db, NOW, id).await.unwrap().unwrap();
            let peer = t.tunnel.peer();
            if st.state == "failed" && peer.len() == 1 && tunnel::key_in_text(&peer[0].0) == old {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "dropped after {steps} suspensions: rotation {}, old peer in the Tunnel: {}",
                st.state,
                peer.iter().any(|p| tunnel::key_in_text(&p.0) == old)
            );
        }
        if finished {
            return;
        }
    }
    panic!("the POST never finishes");
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_removal_and_cancellation_still_remove_the_peer() {
    let b = bench().await;
    let fake = fake_opnsense::start("26.7.7", Behavior::default()).await;
    let t = b.tunnel(ANY_PORT).await;
    let mut finished = false;
    for steps in 0..40 {
        let name = format!("fw-{steps}");
        let (id, _, _fw) = b.registered(&t, &name, fake_peer::key(), &fake).await;
        finished = abandon(
            transport::remove(&b.db, Some(&t), NOW, "alice", id, &name),
            steps,
        )
        .await;
        // Once started, it runs to the end: never the firewall deleted with its peer still in the
        // Tunnel.
        wait("firewall and peer removed together", async || {
            b.count("firewall").await == 0 && t.tunnel.peer().is_empty()
        })
        .await;
        if finished {
            break;
        }
    }
    assert!(finished, "the removal never finishes");

    for steps in 0..40 {
        let (s, _, tok) = b.prepare(&t, &format!("pending-{steps}")).await;
        b.deliver(&t, &tok, &fake_peer::key()).await.unwrap();
        let finished = abandon(transport::cancel(&b.db, Some(&t), s), steps).await;
        wait("registration and peer removed together", async || {
            b.count("pending_registration").await == 0 && t.tunnel.peer().is_empty()
        })
        .await;
        if finished {
            return;
        }
    }
    panic!("the cancellation never finishes");
}

/// The options after `sh -s --` reach the script, replaced here by an `echo`. An unknown one stops
/// it before it starts: a typo must not be ignored.
fn script_options(script: &str) {
    let fake = script.replace(
        "\nopnsdash_main \"$@\"\n",
        "\nopnsdash_register() { echo \"parameters: $*\"; }\nopnsdash_main \"$@\"\n",
    );
    let run = |options: &[&str]| {
        use std::io::Write;
        let mut p = std::process::Command::new("sh")
            .args(["-s", "--"])
            .args(options)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        p.stdin.take().unwrap().write_all(fake.as_bytes())?;
        let o = p.wait_with_output()?;
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end().to_owned();
        std::io::Result::Ok((o.status.code(), text(&o.stdout), text(&o.stderr)))
    };
    let without = match run(&[]) {
        Ok(r) => r,
        // On Windows `sh` is only there with Git in the PATH; in CI it is always there.
        Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("sh not found: script options not tested");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    assert_eq!(without.0, Some(0), "{}", without.2);
    assert!(
        without
            .1
            .starts_with("parameters: --dashboard dash.example.com:51820 ")
    );
    assert!(!without.1.contains("--haproxy") && !without.1.contains("--force"));
    for options in [&["--haproxy"][..], &["--force"], &["--haproxy", "--force"]] {
        let (code, outbound, _) = run(options).unwrap();
        assert_eq!(code, Some(0));
        assert_eq!(outbound, format!("{} {}", without.1, options.join(" ")));
    }
    for wrong in [&["--haprxy"][..], &["--force", "--remove"], &["; id"]] {
        let (code, outbound, error) = run(wrong).unwrap();
        assert_eq!((code, outbound.as_str()), (Some(2), ""));
        assert!(error.starts_with("error: unknown option: "), "{error}");
    }
}
