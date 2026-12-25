//! Minimal registration and poller against fake firewalls.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::{
    audit,
    cipher::Encryptor,
    clock::Manual,
    db,
    firewall::{self, NewFirewall, RegistrationError},
    key::MasterKey,
    opnsense::{Error, Url},
    poller::{CONCURRENCY_MAX, Poller},
};
use std::{collections::HashMap, sync::Arc, time::Duration};

struct Bench {
    db: sqlx::SqlitePool,
    cipher: Encryptor,
    clock: Manual,
    site: i64,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let db = db::open(&dir.path().join("p.db")).await.unwrap();
    let site = opnsdash::sites::create(&db, 1, "alice", "Test")
        .await
        .unwrap()
        .unwrap();
    Bench {
        db,
        site,
        cipher: Encryptor::new(&MasterKey::generate()),
        clock: Manual::a(1_800_000_000),
        _dir: dir,
    }
}

impl Bench {
    async fn register(
        &self,
        name: &str,
        url: &str,
        key: &str,
    ) -> Result<firewall::Registered, RegistrationError> {
        firewall::register(
            &self.db,
            &self.cipher,
            1_800_000_000,
            "alice",
            NewFirewall {
                name,
                site_id: self.site,
                url,
                api_key: key,
                api_secret: SECRET,
                fingerprint: None,
                tunnel: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap()
    }

    fn poller(&self, timeout: Duration) -> Poller {
        Poller {
            db: self.db.clone(),
            cipher: self.cipher.clone(),
            clock: Arc::new(self.clock.clone()),
            timeout,
            jitter_max: Duration::ZERO,
            tunnel: None,
        }
    }
}

#[tokio::test]
async fn registration_learns_the_fingerprint_and_encrypts_the_secret() {
    let f = start("25.7.11_9", Behavior::default()).await;
    let b = bench().await;
    let r = b.register("fw-test", &f.url(), KEY).await.unwrap();
    assert_eq!(r.version, "25.7.11_9");
    assert_eq!(r.fingerprint, f.fingerprint);

    let (fingerprint, encrypted): (String, String) = sqlx::query_as(
        "SELECT approved_fingerprint, api_secret FROM firewall WHERE name = 'fw-test'",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert_eq!(fingerprint, f.fingerprint);
    assert!(!encrypted.contains(SECRET), "plain secret in the database");
    let ctx = format!("firewall:api_secret:{KEY}");
    assert_eq!(
        b.cipher.decrypt(&ctx, &encrypted).unwrap(),
        SECRET.as_bytes()
    );
    assert!(
        Encryptor::new(&MasterKey::generate())
            .decrypt(&ctx, &encrypted)
            .is_err()
    );

    let entries = audit::list(&b.db, None, 10).await.unwrap();
    assert_eq!(entries[0].action, "registered_firewall");
    assert_eq!(entries[0].subject.as_deref(), Some("fw-test"));
}

#[tokio::test]
async fn registration_is_refused() {
    let f = start("25.7.11_9", Behavior::default()).await;
    let b = bench().await;
    assert!(matches!(
        b.register("fw", &f.url(), "wrong-key").await,
        Err(RegistrationError::Contact(Error::NotAuthorized))
    ));
    assert!(matches!(
        b.register("with spaces", &f.url(), KEY).await,
        Err(RegistrationError::NameNotValid)
    ));
    b.register("fw", &f.url(), KEY).await.unwrap();
    assert!(matches!(
        b.register("fw", &f.url(), KEY).await,
        Err(RegistrationError::Exists)
    ));
    assert!(matches!(
        b.register("other", "http://10.0.0.1", KEY).await,
        Err(RegistrationError::Contact(Error::Address(_)))
    ));
}

#[tokio::test]
async fn polls_run_in_parallel_up_to_the_limit() {
    let f = start(
        "25.7.11_9",
        Behavior {
            delays: HashMap::from([(
                Url::SystemInfo.path().to_owned(),
                Duration::from_millis(400),
            )]),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    for i in 0..20 {
        b.register(&format!("fw-{i:02}"), &f.url(), KEY)
            .await
            .unwrap();
    }
    f.concurrent_max
        .store(0, std::sync::atomic::Ordering::SeqCst);
    b.clock.advance(30);
    assert_eq!(b.poller(Duration::from_secs(5)).round().await.unwrap(), 20);
    let max = f.concurrent_max.load(std::sync::atomic::Ordering::SeqCst);
    assert!(max <= CONCURRENCY_MAX, "{max} concurrent requests");
    assert!(max >= 4, "the poller must work in parallel ({max})");
    for fw in firewall::list(&b.db).await.unwrap() {
        assert_eq!(fw.version.as_deref(), Some("25.7.11_9"));
        assert_eq!(fw.last_poll, Some(1_800_000_030));
        assert_eq!(fw.failed_polls, 0);
    }
}

#[tokio::test]
async fn a_timeout_counts_as_a_failed_poll() {
    let slow = start(
        "25.7.11_9",
        Behavior {
            delays: HashMap::from([(Url::SystemInfo.path().to_owned(), Duration::from_secs(3))]),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    b.register("slow-fw", &slow.url(), KEY).await.unwrap();
    b.poller(Duration::from_secs(1)).round().await.unwrap();
    let fw = &firewall::list(&b.db).await.unwrap()[0];
    assert_eq!(fw.failed_polls, 1);
    assert!(fw.last_error.as_deref().unwrap().contains("no response"));
    assert_eq!(
        fw.last_contact,
        Some(1_800_000_000),
        "the last contact stays the last valid one"
    );
}

#[tokio::test]
async fn a_changed_fingerprint_blocks_the_firewall() {
    let first = start("25.7.11_9", Behavior::default()).await;
    let b = bench().await;
    b.register("fw", &first.url(), KEY).await.unwrap();
    // Same address, different certificate: simulated by pointing the firewall to another server.
    let other = start("25.7.11_9", Behavior::default()).await;
    sqlx::query("UPDATE firewall SET url = ?")
        .bind(other.url())
        .execute(&b.db)
        .await
        .unwrap();

    b.poller(Duration::from_secs(5)).round().await.unwrap();
    let fw = &firewall::list(&b.db).await.unwrap()[0];
    assert!(fw.blocked);
    assert!(fw.last_error.as_deref().unwrap().contains("fingerprint"));
    assert!(
        other.requests.lock().unwrap().is_empty(),
        "no credentials sent"
    );

    // Blocked: the next round no longer queries it.
    assert_eq!(b.poller(Duration::from_secs(5)).round().await.unwrap(), 0);
}

async fn open_events(b: &Bench) -> Vec<(String, String)> {
    sqlx::query_as("SELECT kind, severity FROM event WHERE closed_at IS NULL ORDER BY kind")
        .fetch_all(&b.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_round_saves_the_measurements_and_the_health() {
    use opnsdash::{health::Severity, measurements};
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), KEY).await.unwrap().id;
    b.clock.advance(30);
    b.poller(Duration::from_secs(5)).round().await.unwrap();
    let latest = measurements::latest(&b.db, id).await.unwrap();
    let names: Vec<(&str, &str)> = latest
        .iter()
        .map(|u| (u.metric.as_str(), u.subject.as_str()))
        .collect();
    assert_eq!(names, [("cpu", ""), ("disk", "/"), ("memory", "")]);
    let fw = firewall::one(&b.db, id).await.unwrap().unwrap();
    assert_eq!(
        (fw.health, fw.access.as_deref(), fw.open_events),
        (Severity::Ok, Some("full"), 0)
    );
}

#[tokio::test]
async fn limited_and_denied_access() {
    let limited = start(
        "26.1.2",
        Behavior {
            codes: HashMap::from([(Url::FirmwareRunning.path().to_owned(), 403)]),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    b.register("fw", &limited.url(), KEY).await.unwrap();
    b.poller(Duration::from_secs(5)).round().await.unwrap();
    assert_eq!(
        open_events(&b).await,
        [("limited_access".into(), "warning".into())]
    );

    // The firewall responds 403 to everything (e.g. IP outside the Source Networks).
    let denied = start(
        "26.1.2",
        Behavior {
            codes: HashMap::from([(Url::SystemInfo.path().to_owned(), 403)]),
            ..Default::default()
        },
    )
    .await;
    sqlx::query("UPDATE firewall SET url = ?, approved_fingerprint = ?")
        .bind(denied.url())
        .bind(&denied.fingerprint)
        .execute(&b.db)
        .await
        .unwrap();
    for _ in 0..4 {
        b.clock.advance(30);
        b.poller(Duration::from_secs(5)).round().await.unwrap();
    }
    assert_eq!(
        open_events(&b).await,
        [("denied_access".into(), "critical".into())]
    );
    let fw = &firewall::list(&b.db).await.unwrap()[0];
    assert_eq!(fw.failed_polls, 0, "a 403 is not a failed poll");
}

#[tokio::test]
async fn unreachable_at_the_third_failed_poll() {
    let down = start(
        "26.1.2",
        Behavior {
            codes: HashMap::from([(Url::SystemInfo.path().to_owned(), 503)]),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let up = start("26.1.2", Behavior::default()).await;
    b.register("fw", &up.url(), KEY).await.unwrap();
    sqlx::query("UPDATE firewall SET url = ?, approved_fingerprint = ?")
        .bind(down.url())
        .bind(&down.fingerprint)
        .execute(&b.db)
        .await
        .unwrap();
    for round in 1..=3 {
        b.clock.advance(30);
        b.poller(Duration::from_secs(5)).round().await.unwrap();
        let expected: Vec<(String, String)> = if round < 3 {
            vec![]
        } else {
            vec![("unreachable".into(), "unreachable".into())]
        };
        assert_eq!(open_events(&b).await, expected, "round {round}");
    }
    let details: String = sqlx::query_scalar("SELECT details FROM event")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert!(
        details.contains("3 failed polls") && details.contains("503"),
        "{details}"
    );

    // Back up: the event closes.
    sqlx::query("UPDATE firewall SET url = ?, approved_fingerprint = ?")
        .bind(up.url())
        .bind(&up.fingerprint)
        .execute(&b.db)
        .await
        .unwrap();
    b.clock.advance(30);
    b.poller(Duration::from_secs(5)).round().await.unwrap();
    assert!(open_events(&b).await.is_empty());
    let (opened, closed): (i64, i64) = sqlx::query_as("SELECT opened_at, closed_at FROM event")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(closed - opened, 30);
}

#[tokio::test]
async fn a_blocked_firewall_opens_a_critical_event() {
    let first = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    b.register("fw", &first.url(), KEY).await.unwrap();
    let other = start("26.1.2", Behavior::default()).await;
    sqlx::query("UPDATE firewall SET url = ?")
        .bind(other.url())
        .execute(&b.db)
        .await
        .unwrap();
    b.poller(Duration::from_secs(5)).round().await.unwrap(); // sees the changed fingerprint
    b.poller(Duration::from_secs(5)).round().await.unwrap(); // blocked: health only
    assert_eq!(
        open_events(&b).await,
        [("changed_fingerprint".into(), "critical".into())]
    );
}

#[tokio::test]
async fn a_round_of_a_hundred_firewalls_fits_in_the_interval() {
    // CPU stream at the real pace (1 s between events): each firewall takes about a second; with
    // 32 at a time, 100 firewalls must fit well within the 30 s of the round.
    let f = start(
        "26.1.2",
        Behavior {
            stream_step: Some(Duration::from_secs(1)),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    for i in 0..100 {
        b.register(&format!("fw-{i:03}"), &f.url(), KEY)
            .await
            .unwrap();
    }
    let started = std::time::Instant::now();
    assert_eq!(
        b.poller(Duration::from_secs(10)).round().await.unwrap(),
        100
    );
    let duration = started.elapsed();
    assert!(duration < Duration::from_secs(25), "round of {duration:?}");
    let without_cpu: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM firewall f WHERE NOT EXISTS
           (SELECT 1 FROM raw_measurement m WHERE m.firewall_id = f.id AND m.metric = 'cpu')",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    let failed: Vec<(String, String)> =
        sqlx::query_as("SELECT name, last_error FROM firewall WHERE last_error IS NOT NULL")
            .fetch_all(&b.db)
            .await
            .unwrap();
    assert!(failed.is_empty(), "failed polls: {failed:?}");
    assert_eq!(without_cpu, 0);
    println!("round of 100 firewalls: {duration:?}");
}

#[tokio::test]
async fn traffic_rate_from_counters_with_resets_dropped() {
    use opnsdash::traffic;
    let bodies = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let f = start(
        "26.1.2",
        Behavior {
            bodies: bodies.clone(),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), KEY).await.unwrap().id;
    // Counters as strings (wan) and as numbers (lan), as can happen between versions.
    let counters = |time: f64, wan_rx: u64, era: &str| {
        bodies.lock().unwrap().insert(
            Url::TrafficInterfaces.path().to_owned(),
            serde_json::json!({
                "time": time,
                "interfaces": {
                    "wan": {"name": "WAN", "bytes received": wan_rx.to_string(),
                     "bytes transmitted": "1000",
                            "uptime at attach or stat reset": era},
                    "lan": {"name": "LAN", "bytes received": 5000, "bytes transmitted": wan_rx,
                            "uptime at attach or stat reset": 1}
                }
            })
            .to_string(),
        );
    };
    let poller = b.poller(Duration::from_secs(5));
    let round = |t: f64, wan_rx: u64, era: &'static str| {
        counters(t, wan_rx, era);
        b.clock.advance(30);
        poller.round()
    };

    round(1000.0, 1_000_000, "2").await.unwrap(); // first sample: no rate
    round(1030.0, 4_750_000, "2").await.unwrap(); // +3,750,000 bytes in 30 s = 1 Mbit/s
    round(1060.0, 100, "2").await.unwrap(); // counter reset: dropped
    round(1090.0, 3_750_100, "2").await.unwrap(); // 1 Mbit/s again
    round(1120.0, 99_000_000, "77").await.unwrap(); // interface recreated: dropped

    let s = traffic::series(&b.db, id, 0, opnsdash::maintenance::Granularity::Raw)
        .await
        .unwrap();
    assert_eq!(
        s.iter()
            .map(|x| (x.interface.as_str(), x.name.as_str()))
            .collect::<Vec<_>>(),
        [("wan", "WAN"), ("lan", "LAN")]
    );
    let wan: Vec<f64> = s[0].points.iter().map(|p| p.1).collect();
    assert_eq!(wan, [1_000_000.0, 1_000_000.0], "no spikes from the resets");
    assert!(
        s[0].points.iter().all(|p| p.2 == 0.0),
        "outbound stays at 1000 bytes"
    );
    // The LAN has no resets of its own: it has a rate in every round after the first, except when
    // its counter (which follows the WAN) goes down.
    assert_eq!(s[1].points.len(), 3);
}

async fn firmware_requests(f: &fake_opnsense::Fake) -> usize {
    f.requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == Url::FirmwareStatus.path())
        .count()
}

#[tokio::test]
async fn updates_are_read_every_15_minutes_and_open_events() {
    use opnsdash::firmware::{self, Status};
    let f = start("26.7.7", Behavior::default()).await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), KEY).await.unwrap().id;
    let p = b.poller(Duration::from_secs(5));
    p.round().await.unwrap();
    assert_eq!(firmware_requests(&f).await, 1);
    for _ in 0..29 {
        b.clock.advance(30); // 14 min 30 s
        p.round().await.unwrap();
    }
    assert_eq!(firmware_requests(&f).await, 1, "not before 15 minutes");
    b.clock.advance(30);
    p.round().await.unwrap();
    assert_eq!(firmware_requests(&f).await, 2);
    assert!(
        f.requests.lock().unwrap().iter().all(|r| r.method == "GET"),
        "never POST"
    );

    let mut c = b.db.acquire().await.unwrap();
    let s = firmware::read(&mut c, id).await.unwrap().unwrap();
    assert_eq!(
        (s.firmware.state, s.firmware.packages, s.firmware.reboot),
        (Status::Available, Some(48), Some(true))
    );
    // The test clock is in 2027: the check of 15 Nov 2026 is old.
    let open = open_events(&b).await;
    assert_eq!(
        open,
        [
            ("check_updates".to_owned(), "warning".to_owned()),
            ("updates".to_owned(), "warning".to_owned()),
        ]
    );
}

#[tokio::test]
async fn missing_cache_and_limited_access() {
    use opnsdash::firmware::{self, Source, Status};
    // 26.1.2: no cache. No event until 48 h have passed.
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), KEY).await.unwrap().id;
    let p = b.poller(Duration::from_secs(5));
    p.round().await.unwrap();
    let mut c = b.db.acquire().await.unwrap();
    let s = firmware::read(&mut c, id).await.unwrap().unwrap();
    assert_eq!(s.firmware.state, Status::Unknown);
    assert_eq!(s.unknown_since, Some(1_800_000_000));
    assert!(open_events(&b).await.is_empty());
    b.clock.advance(24 * 3600);
    p.round().await.unwrap();
    assert_eq!(
        firmware::read(&mut c, id)
            .await
            .unwrap()
            .unwrap()
            .unknown_since,
        Some(1_800_000_000),
        "the time of the first occurrence is kept"
    );
    assert!(open_events(&b).await.is_empty());
    b.clock.advance(25 * 3600);
    p.round().await.unwrap();
    assert_eq!(
        open_events(&b).await,
        [("check_updates".to_owned(), "warning".to_owned())]
    );

    // Limited access: 403 on the firmware, system_information is used.
    let limited = start(
        "26.7.7",
        Behavior {
            codes: HashMap::from([
                (Url::FirmwareStatus.path().to_owned(), 403),
                (Url::FirmwareRunning.path().to_owned(), 403),
            ]),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register("fw", &limited.url(), KEY).await.unwrap().id;
    b.poller(Duration::from_secs(5)).round().await.unwrap();
    let mut c = b.db.acquire().await.unwrap();
    let s = firmware::read(&mut c, id).await.unwrap().unwrap();
    assert_eq!(
        (s.firmware.state, s.firmware.source, s.unknown_since),
        (Status::Available, Source::SystemInfo, None)
    );
    assert_eq!(
        open_events(&b).await,
        [
            ("limited_access".to_owned(), "warning".to_owned()),
            ("updates".to_owned(), "warning".to_owned())
        ]
    );
}

#[tokio::test]
async fn a_changed_fingerprint_closes_only_with_the_approval() {
    let first = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let id = b.register("fw", &first.url(), KEY).await.unwrap().id;
    // The firewall presents another certificate: simulated by pointing it to another server.
    let other = start("26.1.2", Behavior::default()).await;
    sqlx::query("UPDATE firewall SET url = ?")
        .bind(other.url())
        .execute(&b.db)
        .await
        .unwrap();
    let p = b.poller(Duration::from_secs(5));
    p.round().await.unwrap();
    assert_eq!(
        open_events(&b).await,
        [("changed_fingerprint".into(), "critical".into())],
        "already open at the poll that finds it"
    );
    let fw = firewall::one(&b.db, id).await.unwrap().unwrap();
    assert!(fw.blocked);
    assert_eq!(fw.approved_fingerprint, first.fingerprint);
    assert_eq!(
        fw.seen_fingerprint.as_deref(),
        Some(other.fingerprint.as_str())
    );
    assert!(other.requests.lock().unwrap().is_empty(), "no API key sent");

    // Time and rounds do not close it.
    for _ in 0..3 {
        b.clock.advance(3600);
        p.round().await.unwrap();
    }
    assert_eq!(open_events(&b).await.len(), 1);
    assert!(other.requests.lock().unwrap().is_empty());

    // Approving a fingerprint other than the one seen: refused.
    use firewall::ManagementError;
    assert_eq!(
        firewall::approve_fingerprint(&b.db, 1_800_011_000, "bob", id, &first.fingerprint)
            .await
            .unwrap(),
        Err(ManagementError::FingerprintMismatch)
    );
    firewall::approve_fingerprint(&b.db, 1_800_011_000, "bob", id, &other.fingerprint)
        .await
        .unwrap()
        .unwrap();
    assert!(open_events(&b).await.is_empty());
    assert_eq!(
        firewall::approve_fingerprint(&b.db, 1_800_011_001, "bob", id, &other.fingerprint)
            .await
            .unwrap(),
        Err(ManagementError::NotBlocked)
    );
    let entry = &audit::list(&b.db, None, 1).await.unwrap()[0];
    assert_eq!(
        (
            entry.action.as_str(),
            entry.user.as_deref(),
            entry.subject.as_deref()
        ),
        ("approved_fingerprint", Some("bob"), Some("fw"))
    );
    assert_eq!(
        entry.details.as_deref(),
        Some(format!("from {} to {}", first.fingerprint, other.fingerprint).as_str())
    );
    let closed: Option<i64> =
        sqlx::query_scalar("SELECT closed_at FROM event WHERE kind = 'changed_fingerprint'")
            .fetch_one(&b.db)
            .await
            .unwrap();
    assert_eq!(closed, Some(1_800_011_000));

    // It is queried again, with the new fingerprint.
    b.clock.advance(30);
    assert_eq!(p.round().await.unwrap(), 1);
    assert!(!other.requests.lock().unwrap().is_empty());
    assert!(open_events(&b).await.is_empty());
}

#[tokio::test]
async fn an_expiring_certificate_opens_an_event() {
    // The test clock starts at 1,800,000,000 (15 Jan 2027 08:00 UTC).
    let f = start(
        "26.1.2",
        Behavior {
            expiry: Some((2027, 2, 1)),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), KEY).await.unwrap().id;
    let fw = firewall::one(&b.db, id).await.unwrap().unwrap();
    assert_eq!(
        fw.cert_expiry,
        Some(1_801_440_000),
        "already saved at the registration"
    );
    b.poller(Duration::from_secs(5)).round().await.unwrap();
    assert_eq!(
        open_events(&b).await,
        [("certificate_expiring".into(), "warning".into())]
    );
    let d: String = sqlx::query_scalar("SELECT details FROM event")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(
        d,
        "the certificate expires in 16 days: renew it, then approve the new fingerprint"
    );

    // Far from the expiry: nothing.
    let far = start(
        "26.1.2",
        Behavior {
            expiry: Some((2027, 3, 1)),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    b.register("fw", &far.url(), KEY).await.unwrap();
    b.poller(Duration::from_secs(5)).round().await.unwrap();
    assert!(open_events(&b).await.is_empty());
}

#[tokio::test]
async fn gateway_events_and_latency() {
    let bodies = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let f = start(
        "26.1.2",
        Behavior {
            bodies: bodies.clone(),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), KEY).await.unwrap().id;
    let p = b.poller(Duration::from_secs(5));
    let state = |s: &str, delay: &str, loss: &str| {
        bodies.lock().unwrap().insert(
            Url::GatewayStatus.path().to_owned(),
            serde_json::json!({"status": "ok", "items": [
                {"name": "WAN_GW", "address": "203.0.113.1", "status": s, "delay": delay,
                 "stddev": "0.1 ms", "loss": loss, "monitor": "203.0.113.1"},
                {"name": "WAN_DHCP6", "address": "~", "status": "none", "delay": "~", "loss": "~",
                 "monitor": "~"}
            ]})
            .to_string(),
        );
    };
    let gw = || async {
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT subject, severity, COALESCE(details, '') FROM event WHERE kind = 'gateway'
             AND closed_at IS NULL",
        )
        .fetch_all(&b.db)
        .await
        .unwrap()
    };

    state("down", "~", "100.0 %");
    p.round().await.unwrap();
    assert_eq!(
        gw().await,
        [(
            "WAN_GW".into(),
            "critical".into(),
            "WAN_GW down according to dpinger".into()
        )]
    );
    b.clock.advance(30);
    state("delay", "350.5 ms", "0.0 %");
    p.round().await.unwrap();
    assert_eq!(
        gw().await,
        [(
            "WAN_GW".into(),
            "warning".into(),
            "WAN_GW degraded: latency 350.5 ms, loss 0%".into()
        )],
        "same event, lower severity and updated details"
    );
    b.clock.advance(30);
    state("none", "1.5 ms", "0.0 %");
    p.round().await.unwrap();
    assert!(gw().await.is_empty());

    let d = opnsdash::gateway::detail(&b.db, id, 0).await.unwrap();
    assert_eq!(d.len(), 2);
    assert_eq!(d[0].gateway.name, "WAN_DHCP6");
    assert_eq!(d[0].gateway.state, opnsdash::gateway::Status::NotMonitored);
    assert_eq!(d[1].gateway.state, opnsdash::gateway::Status::Online);
    assert_eq!(
        d[1].latencies.iter().map(|x| x.1).collect::<Vec<_>>(),
        [350.5, 1.5],
        "latency only when dpinger measures it"
    );
}

#[tokio::test]
async fn if_the_data_cannot_be_saved_the_poll_is_failed() {
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    b.register("fw", &f.url(), KEY).await.unwrap();
    let p = b.poller(Duration::from_secs(5));
    p.round().await.unwrap();
    sqlx::query("DROP TABLE raw_measurement")
        .execute(&b.db)
        .await
        .unwrap();
    b.clock.advance(30);
    p.round().await.unwrap();
    let (failed, error): (i64, Option<String>) =
        sqlx::query_as("SELECT failed_polls, last_error FROM firewall")
            .fetch_one(&b.db)
            .await
            .unwrap();
    assert_eq!(failed, 1);
    assert!(error.unwrap().contains("could not save the data"));
}
