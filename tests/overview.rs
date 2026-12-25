//! Overview: health from the open events, filter by site.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::{
    cipher::Encryptor,
    clock::Manual,
    db,
    firewall::{self, NewFirewall},
    health::Severity,
    key::MasterKey,
    opnsense::Url,
    overview,
    poller::Poller,
    sites,
};
use std::{collections::HashMap, sync::Arc, time::Duration};

#[tokio::test]
async fn health_from_events_and_filter_by_site() {
    let healthy = start("26.1.2", Behavior::default()).await;
    let limited = start(
        "26.1.2",
        Behavior {
            codes: HashMap::from([(Url::FirmwareRunning.path().to_owned(), 403)]),
            ..Default::default()
        },
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("p.db")).await.unwrap();
    let cipher = Encryptor::new(&MasterKey::generate());
    let now = 1_800_000_000;
    let office = sites::create(&pool, 1, "alice", "Office")
        .await
        .unwrap()
        .unwrap();
    let warehouse = sites::create(&pool, 1, "alice", "Warehouse")
        .await
        .unwrap()
        .unwrap();
    for (name, url, site) in [
        ("fw-a", healthy.url(), office),
        ("fw-b", limited.url(), office),
        ("fw-c", healthy.url(), warehouse),
    ] {
        firewall::register(
            &pool,
            &cipher,
            now,
            "alice",
            NewFirewall {
                name,
                site_id: site,
                url: &url,
                api_key: KEY,
                api_secret: SECRET,
                fingerprint: None,
                tunnel: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .unwrap();
    }
    // A critical event added by hand on fw-c (like a gateway down).
    let c: i64 = sqlx::query_scalar("SELECT id FROM firewall WHERE name = 'fw-c'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = Manual::a(now);
    Poller {
        db: pool.clone(),
        cipher: cipher.clone(),
        clock: Arc::new(clock.clone()),
        timeout: Duration::from_secs(5),
        jitter_max: Duration::ZERO,
        tunnel: None,
    }
    .round()
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO event (firewall_id, kind, subject, severity, opened_at)
     VALUES (?, 'gateway', 'WAN', 'critical', ?)",
    )
    .bind(c)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    let p = overview::compute(&pool, now, None, 24).await.unwrap();
    let health: Vec<(&str, Severity)> = p
        .firewall
        .iter()
        .map(|f| (f.name.as_str(), f.health))
        .collect();
    assert_eq!(
        health,
        [
            ("fw-c", Severity::Critical),
            ("fw-b", Severity::Warning),
            ("fw-a", Severity::Ok)
        ],
        "most severe first"
    );
    // The counts by health match the open events.
    let open: Vec<(i64, String)> = sqlx::query_as(
        "SELECT firewall_id, MAX(CASE severity WHEN 'unreachable' THEN 'z' WHEN 'critical' THEN 'y'
         ELSE 'x' END)
           FROM event WHERE closed_at IS NULL GROUP BY firewall_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let critical = open.iter().filter(|a| a.1 == "y").count();
    let warning = open.iter().filter(|a| a.1 == "x").count();
    assert_eq!(
        p.firewall
            .iter()
            .filter(|f| f.health == Severity::Critical)
            .count(),
        critical
    );
    assert_eq!(
        p.firewall
            .iter()
            .filter(|f| f.health == Severity::Warning)
            .count(),
        warning
    );
    assert_eq!(
        p.firewall
            .iter()
            .filter(|f| f.health == Severity::Ok)
            .count(),
        3 - open.len()
    );
    let ev = p.firewall[0].event.as_ref().unwrap();
    assert_eq!(
        (ev.title.as_str(), ev.severity),
        ("Gateway WAN", Severity::Critical)
    );
    assert_eq!(p.sites.len(), 2);
    assert!(p.recent.len() >= 2);
    assert_eq!(p.last_round, Some(now));

    // Only Office: its firewalls, sites and recent events.
    let s = overview::compute(&pool, now, Some(office), 24)
        .await
        .unwrap();
    assert_eq!(s.site.as_ref().map(|x| x.1.as_str()), Some("Office"));
    assert_eq!(
        s.firewall
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["fw-b", "fw-a"]
    );
    assert_eq!(
        s.sites.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
        ["Office"]
    );
    assert!(s.recent.iter().all(|e| e.firewall != "fw-c"));
    assert_eq!(s.sites[0].health, Severity::Warning);
}
