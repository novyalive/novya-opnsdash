//! Guided registration against fake firewalls.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::{
    audit,
    cipher::Encryptor,
    db,
    firewall::{self, NewFirewall, Registered, RegistrationError},
    health::Access,
    key::MasterKey,
    opnsense::{self, Error, Privilege, Url},
    sites,
};
use std::{collections::HashMap, sync::Arc, time::Duration};

const T: Duration = Duration::from_secs(5);

struct Bench {
    db: sqlx::SqlitePool,
    cipher: Encryptor,
    site: i64,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let db = db::open(&dir.path().join("r.db")).await.unwrap();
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

impl Bench {
    async fn register(
        &self,
        url: &str,
        fingerprint: &str,
    ) -> Result<Registered, RegistrationError> {
        firewall::register(
            &self.db,
            &self.cipher,
            // Nov 15 2026 16:00 UTC: the update check of the 26.7.7 fixtures is shortly before.
            1_794_758_400,
            "alice",
            NewFirewall {
                name: "fw",
                site_id: self.site,
                url,
                api_key: KEY,
                api_secret: SECRET,
                fingerprint: Some(fingerprint),
                tunnel: None,
            },
            T,
        )
        .await
        .unwrap()
    }

    async fn firewall_count(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM firewall")
            .fetch_one(&self.db)
            .await
            .unwrap()
    }
}

#[test]
fn supported_versions() {
    for v in ["25.7", "25.7.11_9", "26.1.2", "26.7.7", "27.1"] {
        assert!(firewall::supported_version(v), "{v}");
    }
    for v in ["25.1.12", "24.7", "24.7.12_4", "", "x.y"] {
        assert!(!firewall::supported_version(v), "{v}");
    }
}

#[tokio::test]
async fn the_certificate_is_read_without_credentials() {
    let f = start(
        "26.7.7",
        Behavior {
            expiry: Some((2030, 1, 1)),
            ..Default::default()
        },
    )
    .await;
    let c = opnsense::read_certificate(&f.url(), T).await.unwrap();
    assert_eq!(c.fingerprint, f.fingerprint);
    assert_eq!(c.expiry, Some(1_893_456_000));
    assert_eq!(c.url, f.url());
    assert!(
        f.requests.lock().unwrap().is_empty(),
        "only the TLS handshake, no HTTP request"
    );
    assert!(matches!(
        opnsense::read_certificate("https://127.0.0.1:9", T).await,
        Err(Error::Network(_) | Error::Timeout)
    ));
    assert!(matches!(
        opnsense::read_certificate("http://127.0.0.1", T).await,
        Err(Error::Address(_))
    ));
}

#[tokio::test]
async fn with_both_privileges() {
    let f = start("26.7.7", Behavior::default()).await;
    let b = bench().await;
    let r = b.register(&f.url(), &f.fingerprint).await.unwrap();
    assert_eq!(
        (r.access, r.devices_privilege),
        (Some(Access::Full), "enabled")
    );
    let titles: Vec<(&str, &str)> = r.checks.iter().map(|v| (v.title, v.level)).collect();
    assert_eq!(
        titles,
        [
            ("Certificate", "ok"),
            ("Version", "ok"),
            ("Polling privilege", "ok"),
            ("Devices privilege", "ok"),
            ("HAProxy privilege", "ok"),
            ("Last update check", "ok"),
        ]
    );
    assert_eq!(r.checks[2].details, "10 URLs out of 10 answer: Full access");
    // Every URL of the list tried with a GET, only once, and nothing else.
    let requests = f.requests.lock().unwrap().clone();
    assert!(requests.iter().all(|x| x.method == "GET"));
    for u in Url::ALL.iter().filter(|u| **u != Url::CpuStream) {
        let n = requests.iter().filter(|x| x.path == u.path()).count();
        let expected = if *u == Url::SystemInfo { 2 } else { 1 };
        assert_eq!(n, expected, "{}", u.path());
    }
    // Saved: access, Devices privilege, update status; entry in the audit log.
    let (access, devices): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT access, devices_privilege FROM firewall")
            .fetch_one(&b.db)
            .await
            .unwrap();
    assert_eq!(
        (access.as_deref(), devices.as_deref()),
        (Some("full"), Some("enabled"))
    );
    let state: String = sqlx::query_scalar("SELECT state FROM firmware_state")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(state, "available");
    let entry = &audit::list(&b.db, None, 1).await.unwrap()[0];
    assert_eq!(entry.action, "registered_firewall");
    assert!(
        entry
            .details
            .as_deref()
            .unwrap()
            .ends_with("Full access, Devices enabled")
    );
}

#[tokio::test]
async fn with_only_the_polling_privilege() {
    let codes: HashMap<String, u16> = Url::ALL
        .iter()
        .filter(|u| u.privilege() == Privilege::Devices)
        .map(|u| (u.path().to_owned(), 403))
        .collect();
    let f = start(
        "26.7.7",
        Behavior {
            codes,
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let r = b.register(&f.url(), &f.fingerprint).await.unwrap();
    assert_eq!(
        (r.access, r.devices_privilege),
        (Some(Access::Full), "not_enabled")
    );
    assert!(r.checks[3].details.starts_with("not enabled"));
}

#[tokio::test]
async fn with_limited_access_it_registers_with_a_warning() {
    let f = start(
        "26.7.7",
        Behavior {
            codes: HashMap::from([
                (Url::FirmwareRunning.path().to_owned(), 403),
                (Url::FirmwareStatus.path().to_owned(), 403),
                (Url::GatewayStatus.path().to_owned(), 403),
            ]),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let r = b.register(&f.url(), &f.fingerprint).await.unwrap();
    assert_eq!(r.access, Some(Access::Limited));
    assert_eq!(
        (r.checks[2].level, r.checks[5].level),
        ("warning", "warning")
    );
}

#[tokio::test]
async fn an_old_version_is_refused_without_saving() {
    let bodies = Arc::new(std::sync::Mutex::new(HashMap::from([(
        Url::SystemInfo.path().to_owned(),
        serde_json::json!({"name": "old.lan", "versions": ["OPNsense 24.7.12_4-amd64", "FreeBSD 14.1"], "updates": "Click to check for updates."}).to_string(),
    )])));
    let f = start(
        "26.7.7",
        Behavior {
            bodies,
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let e = b.register(&f.url(), &f.fingerprint).await.unwrap_err();
    assert!(matches!(&e, RegistrationError::VersionNotSupported(v) if v == "24.7.12_4"));
    assert!(e.to_string().contains("25.7 or later is required"));
    assert_eq!(b.firewall_count().await, 0);
}

#[tokio::test]
async fn a_fingerprint_different_from_the_approved_one_is_refused() {
    let f = start("26.7.7", Behavior::default()).await;
    let b = bench().await;
    let e = b
        .register(&f.url(), &("AB:".repeat(31) + "AB"))
        .await
        .unwrap_err();
    assert!(matches!(
        e,
        RegistrationError::Contact(Error::ChangedFingerprint { .. })
    ));
    assert!(e.to_string().contains("the API key was not sent"));
    assert!(f.requests.lock().unwrap().is_empty());
    assert_eq!(b.firewall_count().await, 0);
}

/// The third privilege is optional: the registration reports its state, without warnings. The
/// audit log records when it is granted, because it gives access to HAProxy's secrets.
#[tokio::test]
async fn haproxy_privilege_in_registration() {
    let export = Url::HaproxyConfig.path();
    let conf = "frontend f\n    bind 10.0.0.1:443 ssl\n    mode http\n    acl a hdr(host) -i nas.example.test\n    use_backend b if a\nbackend b\n    server s 10.0.0.5:80\n";
    for (code, body, state, level, details, entry) in [
        (
            None,
            Some(serde_json::json!({ "response": conf }).to_string()),
            Some("enabled"),
            "ok",
            "enabled: 1 published name",
            "Devices enabled, published names enabled",
        ),
        (
            Some(403),
            None,
            Some("not_enabled"),
            "ok",
            "not enabled: the names published by HAProxy will not be shown (optional)",
            "Devices enabled",
        ),
        (
            Some(404),
            None,
            Some("without_plugin"),
            "ok",
            "os-haproxy is not installed: no published names (optional)",
            "Devices enabled",
        ),
        (
            Some(500),
            None,
            None,
            "warning",
            "published names not read (HTTP response 500): trying again at the next poll",
            "Devices enabled",
        ),
    ] {
        let f = start(
            "26.7.7",
            Behavior {
                codes: code.map(|c| (export.to_owned(), c)).into_iter().collect(),
                bodies: Arc::new(std::sync::Mutex::new(
                    body.map(|c| (export.to_owned(), c)).into_iter().collect(),
                )),
                ..Default::default()
            },
        )
        .await;
        let b = bench().await;
        let r = b.register(&f.url(), &f.fingerprint).await.unwrap();
        assert_eq!(r.haproxy_privilege.as_deref(), state);
        let v = &r.checks[4];
        assert_eq!(
            (v.title, v.level, v.details.as_str()),
            ("HAProxy privilege", level, details)
        );
        let audit = &audit::list(&b.db, None, 1).await.unwrap()[0];
        let written = audit.details.as_deref().unwrap();
        assert!(written.ends_with(entry), "{written}");
        // The configuration is large: it is read only once.
        let reads = f.requests.lock().unwrap();
        assert_eq!(reads.iter().filter(|x| x.path == export).count(), 1);
    }
}
