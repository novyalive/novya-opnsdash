//! Sites and firewall management against fake firewalls.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::{
    audit,
    cipher::Encryptor,
    clock::Manual,
    db,
    firewall::{self, Edit, ManagementError, NewFirewall, NewKey},
    health::Access,
    key::MasterKey,
    opnsense::{Error, Url},
    poller::Poller,
    sites::{self, SiteError},
    transport,
};
use std::{collections::HashMap, sync::Arc, time::Duration};

const T: Duration = Duration::from_secs(5);

struct Bench {
    db: sqlx::SqlitePool,
    cipher: Encryptor,
    clock: Manual,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    Bench {
        db: db::open(&dir.path().join("g.db")).await.unwrap(),
        cipher: Encryptor::new(&MasterKey::generate()),
        clock: Manual::a(1_800_000_000),
        _dir: dir,
    }
}

impl Bench {
    async fn site(&self, name: &str) -> i64 {
        sites::create(&self.db, 1_800_000_000, "alice", name)
            .await
            .unwrap()
            .unwrap()
    }

    async fn register(&self, name: &str, url: &str, site_id: i64) -> i64 {
        firewall::register(
            &self.db,
            &self.cipher,
            1_800_000_000,
            "alice",
            NewFirewall {
                name,
                site_id,
                url,
                api_key: KEY,
                api_secret: SECRET,
                fingerprint: None,
                tunnel: None,
            },
            T,
        )
        .await
        .unwrap()
        .unwrap()
        .id
    }

    fn poller(&self) -> Poller {
        Poller {
            db: self.db.clone(),
            cipher: self.cipher.clone(),
            clock: Arc::new(self.clock.clone()),
            timeout: T,
            jitter_max: Duration::ZERO,
            tunnel: None,
        }
    }

    async fn edit(&self, id: i64, m: Edit<'_>) -> Result<firewall::Modified, ManagementError> {
        firewall::edit(&self.db, &self.cipher, 1_800_000_100, "bob", id, m, T)
            .await
            .unwrap()
    }

    async fn count(&self, table_name: &str) -> i64 {
        let sql = match table_name {
            "firewall" => "SELECT COUNT(*) FROM firewall",
            "raw_measurement" => "SELECT COUNT(*) FROM raw_measurement",
            "event" => "SELECT COUNT(*) FROM event",
            other => panic!("table {other}"),
        };
        sqlx::query_scalar(sql).fetch_one(&self.db).await.unwrap()
    }

    async fn entries(&self) -> Vec<(String, Option<String>, Option<String>)> {
        audit::list(&self.db, None, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|v| (v.action, v.subject, v.details))
            .collect()
    }
}

/// Firewall with Limited access: after one round it has measurements and an open event.
fn limited() -> Behavior {
    Behavior {
        codes: HashMap::from([(Url::FirmwareRunning.path().to_owned(), 403)]),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_site_that_is_not_empty_cannot_be_deleted() {
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let office = b.site("Office").await;
    let other = b.site("Warehouse").await;
    let id = b.register("fw", &f.url(), office).await;

    assert_eq!(
        sites::remove(&b.db, 2, "alice", office).await.unwrap(),
        Err(SiteError::NotEmpty(1))
    );
    // Even bypassing the app, the database refuses.
    assert!(
        sqlx::query("DELETE FROM site WHERE id = ?")
            .bind(office)
            .execute(&b.db)
            .await
            .is_err()
    );
    let list = sites::list(&b.db).await.unwrap();
    assert_eq!(
        list.iter()
            .map(|i| (i.name.as_str(), i.firewall))
            .collect::<Vec<_>>(),
        [("Office", 1), ("Warehouse", 0)]
    );

    b.edit(
        id,
        Edit {
            site_id: Some(other),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    sites::remove(&b.db, 3, "alice", office)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn moving_and_renaming_do_not_delete_data() {
    let f = start("26.1.2", limited()).await;
    let b = bench().await;
    let office = b.site("Office").await;
    let other = b.site("Warehouse").await;
    let id = b.register("fw", &f.url(), office).await;
    b.register("fw-2", &f.url(), office).await;
    b.clock.advance(30);
    b.poller().round().await.unwrap();
    let (measurements, events) = (b.count("raw_measurement").await, b.count("event").await);
    assert!(measurements > 0 && events > 0);

    // Errors: nothing changes.
    for (m, expected) in [
        (
            Edit {
                name: Some("fw-2"),
                ..Default::default()
            },
            ManagementError::Exists,
        ),
        (
            Edit {
                name: Some("with spaces"),
                ..Default::default()
            },
            ManagementError::NameNotValid,
        ),
        (
            Edit {
                site_id: Some(999),
                ..Default::default()
            },
            ManagementError::SiteNotFound,
        ),
    ] {
        assert_eq!(b.edit(id, m).await, Err(expected));
    }
    assert_eq!(
        b.edit(9999, Edit::default()).await,
        Err(ManagementError::NotFound)
    );

    let r = b
        .edit(
            id,
            Edit {
                name: Some("fw-warehouse"),
                site_id: Some(other),
                url: Some(&f.url()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!r.changed_address, "same address: not contacted again");
    let fw = firewall::one(&b.db, id).await.unwrap().unwrap();
    assert_eq!(
        (fw.name.as_str(), fw.site.as_deref()),
        ("fw-warehouse", Some("Warehouse"))
    );
    assert_eq!(b.count("raw_measurement").await, measurements);
    assert_eq!(b.count("event").await, events);
    assert_eq!(fw.open_events, 1, "Limited access stays open");

    let entries = b.entries().await;
    assert_eq!(
        entries[1],
        (
            "firewall_renamed".into(),
            Some("fw-warehouse".into()),
            Some("previously named fw".into())
        )
    );
    assert_eq!(
        entries[0],
        (
            "firewall_moved".into(),
            Some("fw-warehouse".into()),
            Some("from Office to Warehouse".into())
        )
    );
}

#[tokio::test]
async fn changing_address_checks_the_fingerprint_again() {
    let first = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let office = b.site("Office").await;
    let id = b.register("fw", &first.url(), office).await;

    // Same certificate at another address (localhost instead of 127.0.0.1): saved.
    let same = format!("https://localhost:{}", first.address.port());
    let r = b
        .edit(
            id,
            Edit {
                url: Some(&same),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(r.changed_address);
    assert_eq!(firewall::one(&b.db, id).await.unwrap().unwrap().url, same);

    // Different certificate: the credentials are not sent and nothing is saved.
    let second = start("26.1.2", Behavior::default()).await;
    let m = || Edit {
        url: Some(Box::leak(second.url().into_boxed_str())),
        ..Default::default()
    };
    assert_eq!(
        b.edit(id, m()).await,
        Err(ManagementError::FingerprintToApprove {
            seen: second.fingerprint.clone()
        })
    );
    assert!(
        second.requests.lock().unwrap().is_empty(),
        "no credentials sent"
    );
    assert_eq!(firewall::one(&b.db, id).await.unwrap().unwrap().url, same);

    // The approved fingerprint is not the one seen: still refused.
    assert!(matches!(
        b.edit(
            id,
            Edit {
                approve_fingerprint: Some(&first.fingerprint),
                ..m()
            }
        )
        .await,
        Err(ManagementError::FingerprintToApprove { .. })
    ));

    // The right one approved: saved, with the new fingerprint.
    b.edit(
        id,
        Edit {
            approve_fingerprint: Some(&second.fingerprint),
            ..m()
        },
    )
    .await
    .unwrap();
    let approved: String = sqlx::query_scalar("SELECT approved_fingerprint FROM firewall")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(approved, second.fingerprint);
    let (action, _, details) = b.entries().await.remove(0);
    assert_eq!(action, "changed_address");
    assert!(
        details
            .unwrap()
            .ends_with(&format!("new fingerprint approved {}", second.fingerprint))
    );
    assert_eq!(
        b.poller().round().await.unwrap(),
        1,
        "the poll goes to the new address"
    );

    // Unreachable address: contact error, nothing changes.
    let r = b
        .edit(
            id,
            Edit {
                url: Some("https://127.0.0.1:9"),
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(r, Err(ManagementError::Contact(_))), "{r:?}");
    assert_eq!(
        firewall::one(&b.db, id).await.unwrap().unwrap().url,
        second.url()
    );
}

#[tokio::test]
async fn changing_address_unblocks_a_blocked_firewall() {
    let first = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let id = b.register("fw", &first.url(), b.site("Office").await).await;
    sqlx::query("UPDATE firewall SET seen_fingerprint = 'AA:BB'")
        .execute(&b.db)
        .await
        .unwrap();
    assert!(firewall::one(&b.db, id).await.unwrap().unwrap().blocked);
    let same = format!("https://localhost:{}", first.address.port());
    b.edit(
        id,
        Edit {
            url: Some(&same),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!firewall::one(&b.db, id).await.unwrap().unwrap().blocked);
}

#[tokio::test]
async fn a_new_api_key_repeats_the_checks() {
    let f = start(
        "26.1.2",
        Behavior {
            keys_extra: vec![("new-key-ab12", "new-secret")],
            ..limited()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), b.site("Office").await).await;
    // Old state to overwrite: the new key must be checked again.
    sqlx::query("UPDATE firewall SET access = 'full'")
        .execute(&b.db)
        .await
        .unwrap();
    let replace = |key: &'static str, secret: &'static str| {
        firewall::replace_api_key(
            &b.db,
            &b.cipher,
            1_800_000_200,
            "bob",
            id,
            NewKey {
                api_key: key,
                api_secret: secret,
            },
            T,
        )
    };

    assert_eq!(
        replace("new-key-ab12", "wrong").await.unwrap(),
        Err(ManagementError::Contact(Error::NotAuthorized))
    );
    assert_eq!(
        replace(" ", "x").await.unwrap(),
        Err(ManagementError::MissingKey)
    );
    let fw = &firewall::to_poll(&b.db, &b.cipher).await.unwrap()[0];
    assert_eq!((fw.api_key.as_str(), fw.api_secret.as_str()), (KEY, SECRET));

    assert_eq!(
        replace("new-key-ab12", "new-secret").await.unwrap(),
        Ok(Some(Access::Limited))
    );
    // The new secret is decrypted with the context of the new key.
    let fw = &firewall::to_poll(&b.db, &b.cipher).await.unwrap()[0];
    assert_eq!(
        (fw.api_key.as_str(), fw.api_secret.as_str()),
        ("new-key-ab12", "new-secret")
    );
    let e = firewall::one(&b.db, id).await.unwrap().unwrap();
    assert_eq!(
        (e.access.as_deref(), e.api_key_end.as_str()),
        (Some("limited"), "ab12")
    );
    let (action, subject, details) = b.entries().await.remove(0);
    assert_eq!(
        (action.as_str(), subject.as_deref(), details.as_deref()),
        (
            "api_key_replaced",
            Some("fw"),
            Some("new key …ab12, Limited access")
        )
    );
    let all = format!("{:?}", b.entries().await);
    assert!(!all.contains("secret"), "never the secret in the audit log");
    assert_eq!(b.poller().round().await.unwrap(), 1);
}

#[tokio::test]
async fn removal_deletes_the_data_at_once_and_keeps_the_audit_log() {
    let f = start("26.1.2", limited()).await;
    let b = bench().await;
    let id = b
        .register("fw-branch-one", &f.url(), b.site("Office").await)
        .await;
    b.clock.advance(30);
    b.poller().round().await.unwrap();
    assert!(b.count("raw_measurement").await > 0 && b.count("event").await > 0);

    assert_eq!(
        transport::remove(&b.db, None, 5, "bob", id, "fw-branch")
            .await
            .unwrap()
            .err(),
        Some(ManagementError::WrongConfirm)
    );
    assert_eq!(b.count("firewall").await, 1);

    transport::remove(&b.db, None, 6, "bob", id, "fw-branch-one")
        .await
        .unwrap()
        .unwrap();
    for t in ["firewall", "raw_measurement", "event"] {
        assert_eq!(b.count(t).await, 0, "{t}");
    }
    // This also holds for tables added later: every table with a firewall_id column must be left
    // without rows of the removed firewall.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c
          WHERE m.type = 'table' AND c.name = 'firewall_id'",
    )
    .fetch_all(&b.db)
    .await
    .unwrap();
    assert!(tables.len() >= 2, "{tables:?}");
    for t in &tables {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM \"{t}\" WHERE firewall_id = {id}"
        )))
        .fetch_one(&b.db)
        .await
        .unwrap();
        assert_eq!(n, 0, "rows left in {t}");
    }
    let entries = b.entries().await;
    assert_eq!(
        entries[0],
        (
            "firewall_removed".into(),
            Some("fw-branch-one".into()),
            Some(f.url())
        )
    );
    assert!(
        entries
            .iter()
            .any(|v| v.0 == "registered_firewall" && v.1.as_deref() == Some("fw-branch-one")),
        "the registration entry stays, with the name"
    );
    assert_eq!(
        transport::remove(&b.db, None, 7, "bob", id, "fw-branch-one")
            .await
            .unwrap()
            .err(),
        Some(ManagementError::NotFound)
    );
}

#[tokio::test]
async fn a_poll_started_before_an_edit_is_discarded() {
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let id = b.register("fw", &f.url(), b.site("Office").await).await;
    let snapshot = firewall::to_poll(&b.db, &b.cipher).await.unwrap().remove(0);
    b.edit(
        id,
        Edit {
            url: Some(&format!("https://localhost:{}", f.address.port())),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    b.poller().poll(&snapshot).await;
    assert_eq!(b.count("raw_measurement").await, 0);

    // After the removal too: no errors, no orphan rows.
    transport::remove(&b.db, None, 8, "bob", id, "fw")
        .await
        .unwrap()
        .unwrap();
    b.poller().poll(&snapshot).await;
    assert_eq!(b.count("raw_measurement").await, 0);
}
