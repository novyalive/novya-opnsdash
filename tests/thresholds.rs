//! Fleet thresholds and exceptions.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::{
    audit,
    cipher::Encryptor,
    clock::Manual,
    db, firewall,
    key::MasterKey,
    poller::Poller,
    sites,
    thresholds::{self, Scope, ThresholdError},
    transport,
};
use std::{sync::Arc, time::Duration};

struct Bench {
    db: sqlx::SqlitePool,
    cipher: Encryptor,
    clock: Manual,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    Bench {
        db: db::open(&dir.path().join("s.db")).await.unwrap(),
        cipher: Encryptor::new(&MasterKey::generate()),
        clock: Manual::a(1_800_000_000),
        _dir: dir,
    }
}

impl Bench {
    async fn site(&self, name: &str) -> i64 {
        sites::create(&self.db, 1, "alice", name)
            .await
            .unwrap()
            .unwrap()
    }
    async fn fw(&self, name: &str, url: &str, site_id: i64) -> i64 {
        firewall::register(
            &self.db,
            &self.cipher,
            1_800_000_000,
            "alice",
            firewall::NewFirewall {
                name,
                site_id,
                url,
                api_key: KEY,
                api_secret: SECRET,
                fingerprint: None,
                tunnel: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .unwrap()
        .id
    }
    async fn set(&self, a: Scope, v: &[(&str, Option<f64>)]) -> Result<usize, ThresholdError> {
        thresholds::set(&self.db, 2, "bob", a, v).await.unwrap()
    }
    async fn effective(&self, fw: i64) -> opnsdash::health::Thresholds {
        let mut c = self.db.acquire().await.unwrap();
        thresholds::effective(&mut c, fw).await.unwrap()
    }
    fn poller(&self) -> Poller {
        Poller {
            db: self.db.clone(),
            cipher: self.cipher.clone(),
            clock: Arc::new(self.clock.clone()),
            timeout: Duration::from_secs(5),
            jitter_max: Duration::ZERO,
            tunnel: None,
        }
    }
}

#[tokio::test]
async fn the_most_specific_of_three_levels_wins() {
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let office = b.site("Office").await;
    let other = b.site("Warehouse").await;
    let a = b.fw("fw-a", &f.url(), office).await;
    let c = b.fw("fw-c", &f.url(), office).await;
    let m = b.fw("fw-m", &f.url(), other).await;

    // Defaults.
    assert_eq!(b.effective(a).await.disk_warning, 85.0);
    // Fleet.
    assert_eq!(
        b.set(
            Scope::Fleet,
            &[("disk_warning", Some(80.0)), ("certificate", Some(14.0))]
        )
        .await,
        Ok(2)
    );
    // Site Office.
    b.set(Scope::Site(office), &[("disk_warning", Some(88.0))])
        .await
        .unwrap();
    // Firewall fw-a.
    b.set(
        Scope::Firewall(a),
        &[("disk_warning", Some(90.0)), ("failed_polls", Some(5.0))],
    )
    .await
    .unwrap();

    let t = b.effective(a).await;
    assert_eq!(
        (t.disk_warning, t.failed_polls, t.certificate),
        (90.0, 5, 14 * 86_400)
    );
    assert_eq!(b.effective(c).await.disk_warning, 88.0, "from the site");
    assert_eq!(b.effective(m).await.disk_warning, 80.0, "from the fleet");
    assert_eq!(b.effective(m).await.disk_critical, 95.0, "default");

    // Firewall exception removed: the one of the site applies again.
    b.set(Scope::Firewall(a), &[("disk_warning", None)])
        .await
        .unwrap();
    assert_eq!(b.effective(a).await.disk_warning, 88.0);
    // Fleet back to the default: the row disappears.
    b.set(Scope::Fleet, &[("disk_warning", Some(85.0))])
        .await
        .unwrap();
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM threshold WHERE scope = 'fleet' AND key = 'disk_warning'",
    )
    .fetch_one(&b.db)
    .await
    .unwrap();
    assert_eq!(rows, 0);

    // Audit log: one entry per change, none for unchanged values.
    assert_eq!(
        b.set(Scope::Firewall(a), &[("failed_polls", Some(5.0))])
            .await,
        Ok(0)
    );
    let entries: Vec<(String, Option<String>, Option<String>)> = audit::list(&b.db, None, 20)
        .await
        .unwrap()
        .into_iter()
        .filter(|v| v.action != "registered_firewall" && v.action != "site_created")
        .map(|v| (v.action, v.subject, v.details))
        .collect();
    let s = |x: &str| Some(x.to_owned());
    assert_eq!(
        entries,
        [
            (
                "modified_threshold".into(),
                s("Disk, warning"),
                s("from 80% to 85%")
            ),
            (
                "exception_removed".into(),
                s("fw-a"),
                s("Disk, warning: was 90%, now uses the value of the level above")
            ),
            (
                "exception_set".into(),
                s("fw-a"),
                s("Unreachable after: 5 failed polls (Fleet: 3 failed polls)")
            ),
            (
                "exception_set".into(),
                s("fw-a"),
                s("Disk, warning: 90% (Fleet: 80%)")
            ),
            (
                "exception_set".into(),
                s("Office"),
                s("Disk, warning: 88% (Fleet: 80%)")
            ),
            (
                "modified_threshold".into(),
                s("Certificate expires within"),
                s("from 30 days to 14 days")
            ),
            (
                "modified_threshold".into(),
                s("Disk, warning"),
                s("from 85% to 80%")
            ),
        ]
    );
}

#[tokio::test]
async fn refused_values_change_nothing() {
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let office = b.site("Office").await;
    let a = b.fw("fw-a", &f.url(), office).await;
    assert!(matches!(
        b.set(Scope::Fleet, &[("memory", Some(120.0))]).await,
        Err(ThresholdError::OutsideInterval(_))
    ));
    assert!(matches!(
        b.set(Scope::Fleet, &[("memory", Some(85.5))]).await,
        Err(ThresholdError::OutsideInterval(_))
    ));
    assert_eq!(
        b.set(Scope::Fleet, &[("other", Some(1.0))]).await,
        Err(ThresholdError::UnknownKey("other".into()))
    );
    assert_eq!(
        b.set(Scope::Firewall(999), &[("memory", Some(80.0))]).await,
        Err(ThresholdError::ScopeNotFound)
    );
    // Warning above Critical, even for a single firewall: refused, and the first change of the
    // same request is not kept.
    assert_eq!(
        b.set(
            Scope::Fleet,
            &[("memory", Some(80.0)), ("disk_warning", Some(96.0))]
        )
        .await,
        Err(ThresholdError::Inconsistent("Fleet".into()))
    );
    assert_eq!(
        b.set(Scope::Firewall(a), &[("disk_critical", Some(50.0))])
            .await,
        Err(ThresholdError::Inconsistent("fw-a".into()))
    );
    assert_eq!(b.effective(a).await.memory, 90.0);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threshold")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let entries = audit::list(&b.db, None, 20).await.unwrap();
    assert!(
        entries
            .iter()
            .all(|v| !v.action.contains("threshold") && !v.action.contains("exception"))
    );
}

#[tokio::test]
async fn health_is_recomputed_at_the_next_poll() {
    // Disk "/" of the 26.1.2 fixture is at 17%: exceptions at 10% and 15% make it Critical.
    let f = start("26.1.2", Behavior::default()).await;
    let b = bench().await;
    let office = b.site("Office").await;
    let a = b.fw("fw-a", &f.url(), office).await;
    let p = b.poller();
    p.round().await.unwrap();
    assert_eq!(
        firewall::one(&b.db, a).await.unwrap().unwrap().open_events,
        0
    );

    b.set(
        Scope::Firewall(a),
        &[("disk_warning", Some(10.0)), ("disk_critical", Some(15.0))],
    )
    .await
    .unwrap();
    assert_eq!(
        firewall::one(&b.db, a).await.unwrap().unwrap().open_events,
        0,
        "not before the poll"
    );
    b.clock.advance(30);
    p.round().await.unwrap();
    let fw = firewall::one(&b.db, a).await.unwrap().unwrap();
    assert_eq!(fw.health, opnsdash::health::Severity::Critical);

    b.set(Scope::Firewall(a), &[("disk_critical", None)])
        .await
        .unwrap();
    b.clock.advance(30);
    p.round().await.unwrap();
    assert_eq!(
        firewall::one(&b.db, a).await.unwrap().unwrap().health,
        opnsdash::health::Severity::Warning
    );

    // Removing the firewall removes its exceptions; the same goes for the empty site.
    b.set(Scope::Site(office), &[("memory", Some(70.0))])
        .await
        .unwrap();
    transport::remove(&b.db, None, 3, "bob", a, "fw-a")
        .await
        .unwrap()
        .unwrap();
    sites::remove(&b.db, 4, "bob", office)
        .await
        .unwrap()
        .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threshold")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn an_existing_inconsistency_does_not_block_other_changes() {
    let b = bench().await;
    let (empty, full) = (b.site("empty").await, b.site("full").await);
    // Refused right away, even if the site has no firewalls yet.
    assert_eq!(
        b.set(Scope::Site(empty), &[("disk_warning", Some(99.0))])
            .await,
        Err(ThresholdError::Inconsistent("empty".into()))
    );
    // One that was already there: changes elsewhere are accepted.
    sqlx::query(
        "INSERT INTO threshold (scope, scope_id, key, value, modified_at, modified_by)
         VALUES ('site', ?, 'disk_warning', 99, 1, 'test')",
    )
    .bind(empty)
    .execute(&b.db)
    .await
    .unwrap();
    assert_eq!(
        b.set(Scope::Site(full), &[("memory", Some(80.0))]).await,
        Ok(1)
    );
}
