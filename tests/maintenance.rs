//! Rollup and retention of the measurements, with a controlled clock.

use opnsdash::{
    db,
    maintenance::{self, Granularity},
};

/// 1,800,000,000 is a multiple of 3600: the periods start clean.
const T0: i64 = 1_800_000_000;

async fn bench() -> (sqlx::SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("m.db")).await.unwrap();
    sqlx::query(
        "INSERT INTO firewall (id, name, url, api_key, api_secret, approved_fingerprint, created_at)
         VALUES (1, 'fw', 'https://x', 'k', 's', 'AA', 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    (pool, dir)
}

async fn raw(db: &sqlx::SqlitePool, ts: i64, metric: &str, v: f64) {
    sqlx::query(
        "INSERT INTO raw_measurement (firewall_id, ts, metric, subject, value)
     VALUES (1, ?, ?, '', ?)",
    )
    .bind(ts)
    .bind(metric)
    .bind(v)
    .execute(db)
    .await
    .unwrap();
}

async fn rows(db: &sqlx::SqlitePool, table_name: &str) -> Vec<(i64, f64, f64, f64, i64)> {
    let sql = match table_name {
        "5m" => {
            "SELECT ts, min, average, max, samples FROM measurement_5m WHERE metric = 'cpu'
             ORDER BY ts"
        }
        _ => {
            "SELECT ts, min, average, max, samples FROM measurement_1h WHERE metric = 'cpu'
             ORDER BY ts"
        }
    };
    sqlx::query_as(sql).fetch_all(db).await.unwrap()
}

async fn count(db: &sqlx::SqlitePool, table_name: &str) -> i64 {
    let sql = match table_name {
        "raw" => "SELECT COUNT(*) FROM raw_measurement",
        "5m" => "SELECT COUNT(*) FROM measurement_5m",
        _ => "SELECT COUNT(*) FROM measurement_1h",
    };
    sqlx::query_scalar(sql).fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn five_minute_and_hourly_rollups() {
    let (db, _d) = bench().await;
    // 10 samples every 30 s in the first 5 minutes (values 0..9), 10 in the next 5 (10..19).
    for i in 0..20 {
        raw(&db, T0 + i * 30, "cpu", i as f64).await;
    }
    // The second period has not been closed for 60 s: only the first one.
    maintenance::round(&db, T0 + 600 + 59).await.unwrap();
    assert_eq!(rows(&db, "5m").await, [(T0, 0.0, 4.5, 9.0, 10)]);
    maintenance::round(&db, T0 + 600 + 60).await.unwrap();
    assert_eq!(
        rows(&db, "5m").await,
        [(T0, 0.0, 4.5, 9.0, 10), (T0 + 300, 10.0, 14.5, 19.0, 10)]
    );
    // Running again neither duplicates nor changes anything.
    maintenance::round(&db, T0 + 600 + 120).await.unwrap();
    assert_eq!(rows(&db, "5m").await.len(), 2);

    // The hour closes only after 3600 + 60 s; the hourly average is weighted by samples.
    raw(&db, T0 + 900, "cpu", 100.0).await; // a single sample in the third period
    assert!(rows(&db, "1h").await.is_empty());
    maintenance::round(&db, T0 + 3600 + 60).await.unwrap();
    let hours = rows(&db, "1h").await;
    assert_eq!(hours.len(), 1);
    let (ts, min, average, max, n) = hours[0];
    assert_eq!((ts, min, max, n), (T0, 0.0, 100.0, 21));
    assert!((average - (190.0 + 100.0) / 21.0).abs() < 1e-9, "{average}");
}

#[tokio::test]
async fn retention_at_the_limits() {
    let (db, _d) = bench().await;
    for i in 0..4 {
        raw(&db, T0 + i * 30, "cpu", 1.0).await;
    }
    maintenance::round(&db, T0 + 3600 + 60).await.unwrap();
    assert_eq!(
        (
            count(&db, "raw").await,
            count(&db, "5m").await,
            count(&db, "1h").await
        ),
        (4, 1, 1)
    );

    // Raw: 48 h. Kept at the exact limit, gone one second later (the last one is at T0+90).
    maintenance::round(&db, T0 + 90 + 48 * 3600).await.unwrap();
    assert_eq!(count(&db, "raw").await, 1);
    maintenance::round(&db, T0 + 91 + 48 * 3600).await.unwrap();
    assert_eq!(count(&db, "raw").await, 0);
    // 5 minutes: 30 days.
    maintenance::round(&db, T0 + 30 * 86_400).await.unwrap();
    assert_eq!(count(&db, "5m").await, 1);
    maintenance::round(&db, T0 + 30 * 86_400 + 1).await.unwrap();
    assert_eq!(count(&db, "5m").await, 0);
    // Hourly: 1 year.
    maintenance::round(&db, T0 + 365 * 86_400).await.unwrap();
    assert_eq!(count(&db, "1h").await, 1);
    maintenance::round(&db, T0 + 365 * 86_400 + 1)
        .await
        .unwrap();
    assert_eq!(count(&db, "1h").await, 0);
}

#[tokio::test]
async fn raw_data_is_not_deleted_before_its_rollup() {
    let (db, _d) = bench().await;
    raw(&db, T0, "cpu", 5.0).await;
    // The job runs for the first time 3 days later: it aggregates first, then deletes.
    maintenance::round(&db, T0 + 3 * 86_400).await.unwrap();
    assert_eq!(count(&db, "raw").await, 0);
    assert_eq!(rows(&db, "5m").await, [(T0, 5.0, 5.0, 5.0, 1)]);
    assert_eq!(rows(&db, "1h").await, [(T0, 5.0, 5.0, 5.0, 1)]);
}

#[tokio::test]
async fn series_at_each_granularity() {
    let (db, _d) = bench().await;
    // 2 hours of samples every 30 s, then rollup: the series reach the last poll.
    for i in 0..240 {
        raw(&db, T0 + i * 30, "cpu", (i % 10) as f64).await;
    }
    let now = T0 + 7200;
    maintenance::round(&db, now).await.unwrap();
    let g = maintenance::series(&db, 1, &["cpu"], T0, Granularity::Raw)
        .await
        .unwrap();
    assert_eq!(g.len(), 240);
    let c = maintenance::series(&db, 1, &["cpu"], T0, Granularity::FiveMinutes)
        .await
        .unwrap();
    // 23 periods closed for 60 s (up to T0+6900), then the raw data of the last period.
    assert_eq!(
        c.iter()
            .filter(|x| (x.0 - T0) % 300 == 0 && x.0 < T0 + 6900)
            .count(),
        23
    );
    assert_eq!(c.last().unwrap().0, T0 + 239 * 30);
    let o = maintenance::series(&db, 1, &["cpu"], T0, Granularity::Hours)
        .await
        .unwrap();
    assert_eq!(
        o[0],
        (T0, "cpu".into(), String::new(), 4.5),
        "the first hour, aggregated"
    );
    assert_eq!(o.last().unwrap().0, T0 + 239 * 30);
    assert!(o.len() < 40, "{}", o.len());

    assert_eq!(Granularity::per_period(24 * 3600), Granularity::Raw);
    assert_eq!(
        Granularity::per_period(7 * 86_400),
        Granularity::FiveMinutes
    );
    assert_eq!(Granularity::per_period(30 * 86_400), Granularity::Hours);
}

#[tokio::test]
async fn empty_database_and_no_closed_period() {
    let (db, _d) = bench().await;
    // No measurements: no panic, no progress mark saved.
    assert_eq!(
        maintenance::round(&db, T0).await.unwrap(),
        maintenance::Outcome::default()
    );
    let mut c = db.acquire().await.unwrap();
    assert_eq!(maintenance::rollup_5m_until(&mut c).await.unwrap(), None);
    // Raw data but no closed period: the raw data stays, nothing hourly.
    raw(&db, T0, "cpu", 1.0).await;
    maintenance::round(&db, T0 + 30).await.unwrap();
    assert_eq!(
        (
            count(&db, "raw").await,
            count(&db, "5m").await,
            count(&db, "1h").await
        ),
        (1, 0, 0)
    );
}
