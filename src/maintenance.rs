//! Rollup and retention of the measurements, in the background every minute.
//!
//! - 5-minute rollups from the raw data, hourly ones from the 5-minute rollups (averages weighted
//!   by samples), with min, average and max. Only periods closed for at least `DELAY` seconds are
//!   aggregated, so that a poll in progress cannot arrive later; the progress is in `setting`.
//! - Retention: raw data 48 h, 5-minute rollups 30 days, hourly ones 1 year. Events and the audit
//!   log are never deleted.

use crate::clock::Clock;
use sqlx::{SqliteConnection, SqlitePool};
use std::{sync::Arc, time::Duration};

pub const RAW: i64 = 48 * 3600;
pub const FIVE_MINUTES: i64 = 30 * 86_400;
pub const HOURLY: i64 = 365 * 86_400;
/// A period is aggregated only when it has been closed for at least this many seconds.
pub const DELAY: i64 = 60;
pub const INTERVAL: Duration = Duration::from_secs(60);

async fn mark(c: &mut SqliteConnection, key: &str) -> anyhow::Result<Option<i64>> {
    let v: Option<String> = sqlx::query_scalar("SELECT value FROM setting WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *c)
        .await?;
    Ok(v.and_then(|v| v.parse().ok()))
}

async fn set_mark(c: &mut SqliteConnection, key: &str, v: i64) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO setting (key, value) VALUES (?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(v.to_string())
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Up to where (excluded) the 5-minute rollups go: from there on the raw data applies.
pub async fn rollup_5m_until(c: &mut SqliteConnection) -> anyhow::Result<Option<i64>> {
    mark(c, "rollup_5m_until").await
}

/// Up to where (excluded) the hourly rollups go: from there on the 5-minute ones apply.
pub async fn rollup_1h_until(c: &mut SqliteConnection) -> anyhow::Result<Option<i64>> {
    mark(c, "rollup_1h_until").await
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub rollup_5m: u64,
    pub rollup_1h: u64,
    pub deleted: u64,
}

/// One round of rollup and retention at time `now`.
pub async fn round(db: &SqlitePool, now: i64) -> anyhow::Result<Outcome> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let mut outcome = Outcome::default();

    // 5 minutes, from the raw data.
    let limit = (now - DELAY).div_euclid(300) * 300;
    let start = match rollup_5m_until(&mut tx).await? {
        Some(v) => Some(v),
        None => sqlx::query_scalar::<_, Option<i64>>("SELECT MIN(ts) FROM raw_measurement")
            .fetch_one(&mut *tx)
            .await?
            .map(|t| t.div_euclid(300) * 300),
    };
    if let Some(start) = start
        && start < limit
    {
        outcome.rollup_5m = sqlx::query(
            "INSERT OR REPLACE INTO measurement_5m (firewall_id, ts, metric, subject, min, average,
             max, samples)
             SELECT firewall_id, (ts / 300) * 300, metric, subject, MIN(value), AVG(value),
              MAX(value), COUNT(*)
               FROM raw_measurement WHERE ts >= ? AND ts < ?
              GROUP BY firewall_id, metric, subject, (ts / 300) * 300",
        )
        .bind(start)
        .bind(limit)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        set_mark(&mut tx, "rollup_5m_until", limit).await?;
    }

    // Hourly, from the 5-minute rollups already done.
    // Without 5-minute rollups (new database) there is nothing to aggregate.
    let done_5m = rollup_5m_until(&mut tx).await?;
    let limit =
        done_5m.map(|f| ((now - DELAY).div_euclid(3600) * 3600).min(f.div_euclid(3600) * 3600));
    let start = match rollup_1h_until(&mut tx).await? {
        Some(v) => Some(v),
        None => sqlx::query_scalar::<_, Option<i64>>("SELECT MIN(ts) FROM measurement_5m")
            .fetch_one(&mut *tx)
            .await?
            .map(|t| t.div_euclid(3600) * 3600),
    };
    if let (Some(start), Some(limit)) = (start, limit)
        && start < limit
    {
        outcome.rollup_1h = sqlx::query(
            "INSERT OR REPLACE INTO measurement_1h (firewall_id, ts, metric, subject, min, average,
             max, samples)
             SELECT firewall_id, (ts / 3600) * 3600, metric, subject, MIN(min),
                    SUM(average * samples) / SUM(samples), MAX(max), SUM(samples)
               FROM measurement_5m WHERE ts >= ? AND ts < ?
              GROUP BY firewall_id, metric, subject, (ts / 3600) * 3600",
        )
        .bind(start)
        .bind(limit)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        set_mark(&mut tx, "rollup_1h_until", limit).await?;
    }

    // Retention: raw data is deleted only once it is in the 5-minute rollup.
    let done_5m = rollup_5m_until(&mut tx).await?.unwrap_or(i64::MIN);
    for (sql, limit) in [
        (
            "DELETE FROM raw_measurement WHERE ts < ?",
            (now - RAW).min(done_5m),
        ),
        (
            "DELETE FROM measurement_5m WHERE ts < ?",
            now - FIVE_MINUTES,
        ),
        ("DELETE FROM measurement_1h WHERE ts < ?", now - HOURLY),
    ] {
        outcome.deleted += sqlx::query(sql)
            .bind(limit)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    outcome.deleted += crate::devices::retention(&mut tx, now).await?;
    tx.commit().await?;
    Ok(outcome)
}

/// Starts the background job: one round right away, then one every minute.
pub fn start(db: SqlitePool, clock: Arc<dyn Clock>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(INTERVAL);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            match round(&db, clock.now()).await {
                Ok(e) if e != Outcome::default() => {
                    tracing::debug!(
                        rollup_5m = e.rollup_5m,
                        rollup_1h = e.rollup_1h,
                        deleted = e.deleted,
                        "maintenance"
                    )
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "rollup and retention"),
            }
        }
    })
}

/// Granularity of a series: raw (30 s), 5 minutes, 1 hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granularity {
    Raw,
    FiveMinutes,
    Hours,
}

impl Granularity {
    /// The finest one that covers the last `seconds` without too many points: raw up to 24 h,
    /// 5 minutes up to 7 days, hourly beyond that.
    pub fn per_period(seconds: i64) -> Self {
        if seconds <= 24 * 3600 {
            Self::Raw
        } else if seconds <= 7 * 86_400 {
            Self::FiveMinutes
        } else {
            Self::Hours
        }
    }
    pub fn step(self) -> i64 {
        match self {
            Self::Raw => 30,
            Self::FiveMinutes => 300,
            Self::Hours => 3600,
        }
    }
}

/// Samples (time, metric, subject, average) of a firewall from `since` on, at the given
/// granularity. The recent part that is not aggregated yet comes from the finer levels, so that the
/// series reaches the last poll.
pub async fn series(
    db: &SqlitePool,
    firewall_id: i64,
    metrics: &[&str],
    since: i64,
    g: Granularity,
) -> anyhow::Result<Vec<(i64, String, String, f64)>> {
    let mut c = db.acquire().await?;
    let until_5m = rollup_5m_until(&mut c).await?.unwrap_or(i64::MIN);
    let until_1h = rollup_1h_until(&mut c).await?.unwrap_or(i64::MIN);
    // Three ranges: [since, until_1h) hourly, [.., until_5m) 5 minutes, the rest raw.
    let (start_5m, start_raw) = match g {
        Granularity::Raw => (i64::MAX, since),
        Granularity::FiveMinutes => (since, until_5m.max(since)),
        Granularity::Hours => (until_1h.max(since), until_5m.max(until_1h).max(since)),
    };
    let mut out = Vec::new();
    for m in metrics {
        if g == Granularity::Hours {
            out.extend(
                sqlx::query_as::<_, (i64, String, String, f64)>(
                    "SELECT ts, metric, subject, average FROM measurement_1h
                      WHERE firewall_id = ? AND metric = ? AND ts >= ? AND ts < ?",
                )
                .bind(firewall_id)
                .bind(m)
                .bind(since)
                .bind(start_5m)
                .fetch_all(&mut *c)
                .await?,
            );
        }
        if g != Granularity::Raw {
            out.extend(
                sqlx::query_as::<_, (i64, String, String, f64)>(
                    "SELECT ts, metric, subject, average FROM measurement_5m
                      WHERE firewall_id = ? AND metric = ? AND ts >= ? AND ts < ?",
                )
                .bind(firewall_id)
                .bind(m)
                .bind(start_5m)
                .bind(start_raw)
                .fetch_all(&mut *c)
                .await?,
            );
        }
        out.extend(
            sqlx::query_as::<_, (i64, String, String, f64)>(
                "SELECT ts, metric, subject, value FROM raw_measurement
                  WHERE firewall_id = ? AND metric = ? AND ts >= ?",
            )
            .bind(firewall_id)
            .bind(m)
            .bind(start_raw)
            .fetch_all(&mut *c)
            .await?,
        );
    }
    out.sort_by(|a, b| (&a.2, a.0, &a.1).cmp(&(&b.2, b.0, &b.1)));
    Ok(out)
}
