//! Raw measurements: one row per (firewall, metric, subject, time).

use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

pub mod metric {
    pub const CPU: &str = "cpu";
    pub const MEMORY: &str = "memory";
    pub const DISK: &str = "disk";
    pub const TEMPERATURE: &str = "temperature";
    /// bit/s, subject = interface (OPNsense key).
    pub const TRAFFIC_IN: &str = "traffic_in";
    pub const TRAFFIC_OUT: &str = "traffic_out";
    /// ms and %, subject = gateway name.
    pub const GATEWAY_LATENCY: &str = "gateway_latency";
    pub const GATEWAY_LOSS: &str = "gateway_loss";
}

pub struct Measurement<'a> {
    pub metric: &'a str,
    pub subject: &'a str,
    pub value: f64,
}

pub async fn save(
    c: &mut SqliteConnection,
    firewall_id: i64,
    ts: i64,
    measurements: &[Measurement<'_>],
) -> anyhow::Result<()> {
    for m in measurements {
        sqlx::query(
            "INSERT OR REPLACE INTO raw_measurement (firewall_id, ts, metric, subject, value)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(firewall_id)
        .bind(ts)
        .bind(m.metric)
        .bind(m.subject)
        .bind(m.value)
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

/// Samples of a metric, oldest first, starting at `since`.
pub async fn series(
    c: &mut SqliteConnection,
    firewall_id: i64,
    metric: &str,
    subject: &str,
    since: i64,
) -> anyhow::Result<Vec<(i64, f64)>> {
    Ok(sqlx::query_as(
        "SELECT ts, value FROM raw_measurement
         WHERE firewall_id = ? AND metric = ? AND subject = ? AND ts >= ? ORDER BY ts",
    )
    .bind(firewall_id)
    .bind(metric)
    .bind(subject)
    .bind(since)
    .fetch_all(&mut *c)
    .await?)
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Last {
    pub metric: String,
    pub subject: String,
    pub value: f64,
    pub ts: i64,
}

/// Latest value of each (metric, subject) of a firewall.
pub async fn latest(db: &SqlitePool, firewall_id: i64) -> anyhow::Result<Vec<Last>> {
    let rows = sqlx::query_as::<_, (String, String, f64, i64)>(
        "SELECT m.metric, m.subject, m.value, m.ts FROM raw_measurement m
         JOIN (SELECT metric, subject, MAX(ts) AS ts FROM raw_measurement WHERE firewall_id = ?1
          GROUP BY metric, subject) u
           ON u.metric = m.metric AND u.subject = m.subject AND u.ts = m.ts
         WHERE m.firewall_id = ?1 ORDER BY m.metric, m.subject",
    )
    .bind(firewall_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(metric, subject, value, ts)| Last {
            metric,
            subject,
            value,
            ts,
        })
        .collect())
}
