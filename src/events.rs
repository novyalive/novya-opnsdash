//! Events: reading the open ones, applying the deltas of `health::evaluate`, listing.

use crate::health::{Delta, OpenedEvent, Severity, kind};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

/// Readable title of an event.
pub fn title(t: &str, subject: &str) -> String {
    match t {
        kind::UNREACHABLE => "Unreachable".into(),
        kind::FINGERPRINT => "Certificate fingerprint changed".into(),
        kind::LIMITED_ACCESS => "Limited access".into(),
        kind::DENIED_ACCESS => "Access denied".into(),
        kind::DISK => format!("Disk {subject}"),
        kind::MEMORY => "Memory".into(),
        kind::UPDATES => "Updates available".into(),
        kind::CERTIFICATE => "Certificate expiring".into(),
        kind::GATEWAY => format!("Gateway {subject}"),
        kind::LOST_DEVICES => "Devices privilege lost".into(),
        kind::LOST_HAPROXY => "HAProxy privilege lost".into(),
        kind::CHECK_UPDATES => "Last update check too old".into(),
        other if subject.is_empty() => other.replace('_', " "),
        other => format!("{} {subject}", other.replace('_', " ")),
    }
}

pub async fn open(c: &mut SqliteConnection, firewall_id: i64) -> anyhow::Result<Vec<OpenedEvent>> {
    let rows = sqlx::query_as::<_, (i64, String, String, String, Option<String>)>(
        "SELECT id, kind, subject, severity, details FROM event WHERE firewall_id = ?
         AND closed_at IS NULL ORDER BY id",
    )
    .bind(firewall_id)
    .fetch_all(&mut *c)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, kind, subject, g, details)| OpenedEvent {
            id,
            kind,
            subject,
            severity: Severity::from_code(&g),
            details,
        })
        .collect())
}

pub async fn apply(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
    delta: &[Delta],
) -> anyhow::Result<()> {
    for d in delta {
        match d {
            Delta::Open {
                kind,
                subject,
                severity,
                details,
            } => {
                sqlx::query(
                    "INSERT INTO event (firewall_id, kind, subject, severity, opened_at, details)
                     VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(firewall_id)
                .bind(*kind)
                .bind(subject)
                .bind(severity.code())
                .bind(now)
                .bind(details)
                .execute(&mut *c)
                .await?;
            }
            Delta::Close { id } => {
                sqlx::query("UPDATE event SET closed_at = ? WHERE id = ? AND closed_at IS NULL")
                    .bind(now)
                    .bind(id)
                    .execute(&mut *c)
                    .await?;
            }
            Delta::Update {
                id,
                severity,
                details,
            } => {
                sqlx::query("UPDATE event SET severity = ?, details = ? WHERE id = ?")
                    .bind(severity.code())
                    .bind(details)
                    .bind(id)
                    .execute(&mut *c)
                    .await?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct EventList {
    pub id: i64,
    pub firewall_id: i64,
    pub firewall: String,
    pub kind: String,
    pub subject: String,
    pub title: String,
    pub severity: Severity,
    pub opened_at: i64,
    pub closed_at: Option<i64>,
    pub details: Option<String>,
}

/// Events: open ones first, most severe first, then the closed ones; newest first within the same
/// severity. All of them, or only those of one firewall.
pub async fn list(
    db: &SqlitePool,
    firewall_id: Option<i64>,
    limit: i64,
) -> anyhow::Result<Vec<EventList>> {
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            i64,
            String,
            String,
            String,
            String,
            i64,
            Option<i64>,
            Option<String>,
        ),
    >(
        "SELECT e.id, e.firewall_id, f.name, e.kind, e.subject, e.severity, e.opened_at,
         e.closed_at, e.details
         FROM event e JOIN firewall f ON f.id = e.firewall_id
         WHERE ?1 IS NULL OR e.firewall_id = ?1
         ORDER BY (e.closed_at IS NULL) DESC,
                  CASE WHEN e.closed_at IS NOT NULL THEN 0 WHEN e.severity = 'unreachable' THEN 3
                       WHEN e.severity = 'critical' THEN 2 ELSE 1 END DESC,
                  e.opened_at DESC, e.id DESC LIMIT ?2",
    )
    .bind(firewall_id)
    .bind(limit.clamp(1, 1000))
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, firewall_id, firewall, kind, subject, g, opened_at, closed_at, details)| {
                EventList {
                    id,
                    firewall_id,
                    firewall,
                    title: title(&kind, &subject),
                    kind,
                    subject,
                    severity: Severity::from_code(&g),
                    opened_at,
                    closed_at,
                    details,
                }
            },
        )
        .collect())
}
