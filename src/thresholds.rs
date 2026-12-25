//! Fleet thresholds and exceptions per site and per firewall. They apply in the order default →
//! fleet → site → firewall, and the most specific one wins.
//! Every change goes to the audit log, in the same transaction.

use crate::{
    audit::{self, Action},
    health::Thresholds,
};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

/// An editable threshold, with the unit shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Key {
    pub key: &'static str,
    pub label: &'static str,
    pub unit: &'static str,
    pub min: f64,
    pub max: f64,
}

pub const KEYS: [Key; 6] = [
    Key {
        key: "disk_warning",
        label: "Disk, warning",
        unit: "%",
        min: 1.0,
        max: 100.0,
    },
    Key {
        key: "disk_critical",
        label: "Disk, critical",
        unit: "%",
        min: 1.0,
        max: 100.0,
    },
    Key {
        key: "memory",
        label: "Memory, warning",
        unit: "%",
        min: 1.0,
        max: 100.0,
    },
    Key {
        key: "check_updates",
        label: "Update check older than",
        unit: "hours",
        min: 1.0,
        max: 720.0,
    },
    Key {
        key: "certificate",
        label: "Certificate expires within",
        unit: "days",
        min: 1.0,
        max: 365.0,
    },
    Key {
        key: "failed_polls",
        label: "Unreachable after",
        unit: "failed polls",
        min: 1.0,
        max: 20.0,
    },
];

pub fn key(c: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.key == c)
}

/// Value of a threshold in the unit shown (hours, days, ...).
pub fn value(s: &Thresholds, key: &str) -> f64 {
    match key {
        "disk_warning" => s.disk_warning,
        "disk_critical" => s.disk_critical,
        "memory" => s.memory,
        "check_updates" => (s.check_updates / 3600) as f64,
        "certificate" => (s.certificate / 86_400) as f64,
        "failed_polls" => s.failed_polls as f64,
        _ => f64::NAN,
    }
}

fn apply(s: &mut Thresholds, key: &str, v: f64) {
    match key {
        "disk_warning" => s.disk_warning = v,
        "disk_critical" => s.disk_critical = v,
        "memory" => s.memory = v,
        "check_updates" => s.check_updates = v as i64 * 3600,
        "certificate" => s.certificate = v as i64 * 86_400,
        "failed_polls" => s.failed_polls = v as i64,
        _ => {}
    }
}

/// "90%", "48 hours", "3 failed polls".
pub fn text(k: &Key, v: f64) -> String {
    if k.unit == "%" {
        format!("{v}%")
    } else {
        format!("{v} {}", k.unit)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(tag = "scope", content = "id", rename_all = "lowercase")]
pub enum Scope {
    Fleet,
    Site(i64),
    Firewall(i64),
}

impl Scope {
    fn parts(self) -> (&'static str, i64) {
        match self {
            Self::Fleet => ("fleet", 0),
            Self::Site(i) => ("site", i),
            Self::Firewall(i) => ("firewall", i),
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum ThresholdError {
    UnknownKey(String),
    OutsideInterval(&'static Key),
    /// "Disk, warning" must stay below "Disk, critical" for every firewall.
    Inconsistent(String),
    ScopeNotFound,
}

impl std::fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey(c) => write!(f, "Unknown threshold: {c}"),
            Self::OutsideInterval(k) => write!(
                f,
                "{}: a whole number from {} to {}",
                k.label,
                text(k, k.min),
                text(k, k.max)
            ),
            Self::Inconsistent(place) => {
                write!(f, "Disk, warning must stay below Disk, critical ({place})")
            }
            Self::ScopeNotFound => write!(f, "site or firewall not found"),
        }
    }
}

impl std::error::Error for ThresholdError {}

/// The effective thresholds of a firewall.
pub async fn effective(c: &mut SqliteConnection, firewall_id: i64) -> anyhow::Result<Thresholds> {
    let rows = sqlx::query_as::<_, (String, f64)>(
        "SELECT key, value FROM threshold
          WHERE scope = 'fleet'
             OR (scope = 'site' AND scope_id = (SELECT site_id FROM firewall WHERE id = ?1))
             OR (scope = 'firewall' AND scope_id = ?1)
          ORDER BY CASE scope WHEN 'fleet' THEN 0 WHEN 'site' THEN 1 ELSE 2 END",
    )
    .bind(firewall_id)
    .fetch_all(&mut *c)
    .await?;
    let mut s = Thresholds::default();
    for (k, v) in rows {
        apply(&mut s, &k, v);
    }
    Ok(s)
}

/// The fleet thresholds (defaults plus the fleet changes).
pub async fn of_fleet(c: &mut SqliteConnection) -> anyhow::Result<Thresholds> {
    let rows = sqlx::query_as::<_, (String, f64)>(
        "SELECT key, value FROM threshold WHERE scope = 'fleet'",
    )
    .fetch_all(&mut *c)
    .await?;
    let mut s = Thresholds::default();
    for (k, v) in rows {
        apply(&mut s, &k, v);
    }
    Ok(s)
}

async fn scope_name(c: &mut SqliteConnection, a: Scope) -> anyhow::Result<Option<String>> {
    Ok(match a {
        Scope::Fleet => Some("Fleet".into()),
        Scope::Site(i) => {
            sqlx::query_scalar("SELECT name FROM site WHERE id = ?")
                .bind(i)
                .fetch_optional(&mut *c)
                .await?
        }
        Scope::Firewall(i) => {
            sqlx::query_scalar("SELECT name FROM firewall WHERE id = ?")
                .bind(i)
                .fetch_optional(&mut *c)
                .await?
        }
    })
}

/// Where "Disk, warning" is not below "Disk, critical": fleet, sites (even without firewalls) and
/// firewalls.
async fn inconsistent(
    c: &mut SqliteConnection,
) -> anyhow::Result<Vec<(&'static str, i64, String)>> {
    let mut outside = vec![];
    let fleet = of_fleet(c).await?;
    if fleet.disk_warning >= fleet.disk_critical {
        outside.push(("fleet", 0, "Fleet".to_owned()));
    }
    let sites: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM site ORDER BY id")
        .fetch_all(&mut *c)
        .await?;
    for (id, name) in sites {
        let rows: Vec<(String, f64)> = sqlx::query_as(
            "SELECT key, value FROM threshold WHERE scope = 'site' AND scope_id = ?",
        )
        .bind(id)
        .fetch_all(&mut *c)
        .await?;
        let mut s = fleet.clone();
        for (k, v) in rows {
            apply(&mut s, &k, v);
        }
        if s.disk_warning >= s.disk_critical {
            outside.push(("site", id, name));
        }
    }
    let firewall: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM firewall ORDER BY id")
        .fetch_all(&mut *c)
        .await?;
    for (id, name) in firewall {
        let s = effective(c, id).await?;
        if s.disk_warning >= s.disk_critical {
            outside.push(("firewall", id, name));
        }
    }
    Ok(outside)
}

/// Sets (`Some`) or removes (`None`) values on a scope, in one transaction: if a resulting
/// combination is not consistent for some firewall, nothing changes.
pub async fn set(
    db: &SqlitePool,
    now: i64,
    actor: &str,
    scope: Scope,
    values: &[(&str, Option<f64>)],
) -> anyhow::Result<Result<usize, ThresholdError>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let Some(name) = scope_name(&mut tx, scope).await? else {
        return Ok(Err(ThresholdError::ScopeNotFound));
    };
    let (scope_code, id) = scope.parts();
    let fleet = of_fleet(&mut tx).await?;
    let already_inconsistent = inconsistent(&mut tx).await?;
    let mut changed = 0;
    for (c, v) in values {
        let Some(k) = key(c) else {
            return Ok(Err(ThresholdError::UnknownKey((*c).to_owned())));
        };
        if let Some(v) = v
            && (v.fract() != 0.0 || *v < k.min || *v > k.max)
        {
            return Ok(Err(ThresholdError::OutsideInterval(k)));
        }
        let before: Option<f64> = sqlx::query_scalar(
            "SELECT value FROM threshold WHERE scope = ? AND scope_id = ? AND key = ?",
        )
        .bind(scope_code)
        .bind(id)
        .bind(k.key)
        .fetch_optional(&mut *tx)
        .await?;
        // The fleet does not store values equal to the defaults.
        let after = match (scope, v) {
            (Scope::Fleet, Some(v)) if *v == value(&Thresholds::default(), k.key) => None,
            (_, v) => *v,
        };
        if before == after {
            continue;
        }
        match after {
            Some(v) => {
                sqlx::query(
                    "INSERT INTO threshold (scope, scope_id, key, value, modified_at, modified_by)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON CONFLICT (scope, scope_id, key) DO UPDATE SET value = excluded.value,
                        modified_at = excluded.modified_at, modified_by = excluded.modified_by",
                )
                .bind(scope_code)
                .bind(id)
                .bind(k.key)
                .bind(v)
                .bind(now)
                .bind(actor)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM threshold WHERE scope = ? AND scope_id = ? AND key = ?")
                    .bind(scope_code)
                    .bind(id)
                    .bind(k.key)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let fleet_value = text(k, value(&fleet, k.key));
        let default = text(k, value(&Thresholds::default(), k.key));
        let (action, subject, details) = match (scope, before, after) {
            (Scope::Fleet, p, d) => (
                Action::ModifiedThreshold,
                k.label.to_owned(),
                format!(
                    "from {} to {}",
                    p.map_or(default.clone(), |p| text(k, p)),
                    d.map_or(default.clone(), |d| text(k, d))
                ),
            ),
            (_, _, Some(d)) => (
                Action::ExceptionSet,
                name.clone(),
                format!("{}: {} (Fleet: {fleet_value})", k.label, text(k, d)),
            ),
            (_, p, None) => (
                Action::ExceptionRemoved,
                name.clone(),
                format!(
                    "{}: was {}, now uses the value of the level above",
                    k.label,
                    p.map_or(String::new(), |p| text(k, p))
                ),
            ),
        };
        audit::register(
            &mut *tx,
            now,
            Some(actor),
            action,
            Some(&subject),
            Some(&details),
        )
        .await?;
        changed += 1;
    }

    // Only a new inconsistency is refused: one that was already there (a firewall moved to a site
    // with its own exception) must not block changes elsewhere.
    if let Some((_, _, name)) = inconsistent(&mut tx)
        .await?
        .into_iter()
        .find(|x| !already_inconsistent.contains(x))
    {
        return Ok(Err(ThresholdError::Inconsistent(name)));
    }
    tx.commit().await?;
    Ok(Ok(changed))
}

/// Removes all the exceptions of a firewall or site that is about to be deleted.
pub async fn remove_scope(c: &mut SqliteConnection, scope: Scope) -> anyhow::Result<()> {
    let (scope_code, id) = scope.parts();
    sqlx::query("DELETE FROM threshold WHERE scope = ? AND scope_id = ?")
        .bind(scope_code)
        .bind(id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct FleetThreshold {
    #[serde(flatten)]
    pub key: Key,
    pub value: f64,
    pub default: f64,
}

#[derive(Debug, Serialize)]
pub struct Exception {
    #[serde(flatten)]
    pub scope: Scope,
    pub name: String,
    /// For a firewall: its site.
    pub site: Option<String>,
    #[serde(flatten)]
    pub key: Key,
    pub value: f64,
    /// The fleet value, for comparison.
    pub fleet: f64,
    pub modified_at: i64,
    pub modified_by: String,
}

#[derive(Debug, Serialize)]
pub struct List {
    pub fleet: Vec<FleetThreshold>,
    pub exceptions: Vec<Exception>,
}

pub async fn list(db: &SqlitePool) -> anyhow::Result<List> {
    let mut c = db.acquire().await?;
    let fleet = of_fleet(&mut c).await?;
    let defaults = Thresholds::default();
    let rows = sqlx::query_as::<
        _,
        (
            String,
            i64,
            String,
            f64,
            i64,
            String,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT s.scope, s.scope_id, s.key, s.value, s.modified_at, s.modified_by,
                COALESCE(i.name, f.name), fi.name
           FROM threshold s
           LEFT JOIN site i ON s.scope = 'site' AND i.id = s.scope_id
           LEFT JOIN firewall f ON s.scope = 'firewall' AND f.id = s.scope_id
           LEFT JOIN site fi ON fi.id = f.site_id
          WHERE s.scope <> 'fleet'
          ORDER BY s.scope DESC, COALESCE(i.name, f.name), s.key",
    )
    .fetch_all(&mut *c)
    .await?;
    Ok(List {
        fleet: KEYS
            .iter()
            .map(|k| FleetThreshold {
                key: *k,
                value: value(&fleet, k.key),
                default: value(&defaults, k.key),
            })
            .collect(),
        exceptions: rows
            .into_iter()
            .filter_map(
                |(scope_code, id, c, v, modified_at, modified_by, name, site)| {
                    let k = key(&c)?;
                    Some(Exception {
                        scope: if scope_code == "firewall" {
                            Scope::Firewall(id)
                        } else {
                            Scope::Site(id)
                        },
                        name: name?,
                        site,
                        key: *k,
                        value: v,
                        fleet: value(&fleet, k.key),
                        modified_at,
                        modified_by,
                    })
                },
            )
            .collect(),
    })
}
