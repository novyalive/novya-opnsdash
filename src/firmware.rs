//! Update status.
//!
//! - With Full access: `GET core/firmware/status`, which only reads the cache of the last check
//!   (never `check`, never POST). The number of packages is counted from `all_packages` (or from
//!   `all_sets` for a major upgrade): OPNsense does not give it as a field.
//! - No cache (`status: none` without `last_check`, for example after a reboot): the status is
//!   unknown, not "up to date".
//! - With Limited access: the `updates` string of `system_information`, compared only with the two
//!   English literals; any other value is unknown.

use crate::opnsense::values;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// There are updates to install.
    Available,
    /// The last check found nothing.
    None,
    /// No cache, error in the check, or text not recognised.
    Unknown,
}

impl Status {
    pub fn code(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
    pub fn from_code(c: &str) -> Self {
        match c {
            "available" => Self::Available,
            "none" => Self::None,
            _ => Self::Unknown,
        }
    }
}

/// Where the status comes from: the firmware API (complete data) or `system_information` (only a
/// hint, without counts, reboot or last check).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Firmware,
    SystemInfo,
}

impl Source {
    pub fn code(self) -> &'static str {
        match self {
            Self::Firmware => "firmware",
            Self::SystemInfo => "info_system",
        }
    }
    pub fn from_code(c: &str) -> Self {
        match c {
            "firmware" => Self::Firmware,
            _ => Self::SystemInfo,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Firmware {
    pub state: Status,
    pub source: Source,
    /// Pending packages (or sets, for a major upgrade).
    pub packages: Option<i64>,
    /// Version it leads to: the major series, or the new version of the opnsense package.
    pub new_version: Option<String>,
    pub major: bool,
    /// The pending update requires a reboot.
    pub reboot: Option<bool>,
    /// `last_check` converted to Unix seconds, if the format is recognised.
    pub last_check: Option<i64>,
    /// `last_check` as it is (output of `date` on the firewall).
    pub last_check_text: Option<String>,
    pub message: Option<String>,
}

impl Firmware {
    fn unknown(source: Source, message: Option<String>) -> Self {
        Self {
            state: Status::Unknown,
            source,
            packages: None,
            new_version: None,
            major: false,
            reboot: None,
            last_check: None,
            last_check_text: None,
            message,
        }
    }
}

fn count(v: &Value, field: &str) -> Option<i64> {
    match v.get(field)? {
        Value::Object(m) => Some(m.len() as i64),
        Value::Array(a) => Some(a.len() as i64),
        _ => None,
    }
}

/// The new version of the `opnsense` package in a minor update.
fn new_opnsense(v: &Value) -> Option<String> {
    let packages = v.get("all_packages")?;
    let p = match packages {
        Value::Object(m) => m.get("opnsense")?,
        Value::Array(a) => a
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some("opnsense"))?,
        _ => return None,
    };
    values::text(p, "new").or_else(|| values::text(p, "new_version"))
}

/// From `GET core/firmware/status`.
pub fn from_status(v: &Value) -> Firmware {
    let state = values::text(v, "status").unwrap_or_default();
    let message = values::text(v, "status_msg");
    let last_text = values::text(v, "last_check").filter(|s| !s.trim().is_empty());
    let last = last_text.as_deref().and_then(parse_check_date);
    match state.as_str() {
        "update" | "upgrade" => {
            let major = state == "upgrade";
            let packages = if major {
                count(v, "all_sets")
            } else {
                count(v, "all_packages")
            };
            let new_version = if major {
                values::text(v, "upgrade_major_version").filter(|s| !s.is_empty())
            } else {
                new_opnsense(v)
            };
            let reboot = values::boolean(v, "status_reboot").or_else(|| {
                values::boolean(
                    v,
                    if major {
                        "upgrade_needs_reboot"
                    } else {
                        "needs_reboot"
                    },
                )
            });
            Firmware {
                state: Status::Available,
                source: Source::Firmware,
                packages,
                new_version,
                major,
                reboot: Some(reboot.unwrap_or(false)),
                last_check: last,
                last_check_text: last_text,
                message,
            }
        }
        // "none" means "no updates" only if a check has really been run.
        "none" if last_text.is_some() => Firmware {
            state: Status::None,
            source: Source::Firmware,
            packages: Some(0),
            new_version: None,
            major: false,
            reboot: Some(false),
            last_check: last,
            last_check_text: last_text,
            message,
        },
        _ => Firmware::unknown(Source::Firmware, message),
    }
}

pub const TEXT_IN_WAITING: &str = "Click to view pending updates.";
pub const TEXT_NONE: &str = "Click to check for updates.";

/// From `updates` of `system_information` (Limited access).
pub fn from_info(updates: Option<&str>) -> Firmware {
    let state = match updates {
        Some(TEXT_IN_WAITING) => Status::Available,
        Some(TEXT_NONE) => Status::None,
        _ => Status::Unknown,
    };
    Firmware {
        state,
        ..Firmware::unknown(Source::SystemInfo, None)
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Offset from UTC in seconds of the most common abbreviations; unknown = UTC (the error is a few
/// hours against a threshold of 48).
fn offset(abbreviation: &str) -> i64 {
    // Many time zones have no abbreviation: FreeBSD writes "+08", "-03" or "+0545".
    if let Some(n) = abbreviation.strip_prefix(['+', '-'])
        && matches!(n.len(), 2 | 4)
        && n.bytes().all(|b| b.is_ascii_digit())
    {
        let hours: i64 = n[..2].parse().unwrap_or(0);
        let minutes: i64 = n.get(2..).and_then(|m| m.parse().ok()).unwrap_or(0);
        let s = hours * 3600 + minutes * 60;
        return if abbreviation.starts_with('-') { -s } else { s };
    }
    match abbreviation {
        "IST" => return 19_800, // India, the most populous of the three
        "ACST" => return 34_200,
        "ACDT" => return 37_800,
        "NST" => return -12_600,
        "NDT" => return -9_000,
        _ => {}
    }
    let hours = match abbreviation {
        "BST" | "CET" | "WEST" => 1,
        "CEST" | "EET" => 2,
        "EEST" | "MSK" => 3,
        "EST" | "CDT" => -5,
        "EDT" => -4,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" | "AKDT" => -8,
        "AKST" => -9,
        "HST" => -10,
        "AST" => -4,
        "ADT" => -3,
        "SAST" | "CAT" => 2,
        "EAT" => 3,
        "PKT" => 5,
        "WIB" => 7,
        "HKT" | "AWST" | "WITA" => 8,
        "JST" | "KST" | "WIT" => 9,
        "AEST" => 10,
        "AEDT" => 11,
        "NZST" => 12,
        "NZDT" => 13,
        _ => 0, // UTC, GMT, WET and unknown abbreviations
    };
    hours * 3600
}

/// `last_check` is the output of `date` on the firewall: "Sun Nov 15 14:23:48 UTC 2026".
pub fn parse_check_date(s: &str) -> Option<i64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    let (month, day, time, abbreviation, year) = match p.as_slice() {
        [_, m, d, t, z, y] => (*m, *d, *t, *z, *y),
        [_, m, d, t, y] => (*m, *d, *t, "UTC", *y),
        _ => return None,
    };
    let m = MONTHS.iter().position(|x| *x == month)? as i64 + 1;
    let d: i64 = day.parse().ok()?;
    let y: i64 = year.parse().ok()?;
    let hms: Vec<i64> = time
        .split(':')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    let [h, min, s] = hms.as_slice() else {
        return None;
    };
    if !(1970..=9999).contains(&y)
        || !(1..=31).contains(&d)
        || *h < 0
        || *min < 0
        || *s < 0
        || *h > 23
        || *min > 59
        || *s > 60
    {
        return None;
    }
    Some(crate::clock::epoch(y, m, d, *h, *min, *s) - offset(abbreviation))
}

/// How often the update status is read again.
pub const INTERVAL: i64 = 15 * 60;

/// The saved status, with the time since when it has been unknown.
#[derive(Debug, Clone, PartialEq)]
pub struct Saved {
    pub firmware: Firmware,
    pub read_at: i64,
    pub unknown_since: Option<i64>,
}

/// Is a new read due? Yes if there is none, or if the last one is at least `INTERVAL` seconds old.
pub async fn from_read(
    c: &mut sqlx::SqliteConnection,
    firewall_id: i64,
    now: i64,
) -> anyhow::Result<bool> {
    let read: Option<i64> =
        sqlx::query_scalar("SELECT read_at FROM firmware_state WHERE firewall_id = ?")
            .bind(firewall_id)
            .fetch_optional(&mut *c)
            .await?;
    Ok(read.is_none_or(|t| now - t >= INTERVAL))
}

pub async fn save(
    c: &mut sqlx::SqliteConnection,
    firewall_id: i64,
    now: i64,
    f: &Firmware,
) -> anyhow::Result<()> {
    // No cache with Full access: keep the time when this was first seen.
    let cache_missing = f.state == Status::Unknown && f.source == Source::Firmware;
    sqlx::query(
        "INSERT INTO firmware_state (firewall_id, read_at, state, source, packages, new_version,
         major,
                                     reboot, last_check, last_check_text, message, unknown_since)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, CASE WHEN ?12 THEN ?2 END)
         ON CONFLICT (firewall_id) DO UPDATE SET read_at = excluded.read_at, state = excluded.state,
            source = excluded.source, packages = excluded.packages,
             new_version = excluded.new_version,
            major = excluded.major, reboot = excluded.reboot, last_check = excluded.last_check,
            last_check_text = excluded.last_check_text, message = excluded.message,
            unknown_since = CASE WHEN ?12 THEN COALESCE(firmware_state.unknown_since, ?2) END",
    )
    .bind(firewall_id)
    .bind(now)
    .bind(f.state.code())
    .bind(f.source.code())
    .bind(f.packages)
    .bind(&f.new_version)
    .bind(f.major)
    .bind(f.reboot)
    // With the firewall clock ahead, the check would look recent forever.
    .bind(f.last_check.map(|t| t.min(now)))
    .bind(&f.last_check_text)
    .bind(&f.message)
    .bind(cache_missing)
    .execute(&mut *c)
    .await?;
    Ok(())
}

type Row = (
    i64,
    String,
    String,
    Option<i64>,
    Option<String>,
    bool,
    Option<bool>,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<i64>,
);

const COLUMNS: &str = "read_at, state, source, packages, new_version, major, reboot, last_check,
     last_check_text, message, unknown_since";

fn from_row(r: Row) -> Saved {
    let (
        read_at,
        state,
        source,
        packages,
        new_version,
        major,
        reboot,
        last_check,
        text,
        message,
        since,
    ) = r;
    Saved {
        firmware: Firmware {
            state: Status::from_code(&state),
            source: Source::from_code(&source),
            packages,
            new_version,
            major,
            reboot,
            last_check,
            last_check_text: text,
            message,
        },
        read_at,
        unknown_since: since,
    }
}

pub async fn read(
    c: &mut sqlx::SqliteConnection,
    firewall_id: i64,
) -> anyhow::Result<Option<Saved>> {
    let r = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM firmware_state WHERE firewall_id = ?"
    )))
    .bind(firewall_id)
    .fetch_optional(&mut *c)
    .await?;
    Ok(r.map(from_row))
}

/// A row of the Updates page.
#[derive(Debug, Serialize)]
pub struct RowUpdates {
    pub id: i64,
    pub name: String,
    pub site: Option<String>,
    pub version: Option<String>,
    pub access: Option<String>,
    pub state: Status,
    pub source: Option<Source>,
    pub packages: Option<i64>,
    pub new_version: Option<String>,
    pub major: bool,
    pub reboot: Option<bool>,
    pub last_check: Option<i64>,
    pub last_check_text: Option<String>,
    pub unknown_since: Option<i64>,
    pub read_at: Option<i64>,
    /// Effective threshold of the last update check for this firewall (seconds).
    pub check_threshold: i64,
}

pub async fn list(db: &sqlx::SqlitePool) -> anyhow::Result<Vec<RowUpdates>> {
    type R = (
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<bool>,
        Option<bool>,
        Option<i64>,
        Option<String>,
        Option<i64>,
    );
    let rows = sqlx::query_as::<_, R>(
        "SELECT f.id, f.name, i.name, f.version, f.access, s.read_at, s.state, s.source, s.packages,
                s.new_version, s.major, s.reboot, s.last_check, s.last_check_text, s.unknown_since
           FROM firewall f
           LEFT JOIN site i ON i.id = f.site_id
           LEFT JOIN firmware_state s ON s.firewall_id = f.id
          ORDER BY f.name",
    )
    .fetch_all(db)
    .await?;
    let mut c = db.acquire().await?;
    let mut thresholds = Vec::with_capacity(rows.len());
    for r in &rows {
        thresholds.push(
            crate::thresholds::effective(&mut c, r.0)
                .await?
                .check_updates,
        );
    }
    Ok(rows
        .into_iter()
        .zip(thresholds)
        .map(
            |(
                (
                    id,
                    name,
                    site,
                    version,
                    access,
                    read_at,
                    state,
                    source,
                    packages,
                    new_version,
                    major,
                    reboot,
                    last_check,
                    last_check_text,
                    unknown_since,
                ),
                check_threshold,
            )| {
                RowUpdates {
                    id,
                    name,
                    site,
                    version,
                    access,
                    state: state.as_deref().map_or(Status::Unknown, Status::from_code),
                    source: source.as_deref().map(Source::from_code),
                    packages,
                    new_version,
                    major: major.unwrap_or(false),
                    reboot,
                    last_check,
                    last_check_text,
                    unknown_since,
                    read_at,
                    check_threshold,
                }
            },
        )
        .collect())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn time_zones_from_all_over_the_world() {
        let utc = parse_check_date("Sun Nov 15 14:00:00 UTC 2026").unwrap();
        for (text, hours) in [
            ("+08", 8.0),
            ("-03", -3.0),
            ("+0545", 5.75),
            ("AEST", 10.0),
            ("JST", 9.0),
            ("IST", 5.5),
        ] {
            let t = parse_check_date(&format!("Sun Nov 15 14:00:00 {text} 2026")).unwrap();
            assert_eq!(utc - t, (hours * 3600.0) as i64, "{text}");
        }
        assert_eq!(
            parse_check_date("Sun Nov 15 14:00:00 UTC 99999999999"),
            None
        );
    }

    use serde_json::json;

    fn fixture(v: &str) -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixture/opnsense")
            .join(v)
            .join("core__firmware__status.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn check_date() {
        // 2026-11-15 14:23:48 UTC
        assert_eq!(
            parse_check_date("Sun Nov 15 14:23:48 UTC 2026"),
            Some(1_794_752_628)
        );
        assert_eq!(
            parse_check_date("Sun Nov 15 15:23:48 CET 2026"),
            Some(1_794_752_628)
        );
        assert_eq!(parse_check_date("Thu Jan  1 00:00:00 UTC 1970"), Some(0));
        assert_eq!(
            parse_check_date("Tue Feb 29 12:00:00 UTC 2028"),
            Some(1_835_438_400)
        );
        assert_eq!(parse_check_date("yesterday"), None);
        assert_eq!(parse_check_date("Sun Xyz 15 14:23:48 UTC 2026"), None);
    }

    #[test]
    fn minor_update() {
        let f = from_status(&fixture("26.7.7"));
        assert_eq!(f.state, Status::Available);
        assert_eq!(f.packages, Some(48));
        assert_eq!(f.new_version.as_deref(), Some("26.7.9_1"));
        assert_eq!(f.reboot, Some(true));
        assert!(!f.major);
        assert_eq!(
            f.last_check,
            parse_check_date("Sun Nov 15 15:45:08 UTC 2026")
        );
        let f = from_status(&fixture("25.7"));
        assert_eq!((f.packages, f.reboot), (Some(101), Some(true)));
        assert_eq!(f.new_version.as_deref(), Some("25.7.11_9"));
    }

    #[test]
    fn major_update() {
        let f = from_status(&fixture("25.7.11_9"));
        assert_eq!(f.state, Status::Available);
        assert!(f.major);
        assert_eq!(f.packages, Some(3), "set: packages, kernel, base");
        assert_eq!(f.new_version.as_deref(), Some("26.1"));
        assert_eq!(f.reboot, Some(true));
    }

    #[test]
    fn missing_cache_is_unknown() {
        let f = from_status(&fixture("26.1.2"));
        assert_eq!(f.state, Status::Unknown, "status none without last_check");
        assert_eq!(f.last_check, None);
        assert_eq!(
            from_status(&json!({"status": "error", "status_msg": "x"})).state,
            Status::Unknown
        );
        let none = from_status(&json!({
            "status": "none", "last_check": "Mon Nov 16 08:00:00 UTC 2026",
            "all_packages": {}, "needs_reboot": "0"
        }));
        assert_eq!(
            (none.state, none.packages, none.reboot),
            (Status::None, Some(0), Some(false))
        );
    }

    #[test]
    fn limited_access_accepts_only_the_two_literals() {
        assert_eq!(from_info(Some(TEXT_IN_WAITING)).state, Status::Available);
        assert_eq!(from_info(Some(TEXT_NONE)).state, Status::None);
        assert_eq!(from_info(Some("Some other text.")).state, Status::Unknown);
        assert_eq!(from_info(None).state, Status::Unknown);
        let f = from_info(Some(TEXT_IN_WAITING));
        assert_eq!(
            (f.source, f.packages, f.reboot, f.last_check),
            (Source::SystemInfo, None, None, None)
        );
    }
}
