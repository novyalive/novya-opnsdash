//! Health and events: a **pure function**. From the observations of the last poll, the effective
//! thresholds and the open events it computes the health and the events to open, close or update.
//! No access to the database or the clock: everything comes in as an argument.
//!
//! Rules:
//! - an event opens or closes only if the last poll brought **fresh** data for its condition
//!   (`None` = no new data: the state stays as it is);
//! - while the firewall is Unreachable the other events are **frozen**;
//! - health is the worst severity among the open events (OK if there are none);
//! - events of kinds that this function does not know are left alone.

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok,
    Warning,
    Critical,
    Unreachable,
}

impl Severity {
    pub fn code(self) -> &'static str {
        match self {
            Severity::Ok => "ok",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
            Severity::Unreachable => "unreachable",
        }
    }
    /// From the level computed in SQL (0–3, `NULL` = no open event).
    pub fn from_level(l: Option<i64>) -> Severity {
        match l.unwrap_or(0) {
            3 => Severity::Unreachable,
            2 => Severity::Critical,
            1 => Severity::Warning,
            _ => Severity::Ok,
        }
    }
    pub fn from_code(c: &str) -> Severity {
        match c {
            "warning" => Severity::Warning,
            "critical" => Severity::Critical,
            "unreachable" => Severity::Unreachable,
            _ => Severity::Ok,
        }
    }
}

/// Event kinds managed here.
pub mod kind {
    pub const UNREACHABLE: &str = "unreachable";
    pub const FINGERPRINT: &str = "changed_fingerprint";
    pub const LIMITED_ACCESS: &str = "limited_access";
    pub const DENIED_ACCESS: &str = "denied_access";
    pub const DISK: &str = "disk";
    pub const MEMORY: &str = "memory";
    pub const UPDATES: &str = "updates";
    pub const CHECK_UPDATES: &str = "check_updates";
    pub const CERTIFICATE: &str = "certificate_expiring";
    pub const GATEWAY: &str = "gateway";
    pub const LOST_DEVICES: &str = "privilege_lost_devices";
    pub const LOST_HAPROXY: &str = "privilege_lost_haproxy";
    pub const MANAGED: [&str; 12] = [
        UNREACHABLE,
        FINGERPRINT,
        LIMITED_ACCESS,
        DENIED_ACCESS,
        DISK,
        MEMORY,
        UPDATES,
        CHECK_UPDATES,
        CERTIFICATE,
        GATEWAY,
        LOST_DEVICES,
        LOST_HAPROXY,
    ];
}

#[derive(Debug, Clone, PartialEq)]
pub struct Thresholds {
    pub failed_polls: i64,
    pub disk_warning: f64,
    pub disk_critical: f64,
    pub memory: f64,
    /// Memory must stay above (or below) the threshold for this many seconds before the event
    /// opens (or closes): this is the hysteresis.
    pub memory_duration: i64,
    /// Maximum age of the last update check, in seconds (48 h).
    pub check_updates: i64,
    /// Notice before the certificate expires, in seconds (30 days).
    pub certificate: i64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            failed_polls: 3,
            disk_warning: 85.0,
            disk_critical: 95.0,
            memory: 90.0,
            memory_duration: 600,
            check_updates: 48 * 3600,
            certificate: 30 * 86_400,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// The dedicated privilege "Fleet: read-only polling" responds.
    Full,
    /// Only the standard privileges respond.
    Limited,
    /// The firewall responds but denies everything (403): privileges removed, or IP outside the
    /// Source Networks.
    Denied,
}

#[derive(Debug, Clone, Default)]
pub struct Observation {
    /// Consecutive failed polls (no response, timeout, 401, 5xx).
    pub failed_polls: i64,
    /// Reason of the last failure, for the details of the Unreachable event.
    pub last_error: Option<String>,
    /// Certificate fingerprint changed: the firewall is no longer queried.
    pub blocked: bool,
    pub access: Option<Access>,
    /// Usage percentage per mount point.
    pub disks: Option<Vec<(String, f64)>>,
    /// Recent memory samples (time, %), in time order, including the last poll.
    /// `None` if the last poll did not read the memory.
    pub memory: Option<Vec<(i64, f64)>>,
    /// Last saved update status (read again every 15 min).
    pub firmware: Option<crate::firmware::Saved>,
    /// End of the validity of the certificate seen in this last poll.
    pub cert_expiry: Option<i64>,
    /// Gateways read in this last poll.
    pub gateway: Option<Vec<crate::gateway::Gateway>>,
    /// State of the Devices privilege, if read in this last poll.
    pub devices_privilege: Option<String>,
    /// State of the HAProxy privilege, if read in this last poll.
    pub haproxy_privilege: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OpenedEvent {
    pub id: i64,
    pub kind: String,
    pub subject: String,
    pub severity: Severity,
    pub details: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Delta {
    Open {
        kind: &'static str,
        subject: String,
        severity: Severity,
        details: String,
    },
    Close {
        id: i64,
    },
    /// Same condition, different severity or details (e.g. a disk from Warning to Critical, days
    /// left for the certificate).
    Update {
        id: i64,
        severity: Severity,
        details: String,
    },
}

type Key = (&'static str, String);

/// Start of the final run of samples that satisfy `cond` (all consecutive up to the last one).
fn start_series(samples: &[(i64, f64)], cond: impl Fn(f64) -> bool) -> Option<i64> {
    let mut started = None;
    for (t, v) in samples.iter().rev() {
        if cond(*v) {
            started = Some(*t);
        } else {
            break;
        }
    }
    started
}

fn round(v: f64) -> String {
    format!("{v:.0}")
}

fn hours(seconds: i64) -> i64 {
    seconds / 3600
}

/// Updates available (with the reboot in the details: `needs_reboot` is only about the pending
/// update) and last update check too old.
fn updates(
    fw: &crate::firmware::Saved,
    s: &Thresholds,
    now: i64,
    wanted: &mut BTreeMap<Key, (Severity, String)>,
    evaluated: &mut Vec<&'static str>,
) {
    use crate::firmware::{Source, Status};
    let f = &fw.firmware;
    if f.state != Status::Unknown {
        evaluated.push(kind::UPDATES);
    }
    if f.state == Status::Available {
        let mut d = match (f.source, f.major) {
            (Source::SystemInfo, _) => {
                "updates pending according to system_information (no details with Limited access)"
                    .to_owned()
            }
            (Source::Firmware, true) => format!(
                "major upgrade to {} available",
                f.new_version.as_deref().unwrap_or("a new series")
            ),
            (Source::Firmware, false) => {
                let n = f.packages.unwrap_or(0);
                let mut d = format!(
                    "{n} {} to update",
                    if n == 1 { "package" } else { "packages" }
                );
                if let Some(v) = &f.new_version {
                    d.push_str(&format!(", OPNsense {v}"));
                }
                d
            }
        };
        if f.reboot == Some(true) {
            d.push_str("; requires a reboot");
        }
        wanted.insert((kind::UPDATES, String::new()), (Severity::Warning, d));
    }

    // Age of the check: from last_check or, with Full access and no cache, from how long the cache
    // has been missing: no check has filled it.
    let age = match (f.last_check, f.source, f.state) {
        (Some(t), _, _) => Some((now - t, false)),
        (None, Source::Firmware, Status::Unknown) => fw.unknown_since.map(|t| (now - t, true)),
        _ => None,
    };
    if let Some((age, missing)) = age {
        evaluated.push(kind::CHECK_UPDATES);
        if age > s.check_updates {
            let d = if missing {
                format!(
                    "no update check for at least {} hours: check the \"Firmware update check\" \
                     cron job on the firewall",
                    hours(age)
                )
            } else {
                format!(
                    "last check {} hours ago: check the \"Firmware update check\" \
                     cron job on the firewall",
                    hours(age)
                )
            };
            wanted.insert((kind::CHECK_UPDATES, String::new()), (Severity::Warning, d));
        }
    }
}

pub fn evaluate(
    o: &Observation,
    s: &Thresholds,
    open: &[OpenedEvent],
    now: i64,
) -> (Severity, Vec<Delta>) {
    // Wanted (open) conditions for the families with fresh data.
    let mut wanted: BTreeMap<Key, (Severity, String)> = BTreeMap::new();
    // Families evaluated in this round: their open events that are not wanted are closed.
    let mut evaluated: Vec<&'static str> = Vec::new();

    let unreachable = o.failed_polls >= s.failed_polls;
    evaluated.push(kind::UNREACHABLE);
    if unreachable {
        let reason = o.last_error.as_deref().unwrap_or("no response");
        wanted.insert(
            (kind::UNREACHABLE, String::new()),
            (
                Severity::Unreachable,
                format!("{} failed polls in a row: {reason}", o.failed_polls),
            ),
        );
    }

    evaluated.push(kind::FINGERPRINT);
    if o.blocked {
        wanted.insert(
            (kind::FINGERPRINT, String::new()),
            (
                Severity::Critical,
                "the certificate is not the approved one: polling is stopped \
                 until you approve the new fingerprint"
                    .into(),
            ),
        );
    }

    if !unreachable {
        if let Some(a) = o.access {
            evaluated.extend([kind::LIMITED_ACCESS, kind::DENIED_ACCESS]);
            match a {
                Access::Full => {}
                Access::Limited => {
                    wanted.insert(
                        (kind::LIMITED_ACCESS, String::new()),
                        (
                            Severity::Warning,
                            "it responds only to the standard privileges: \
                             the ACL file is missing or not assigned"
                                .into(),
                        ),
                    );
                }
                Access::Denied => {
                    wanted.insert(
                        (kind::DENIED_ACCESS, String::new()),
                        (
                            Severity::Critical,
                            "it responds 403 to everything: privileges removed, \
                             or dashboard IP outside the Source Networks"
                                .into(),
                        ),
                    );
                }
            }
        }

        if let Some(disks) = &o.disks {
            evaluated.push(kind::DISK);
            for (mount, pct) in disks {
                let g = if *pct >= s.disk_critical {
                    Severity::Critical
                } else if *pct >= s.disk_warning {
                    Severity::Warning
                } else {
                    continue;
                };
                wanted.insert(
                    (kind::DISK, mount.clone()),
                    (g, format!("{mount} at {}%", round(*pct))),
                );
            }
        }

        if let Some(samples) = o.memory.as_deref().filter(|c| !c.is_empty()) {
            evaluated.push(kind::MEMORY);
            let is_open = open.iter().any(|e| e.kind == kind::MEMORY);
            let last = samples.last().map(|c| c.1).unwrap_or_default();
            let above = start_series(samples, |v| v >= s.memory);
            let below = start_series(samples, |v| v < s.memory);
            let lasted =
                |started: Option<i64>| started.is_some_and(|t| now - t >= s.memory_duration);
            // Once open it stays open until it has been below the threshold for `memory_duration`;
            // when closed it opens only after `memory_duration` above the threshold.
            let should_be_open = if is_open {
                !lasted(below)
            } else {
                lasted(above)
            };
            if should_be_open {
                wanted.insert(
                    (kind::MEMORY, String::new()),
                    (
                        Severity::Warning,
                        format!(
                            "memory at {}% for at least {} minutes",
                            round(last),
                            s.memory_duration / 60
                        ),
                    ),
                );
            }
        }
    }

    if !unreachable && let Some(fw) = &o.firmware {
        updates(fw, s, now, &mut wanted, &mut evaluated);
    }

    if !unreachable && let Some(gw) = &o.gateway {
        use crate::gateway::Status;
        evaluated.push(kind::GATEWAY);
        for g in gw {
            let numbers = || {
                let mut p = Vec::new();
                if let Some(l) = g.latency {
                    p.push(format!("latency {l} ms"));
                }
                if let Some(x) = g.loss {
                    p.push(format!("loss {x}%"));
                }
                p.join(", ")
            };
            let (severity, d) = match g.state {
                Status::Down => (
                    Severity::Critical,
                    format!("{} down according to dpinger", g.name),
                ),
                Status::ForcedDown => (
                    Severity::Critical,
                    format!("{} forced down by the configuration", g.name),
                ),
                Status::Latency | Status::Loss | Status::LatencyLoss => (
                    Severity::Warning,
                    format!("{} degraded: {}", g.name, numbers()),
                ),
                _ => continue,
            };
            wanted.insert((kind::GATEWAY, g.name.clone()), (severity, d));
        }
    }

    for (t, state, before) in [
        (
            kind::LOST_DEVICES,
            &o.devices_privilege,
            "gave access to the devices",
        ),
        (
            kind::LOST_HAPROXY,
            &o.haproxy_privilege,
            "showed the published names",
        ),
    ] {
        if !unreachable && let Some(p) = state {
            evaluated.push(t);
            if p == "lost" {
                wanted.insert(
                    (t, String::new()),
                    (
                        Severity::Warning,
                        format!(
                            "the firewall {before} and now responds 403: ACL file removed \
                             by an update, or privilege removed from the group"
                        ),
                    ),
                );
            }
        }
    }

    if !unreachable && let Some(end) = o.cert_expiry {
        evaluated.push(kind::CERTIFICATE);
        let remaining = end - now;
        if remaining < s.certificate {
            let days = remaining.abs() / 86_400;
            let d = if remaining <= 0 {
                format!(
                    "the certificate expired {days} days ago: the firewall GUI \
                     and API still present it"
                )
            } else {
                format!(
                    "the certificate expires in {days} days: renew it, then \
                     approve the new fingerprint"
                )
            };
            wanted.insert((kind::CERTIFICATE, String::new()), (Severity::Warning, d));
        }
    }

    let mut delta = Vec::new();
    let mut severities: Vec<Severity> = Vec::new();
    for e in open {
        let managed = kind::MANAGED.contains(&e.kind.as_str());
        let frozen = unreachable && e.kind != kind::UNREACHABLE && e.kind != kind::FINGERPRINT;
        let fresh = evaluated.contains(&e.kind.as_str());
        if !managed || frozen || !fresh {
            severities.push(e.severity);
            continue;
        }
        let key = kind::MANAGED
            .iter()
            .find(|t| **t == e.kind)
            .map(|t| (*t, e.subject.clone()))
            .expect("managed kind");
        match wanted.remove(&key) {
            Some((g, details)) => {
                if g != e.severity || e.details.as_deref() != Some(&details) {
                    delta.push(Delta::Update {
                        id: e.id,
                        severity: g,
                        details,
                    });
                }
                severities.push(g);
            }
            None => delta.push(Delta::Close { id: e.id }),
        }
    }
    for ((t, subject), (severity, details)) in wanted {
        if unreachable && t != kind::UNREACHABLE && t != kind::FINGERPRINT {
            continue;
        }
        severities.push(severity);
        delta.push(Delta::Open {
            kind: t,
            subject,
            severity,
            details,
        });
    }
    let health = severities.into_iter().max().unwrap_or(Severity::Ok);
    (health, delta)
}

#[cfg(test)]
mod test {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn opened(id: i64, t: &str, subject: &str, g: Severity) -> OpenedEvent {
        OpenedEvent {
            id,
            kind: t.into(),
            subject: subject.into(),
            severity: g,
            details: None,
        }
    }

    fn healthy() -> Observation {
        Observation {
            access: Some(Access::Full),
            disks: Some(vec![("/".into(), 40.0)]),
            memory: Some(vec![(NOW, 50.0)]),
            ..Default::default()
        }
    }

    /// Samples every 30 s for `seconds`, all with value `v`, ending at NOW.
    fn series(seconds: i64, v: f64) -> Vec<(i64, f64)> {
        (0..=seconds / 30)
            .map(|i| (NOW - seconds + i * 30, v))
            .collect()
    }

    fn open(d: &[Delta]) -> Vec<(&str, &str, Severity)> {
        d.iter()
            .filter_map(|x| match x {
                Delta::Open {
                    kind,
                    subject,
                    severity,
                    ..
                } => Some((*kind, subject.as_str(), *severity)),
                _ => None,
            })
            .collect()
    }

    fn closed(d: &[Delta]) -> Vec<i64> {
        d.iter()
            .filter_map(|x| match x {
                Delta::Close { id } => Some(*id),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn all_ok() {
        let (g, d) = evaluate(&healthy(), &Thresholds::default(), &[], NOW);
        assert_eq!(g, Severity::Ok);
        assert!(d.is_empty());
    }

    #[test]
    fn disk_thresholds() {
        let s = Thresholds::default();
        // (usage, expected severity)
        for (pct, expected) in [
            (84.9, None),
            (85.0, Some(Severity::Warning)),
            (94.9, Some(Severity::Warning)),
            (95.0, Some(Severity::Critical)),
            (100.0, Some(Severity::Critical)),
        ] {
            let o = Observation {
                disks: Some(vec![("/var".into(), pct)]),
                ..healthy()
            };
            let (g, d) = evaluate(&o, &s, &[], NOW);
            assert_eq!(g, expected.unwrap_or(Severity::Ok), "{pct}%");
            assert_eq!(
                open(&d),
                expected
                    .map(|a| vec![("disk", "/var", a)])
                    .unwrap_or_default(),
                "{pct}%"
            );
        }
    }

    #[test]
    fn disk_changes_severity_and_recovers() {
        let s = Thresholds::default();
        let already = [opened(7, "disk", "/", Severity::Warning)];
        let o = Observation {
            disks: Some(vec![("/".into(), 96.0)]),
            ..healthy()
        };
        let (g, d) = evaluate(&o, &s, &already, NOW);
        assert_eq!(g, Severity::Critical);
        assert!(matches!(
            d.as_slice(),
            [Delta::Update {
                id: 7,
                severity: Severity::Critical,
                ..
            }]
        ));
        let (g, d) = evaluate(&healthy(), &s, &already, NOW);
        assert_eq!((g, closed(&d)), (Severity::Ok, vec![7]));
        // A disk that no longer appears closes its event.
        let other = [opened(8, "disk", "/mnt/usb", Severity::Warning)];
        assert_eq!(closed(&evaluate(&healthy(), &s, &other, NOW).1), vec![8]);
    }

    #[test]
    fn memory_has_a_10_minute_hysteresis() {
        let s = Thresholds::default();
        let with_memory = |c: Vec<(i64, f64)>| Observation {
            memory: Some(c),
            ..healthy()
        };
        // Above the threshold for nine and a half minutes: nothing yet.
        assert!(open(&evaluate(&with_memory(series(570, 95.0)), &s, &[], NOW).1).is_empty());
        // For 10 minutes: it opens.
        assert_eq!(
            open(&evaluate(&with_memory(series(600, 95.0)), &s, &[], NOW).1),
            vec![("memory", "", Severity::Warning)]
        );
        // One sample below the threshold in the middle restarts the count.
        let mut c = series(900, 95.0);
        c[20].1 = 80.0;
        assert!(open(&evaluate(&with_memory(c), &s, &[], NOW).1).is_empty());

        // Open: a single sample below the threshold does not close it; 10 minutes below do.
        let already = [opened(3, "memory", "", Severity::Warning)];
        let mut c = series(900, 95.0);
        c.push((NOW + 30, 70.0));
        let (g, d) = evaluate(&with_memory(c), &s, &already, NOW + 30);
        assert_eq!((g, closed(&d)), (Severity::Warning, vec![]));
        let (g, d) = evaluate(&with_memory(series(600, 70.0)), &s, &already, NOW);
        assert_eq!((g, closed(&d)), (Severity::Ok, vec![3]));
    }

    #[test]
    fn without_fresh_data_nothing_changes() {
        let s = Thresholds::default();
        let already = [
            opened(1, "disk", "/", Severity::Critical),
            opened(2, "memory", "", Severity::Warning),
        ];
        let o = Observation {
            access: Some(Access::Full),
            disks: None,
            memory: None,
            ..Default::default()
        };
        let (g, d) = evaluate(&o, &s, &already, NOW);
        assert_eq!(g, Severity::Critical);
        assert!(d.is_empty());
        // Not even at the first and second failed poll.
        for failed in [1, 2] {
            let o = Observation {
                failed_polls: failed,
                ..Default::default()
            };
            let (g, d) = evaluate(&o, &s, &already, NOW);
            assert_eq!(g, Severity::Critical);
            assert!(d.is_empty(), "{failed}");
        }
    }

    #[test]
    fn unreachable_freezes_the_other_events() {
        let s = Thresholds::default();
        let already = [
            opened(1, "disk", "/", Severity::Warning),
            opened(9, "gateway", "WAN", Severity::Critical),
        ];
        let o = Observation {
            failed_polls: 3,
            last_error: Some("timeout".into()),
            ..Default::default()
        };
        let (g, d) = evaluate(&o, &s, &already, NOW);
        assert_eq!(g, Severity::Unreachable);
        assert_eq!(open(&d), vec![("unreachable", "", Severity::Unreachable)]);
        assert!(matches!(&d[0], Delta::Open { details, .. }
            if details.contains("3 failed polls") && details.contains("timeout")));
        // Even if data did arrive, nothing opens or closes while the firewall is unreachable.
        let o = Observation {
            failed_polls: 4,
            ..healthy()
        };
        let with_unreachable = [
            opened(1, "disk", "/", Severity::Warning),
            opened(5, "unreachable", "", Severity::Unreachable),
        ];
        let (g, d) = evaluate(&o, &s, &with_unreachable, NOW);
        assert_eq!(g, Severity::Unreachable);
        // Only the text of its own event changes, because it counts the failed polls.
        assert!(matches!(&d[..], [Delta::Update { id: 5, details, .. }]
            if details.starts_with("4 failed polls")));
        // Reachable again: it closes, and the others resume.
        let (g, d) = evaluate(&healthy(), &s, &with_unreachable, NOW);
        assert_eq!(g, Severity::Ok);
        assert_eq!(closed(&d), vec![1, 5]);
    }

    #[test]
    fn limited_and_denied_access() {
        let s = Thresholds::default();
        let o = Observation {
            access: Some(Access::Limited),
            ..healthy()
        };
        let (g, d) = evaluate(&o, &s, &[], NOW);
        assert_eq!(
            (g, open(&d)),
            (
                Severity::Warning,
                vec![("limited_access", "", Severity::Warning)]
            )
        );
        let o = Observation {
            access: Some(Access::Denied),
            disks: None,
            memory: None,
            ..Default::default()
        };
        let (g, d) = evaluate(
            &o,
            &s,
            &[opened(4, "limited_access", "", Severity::Warning)],
            NOW,
        );
        assert_eq!(g, Severity::Critical);
        assert_eq!(open(&d), vec![("denied_access", "", Severity::Critical)]);
        assert_eq!(closed(&d), vec![4]);
    }

    #[test]
    fn blocked_is_critical_and_does_not_close_by_itself() {
        let s = Thresholds::default();
        let o = Observation {
            blocked: true,
            ..Default::default()
        };
        let (g, d) = evaluate(&o, &s, &[], NOW);
        assert_eq!(
            (g, open(&d)),
            (
                Severity::Critical,
                vec![("changed_fingerprint", "", Severity::Critical)]
            )
        );
        // It stays open while the firewall is blocked, even when unreachable.
        let already = [opened(2, "changed_fingerprint", "", Severity::Critical)];
        let o = Observation {
            blocked: true,
            failed_polls: 5,
            ..Default::default()
        };
        assert!(closed(&evaluate(&o, &s, &already, NOW).1).is_empty());
        // It closes when the firewall is no longer blocked (new fingerprint approved).
        assert_eq!(closed(&evaluate(&healthy(), &s, &already, NOW).1), vec![2]);
    }

    #[test]
    fn health_is_the_worst_open_event() {
        let s = Thresholds::default();
        let already = [opened(9, "gateway", "WAN", Severity::Critical)];
        let o = Observation {
            disks: Some(vec![("/".into(), 86.0)]),
            ..healthy()
        };
        let (g, _) = evaluate(&o, &s, &already, NOW);
        assert_eq!(
            g,
            Severity::Critical,
            "a gateway event without fresh data still counts for the health"
        );
        assert!(
            Severity::Unreachable > Severity::Critical
                && Severity::Critical > Severity::Warning
                && Severity::Warning > Severity::Ok
        );
    }

    fn fw(f: crate::firmware::Firmware, unknown_since: Option<i64>) -> crate::firmware::Saved {
        crate::firmware::Saved {
            firmware: f,
            read_at: NOW,
            unknown_since,
        }
    }

    fn details(d: &[Delta], t: &str) -> String {
        d.iter()
            .find_map(|x| match x {
                Delta::Open { kind, details, .. } if *kind == t => Some(details.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    #[test]
    fn updates_open_and_close() {
        use crate::firmware::{Firmware, Source, Status, from_info};
        let s = Thresholds::default();
        let base = Firmware {
            state: Status::Available,
            source: Source::Firmware,
            packages: Some(48),
            new_version: Some("26.7.9_1".into()),
            major: false,
            reboot: Some(true),
            last_check: Some(NOW - 3600),
            last_check_text: None,
            message: None,
        };
        let o = Observation {
            firmware: Some(fw(base.clone(), None)),
            ..healthy()
        };
        let (g, d) = evaluate(&o, &s, &[], NOW);
        assert_eq!(g, Severity::Warning);
        assert_eq!(open(&d), vec![(kind::UPDATES, "", Severity::Warning)]);
        assert_eq!(
            details(&d, kind::UPDATES),
            "48 packages to update, OPNsense 26.7.9_1; requires a reboot"
        );

        let already = [opened(1, kind::UPDATES, "", Severity::Warning)];
        // Unknown (no cache after a reboot): it stays as it is.
        let unknown = Firmware {
            state: Status::Unknown,
            last_check: None,
            ..base.clone()
        };
        let o = Observation {
            firmware: Some(fw(unknown, Some(NOW - 60))),
            ..healthy()
        };
        assert!(evaluate(&o, &s, &already, NOW).1.is_empty());
        // No updates: it closes.
        let o = Observation {
            firmware: Some(fw(
                Firmware {
                    state: Status::None,
                    packages: Some(0),
                    ..base.clone()
                },
                None,
            )),
            ..healthy()
        };
        assert_eq!(closed(&evaluate(&o, &s, &already, NOW).1), vec![1]);
        // Major upgrade and Limited access: different details.
        let o = Observation {
            firmware: Some(fw(
                Firmware {
                    major: true,
                    new_version: Some("26.1".into()),
                    packages: Some(3),
                    ..base.clone()
                },
                None,
            )),
            ..healthy()
        };
        assert_eq!(
            details(&evaluate(&o, &s, &[], NOW).1, kind::UPDATES),
            "major upgrade to 26.1 available; requires a reboot"
        );
        let o = Observation {
            firmware: Some(fw(from_info(Some(crate::firmware::TEXT_IN_WAITING)), None)),
            ..healthy()
        };
        let d = evaluate(&o, &s, &[], NOW).1;
        assert!(details(&d, kind::UPDATES).contains("Limited access"));
        assert!(
            !open(&d).iter().any(|a| a.0 == kind::CHECK_UPDATES),
            "with Limited access the age of the check is not known"
        );
    }

    #[test]
    fn last_check_too_old() {
        use crate::firmware::{Source, Status};
        let s = Thresholds::default();
        let firmware = |last: Option<i64>, state: Status| crate::firmware::Firmware {
            state,
            source: Source::Firmware,
            packages: None,
            new_version: None,
            major: false,
            reboot: None,
            last_check: last,
            last_check_text: None,
            message: None,
        };
        let o = |f, since| Observation {
            firmware: Some(fw(f, since)),
            ..healthy()
        };
        // 47 h: nothing; 49 h: Warning.
        assert!(
            evaluate(
                &o(firmware(Some(NOW - 47 * 3600), Status::None), None),
                &s,
                &[],
                NOW
            )
            .1
            .is_empty()
        );
        let d = evaluate(
            &o(firmware(Some(NOW - 49 * 3600), Status::None), None),
            &s,
            &[],
            NOW,
        )
        .1;
        assert_eq!(open(&d), vec![(kind::CHECK_UPDATES, "", Severity::Warning)]);
        assert!(details(&d, kind::CHECK_UPDATES).starts_with("last check 49 hours ago"));
        // No cache for more than 48 h: no check has filled it.
        let d = evaluate(
            &o(firmware(None, Status::Unknown), Some(NOW - 50 * 3600)),
            &s,
            &[],
            NOW,
        )
        .1;
        assert!(
            details(&d, kind::CHECK_UPDATES).starts_with("no update check for at least 50 hours")
        );
        // Missing for a short time: no event (normal after a reboot).
        assert!(
            evaluate(
                &o(firmware(None, Status::Unknown), Some(NOW - 3600)),
                &s,
                &[],
                NOW
            )
            .1
            .is_empty()
        );
        // A recent check closes the event.
        let already = [opened(4, kind::CHECK_UPDATES, "", Severity::Warning)];
        assert_eq!(
            closed(
                &evaluate(
                    &o(firmware(Some(NOW - 60), Status::None), None),
                    &s,
                    &already,
                    NOW
                )
                .1
            ),
            vec![4]
        );
        // Unreachable: frozen.
        let down = Observation {
            failed_polls: 3,
            firmware: None,
            ..healthy()
        };
        assert_eq!(
            closed(&evaluate(&down, &s, &already, NOW).1),
            Vec::<i64>::new()
        );
    }
}
