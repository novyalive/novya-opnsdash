//! Devices: presence on the firewalls' networks, from Hostwatch or from ARP/NDP.
//!
//! - Source: Hostwatch when it has `source == "discovery"` rows (25.7.11 or later with Hostwatch
//!   running); otherwise ARP (IPv4) plus NDP (IPv6). ARP is always read: its `permanent` entries
//!   give the MACs of the firewall's own interfaces, which are dropped everywhere.
//! - The dashboard keeps its own first and last sighting: first = minimum with `first_seen`,
//!   last = maximum with `last_seen` (Hostwatch since 26.1).
//! - Devices from the first successful poll are the baseline and are never "New".
//! - Online = last seen within 30 min; New = first seen in the last 24 h.
//! - Retention: 90 days after the last sighting.

use crate::opnsense::values;
use serde::Serialize;
use serde_json::Value;
use sqlx::{SqliteConnection, SqlitePool};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const ONLINE: i64 = 30 * 60;
pub const FRESH: i64 = 24 * 3600;
pub const RETENTION: i64 = 90 * 86_400;
/// How often devices are read again, in seconds.
pub const INTERVAL: i64 = 5 * 60;

/// An ARP or NDP row.
#[derive(Debug, Clone, PartialEq)]
pub struct Near {
    pub mac: String,
    pub ip: String,
    /// Device (hn0, igc1): needed to translate Hostwatch's `interface_name` on 25.7.11.
    pub device: String,
    pub interface: String,
    pub vendor: Option<String>,
    /// `hostname` from ARP (only with ISC).
    pub name: Option<String>,
    pub permanent: bool,
}

/// A Hostwatch row.
#[derive(Debug, Clone, PartialEq)]
pub struct RowHostwatch {
    pub discovery: bool,
    pub interface: String,
    pub mac: String,
    pub ip: String,
    pub vendor: Option<String>,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hostwatch {
    pub rows: Vec<RowHostwatch>,
    /// `total > rowCount`: the list is truncated (ADR 0001).
    pub truncated: bool,
}

fn mac(v: &Value, field: &str) -> Option<String> {
    let m = values::text(v, field)?.trim().to_ascii_lowercase();
    // "(incomplete)", empty or all zeros: no device.
    let valid = m.len() == 17 && m.split(':').count() == 6 && m != "00:00:00:00:00:00";
    valid.then_some(m)
}

fn not_empty(v: &Value, field: &str) -> Option<String> {
    values::text(v, field)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "?")
}

fn rows(v: &Value) -> &[Value] {
    v.as_array()
        .or_else(|| v.get("rows").and_then(Value::as_array))
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// `get_arp`: `[{mac, ip, intf, permanent, manufacturer, hostname, intf_description}]`.
pub fn from_arp(v: &Value) -> Vec<Near> {
    rows(v)
        .iter()
        .filter_map(|r| {
            let device = values::text(r, "intf").unwrap_or_default();
            Some(Near {
                mac: mac(r, "mac")?,
                ip: not_empty(r, "ip")?,
                interface: not_empty(r, "intf_description").unwrap_or_else(|| device.clone()),
                device,
                vendor: not_empty(r, "manufacturer"),
                name: not_empty(r, "hostname"),
                permanent: values::boolean(r, "permanent").unwrap_or(false),
            })
        })
        .collect()
}

/// `get_ndp`: like ARP, with the scope in link-local addresses (`fe80::1%hn0`).
pub fn from_ndp(v: &Value) -> Vec<Near> {
    rows(v)
        .iter()
        .filter_map(|r| {
            let device = values::text(r, "intf").unwrap_or_default();
            let ip = not_empty(r, "ip")?;
            Some(Near {
                mac: mac(r, "mac")?,
                ip: ip.split('%').next().unwrap_or(&ip).to_owned(),
                interface: not_empty(r, "intf_description").unwrap_or_else(|| device.clone()),
                device,
                vendor: not_empty(r, "manufacturer"),
                name: None,
                permanent: false,
            })
        })
        .collect()
}

/// "2026-11-15T15:45:08Z" (26.7) or "2026-11-15 14:57:50" (26.1), in UTC.
pub fn parse_hostwatch_date(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z');
    let (d, t) = s.split_once(['T', ' '])?;
    let d: Vec<i64> = d
        .split('-')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    let t: Vec<i64> = t
        .split(':')
        .map(|x| x.split('.').next().and_then(|y| y.parse().ok()))
        .collect::<Option<_>>()?;
    match (d.as_slice(), t.as_slice()) {
        ([y, m, d], [h, mi, se])
            if (1970..=9999).contains(y)
                && (1..=12).contains(m)
                && (1..=31).contains(d)
                && (0..=23).contains(h)
                && (0..=59).contains(mi)
                && (0..=60).contains(se) =>
        {
            Some(crate::clock::epoch(*y, *m, *d, *h, *mi, *se))
        }
        _ => None,
    }
}

/// `hostdiscovery/service/search`: `{total, rowCount, rows: [{source, interface_name,
/// ether_address, ip_address, organization_name, first_seen?, last_seen?}]}`.
pub fn from_hostwatch(v: &Value) -> Option<Hostwatch> {
    let rows = v.get("rows")?.as_array()?;
    let total = values::integer(v, "total").unwrap_or(rows.len() as i64);
    let page = values::integer(v, "rowCount").unwrap_or(rows.len() as i64);
    Some(Hostwatch {
        truncated: page >= 0 && total > page,
        rows: rows
            .iter()
            .filter_map(|r| {
                Some(RowHostwatch {
                    discovery: values::text(r, "source").as_deref() == Some("discovery"),
                    interface: values::text(r, "interface_name").unwrap_or_default(),
                    mac: mac(r, "ether_address")?,
                    ip: not_empty(r, "ip_address")?,
                    vendor: not_empty(r, "organization_name"),
                    first: values::text(r, "first_seen")
                        .as_deref()
                        .and_then(parse_hostwatch_date),
                    last: values::text(r, "last_seen")
                        .as_deref()
                        .and_then(parse_hostwatch_date),
                })
            })
            .collect(),
    })
}

/// A device seen in this poll.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub mac: String,
    pub ip: String,
    pub interface: String,
    pub vendor: Option<String>,
    pub name: Option<String>,
    /// Hostwatch's `first_seen`, if any.
    pub first: Option<i64>,
    /// Hostwatch's `last_seen`; `None` = seen right now (ARP/NDP, or Hostwatch on 25.7.11).
    pub last: Option<i64>,
    /// From leases and reservations.
    pub kind: Kind,
    pub expiry: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Presences {
    pub seen: Vec<Seen>,
    pub source: &'static str,
    pub truncated: bool,
}

/// Merges the sources of one poll (pure function, see the module comment).
pub fn presences(
    arp: &[Near],
    ndp: &[Near],
    hostwatch: Option<&Hostwatch>,
    lease: &[Lease],
    reservations: &[Reservation],
) -> Presences {
    let of_firewall: HashSet<&str> = arp
        .iter()
        .filter(|v| v.permanent)
        .map(|v| v.mac.as_str())
        .collect();
    let descriptions: HashMap<&str, &str> = arp
        .iter()
        .chain(ndp)
        .filter(|v| !v.device.is_empty())
        .map(|v| (v.device.as_str(), v.interface.as_str()))
        .collect();
    let mut seen: BTreeMap<(String, String), Seen> = BTreeMap::new();
    let mut add = |v: Seen| {
        if of_firewall.contains(v.mac.as_str()) {
            return;
        }
        seen.entry((v.mac.clone(), v.ip.clone()))
            .and_modify(|e| {
                e.first = match (e.first, v.first) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                e.last = match (e.last, v.last) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None, // one of the two has seen it right now
                };
                e.name = e.name.take().or(v.name.clone());
                e.vendor = e.vendor.take().or(v.vendor.clone());
            })
            .or_insert(v);
    };
    let hw = hostwatch.filter(|h| h.rows.iter().any(|r| r.discovery));
    let (source, truncated) = match hw {
        Some(h) => {
            for r in h.rows.iter().filter(|r| r.discovery) {
                add(Seen {
                    mac: r.mac.clone(),
                    ip: r.ip.clone(),
                    interface: descriptions
                        .get(r.interface.as_str())
                        .map(|d| (*d).to_owned())
                        .unwrap_or_else(|| r.interface.clone()),
                    vendor: r.vendor.clone(),
                    name: None,
                    first: r.first,
                    last: r.last,
                    kind: Kind::Static,
                    expiry: None,
                });
            }
            ("hostwatch", h.truncated)
        }
        None => {
            for v in arp.iter().filter(|v| !v.permanent).chain(ndp) {
                add(Seen {
                    mac: v.mac.clone(),
                    ip: v.ip.clone(),
                    interface: v.interface.clone(),
                    vendor: v.vendor.clone(),
                    name: v.name.clone(),
                    first: None,
                    last: None,
                    kind: Kind::Static,
                    expiry: None,
                });
            }
            ("arp-ndp", false)
        }
    };
    // The ARP name (ISC) counts even when the presence comes from Hostwatch.
    for v in arp.iter().filter(|v| v.name.is_some()) {
        if let Some(e) = seen.get_mut(&(v.mac.clone(), v.ip.clone())) {
            e.name = e.name.take().or(v.name.clone());
        }
    }
    // Leases and reservations: address type, expiry, name (from the lease first, then from ARP).
    let index = Index::new(lease, reservations);
    for v in seen.values_mut() {
        let (kind, name, expiry) = index.classify(&v.mac, &v.ip);
        v.kind = kind;
        v.expiry = expiry;
        v.name = name.or(v.name.take());
    }
    Presences {
        seen: seen.into_values().collect(),
        source,
        truncated,
    }
}

/// A device as the dashboard stores it.
#[derive(Debug, Clone, PartialEq)]
pub struct Saved {
    pub mac: String,
    pub ip: String,
    pub interface: String,
    pub vendor: Option<String>,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub expiry: Option<i64>,
    pub first: i64,
    pub last: i64,
    pub base: bool,
}

/// Updates the sightings (pure function): returns the new or changed devices.
/// `base` = this is the firewall's first successful poll.
pub fn merge(
    before: &HashMap<(String, String), Saved>,
    p: &Presences,
    now: i64,
    base: bool,
) -> Vec<Saved> {
    p.seen
        .iter()
        .map(|v| {
            let last_seen = v.last.unwrap_or(now).min(now);
            let first_seen = v.first.unwrap_or(now).min(last_seen);
            match before.get(&(v.mac.clone(), v.ip.clone())) {
                Some(s) => Saved {
                    interface: v.interface.clone(),
                    vendor: v.vendor.clone().or(s.vendor.clone()),
                    name: v.name.clone().or(s.name.clone()),
                    kind: Some(v.kind.code().to_owned()),
                    expiry: v.expiry,
                    first: s.first.min(first_seen),
                    last: s.last.max(last_seen),
                    ..s.clone()
                },
                None => Saved {
                    mac: v.mac.clone(),
                    ip: v.ip.clone(),
                    interface: v.interface.clone(),
                    vendor: v.vendor.clone(),
                    name: v.name.clone(),
                    kind: Some(v.kind.code().to_owned()),
                    expiry: v.expiry,
                    first: first_seen,
                    last: last_seen,
                    base,
                },
            }
        })
        .filter(|n| before.get(&(n.mac.clone(), n.ip.clone())) != Some(n))
        .collect()
}

pub fn online(last: i64, now: i64) -> bool {
    now - last <= ONLINE
}

pub fn is_new(first: i64, base: bool, now: i64) -> bool {
    !base && now - first <= FRESH
}

/// Whether devices are due: never read, or `INTERVAL` seconds have passed.
pub async fn from_read(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
) -> anyhow::Result<bool> {
    let read: Option<Option<i64>> =
        sqlx::query_scalar("SELECT devices_read_at FROM firewall WHERE id = ?")
            .bind(firewall_id)
            .fetch_optional(&mut *c)
            .await?;
    Ok(read.flatten().is_none_or(|t| now - t >= INTERVAL))
}

/// Saves a successful poll of the devices.
pub async fn save(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
    p: &Presences,
) -> anyhow::Result<()> {
    let base: Option<i64> = sqlx::query_scalar("SELECT devices_base_at FROM firewall WHERE id = ?")
        .bind(firewall_id)
        .fetch_one(&mut *c)
        .await?;
    type R = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i64>,
        i64,
        i64,
        bool,
    );
    let before: HashMap<(String, String), Saved> = sqlx::query_as::<_, R>(
        "SELECT mac, ip, interface, vendor, name, address_kind, lease_expiry, first, last, base
           FROM device WHERE firewall_id = ?",
    )
    .bind(firewall_id)
    .fetch_all(&mut *c)
    .await?
    .into_iter()
    .map(
        |(mac, ip, interface, vendor, name, kind, expiry, first, last, base)| {
            (
                (mac.clone(), ip.clone()),
                Saved {
                    mac,
                    ip,
                    interface,
                    vendor,
                    name,
                    kind,
                    expiry,
                    first,
                    last,
                    base,
                },
            )
        },
    )
    .collect();
    for d in merge(&before, p, now, base.is_none()) {
        sqlx::query(
            "INSERT INTO device (firewall_id, mac, ip, interface, vendor, name, address_kind,
                                      lease_expiry, first, last, base)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (firewall_id, mac, ip) DO UPDATE SET interface = excluded.interface,
                vendor = excluded.vendor, name = excluded.name,
                address_kind = excluded.address_kind, lease_expiry = excluded.lease_expiry,
                first = excluded.first, last = excluded.last",
        )
        .bind(firewall_id)
        .bind(&d.mac)
        .bind(&d.ip)
        .bind(&d.interface)
        .bind(&d.vendor)
        .bind(&d.name)
        .bind(&d.kind)
        .bind(d.expiry)
        .bind(d.first)
        .bind(d.last)
        .bind(d.base)
        .execute(&mut *c)
        .await?;
    }
    sqlx::query(
        "UPDATE firewall SET devices_read_at = ?1, devices_base_at = COALESCE(devices_base_at, ?1),
                devices_source = ?2, devices_truncated = ?3 WHERE id = ?4",
    )
    .bind(now)
    .bind(p.source)
    .bind(p.truncated)
    .bind(firewall_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Updates the Devices privilege after a read: 200 → enabled; 403 → lost if it used to answer,
/// otherwise not enabled. Returns the new state.
pub async fn update_privilege(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
    answers: bool,
) -> anyhow::Result<String> {
    let state: String = sqlx::query_scalar(
        "UPDATE firewall SET devices_privilege = CASE
             WHEN ?1 THEN 'enabled'
             WHEN devices_privilege IN ('enabled', 'lost') THEN 'lost'
             ELSE 'not_enabled' END,
             devices_read_at = ?2
          WHERE id = ?3 RETURNING devices_privilege",
    )
    .bind(answers)
    .bind(now)
    .bind(firewall_id)
    .fetch_one(&mut *c)
    .await?;
    Ok(state)
}

/// Deletes devices not seen for 90 days.
pub async fn retention(c: &mut SqliteConnection, now: i64) -> anyhow::Result<u64> {
    Ok(sqlx::query("DELETE FROM device WHERE last < ?")
        .bind(now - RETENTION)
        .execute(&mut *c)
        .await?
        .rows_affected())
}

#[derive(Debug, Serialize)]
pub struct DeviceList {
    pub firewall_id: i64,
    pub firewall: String,
    pub site: Option<String>,
    pub mac: String,
    pub ip: String,
    pub interface: String,
    pub vendor: Option<String>,
    pub name: Option<String>,
    /// static / dhcp / reserved
    pub kind: String,
    pub lease_expiry: Option<i64>,
    pub first: i64,
    pub last: i64,
    pub online: bool,
    pub is_new: bool,
}

#[derive(sqlx::FromRow)]
struct RowList {
    firewall_id: i64,
    firewall: String,
    site: Option<String>,
    mac: String,
    ip: String,
    interface: String,
    vendor: Option<String>,
    name: Option<String>,
    kind: String,
    lease_expiry: Option<i64>,
    first: i64,
    last: i64,
    base: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct FirewallState {
    pub id: i64,
    pub name: String,
    pub privilege: Option<String>,
    pub source: Option<String>,
    pub truncated: bool,
    pub read_at: Option<i64>,
    /// enabled / not_enabled / lost / without_plugin: published names depend on it.
    pub haproxy_privilege: Option<String>,
    /// The list of published names was cut: the configuration is too large.
    pub incomplete_names: bool,
}

/// Devices of the whole fleet or of one firewall, with each firewall's privilege state.
pub async fn list(
    db: &SqlitePool,
    firewall_id: Option<i64>,
    now: i64,
) -> anyhow::Result<(Vec<DeviceList>, Vec<FirewallState>)> {
    let rows = sqlx::query_as::<_, RowList>(
        "SELECT d.firewall_id, f.name AS firewall, i.name AS site, d.mac, d.ip, d.interface,
                d.vendor, d.name, COALESCE(d.address_kind, 'static') AS kind, d.lease_expiry,
                d.first, d.last, d.base
           FROM device d JOIN firewall f ON f.id = d.firewall_id
           LEFT JOIN site i ON i.id = f.site_id
          WHERE ?1 IS NULL OR d.firewall_id = ?1
          ORDER BY d.last DESC, d.ip",
    )
    .bind(firewall_id)
    .fetch_all(db)
    .await?;
    let states = sqlx::query_as::<_, FirewallState>(
        "SELECT id, name, devices_privilege AS privilege, devices_source AS source,
                COALESCE(devices_truncated, 0) AS truncated, devices_read_at AS read_at,
                haproxy_privilege, haproxy_incomplete AS incomplete_names
           FROM firewall WHERE ?1 IS NULL OR id = ?1 ORDER BY name",
    )
    .bind(firewall_id)
    .fetch_all(db)
    .await?;
    Ok((
        rows.into_iter()
            .map(|r| DeviceList {
                online: online(r.last, now),
                is_new: is_new(r.first, r.base, now),
                firewall_id: r.firewall_id,
                firewall: r.firewall,
                site: r.site,
                mac: r.mac,
                ip: r.ip,
                interface: r.interface,
                vendor: r.vendor,
                name: r.name,
                kind: r.kind,
                lease_expiry: r.lease_expiry,
                first: r.first,
                last: r.last,
            })
            .collect(),
        states,
    ))
}

// ---------------------------------------------------------------------------------------
// Leases and reservations: name, expiry and address type.

/// Address type: no lease, dynamic lease, lease with a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Static,
    Dhcp,
    Reserved,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dhcp => "dhcp",
            Self::Reserved => "reserved",
        }
    }
}

/// A Kea, Dnsmasq or ISC lease.
#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    pub mac: Option<String>,
    pub ip: String,
    pub name: Option<String>,
    pub expiry: Option<i64>,
    pub reserved: bool,
}

/// A configured reservation (Kea, Dnsmasq static hosts): gives the name and "Reserved".
#[derive(Debug, Clone, PartialEq)]
pub struct Reservation {
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub name: Option<String>,
}

/// `is_reserved`: `[]`, `["hwaddr"]`, `"0"`, `"1"`.
fn reserved(r: &Value) -> bool {
    let from_field = match r.get("is_reserved") {
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => values::boolean(r, "is_reserved").unwrap_or(false),
        None => false,
    };
    from_field || values::text(r, "lease_type").as_deref() == Some("static")
}

/// A host name without the trailing dot: Kea writes v6 lease names as FQDNs (`nvr.`).
fn host_name(r: &Value, field: &str) -> Option<String> {
    not_empty(r, field)
        .map(|n| n.trim_end_matches('.').to_owned())
        .filter(|n| !n.is_empty())
}

/// Kea (`leases4/search`, `leases6/search`) and Dnsmasq (`leases/search`): same fields. For v6
/// Kea only gives the DUID and leaves `hwaddr` empty: those leases are matched by IP.
pub fn from_lease_kea_dnsmasq(v: &Value) -> Vec<Lease> {
    rows(v)
        .iter()
        .filter_map(|r| {
            Some(Lease {
                mac: mac(r, "hwaddr"),
                ip: not_empty(r, "address")?,
                name: host_name(r, "hostname").or_else(|| host_name(r, "client-hostname")),
                // Up to year 9999: beyond that the browser cannot show the date.
                expiry: values::integer(r, "expire").filter(|e| (1..=253_402_300_799).contains(e)),
                reserved: reserved(r),
            })
        })
        .collect()
}

/// "2026/11/16 15:23:13" in the firewall's time zone (treated as UTC: off by a few hours).
fn parse_isc_date(s: &str) -> Option<i64> {
    parse_hostwatch_date(&s.replace('/', "-"))
}

/// ISC (`dhcpv4/leases/search_lease`, `dhcpv6/...`): `type` static|dynamic, `ends`.
pub fn from_lease_isc(v: &Value) -> Vec<Lease> {
    rows(v)
        .iter()
        .filter_map(|r| {
            Some(Lease {
                mac: mac(r, "mac"),
                ip: not_empty(r, "address")?,
                name: not_empty(r, "hostname").or_else(|| not_empty(r, "client-hostname")),
                expiry: values::text(r, "ends").as_deref().and_then(parse_isc_date),
                reserved: values::text(r, "type").as_deref() == Some("static"),
            })
        })
        .collect()
}

/// Kea reservations (`search_reservation`): `hw_address`, `ip_address`, `hostname`.
pub fn from_reservations_kea(v: &Value) -> Vec<Reservation> {
    rows(v)
        .iter()
        .map(|r| Reservation {
            mac: mac(r, "hw_address"),
            ip: not_empty(r, "ip_address"),
            name: not_empty(r, "hostname").or_else(|| not_empty(r, "description")),
        })
        .filter(|p| p.mac.is_some() || p.ip.is_some())
        .collect()
}

/// Dnsmasq static hosts (`settings/search_host`): `hwaddr`, `ip`, `host`.
pub fn from_host_dnsmasq(v: &Value) -> Vec<Reservation> {
    rows(v)
        .iter()
        .map(|r| Reservation {
            mac: mac(r, "hwaddr"),
            ip: not_empty(r, "ip"),
            name: not_empty(r, "host"),
        })
        .filter(|p| p.mac.is_some() || p.ip.is_some())
        .collect()
}

/// Leases and reservations by MAC and by IP: scanning them all for every device, with tens of
/// thousands of rows, would block the poller for minutes.
struct Index<'a> {
    lease: &'a [Lease],
    reservations: &'a [Reservation],
    lease_mac_ip: Positions<(&'a str, &'a str)>,
    lease_mac: Positions<&'a str>,
    lease_ip: Positions<&'a str>,
    reservation_mac: Positions<&'a str>,
    reservation_ip: Positions<&'a str>,
}

type Positions<K> = HashMap<K, Vec<usize>>;

/// How many rows are considered per key: a MAC with thousands of leases is not real.
const PER_KEY: usize = 32;

fn put<K: std::hash::Hash + Eq>(m: &mut Positions<K>, k: K, n: usize) {
    let e = m.entry(k).or_default();
    if e.len() < PER_KEY {
        e.push(n);
    }
}

/// The rows found, in the order the firewall sent them: `classify` depends on it.
fn in_order<T: Clone>(rows: &[T], found: &[Option<&Vec<usize>>]) -> Vec<T> {
    let mut n: Vec<usize> = found
        .iter()
        .flatten()
        .flat_map(|v| v.iter().copied())
        .collect();
    n.sort_unstable();
    n.dedup();
    n.into_iter().map(|i| rows[i].clone()).collect()
}

impl<'a> Index<'a> {
    fn new(lease: &'a [Lease], reservations: &'a [Reservation]) -> Self {
        let mut i = Self {
            lease,
            reservations,
            lease_mac_ip: HashMap::new(),
            lease_mac: HashMap::new(),
            lease_ip: HashMap::new(),
            reservation_mac: HashMap::new(),
            reservation_ip: HashMap::new(),
        };
        for (n, l) in lease.iter().enumerate() {
            match l.mac.as_deref() {
                Some(m) => {
                    put(&mut i.lease_mac_ip, (m, l.ip.as_str()), n);
                    put(&mut i.lease_mac, m, n);
                }
                None => put(&mut i.lease_ip, l.ip.as_str(), n),
            }
        }
        for (n, p) in reservations.iter().enumerate() {
            match (p.mac.as_deref(), p.ip.as_deref()) {
                (Some(m), _) => put(&mut i.reservation_mac, m, n),
                (None, Some(ip)) => put(&mut i.reservation_ip, ip, n),
                (None, None) => {}
            }
        }
        i
    }

    fn classify(&self, mac_: &str, ip: &str) -> (Kind, Option<String>, Option<i64>) {
        let lease = in_order(
            self.lease,
            &[
                self.lease_mac_ip.get(&(mac_, ip)),
                self.lease_mac.get(mac_),
                self.lease_ip.get(ip),
            ],
        );
        let reservations = in_order(
            self.reservations,
            &[self.reservation_mac.get(mac_), self.reservation_ip.get(ip)],
        );
        classify(mac_, ip, &lease, &reservations)
    }
}

/// Address type, name and expiry of a device (pure function): leases are matched by MAC, or by
/// IP when they have no MAC (DHCPv6). A lease with a reservation makes the device Reserved.
pub fn classify(
    mac_: &str,
    ip: &str,
    lease: &[Lease],
    reservations: &[Reservation],
) -> (Kind, Option<String>, Option<i64>) {
    let its: Vec<&Lease> = lease
        .iter()
        .filter(|l| match &l.mac {
            Some(m) => m == mac_,
            None => l.ip == ip,
        })
        .collect();
    let reserved: Vec<&Reservation> = reservations
        .iter()
        .filter(|p| {
            p.mac.as_deref() == Some(mac_) || (p.mac.is_none() && p.ip.as_deref() == Some(ip))
        })
        .collect();
    let kind = if its.iter().any(|l| l.reserved) || (!its.is_empty() && !reserved.is_empty()) {
        Kind::Reserved
    } else if !its.is_empty() {
        Kind::Dhcp
    } else {
        Kind::Static
    };
    // The lease with the same IP comes before the others with the same MAC.
    let best = its.iter().find(|l| l.ip == ip).or(its.first());
    let name = best
        .and_then(|l| l.name.clone())
        .or_else(|| its.iter().find_map(|l| l.name.clone()))
        .or_else(|| reserved.iter().find_map(|p| p.name.clone()));
    let expiry = if kind == Kind::Static {
        None
    } else {
        best.and_then(|l| l.expiry)
    };
    (kind, name, expiry)
}

#[cfg(test)]
mod index_tests {
    use super::*;

    /// The index must give the same result as a scan of all the rows.
    #[test]
    fn index_gives_the_same_result_as_a_full_scan() {
        let mac = [None, Some("aa:aa:aa:aa:aa:aa"), Some("bb:bb:bb:bb:bb:bb")];
        let ip = ["10.0.0.1", "10.0.0.2", "10.0.0.3"];
        // Fixed generator: every iteration combines rows in a different order.
        let mut seed = 7u64;
        let mut n = |max: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % max
        };
        let mut kinds = std::collections::HashSet::new();
        for _ in 0..3_000 {
            let lease: Vec<Lease> = (0..n(6))
                .map(|k| Lease {
                    mac: mac[n(3)].map(str::to_owned),
                    ip: ip[n(3)].into(),
                    name: (n(2) == 0).then(|| format!("lease{k}")),
                    reserved: n(5) == 0,
                    expiry: (n(2) == 0).then_some(k as i64 + 1),
                })
                .collect();
            let reservations: Vec<Reservation> = (0..n(4))
                .map(|k| Reservation {
                    mac: mac[n(3)].map(str::to_owned),
                    ip: (n(3) > 0).then(|| ip[n(3)].to_owned()),
                    name: (n(2) == 0).then(|| format!("reservation{k}")),
                })
                .collect();
            let index = Index::new(&lease, &reservations);
            for m in mac.iter().flatten() {
                for i in ip {
                    let expected = classify(m, i, &lease, &reservations);
                    assert_eq!(
                        index.classify(m, i),
                        expected,
                        "{m} {i} {lease:?} {reservations:?}"
                    );
                    kinds.insert(format!("{:?}", expected.0));
                }
            }
        }
        assert_eq!(kinds.len(), 3, "the test covers every address type");
    }
}
