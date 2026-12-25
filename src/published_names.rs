//! Published names (ADR 0006): the FQDNs that a firewall's HAProxy routes to an internal address.
//!
//! - Source: `haproxy/export/config`, the *staging* configuration of os-haproxy. After a change
//!   that was not applied it may differ from the running one.
//! - The text contains secrets (`userlist`, `stats auth`): it stays inside
//!   `Client::published_names`. Only names, addresses and ports leave this module, each one
//!   strictly validated: a parsing error cannot let a secret through.
//! - Every successful read rewrites the firewall's whole list. Without the privilege (403) or
//!   without the plugin (404) the list is emptied.

use crate::{
    devices::{DeviceList, FirewallState},
    opnsense::Error,
};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::IpAddr,
};

/// How often the configuration is read again, in seconds: it rarely changes and it is large.
pub const INTERVAL: i64 = 15 * 60;

/// Limits per firewall: a real configuration has a few dozen names, but the text comes from a
/// firewall that may be compromised. Steps are comparisons and combinations
/// (names × ports × servers).
const MAX_NAMES: usize = 5_000;
const MAX_STEPS: usize = 1_000_000;

/// Which names reach a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// One precise name.
    Exact,
    /// Every name with this ending: `*.k8s.example.test`.
    Suffix,
    /// Any other name (`default_backend`): `*`.
    Default,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Suffix => "suffix",
            Self::Default => "default",
        }
    }

    fn from_code(c: &str) -> Self {
        match c {
            "exact" => Self::Exact,
            "suffix" => Self::Suffix,
            _ => Self::Default,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PublishedName {
    pub name: String,
    pub kind: Kind,
    /// Port HAProxy listens on.
    pub port: u16,
    /// `https://<name>` can be opened: exact name, HTTP frontend with TLS on port 443.
    pub web: bool,
    /// Server address: an IP in canonical form, or a name if HAProxy resolves it itself.
    pub address: String,
    pub server_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Extracted {
    pub names: Vec<PublishedName>,
    /// One of the limits was reached: the list is not complete.
    pub incomplete: bool,
}

/// The names recognised in an `acl`.
struct Criterion {
    suffix: bool,
    values: Vec<String>,
}

impl Criterion {
    /// Does `name` (or every name with that ending, if it is a suffix) satisfy this `acl`?
    fn holds(&self, name: &str, suffix: bool) -> bool {
        self.values.iter().any(|v| {
            if self.suffix {
                name.ends_with(v.as_str())
            } else {
                !suffix && name == v
            }
        })
    }
}

/// An `acl`: lines with the same name are alternatives.
#[derive(Default)]
struct Acl {
    criteria: Vec<Criterion>,
    /// Total number of values: tells what a condition costs before paying for it.
    values: usize,
}

#[derive(Default)]
struct Frontend<'a> {
    /// (port, TLS)
    ports: BTreeSet<(u16, bool)>,
    http: bool,
    acl: HashMap<&'a str, Acl>,
    /// (backend, condition)
    rules: Vec<(&'a str, Vec<&'a str>)>,
}

type Server = (String, Option<u16>);

enum Section<'a> {
    Frontend(Frontend<'a>),
    Backend(&'a str),
    Other,
}

/// A lowercase DNS name, without the port (`name:8443`) or the trailing dot. Only letters,
/// digits, `-` and `_`: anything else is not a name.
fn dns_name(v: &str) -> Option<String> {
    let v = match v.rsplit_once(':') {
        Some((n, p)) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => n,
        _ => v,
    };
    let v = v.strip_suffix('.').unwrap_or(v);
    let valid = v.len() <= 253
        && v.split('.').all(|e| {
            (1..=63).contains(&e.len())
                && e.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
        && v.parse::<IpAddr>().is_err();
    valid.then(|| v.to_ascii_lowercase())
}

/// The name `acl`s written by os-haproxy: `hdr(host)`, `hdr_end(host)`, `req.ssl_sni` (also with
/// `-m end`) and `ssl_fc_sni`. Browsers send the name in lowercase: without `-i` a value with an
/// uppercase letter never matches, and it is skipped. The others (prefix, substring, regex, other
/// headers, paths) and names read from a file (`-f`) cannot be listed: `None`.
fn criterion(words: &[&str]) -> Option<Criterion> {
    let (first, rest) = words.split_first()?;
    let mut suffix = match first.to_ascii_lowercase().as_str() {
        "hdr(host)" | "req.ssl_sni" | "ssl_fc_sni" => false,
        "hdr_end(host)" => true,
        _ => return None,
    };
    let mut values = Vec::new();
    let mut ignore_case = false;
    let mut rest = rest.iter();
    while let Some(p) = rest.next() {
        match *p {
            "-i" => ignore_case = true,
            "-m" => match *rest.next()? {
                "str" => {}
                "end" => suffix = true,
                _ => return None,
            },
            "-f" => {
                rest.next();
            }
            v if v.starts_with('-') => return None,
            v if !ignore_case && v.bytes().any(|c| c.is_ascii_uppercase()) => {}
            v if suffix => {
                let (dot, n) = match v.strip_prefix('.') {
                    Some(n) => (".", n),
                    None => ("", v),
                };
                values.extend(dns_name(n).map(|n| format!("{dot}{n}")));
            }
            v => values.extend(dns_name(v)),
        }
    }
    (!values.is_empty()).then_some(Criterion { suffix, values })
}

/// Port of a `bind`: `10.0.0.1:443`, `*:443`, `:::443`, `quic4@10.0.0.1:443`. For a range
/// (`:8000-8010`) the first one is kept. A Unix socket has no port.
fn bind_port(address: &str) -> Option<u16> {
    let (_, port) = address.rsplit_once(':')?;
    port.split('-').next()?.parse().ok().filter(|p| *p > 0)
}

/// Address of a `server`: the port is what follows the last `:`, as in HAProxy, even for IPv6
/// without brackets (`fd00::40:8006`). `None` for Unix sockets.
fn server_address(v: &str) -> Option<Server> {
    let v = match v.split_once('@') {
        Some(("ipv4" | "ipv6", r)) => r,
        Some(_) => return None,
        None => v,
    };
    let (host, port) = match v.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p > 0)),
        None => (v, None),
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<IpAddr>() {
        // 0.0.0.0: "the address the client connected to", not a server.
        Ok(ip) if ip.is_unspecified() => None,
        Ok(ip) => Some((ip.to_string(), port)),
        Err(_) => dns_name(host).map(|n| (n, port)),
    }
}

/// Is it the firewall itself (`127.0.0.1`: the GUI, AdGuard) rather than a host on the network?
pub fn is_firewall_itself(address: &str) -> bool {
    address == "localhost" || address.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The names a condition lets through. Terms separated by `||` are alternatives; within a term
/// every `acl` must hold: if two are on the name, only the names satisfying both remain. Negated
/// `acl`s and those on something else (path, source) give no names but remove none: the name
/// still leads to that backend, at least in part.
fn names_of(
    condition: &[&str],
    acl: &HashMap<&str, Acl>,
    steps: &mut usize,
) -> Option<BTreeSet<(String, Kind)>> {
    let mut out = BTreeSet::new();
    let default = || ("*".to_owned(), Kind::Default);
    let alternatives = match condition.split_first() {
        None => {
            // `default_backend`, or `use_backend` without a condition.
            out.insert(default());
            return Some(out);
        }
        Some((&"if", r)) => r,
        // `unless`: says which names do not get there.
        Some(_) => return Some(out),
    };
    for term in alternatives.split(|p| *p == "||" || *p == "or") {
        *steps = steps.checked_sub(term.len())?;
        let mut on_name: Vec<&Acl> = Vec::new();
        let mut values = 0usize;
        let mut denied = false;
        for word in term {
            // `!acl` is not in the map; `! acl` is two words.
            if let Some(a) = acl.get(word).filter(|_| !denied) {
                values = values.saturating_add(a.values);
                on_name.push(a);
            }
            denied = *word == "!";
        }
        // With a single acl there is nothing to compare.
        let compare = on_name.len() > 1;
        let cost = if compare {
            values.saturating_mul(values)
        } else {
            values
        };
        *steps = steps.checked_sub(cost)?;
        for c in on_name.iter().flat_map(|a| &a.criteria) {
            for v in &c.values {
                if !compare
                    || on_name
                        .iter()
                        .all(|other| other.criteria.iter().any(|x| x.holds(v, c.suffix)))
                {
                    out.insert(if c.suffix {
                        (format!("*{v}"), Kind::Suffix)
                    } else {
                        (v.clone(), Kind::Exact)
                    });
                }
            }
        }
    }
    Some(out)
}

/// Extracts the published names from a `haproxy.conf` written by os-haproxy (pure function):
/// follows `acl` → `use_backend` → `server` for every frontend. Whatever it does not recognise is
/// ignored without an error, such as `use_backend %[…,map_dom(<file>)]`, whose names are in a file.
pub fn extract(conf: &str) -> Extracted {
    let mut frontend: Vec<Frontend> = Vec::new();
    let mut backend: HashMap<&str, BTreeSet<Server>> = HashMap::new();
    let mut section = Section::Other;
    for row in conf.lines() {
        // A comment can start in the middle of a word. If the `#` is quoted, part of the line is
        // lost: better than taking the content of a comment for a name.
        let row = row.split('#').next().unwrap_or_default();
        let words: Vec<&str> = row.split_whitespace().collect();
        let Some((&directive, rest)) = words.split_first() else {
            continue;
        };
        // os-haproxy indents every directive: a line that is not indented opens a section.
        if !row.starts_with([' ', '\t']) {
            if let Section::Frontend(f) = std::mem::replace(
                &mut section,
                match (directive, rest.first()) {
                    ("frontend", _) => Section::Frontend(Frontend::default()),
                    ("backend", Some(name)) => Section::Backend(name),
                    _ => Section::Other,
                },
            ) {
                frontend.push(f);
            }
            continue;
        }
        match (&mut section, directive, rest) {
            (Section::Frontend(f), "bind", [address, options @ ..]) => {
                if let Some(p) = bind_port(address) {
                    f.ports.insert((p, options.contains(&"ssl")));
                }
            }
            (Section::Frontend(f), "mode", [mode, ..]) => f.http = *mode == "http",
            (Section::Frontend(f), "acl", [name, expression @ ..]) => {
                if let Some(c) = criterion(expression) {
                    let a = f.acl.entry(name).or_default();
                    a.values += c.values.len();
                    a.criteria.push(c);
                }
            }
            (Section::Frontend(f), "use_backend", [be, condition @ ..]) => {
                f.rules.push((be, condition.to_vec()));
            }
            (Section::Frontend(f), "default_backend", [be, ..]) => f.rules.push((be, Vec::new())),
            (Section::Backend(b), "server", [_, address, options @ ..])
            | (Section::Backend(b), "server-template", [_, _, address, options @ ..])
                // In maintenance: HAProxy sends no one there.
                if !options.contains(&"disabled") =>
            {
                if let Some(s) = server_address(address) {
                    backend.entry(b).or_default().insert(s);
                }
            }
            _ => {}
        }
    }
    if let Section::Frontend(f) = section {
        frontend.push(f);
    }

    let mut names = BTreeSet::new();
    let mut steps = MAX_STEPS;
    let mut incomplete = false;
    'all: for f in &frontend {
        for (be, condition) in &f.rules {
            let Some(server) = backend.get(be) else {
                continue;
            };
            let found = names_of(condition, &f.acl, &mut steps).and_then(|n| {
                steps = steps.checked_sub(n.len() * f.ports.len() * server.len())?;
                Some(n)
            });
            let Some(found) = found else {
                incomplete = true;
                break 'all;
            };
            for (name, kind) in found {
                for (port, tls) in &f.ports {
                    for (address, server_port) in server {
                        if names.len() == MAX_NAMES {
                            incomplete = true;
                            break 'all;
                        }
                        names.insert(PublishedName {
                            name: name.clone(),
                            kind,
                            port: *port,
                            web: kind == Kind::Exact && f.http && *tls && *port == 443,
                            address: address.clone(),
                            server_port: *server_port,
                        });
                    }
                }
            }
        }
    }
    Extracted {
        names: names.into_iter().collect(),
        incomplete,
    }
}

/// Whether the configuration is due: never read with this API key, or `INTERVAL` seconds have
/// passed.
pub async fn from_read(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
) -> anyhow::Result<bool> {
    let read: Option<Option<i64>> =
        sqlx::query_scalar("SELECT haproxy_read_at FROM firewall WHERE id = ?")
            .bind(firewall_id)
            .fetch_optional(&mut *c)
            .await?;
    Ok(read.flatten().is_none_or(|t| now - t >= INTERVAL))
}

/// For the audit log, after the access level: written only if the privilege is there, because it
/// is the one that reads HAProxy's secrets (ADR 0006).
pub fn in_audit(outcome: &Result<Extracted, Error>) -> &'static str {
    if outcome.is_ok() {
        ", published names enabled"
    } else {
        ""
    }
}

/// Saves the outcome of a read and returns the new state of the privilege:
/// - 200 → enabled, and the whole list is rewritten;
/// - 403 → lost if it had already answered, otherwise not enabled; the list is emptied;
/// - 404 → without plugin: OPNsense says so before checking privileges, so it is not "lost", but
///   the fact that it had answered is not forgotten;
/// - any other error says nothing about the privilege: nothing changes (`None`) and it is retried.
pub async fn update(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
    outcome: &Result<Extracted, Error>,
) -> anyhow::Result<Option<String>> {
    let none = Extracted::default();
    let (extracted, seen) = match outcome {
        Ok(e) => (e, "enabled"),
        Err(Error::Forbidden) => (&none, "not_enabled"),
        Err(Error::NotFound) => (&none, "without_plugin"),
        Err(_) => return Ok(None),
    };
    let state: String = sqlx::query_scalar(
        "UPDATE firewall SET haproxy_read_at = ?1, haproxy_incomplete = ?3,
                haproxy_has_answered = haproxy_has_answered OR ?2 = 'enabled',
                haproxy_privilege = CASE
                    WHEN ?2 = 'not_enabled' AND haproxy_has_answered THEN 'lost' ELSE ?2 END
          WHERE id = ?4 RETURNING haproxy_privilege",
    )
    .bind(now)
    .bind(seen)
    .bind(extracted.incomplete)
    .bind(firewall_id)
    .fetch_one(&mut *c)
    .await?;
    sqlx::query("DELETE FROM published_name WHERE firewall_id = ?")
        .bind(firewall_id)
        .execute(&mut *c)
        .await?;
    for n in &extracted.names {
        sqlx::query(
            "INSERT INTO published_name (firewall_id, name, kind, port, web, address, server_port)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(firewall_id)
        .bind(&n.name)
        .bind(n.kind.code())
        .bind(n.port)
        .bind(n.web)
        .bind(&n.address)
        .bind(n.server_port)
        .execute(&mut *c)
        .await?;
    }
    Ok(Some(state))
}

/// The names a firewall routes to the same address.
#[derive(Debug, Serialize)]
pub struct PerAddress {
    pub firewall_id: i64,
    pub firewall: String,
    pub site: Option<String>,
    pub address: String,
    pub names: Vec<PublishedName>,
}

/// A device and the position, in `Matched::names`, of the names leading to its address.
#[derive(Debug, Serialize)]
pub struct WithNames {
    #[serde(flatten)]
    pub device: DeviceList,
    pub names: Option<usize>,
}

/// The devices with their names. The lists of names are kept apart, one per address: several
/// devices can have the same IP, and a compromised firewall can declare thousands of them on an
/// address with thousands of names. Repeating the list for each would exhaust the service's memory.
#[derive(Debug, Serialize)]
pub struct Matched {
    pub devices: Vec<WithNames>,
    pub names: Vec<Vec<PublishedName>>,
    pub haproxy_only: Vec<PerAddress>,
}

/// Published names of the whole fleet or of one firewall, by address; within each, the ones that
/// open from a link come first.
pub async fn list(db: &SqlitePool, firewall_id: Option<i64>) -> anyhow::Result<Vec<PerAddress>> {
    type R = (
        i64,
        String,
        Option<String>,
        String,
        String,
        String,
        u16,
        bool,
        Option<u16>,
    );
    let rows = sqlx::query_as::<_, R>(
        "SELECT n.firewall_id, f.name, i.name, n.address, n.name, n.kind, n.port, n.web, n.server_port
           FROM published_name n JOIN firewall f ON f.id = n.firewall_id
           LEFT JOIN site i ON i.id = f.site_id
          WHERE ?1 IS NULL OR n.firewall_id = ?1
          ORDER BY f.name, n.address, n.web DESC, n.name, n.port, n.server_port",
    )
    .bind(firewall_id)
    .fetch_all(db)
    .await?;
    let mut out: Vec<PerAddress> = Vec::new();
    for (firewall_id, firewall, site, address, name, kind, port, web, server_port) in rows {
        let n = PublishedName {
            name,
            kind: Kind::from_code(&kind),
            port,
            web,
            address: address.clone(),
            server_port,
        };
        match out.last_mut() {
            Some(u) if u.firewall_id == firewall_id && u.address == address => u.names.push(n),
            _ => out.push(PerAddress {
                firewall_id,
                firewall,
                site,
                address,
                names: vec![n],
            }),
        }
    }
    Ok(out)
}

/// The names leading to the firewall itself, for its detail page.
pub async fn of_firewall(db: &SqlitePool, id: i64) -> anyhow::Result<Vec<PublishedName>> {
    Ok(list(db, Some(id))
        .await?
        .into_iter()
        .filter(|n| is_firewall_itself(&n.address))
        .flat_map(|n| n.names)
        .collect())
}

/// Puts next to each device the names of its firewall that lead to its address. The rest is
/// "HAProxy only": addresses that firewall does not see among its devices (another site, a host
/// that is off, a name), and all of them if the Devices privilege is missing or lost. The firewall
/// itself appears in neither: see `of_firewall`.
pub fn pair(
    devices: Vec<DeviceList>,
    names: Vec<PerAddress>,
    firewall: &[FirewallState],
) -> Matched {
    let sees_devices: HashSet<i64> = firewall
        .iter()
        .filter(|f| f.privilege.as_deref() == Some("enabled"))
        .map(|f| f.id)
        .collect();
    let mut by_address: HashMap<(i64, String), PerAddress> = names
        .into_iter()
        .filter(|n| !is_firewall_itself(&n.address))
        .map(|n| ((n.firewall_id, n.address.clone()), n))
        .collect();
    let mut lists: Vec<Vec<PublishedName>> = Vec::new();
    let mut slots: HashMap<(i64, String), usize> = HashMap::new();
    let devices = devices
        .into_iter()
        .map(|d| {
            // The name's address is already in canonical form, the device's may not be.
            let ip =
                d.ip.parse::<IpAddr>()
                    .map_or_else(|_| d.ip.clone(), |ip| ip.to_string());
            let key = (d.firewall_id, ip);
            let slot = slots.get(&key).copied().or_else(|| {
                if !sees_devices.contains(&d.firewall_id) {
                    return None;
                }
                lists.push(by_address.remove(&key)?.names);
                slots.insert(key, lists.len() - 1);
                Some(lists.len() - 1)
            });
            WithNames {
                device: d,
                names: slot,
            }
        })
        .collect();
    let mut haproxy_only: Vec<PerAddress> = by_address.into_values().collect();
    haproxy_only.sort_by(|a, b| (&a.firewall, &a.address).cmp(&(&b.firewall, &b.address)));
    Matched {
        devices,
        names: lists,
        haproxy_only,
    }
}
