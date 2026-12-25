//! The fleet's firewalls: guided registration, list, poll outcomes, management.
//!
//! Registration: the dashboard reads the certificate with a bare TLS handshake
//! (`opnsense::read_certificate`), the user approves its fingerprint, and only then is the API
//! key sent, with the fingerprint pinned. Then come the checks: version (≥ 25.7, ADR 0002),
//! privileges (200/403 on every URL of the list) and last update check. Registration succeeds
//! if certificate and version pass; the other outcomes are shown and saved.

use crate::{
    audit::{self, Action},
    cipher::Encryptor,
    health::{Access, Severity},
    opnsense::{self, Client, Error, Info, Privilege, Url},
};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};
use std::{sync::Arc, time::Duration};

#[derive(Debug)]
pub enum RegistrationError {
    NameNotValid,
    Exists,
    SiteNotFound,
    /// Version older than 25.7 (ADR 0002).
    VersionNotSupported(String),
    Contact(Error),
    /// The Tunnel connection is not enabled on this dashboard.
    TunnelDown,
    /// Inside the Tunnel the firewall presents a different certificate from the one the script
    /// read on the firewall itself.
    DifferentFingerprint {
        seen: String,
    },
    AddressTunnelInUse(String),
    KeyTunnelInUse,
    /// There is already a pending registration with this name.
    AlreadyPending,
    NetworkExhausted(String),
    /// Pending registration expired, cancelled or already used.
    PendingNotFound,
    /// The firewall has already used the link and the dashboard is expected for the credentials.
    LinkInUse,
    /// Regenerate credentials.
    FirewallNotFound,
    NotInTunnel,
}

impl std::fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NameNotValid => write!(
                f,
                "name not valid: 1 to 64 characters among letters, digits, dot, hyphen and underscore"
            ),
            Self::Exists => write!(f, "a firewall with this name already exists"),
            Self::SiteNotFound => write!(f, "site not found"),
            Self::VersionNotSupported(v) => write!(
                f,
                "OPNsense {v} is not supported: 25.7 or later is required. Update the firewall and try again"
            ),
            Self::Contact(Error::Forbidden) => write!(
                f,
                "the firewall answers but denies access (403): the \"Opnsdash: read-only polling\" privilege is missing, or the dashboard's IP is not in the group's Source Networks"
            ),
            Self::Contact(Error::ChangedFingerprint { seen }) => write!(
                f,
                "the firewall's certificate is not the one you approved (it now presents {seen}): the API key was not sent. Read the certificate again and compare it once more"
            ),
            Self::Contact(e) => write!(f, "{e}"),
            Self::TunnelDown => write!(
                f,
                "the Tunnel connection is not active on this dashboard (OPNSDASH_TUNNEL_LISTEN)"
            ),
            Self::DifferentFingerprint { seen } => write!(
                f,
                "inside the Tunnel the firewall presents a different certificate from the one the script read on the firewall ({seen}): not accepted"
            ),
            Self::AddressTunnelInUse(ip) => write!(
                f,
                "the Tunnel address {ip} is already used by another firewall: start the registration again"
            ),
            Self::KeyTunnelInUse => write!(
                f,
                "the WireGuard key sent by the firewall is already registered for another firewall"
            ),
            Self::AlreadyPending => write!(
                f,
                "there is already a pending registration with this name: resume it or cancel it"
            ),
            Self::NetworkExhausted(network) => write!(
                f,
                "no free address in the Tunnel network {network}: cancel the pending registrations you do not need"
            ),
            Self::PendingNotFound => write!(
                f,
                "the pending registration has expired or was cancelled: start again"
            ),
            Self::LinkInUse => write!(
                f,
                "the firewall has already used the link and the dashboard is expected for its credentials: wait for the outcome"
            ),
            Self::FirewallNotFound => write!(f, "firewall not found"),
            Self::NotInTunnel => write!(
                f,
                "the firewall uses the Direct connection: replace its credentials with a new API key"
            ),
        }
    }
}

impl std::error::Error for RegistrationError {}

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

/// "25.7.11_9" → supported if ≥ 25.7 (ADR 0002).
pub fn supported_version(v: &str) -> bool {
    let mut p = v.split(['.', '_', '-']).map(|x| x.parse::<u32>().ok());
    match (p.next().flatten(), p.next().flatten()) {
        (Some(a), Some(m)) => (a, m) >= (25, 7),
        _ => false,
    }
}

pub(crate) fn context_secret(api_key: &str) -> String {
    format!("firewall:api_secret:{api_key}")
}

pub struct NewFirewall<'a> {
    pub name: &'a str,
    pub site_id: i64,
    pub url: &'a str,
    pub api_key: &'a str,
    pub api_secret: &'a str,
    /// The fingerprint the user approved after `opnsense::read_certificate`. `None` only in
    /// tests: the certificate seen is accepted (TOFU); the API always requires it.
    pub fingerprint: Option<&'a str>,
    /// Tunnel connection: `url` is the local forward, the address inside the Tunnel is saved.
    pub tunnel: Option<NewTunnel>,
}

#[derive(Debug, Clone)]
pub struct NewTunnel {
    pub address: std::net::Ipv4Addr,
    /// The firewall's WireGuard public key, in base64.
    pub key: String,
    pub gui_port: u16,
    pub endpoint: Option<std::net::SocketAddr>,
    /// The pending registration to consume together with the insert.
    pub pending: Option<i64>,
}

/// Outcome of a registration check, to show to the user.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Verify {
    /// ok / warning
    pub level: &'static str,
    pub title: &'static str,
    pub details: String,
}

#[derive(Debug, Serialize)]
pub struct Registered {
    pub id: i64,
    pub name: String,
    pub version: String,
    pub fingerprint: String,
    pub access: Option<Access>,
    pub devices_privilege: &'static str,
    /// enabled / not_enabled / without_plugin; `None` if it could not be read.
    pub haproxy_privilege: Option<String>,
    pub checks: Vec<Verify>,
}

/// Outcome per URL: the response (200) or the error (403, 404, other).
async fn test_privileges(c: Arc<Client>) -> Vec<(Url, Result<serde_json::Value, Error>)> {
    let mut tasks = tokio::task::JoinSet::new();
    for u in Url::ALL {
        // The CPU stream never ends, and the poller already tries it. The HAProxy configuration
        // is read by `Client::published_names`, which does not keep its text.
        if u == Url::CpuStream || u.privilege() == Privilege::Haproxy {
            continue;
        }
        let c = c.clone();
        tasks.spawn(async move { (u, c.json(u).await) });
    }
    let mut out = Vec::new();
    while let Some(r) = tasks.join_next().await {
        if let Ok(x) = r {
            out.push(x);
        }
    }
    out.sort_by_key(|(u, _)| Url::ALL.iter().position(|x| x == u));
    out
}

/// The HAProxy privilege is optional: without it, or without the plugin, nothing needs fixing.
fn verify_haproxy(
    names: &Result<crate::published_names::Extracted, Error>,
    tunnel: bool,
) -> Verify {
    let (level, details) = match names {
        Ok(e) if e.names.len() == 1 => ("ok", "enabled: 1 published name".into()),
        Ok(e) => ("ok", format!("enabled: {} published names", e.names.len())),
        Err(Error::Forbidden) => (
            "ok",
            format!(
                "not enabled: the names published by HAProxy will not be shown (optional{})",
                if tunnel {
                    "; to enable it use Regenerate credentials and end the command with: sh -s -- --haproxy"
                } else {
                    ""
                }
            ),
        ),
        Err(Error::NotFound) => (
            "ok",
            "os-haproxy is not installed: no published names (optional)".into(),
        ),
        Err(e) => (
            "warning",
            format!("published names not read ({e}): trying again at the next poll"),
        ),
    };
    Verify {
        level,
        title: "HAProxy privilege",
        details,
    }
}

pub async fn register(
    db: &SqlitePool,
    cipher: &Encryptor,
    now: i64,
    actor: &str,
    n: NewFirewall<'_>,
    timeout: Duration,
) -> anyhow::Result<Result<Registered, RegistrationError>> {
    let name = n.name.trim();
    if !valid_name(name) {
        return Ok(Err(RegistrationError::NameNotValid));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM firewall WHERE name = ?)")
        .bind(name)
        .fetch_one(db)
        .await?;
    if exists {
        return Ok(Err(RegistrationError::Exists));
    }
    if crate::sites::name(db, n.site_id).await?.is_none() {
        return Ok(Err(RegistrationError::SiteNotFound));
    }
    let url = match opnsense::normalize_url(n.url) {
        Ok(u) => u,
        Err(e) => return Ok(Err(RegistrationError::Contact(e))),
    };
    let (key, secret) = (n.api_key.trim(), n.api_secret.trim());
    let client = match Client::new(
        &url,
        key,
        secret,
        n.fingerprint.map(|i| i.trim().to_owned()),
        timeout,
    ) {
        Ok(c) => Arc::new(c),
        Err(e) => return Ok(Err(RegistrationError::Contact(e))),
    };

    // 1. Certificate (approved fingerprint) and reachability with the key.
    let info: Info = match client.info().await {
        Ok(i) => i,
        Err(e) => return Ok(Err(RegistrationError::Contact(e))),
    };
    let fingerprint = client
        .seen_fingerprint()
        .ok_or_else(|| anyhow::anyhow!("no fingerprint seen after a valid response"))?;
    let expiry = client.certificate_expiry();
    // 2. Version.
    if !supported_version(&info.version) {
        return Ok(Err(RegistrationError::VersionNotSupported(info.version)));
    }
    // 3. Privileges: every URL, 200 or 403.
    let (outcomes, names) = tokio::join!(test_privileges(client.clone()), client.published_names());
    let answers = |p: Privilege| {
        outcomes
            .iter()
            .filter(|(u, r)| u.privilege() == p && r.is_ok())
            .count()
    };
    let total = |p: Privilege| outcomes.iter().filter(|(u, _)| u.privilege() == p).count();
    let outcome = |u: Url| {
        outcomes
            .iter()
            .find(|(x, _)| *x == u)
            .map(|(_, r)| r.clone())
    };
    let access = match outcome(Url::FirmwareRunning) {
        Some(Ok(_)) => Some(Access::Full),
        Some(Err(Error::Forbidden)) => Some(Access::Limited),
        _ => None,
    };
    let devices = match outcome(Url::Arp) {
        Some(Ok(_)) => "enabled",
        _ => "not_enabled",
    };
    // 4. Last update check: from the core/firmware/status response already read (the
    // firewall's cache, never a new check).
    let firmware = match outcome(Url::FirmwareStatus) {
        Some(Ok(v)) => Some(crate::firmware::from_status(&v)),
        Some(Err(Error::Forbidden)) => Some(crate::firmware::from_info(info.updates.as_deref())),
        _ => None,
    };

    let mut c = db.acquire().await?;
    let thresholds = crate::thresholds::of_fleet(&mut c).await?;
    drop(c);
    // In a Tunnel the script has just created ACL file, group and cron: nothing to add by hand.
    let (hint_acl, hint_cron) = if n.tunnel.is_some() {
        (
            "Use Regenerate credentials, which reinstalls the ACL file and the privileges",
            "the cron job created by the script starts it within a few hours",
        )
    } else {
        (
            "Install the ACL file and assign \"Opnsdash: read-only polling\" to the group",
            "add the \"Firmware update check\" cron job",
        )
    };
    let mut checks = vec![
        Verify {
            level: "ok",
            title: "Certificate",
            details: match expiry {
                Some(s) if s <= now => format!(
                    "fingerprint approved; expired {} days ago",
                    (now - s) / 86_400
                ),
                Some(s) => format!(
                    "fingerprint approved; expires in {} days",
                    (s - now) / 86_400
                ),
                None => "fingerprint approved; expiry not readable".into(),
            },
        },
        Verify {
            level: "ok",
            title: "Version",
            details: format!("OPNsense {}, supported (25.7 or later)", info.version),
        },
        Verify {
            level: if access == Some(Access::Full) {
                "ok"
            } else {
                "warning"
            },
            title: "Polling privilege",
            details: match access {
                Some(Access::Full) => format!(
                    "{} URLs out of {} answer: Full access",
                    answers(Privilege::Polling),
                    total(Privilege::Polling)
                ),
                _ => format!("only the standard privileges answer: Limited access. {hint_acl}"),
            },
        },
        Verify {
            level: "ok",
            title: "Devices privilege",
            details: if devices == "enabled" {
                format!(
                    "enabled: {} URLs out of {} answer",
                    answers(Privilege::Devices),
                    total(Privilege::Devices)
                )
            } else {
                "not enabled: the devices of this firewall will not be shown (optional)".into()
            },
        },
        verify_haproxy(&names, n.tunnel.is_some()),
    ];
    let check = match &firmware {
        Some(f) if f.source == crate::firmware::Source::SystemInfo => Verify {
            level: "warning",
            title: "Last update check",
            details: "not readable with Limited access".into(),
        },
        Some(f) => match f.last_check {
            Some(t) if now - t > thresholds.check_updates => Verify {
                level: "warning",
                title: "Last update check",
                details: format!(
                    "{} hours ago: {hint_cron} (does not block the registration)",
                    (now - t) / 3600
                ),
            },
            Some(t) => Verify {
                level: "ok",
                title: "Last update check",
                details: format!("{} hours ago", (now - t) / 3600),
            },
            None => Verify {
                level: "warning",
                title: "Last update check",
                details: format!(
                    "never run, or cache empty after a reboot: {hint_cron} (does not block the registration)"
                ),
            },
        },
        None => Verify {
            level: "warning",
            title: "Last update check",
            details: "update status not readable".into(),
        },
    };
    checks.push(check);

    let access_code = access.map(|a| match a {
        Access::Full => "full",
        Access::Limited => "limited",
        Access::Denied => "denied",
    });
    // For a firewall in a Tunnel the GUI address inside the Tunnel is saved (and shown).
    let url = match &n.tunnel {
        Some(t) => format!("https://{}:{}", t.address, t.gui_port),
        None => url,
    };
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let r = sqlx::query_scalar::<_, i64>(
        "INSERT INTO firewall (name, site_id, url, api_key, api_secret, approved_fingerprint,
                               version, last_poll, last_contact, created_at, cert_expiry,
                               access, devices_privilege)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(name)
    .bind(n.site_id)
    .bind(&url)
    .bind(key)
    .bind(cipher.cipher(&context_secret(key), secret.as_bytes()))
    .bind(&fingerprint)
    .bind(&info.version)
    .bind(now)
    .bind(now)
    .bind(now)
    .bind(expiry)
    .bind(access_code)
    .bind(devices)
    .fetch_one(&mut *tx)
    .await;
    let id = match r {
        Ok(id) => id,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Ok(Err(RegistrationError::Exists));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(tun) = &n.tunnel {
        let r = sqlx::query(
            "UPDATE firewall SET transport = 'tunnel', tunnel_address = ?, tunnel_key = ?,
                    tunnel_gui_port = ?, tunnel_endpoint = ?, tunnel_handshake = ? WHERE id = ?",
        )
        .bind(tun.address.to_string())
        .bind(&tun.key)
        .bind(tun.gui_port)
        .bind(tun.endpoint.map(|e| e.to_string()))
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await;
        match r {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                let used: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM firewall WHERE tunnel_address = ? AND id <> ?)",
                )
                .bind(tun.address.to_string())
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                return Ok(Err(if used {
                    RegistrationError::AddressTunnelInUse(tun.address.to_string())
                } else {
                    RegistrationError::KeyTunnelInUse
                }));
            }
            Err(e) => return Err(e.into()),
        }
        if let Some(s) = tun.pending {
            let consumed = sqlx::query("DELETE FROM pending_registration WHERE id = ?")
                .bind(s)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if consumed == 0 {
                return Ok(Err(RegistrationError::PendingNotFound));
            }
        }
    }
    if let Some(f) = &firmware {
        crate::firmware::save(&mut tx, id, now, f).await?;
    }
    let haproxy_privilege = crate::published_names::update(&mut tx, id, now, &names).await?;
    let access_text = match access {
        Some(Access::Full) => "Full access",
        Some(Access::Limited) => "Limited access",
        _ => "access to be verified",
    };
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::RegisteredFirewall,
        Some(name),
        Some(&format!(
            "{url}{}, OPNsense {}, fingerprint {fingerprint}, {access_text}, Devices {}{}",
            match &n.tunnel {
                Some(_) => " (Tunnel connection; fingerprint sent by the script on the firewall)",
                None => "",
            },
            info.version,
            if devices == "enabled" {
                "enabled"
            } else {
                "not enabled"
            },
            crate::published_names::in_audit(&names)
        )),
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(Registered {
        id,
        name: name.to_owned(),
        version: info.version,
        fingerprint,
        access,
        devices_privilege: devices,
        haproxy_privilege,
        checks,
    }))
}

#[derive(Debug, Serialize, PartialEq)]
pub struct FirewallList {
    pub id: i64,
    pub name: String,
    pub site_id: Option<i64>,
    pub site: Option<String>,
    pub url: String,
    /// Only the last 4 characters: enough to recognise it.
    pub api_key_end: String,
    pub version: Option<String>,
    pub last_poll: Option<i64>,
    pub last_contact: Option<i64>,
    pub failed_polls: i64,
    pub last_error: Option<String>,
    /// Certificate fingerprint changed: no polls until it is approved.
    pub blocked: bool,
    /// full / limited / denied, `None` until known.
    pub access: Option<String>,
    pub approved_fingerprint: String,
    /// Differs from the approved one only when the firewall is blocked.
    pub seen_fingerprint: Option<String>,
    /// End of the certificate's validity (Unix seconds).
    pub cert_expiry: Option<i64>,
    /// enabled / not_enabled / lost.
    pub devices_privilege: Option<String>,
    /// enabled / not_enabled / lost / without_plugin, `None` until known.
    pub haproxy_privilege: Option<String>,
    /// The worst severity among the open events.
    pub health: Severity,
    pub open_events: i64,
    /// direct / tunnel.
    pub transport: String,
    /// Tunnel connection only: address inside the Tunnel, last public endpoint seen and last
    /// handshake (Unix seconds), updated at every poll.
    pub tunnel_address: Option<String>,
    pub tunnel_endpoint: Option<String>,
    pub tunnel_handshake: Option<i64>,
}

const SELECT_LIST: &str = "SELECT f.id, f.name, f.site_id, i.name AS site, f.url, f.api_key,
        f.version, f.last_poll, f.last_contact, f.failed_polls, f.last_error,
        f.seen_fingerprint IS NOT NULL AND f.seen_fingerprint <> f.approved_fingerprint AS blocked, f.access,
        f.approved_fingerprint, f.seen_fingerprint, f.cert_expiry, f.devices_privilege, f.haproxy_privilege,
        (SELECT MAX(CASE e.severity WHEN 'unreachable' THEN 3 WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END)
           FROM event e WHERE e.firewall_id = f.id AND e.closed_at IS NULL) AS worst,
        (SELECT COUNT(*) FROM event e WHERE e.firewall_id = f.id AND e.closed_at IS NULL) AS open_events,
        f.transport, f.tunnel_address, f.tunnel_endpoint, f.tunnel_handshake
     FROM firewall f LEFT JOIN site i ON i.id = f.site_id
     WHERE ?1 IS NULL OR f.id = ?1 ORDER BY f.name";

#[derive(sqlx::FromRow)]
struct RowList {
    id: i64,
    name: String,
    site_id: Option<i64>,
    site: Option<String>,
    url: String,
    api_key: String,
    version: Option<String>,
    last_poll: Option<i64>,
    last_contact: Option<i64>,
    failed_polls: i64,
    last_error: Option<String>,
    blocked: bool,
    access: Option<String>,
    approved_fingerprint: String,
    seen_fingerprint: Option<String>,
    cert_expiry: Option<i64>,
    devices_privilege: Option<String>,
    haproxy_privilege: Option<String>,
    worst: Option<i64>,
    open_events: i64,
    transport: String,
    tunnel_address: Option<String>,
    tunnel_endpoint: Option<String>,
    tunnel_handshake: Option<i64>,
}

fn from_row(r: RowList) -> FirewallList {
    FirewallList {
        api_key_end: last4(&r.api_key),
        id: r.id,
        name: r.name,
        site_id: r.site_id,
        site: r.site,
        url: r.url,
        version: r.version,
        last_poll: r.last_poll,
        last_contact: r.last_contact,
        failed_polls: r.failed_polls,
        last_error: r.last_error,
        blocked: r.blocked,
        access: r.access,
        approved_fingerprint: r.approved_fingerprint,
        seen_fingerprint: r.seen_fingerprint,
        cert_expiry: r.cert_expiry,
        devices_privilege: r.devices_privilege,
        haproxy_privilege: r.haproxy_privilege,
        health: Severity::from_level(r.worst),
        open_events: r.open_events,
        transport: r.transport,
        tunnel_address: r.tunnel_address,
        tunnel_endpoint: r.tunnel_endpoint,
        tunnel_handshake: r.tunnel_handshake,
    }
}

pub async fn list(db: &SqlitePool) -> anyhow::Result<Vec<FirewallList>> {
    let rows = sqlx::query_as::<_, RowList>(SELECT_LIST)
        .bind(None::<i64>)
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

pub async fn one(db: &SqlitePool, id: i64) -> anyhow::Result<Option<FirewallList>> {
    let row = sqlx::query_as::<_, RowList>(SELECT_LIST)
        .bind(Some(id))
        .fetch_optional(db)
        .await?;
    Ok(row.map(from_row))
}

/// Firewalls blocked by a changed fingerprint, with their failed polls.
pub async fn blocked(db: &SqlitePool) -> anyhow::Result<Vec<(i64, i64)>> {
    Ok(sqlx::query_as(
        "SELECT id, failed_polls FROM firewall
         WHERE seen_fingerprint IS NOT NULL AND seen_fingerprint <> approved_fingerprint",
    )
    .fetch_all(db)
    .await?)
}

/// A firewall to poll, with the secret already decrypted (in memory only).
pub struct ToPoll {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub api_key: String,
    pub api_secret: String,
    pub fingerprint: String,
    /// Tunnel connection: the firewall's WireGuard public key (base64). `url` is then only for
    /// display: the poller goes through the Tunnel's local forward.
    pub tunnel: Option<String>,
}

/// Firewalls to poll: all except those blocked by a changed fingerprint.
pub async fn to_poll(db: &SqlitePool, cipher: &Encryptor) -> anyhow::Result<Vec<ToPoll>> {
    type Row = (i64, String, String, String, String, String, Option<String>);
    let rows = sqlx::query_as::<_, Row>(
        "SELECT id, name, url, api_key, api_secret, approved_fingerprint,
                CASE transport WHEN 'tunnel' THEN tunnel_key END
           FROM firewall
         WHERE seen_fingerprint IS NULL OR seen_fingerprint = approved_fingerprint",
    )
    .fetch_all(db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (id, name, url, api_key, encrypted, fingerprint, tunnel) in rows {
        match cipher.decrypt(&context_secret(&api_key), &encrypted) {
            Ok(s) => out.push(ToPoll {
                id,
                name,
                url,
                api_key,
                api_secret: String::from_utf8_lossy(&s).into_owned(),
                fingerprint,
                tunnel,
            }),
            Err(e) => {
                tracing::error!(firewall = %name, error = %e, "API secret cannot be decrypted");
            }
        }
    }
    Ok(out)
}

/// Saves the outcome of the reachability request; returns the consecutive failed polls and the
/// last error. Only real failures increase the count; a 403 (Access denied) or a valid
/// response resets it.
pub async fn save_contact(
    c: &mut SqliteConnection,
    id: i64,
    now: i64,
    outcome: &Result<Info, Error>,
    access: Option<Access>,
    cert_expiry: Option<i64>,
) -> anyhow::Result<(i64, Option<String>)> {
    let access = access.map(|a| match a {
        Access::Full => "full",
        Access::Limited => "limited",
        Access::Denied => "denied",
    });
    match outcome {
        Ok(info) => {
            sqlx::query(
                "UPDATE firewall SET version = ?, last_poll = ?, last_contact = ?, failed_polls = 0,
                        last_error = NULL, access = COALESCE(?, access),
                        cert_expiry = COALESCE(?, cert_expiry) WHERE id = ?",
            )
            .bind(&info.version)
            .bind(now)
            .bind(now)
            .bind(access)
            .bind(cert_expiry)
            .bind(id)
            .execute(&mut *c)
            .await?;
            Ok((0, None))
        }
        Err(e) => {
            let seen = match e {
                Error::ChangedFingerprint { seen } => Some(seen.as_str()),
                _ => None,
            };
            // `system_information` exists in every supported version: a 404 here is not a missing
            // URL, it is a firewall that does not answer as it should.
            let failure = e.is_failure() || matches!(e, Error::NotFound);
            let failed: i64 = sqlx::query_scalar(
                "UPDATE firewall SET last_poll = ?1, last_error = ?2,
                        failed_polls = CASE WHEN ?3 THEN failed_polls + 1 ELSE 0 END,
                        last_contact = CASE WHEN ?3 THEN last_contact ELSE ?1 END,
                        seen_fingerprint = COALESCE(?4, seen_fingerprint),
                        access = COALESCE(?5, access)
                 WHERE id = ?6 RETURNING failed_polls",
            )
            .bind(now)
            .bind(e.to_string())
            .bind(failure)
            .bind(seen)
            .bind(access)
            .bind(id)
            .fetch_one(&mut *c)
            .await?;
            Ok((failed, Some(e.to_string())))
        }
    }
}

// ---------------------------------------------------------------------------------------
// Management: edit, API key replacement, removal.

#[derive(Debug, PartialEq)]
pub enum ManagementError {
    NotFound,
    NameNotValid,
    Exists,
    SiteNotFound,
    MissingKey,
    /// The name typed to confirm the removal does not match.
    WrongConfirm,
    /// The new address presents a different certificate from the approved one: the credentials
    /// were not sent. It is saved only if the user explicitly approves this fingerprint.
    FingerprintToApprove {
        seen: String,
    },
    /// Approval of a fingerprint on a firewall that is not blocked.
    NotBlocked,
    /// The approved fingerprint is not the one seen now (it changed again in the meantime).
    FingerprintMismatch,
    /// Firewall with a Tunnel connection: the script decides address and credentials.
    TransportTunnel,
    Contact(Error),
}

impl std::fmt::Display for ManagementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "firewall not found"),
            Self::NameNotValid => RegistrationError::NameNotValid.fmt(f),
            Self::Exists => RegistrationError::Exists.fmt(f),
            Self::SiteNotFound => RegistrationError::SiteNotFound.fmt(f),
            Self::MissingKey => write!(f, "both the API key and the secret are required"),
            Self::WrongConfirm => {
                write!(f, "to confirm, type the exact name of the firewall")
            }
            Self::FingerprintToApprove { seen } => write!(
                f,
                "at the new address the certificate has a different fingerprint from the approved one ({seen}): the credentials were not sent. Approve it only after comparing it with the firewall's"
            ),
            Self::NotBlocked => write!(
                f,
                "the firewall is not blocked: there is no fingerprint to approve"
            ),
            Self::FingerprintMismatch => write!(
                f,
                "the fingerprint seen from the firewall has changed again: reload the page and compare it once more"
            ),
            Self::TransportTunnel => write!(
                f,
                "the firewall uses the Tunnel connection: the address cannot be changed and the credentials are replaced with Regenerate credentials"
            ),
            Self::Contact(e) => RegistrationError::Contact(e.clone()).fmt(f),
        }
    }
}

impl std::error::Error for ManagementError {}

/// Fields to change; `None` = leave as is.
#[derive(Default)]
pub struct Edit<'a> {
    pub name: Option<&'a str>,
    pub site_id: Option<i64>,
    pub url: Option<&'a str>,
    /// Fingerprint the user saw and approved for the new address.
    pub approve_fingerprint: Option<&'a str>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Modified {
    /// Address changed: worth polling right away.
    pub changed_address: bool,
}

struct Current {
    name: String,
    site_id: Option<i64>,
    site: Option<String>,
    url: String,
    api_key: String,
    api_secret: String,
    approved_fingerprint: String,
    tunnel: bool,
}

type CurrentRow = (
    String,
    Option<i64>,
    Option<String>,
    String,
    String,
    String,
    String,
    bool,
);

async fn current(db: &SqlitePool, id: i64) -> anyhow::Result<Option<Current>> {
    let r = sqlx::query_as::<_, CurrentRow>(
        "SELECT f.name, f.site_id, i.name, f.url, f.api_key, f.api_secret, f.approved_fingerprint,
                f.transport = 'tunnel'
           FROM firewall f LEFT JOIN site i ON i.id = f.site_id WHERE f.id = ?",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(r.map(
        |(name, site_id, site, url, api_key, api_secret, approved_fingerprint, tunnel)| Current {
            tunnel,
            name,
            site_id,
            site,
            url,
            api_key,
            api_secret,
            approved_fingerprint,
        },
    ))
}

pub(crate) fn last4(s: &str) -> String {
    let n = s.chars().count();
    s.chars().skip(n.saturating_sub(4)).collect()
}

/// Edits name, site and address. Moving a firewall does not touch its data. A new address is
/// contacted before saving, with the approved fingerprint: if the certificate is a different
/// one the credentials are not sent, and explicit approval is needed.
pub async fn edit(
    db: &SqlitePool,
    cipher: &Encryptor,
    now: i64,
    actor: &str,
    id: i64,
    m: Edit<'_>,
    timeout: Duration,
) -> anyhow::Result<Result<Modified, ManagementError>> {
    let Some(a) = current(db, id).await? else {
        return Ok(Err(ManagementError::NotFound));
    };
    let name = match m.name.map(str::trim) {
        Some(n) if n != a.name => {
            if !valid_name(n) {
                return Ok(Err(ManagementError::NameNotValid));
            }
            Some(n)
        }
        _ => None,
    };
    let site = match m.site_id {
        Some(i) if Some(i) != a.site_id => match crate::sites::name(db, i).await? {
            Some(n) => Some((i, n)),
            None => return Ok(Err(ManagementError::SiteNotFound)),
        },
        _ => None,
    };
    let url = match m.url {
        Some(_) if a.tunnel => return Ok(Err(ManagementError::TransportTunnel)),
        Some(u) => match opnsense::normalize_url(u) {
            Ok(u) if u != a.url => Some(u),
            Ok(_) => None,
            Err(e) => return Ok(Err(ManagementError::Contact(e))),
        },
        None => None,
    };
    let mut fingerprint = a.approved_fingerprint.clone();
    if let Some(u) = &url {
        let expected = m
            .approve_fingerprint
            .map(str::trim)
            .unwrap_or(&a.approved_fingerprint);
        let secret = cipher.decrypt(&context_secret(&a.api_key), &a.api_secret)?;
        let client = match Client::new(
            u,
            &a.api_key,
            &String::from_utf8_lossy(&secret),
            Some(expected.to_owned()),
            timeout,
        ) {
            Ok(c) => c,
            Err(e) => return Ok(Err(ManagementError::Contact(e))),
        };
        match client.info().await {
            Ok(_) => fingerprint = expected.to_owned(),
            Err(Error::ChangedFingerprint { seen }) => {
                return Ok(Err(ManagementError::FingerprintToApprove { seen }));
            }
            Err(e) => return Ok(Err(ManagementError::Contact(e))),
        }
    }
    if name.is_none() && site.is_none() && url.is_none() {
        return Ok(Ok(Modified {
            changed_address: false,
        }));
    }

    let mut tx = db.begin().await?;
    let r = sqlx::query(
        // Only the changed fields: contacting the new address can take 10 s, and somebody else may
        // have changed the rest in the meantime.
        "UPDATE firewall SET name = COALESCE(?1, name), site_id = COALESCE(?2, site_id),
                url = COALESCE(?3, url), approved_fingerprint = CASE WHEN ?5 THEN ?4 ELSE approved_fingerprint END,
                seen_fingerprint = CASE WHEN ?5 THEN NULL ELSE seen_fingerprint END,
                failed_polls = CASE WHEN ?5 THEN 0 ELSE failed_polls END,
                last_error = CASE WHEN ?5 THEN NULL ELSE last_error END
          WHERE id = ?6",
    )
    .bind(name)
    .bind(site.as_ref().map(|(i, _)| *i))
    .bind(url.as_deref())
    .bind(&fingerprint)
    .bind(url.is_some())
    .bind(id)
    .execute(&mut *tx)
    .await;
    match r {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Ok(Err(ManagementError::Exists));
        }
        Err(e) => return Err(e.into()),
    }
    let final_name = name.unwrap_or(&a.name);
    if name.is_some() {
        audit::register(
            &mut *tx,
            now,
            Some(actor),
            Action::FirewallRenamed,
            Some(final_name),
            Some(&format!("previously named {}", a.name)),
        )
        .await?;
    }
    if let Some((_, n)) = &site {
        let source = a.site.as_deref().unwrap_or("no site");
        audit::register(
            &mut *tx,
            now,
            Some(actor),
            Action::FirewallMoved,
            Some(final_name),
            Some(&format!("from {source} to {n}")),
        )
        .await?;
    }
    if let Some(u) = &url {
        let mut d = format!("from {} to {u}", a.url);
        if fingerprint != a.approved_fingerprint {
            d.push_str(&format!(", new fingerprint approved {fingerprint}"));
        }
        audit::register(
            &mut *tx,
            now,
            Some(actor),
            Action::ChangedAddress,
            Some(final_name),
            Some(&d),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Ok(Modified {
        changed_address: url.is_some(),
    }))
}

pub struct NewKey<'a> {
    pub api_key: &'a str,
    pub api_secret: &'a str,
}

/// Replaces API key and secret, only after trying them on the firewall (with the approved
/// fingerprint), and repeats the privilege check.
pub async fn replace_api_key(
    db: &SqlitePool,
    cipher: &Encryptor,
    now: i64,
    actor: &str,
    id: i64,
    n: NewKey<'_>,
    timeout: Duration,
) -> anyhow::Result<Result<Option<Access>, ManagementError>> {
    let Some(a) = current(db, id).await? else {
        return Ok(Err(ManagementError::NotFound));
    };
    if a.tunnel {
        return Ok(Err(ManagementError::TransportTunnel));
    }
    let (key, secret) = (n.api_key.trim(), n.api_secret.trim());
    if key.is_empty() || secret.is_empty() {
        return Ok(Err(ManagementError::MissingKey));
    }
    let client = match Client::new(
        &a.url,
        key,
        secret,
        Some(a.approved_fingerprint.clone()),
        timeout,
    ) {
        Ok(c) => c,
        Err(e) => return Ok(Err(ManagementError::Contact(e))),
    };
    if let Err(e) = client.info().await {
        return Ok(Err(ManagementError::Contact(e)));
    }
    let access = match client.dedicated_privilege().await {
        Ok(true) => Some(Access::Full),
        Ok(false) => Some(Access::Limited),
        Err(_) => None,
    };
    let (code, outcome) = match access {
        Some(Access::Full) => (Some("full"), "Full access"),
        Some(Access::Limited) => (Some("limited"), "Limited access"),
        _ => (None, "access to be verified"),
    };
    let names = client.published_names().await;
    let mut tx = db.begin().await?;
    // The secret's AAD contains the key: key and secret change together. The access is
    // overwritten (even with NULL) because the old one belonged to the old key; for the same
    // reason the published names are read again at the next poll.
    sqlx::query(
        "UPDATE firewall SET api_key = ?, api_secret = ?, access = ?, failed_polls = 0, last_error = NULL,
                haproxy_read_at = NULL
          WHERE id = ?",
    )
    .bind(key)
    .bind(cipher.cipher(&context_secret(key), secret.as_bytes()))
    .bind(code)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::ApiKeyReplaced,
        Some(&a.name),
        Some(&format!(
            "new key …{}, {outcome}{}",
            last4(key),
            crate::published_names::in_audit(&names)
        )),
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(access))
}

/// Removes a firewall from the fleet: measurements and events go away at once through the
/// `ON DELETE CASCADE` foreign keys (like devices and published names). The audit log keeps the
/// entries with the name. Nothing changes on the firewall.
///
/// Works in an already open `IMMEDIATE` transaction, closed by the caller (`transport::remove`).
pub(crate) async fn remove_in(
    tx: &mut SqliteConnection,
    now: i64,
    actor: &str,
    id: i64,
    confirm: &str,
) -> anyhow::Result<Result<String, ManagementError>> {
    let Some((name, url)) =
        sqlx::query_as::<_, (String, String)>("SELECT name, url FROM firewall WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Ok(Err(ManagementError::NotFound));
    };
    if confirm.trim() != name {
        return Ok(Err(ManagementError::WrongConfirm));
    }
    sqlx::query("DELETE FROM firewall WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    crate::thresholds::remove_scope(&mut *tx, crate::thresholds::Scope::Firewall(id)).await?;
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::FirewallRemoved,
        Some(&name),
        Some(&url),
    )
    .await?;
    Ok(Ok(name))
}

/// Does the firewall still have the address, key and fingerprint it was polled with? A poll
/// started before an edit or a removal must not write over it.
///
/// It is an UPDATE that changes nothing, not a SELECT: it must run first in the transaction, so
/// that it takes the write lock at once. A read followed by a write would fail with SQLITE_BUSY
/// when another poll writes in the meantime.
pub async fn still_unchanged(c: &mut SqliteConnection, fw: &ToPoll) -> anyhow::Result<bool> {
    let r = sqlx::query(
        "UPDATE firewall SET id = id
          WHERE id = ? AND url = ? AND api_key = ? AND approved_fingerprint = ?",
    )
    .bind(fw.id)
    .bind(&fw.url)
    .bind(&fw.api_key)
    .bind(&fw.fingerprint)
    .execute(&mut *c)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Approves the new fingerprint of a blocked firewall: only if it is the one seen now, so that
/// what gets approved is exactly what the user compared. The "Certificate fingerprint changed"
/// event is closed here, in the same transaction as the audit log entry.
pub async fn approve_fingerprint(
    db: &SqlitePool,
    now: i64,
    actor: &str,
    id: i64,
    fingerprint: &str,
) -> anyhow::Result<Result<(), ManagementError>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let Some((name, approved, seen)) = sqlx::query_as::<_, (String, String, Option<String>)>(
        "SELECT name, approved_fingerprint, seen_fingerprint FROM firewall WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(Err(ManagementError::NotFound));
    };
    let Some(seen) = seen.filter(|v| *v != approved) else {
        return Ok(Err(ManagementError::NotBlocked));
    };
    if fingerprint.trim() != seen {
        return Ok(Err(ManagementError::FingerprintMismatch));
    }
    sqlx::query(
        "UPDATE firewall SET approved_fingerprint = seen_fingerprint, seen_fingerprint = NULL,
                failed_polls = 0, last_error = NULL WHERE id = ?",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE event SET closed_at = ? WHERE firewall_id = ? AND kind = ? AND closed_at IS NULL",
    )
    .bind(now)
    .bind(id)
    .bind(crate::health::kind::FINGERPRINT)
    .execute(&mut *tx)
    .await?;
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::ApprovedFingerprint,
        Some(&name),
        Some(&format!("from {approved} to {seen}")),
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(()))
}
