//! Tunnel connection, dashboard side: the WireGuard key of the dashboard in the DB, the peers at
//! startup, pending registrations, removal, the Tunnel state in the DB. The protocol is in
//! `tunnel`, the registration links in `link`.

use crate::{
    cipher::Encryptor,
    config::ConfigTunnel,
    firewall::{self, RegistrationError},
    link::{self, Delivery, Link},
    poller::Poller,
    tunnel::{self, Key, Network, Peer, PeerState, Tunnel},
};
use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use tokio::sync::oneshot;

/// A WireGuard session not renewed for longer than this is dead (REJECT_AFTER_TIME).
pub const EXPIRED_HANDSHAKE: Duration = Duration::from_secs(180);

const CONTEXT_KEY: &str = "tunnel:private_key";

pub struct ActiveTunnel {
    pub tunnel: Tunnel,
    /// Public `host:port` that the firewalls contact.
    pub endpoint: String,
    /// Public URL of the registration links, `https://host[:port]`.
    pub link: String,
    pub credentials_timeout: Duration,
    /// Firewalls that used a link and whose credentials are awaited (`link`).
    pub(crate) awaited: Mutex<HashMap<Key, oneshot::Sender<Delivery>>>,
    /// For a poll right after a successful registration or rotation.
    pub poller: OnceLock<Poller>,
}

/// Starts the Tunnel: key from the DB (generated the first time), then one peer for each firewall
/// in Tunnel, with the last known endpoint so that the dashboard starts the handshake.
pub async fn start(
    db: &SqlitePool,
    cipher: &Encryptor,
    cfg: &ConfigTunnel,
    now: i64,
) -> anyhow::Result<Arc<ActiveTunnel>> {
    let key = dashboard_key(db, cipher, cfg.network, now).await?;
    let t = Tunnel::start(cfg.listen, cfg.network, &key)
        .map_err(|e| anyhow::anyhow!("Tunnel UDP port {}: {e}", cfg.listen))?;
    type Row = (String, String, String, i64, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT name, tunnel_key, tunnel_address, tunnel_gui_port, tunnel_endpoint
           FROM firewall WHERE transport = 'tunnel'",
    )
    .fetch_all(db)
    .await?;
    for (name, k, ip, port, endpoint) in rows {
        let peer = (|| {
            Some(Peer {
                key: tunnel::key_from_text(&k)?,
                address: ip.parse().ok()?,
                gui_port: u16::try_from(port).ok()?,
                endpoint: endpoint.and_then(|e| e.parse().ok()),
            })
        })();
        match peer.map(|p| t.add_peer(p)) {
            Some(Ok(_)) => {}
            Some(Err(e)) => tracing::error!(firewall = %name, error = %e, "Tunnel peer"),
            None => tracing::error!(firewall = %name, "Tunnel data not valid in the DB"),
        }
    }
    link::after_restart(db).await?;
    tracing::info!(
        udp = %t.udp_address(),
        endpoint = %cfg.endpoint,
        link = %cfg.link,
        network = %cfg.network,
        key = %tunnel::key_in_text(&t.public_key()),
        peer = t.peer().len(),
        "Tunnel active"
    );
    let t = Arc::new(ActiveTunnel {
        tunnel: t,
        endpoint: cfg.endpoint.clone(),
        link: cfg.link.clone(),
        credentials_timeout: cfg.credentials_timeout,
        awaited: Mutex::default(),
        poller: OnceLock::new(),
    });
    link::start_receiver(&t).await?;
    Ok(t)
}

async fn dashboard_key(
    db: &SqlitePool,
    cipher: &Encryptor,
    network: Network,
    now: i64,
) -> anyhow::Result<Key> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT private, network FROM tunnel_key WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await?;
    let key = match row {
        None => {
            let k = tunnel::generate_key();
            sqlx::query(
                "INSERT INTO tunnel_key (id, private, network, created_at) VALUES (1, ?, ?, ?)",
            )
            .bind(cipher.cipher(CONTEXT_KEY, &k))
            .bind(network.to_string())
            .bind(now)
            .execute(&mut *tx)
            .await?;
            k
        }
        Some((encrypted, saved)) => {
            let k: Key = cipher
                .decrypt(CONTEXT_KEY, &encrypted)
                .map_err(|e| anyhow::anyhow!("the Tunnel key cannot be decrypted: {e}"))?
                .try_into()
                .map_err(|_| anyhow::anyhow!("Tunnel key of the wrong length"))?;
            if saved != network.to_string() {
                let n: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM firewall WHERE transport = 'tunnel'")
                        .fetch_one(&mut *tx)
                        .await?;
                anyhow::ensure!(
                    n == 0,
                    "OPNSDASH_TUNNEL_NETWORK changed from {saved} to {network} but {n} firewalls in Tunnel \
                     are registered with the old network: restore {saved}, or remove them and register them again"
                );
                sqlx::query("UPDATE tunnel_key SET network = ? WHERE id = 1")
                    .bind(network.to_string())
                    .execute(&mut *tx)
                    .await?;
            }
            k
        }
    };
    tx.commit().await?;
    Ok(key)
}

/// How long a pending registration stays valid.
pub const PENDING_DURATION: i64 = 24 * 3600;

/// A registration with a Tunnel connection not completed yet: the address is reserved.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Pending {
    pub id: i64,
    pub name: String,
    pub site_id: i64,
    pub site: String,
    pub address: String,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// `waiting` (valid link, not used by the firewall yet), `in_progress` (the firewall used the
    /// link: Tunnel and checks), `failed` (see `error`: a new link is needed), `expired_link`.
    pub state: &'static str,
    pub error: Option<String>,
    /// Expiry of the valid link, if there is one.
    pub link_expires_at: Option<i64>,
}

type PendingRow = (
    i64,
    String,
    i64,
    String,
    String,
    String,
    i64,
    i64,
    bool,
    Option<String>,
    Option<i64>,
);

const PENDING_SELECT: &str =
    "SELECT s.id, s.name, s.site_id, i.name, s.tunnel_address, s.created_by,
        s.created_at, s.expires_at, s.key IS NOT NULL, s.error,
        (SELECT MAX(l.expires_at) FROM link_tunnel l
          WHERE l.pending_id = s.id AND l.used_at IS NULL AND l.expires_at > ?1)
   FROM pending_registration s JOIN site i ON i.id = s.site_id
  WHERE s.expires_at > ?1 AND (?2 IS NULL OR s.id = ?2)
  ORDER BY s.created_at, s.id";

fn from_pending_row(r: PendingRow) -> Pending {
    let (
        id,
        name,
        site_id,
        site,
        address,
        created_by,
        created_at,
        expires_at,
        in_progress,
        error,
        link_expires_at,
    ) = r;
    let state = if in_progress {
        "in_progress"
    } else if link_expires_at.is_some() {
        "waiting"
    } else if error.is_some() {
        "failed"
    } else {
        "expired_link"
    };
    Pending {
        id,
        name,
        site_id,
        site,
        address,
        created_by,
        created_at,
        expires_at,
        state,
        error,
        link_expires_at,
    }
}

/// Pending registrations not expired, oldest first.
pub async fn list_pending(db: &SqlitePool, now: i64) -> anyhow::Result<Vec<Pending>> {
    let rows: Vec<PendingRow> = sqlx::query_as(PENDING_SELECT)
        .bind(now)
        .bind(None::<i64>)
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(from_pending_row).collect())
}

/// A pending registration, if it has not expired, been completed or been cancelled.
pub async fn pending(db: &SqlitePool, now: i64, id: i64) -> anyhow::Result<Option<Pending>> {
    let row: Option<PendingRow> = sqlx::query_as(PENDING_SELECT)
        .bind(now)
        .bind(Some(id))
        .fetch_optional(db)
        .await?;
    Ok(row.map(from_pending_row))
}

/// Step 1 of the registration with a Tunnel connection: reserves the first free address for 24 h
/// and creates the registration link. Choice and reservation are in the same `IMMEDIATE`
/// transaction, so two parallel requests do not get the same address.
pub async fn prepare(
    db: &SqlitePool,
    t: &ActiveTunnel,
    now: i64,
    actor: &str,
    name: &str,
    site_id: i64,
) -> anyhow::Result<Result<(Pending, Link), RegistrationError>> {
    let name = name.trim();
    if !firewall::valid_name(name) {
        return Ok(Err(RegistrationError::NameNotValid));
    }
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM pending_registration WHERE expires_at <= ?")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let (exists, in_pending, site): (bool, bool, bool) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM firewall WHERE name = ?1),
                EXISTS(SELECT 1 FROM pending_registration WHERE name = ?1),
                EXISTS(SELECT 1 FROM site WHERE id = ?2)",
    )
    .bind(name)
    .bind(site_id)
    .fetch_one(&mut *tx)
    .await?;
    if exists {
        return Ok(Err(RegistrationError::Exists));
    }
    if in_pending {
        return Ok(Err(RegistrationError::AlreadyPending));
    }
    if !site {
        return Ok(Err(RegistrationError::SiteNotFound));
    }
    let used: std::collections::HashSet<String> = sqlx::query_scalar(
        "SELECT tunnel_address FROM firewall WHERE tunnel_address IS NOT NULL
         UNION SELECT tunnel_address FROM pending_registration",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let network = t.tunnel.network();
    let Some(ip) = network
        .addresses()
        .find(|ip| !used.contains(&ip.to_string()))
    else {
        return Ok(Err(RegistrationError::NetworkExhausted(
            network.to_string(),
        )));
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO pending_registration (name, site_id, tunnel_address, created_by,
                                            created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(name)
    .bind(site_id)
    .bind(ip.to_string())
    .bind(actor)
    .bind(now)
    .bind(now + PENDING_DURATION)
    .fetch_one(&mut *tx)
    .await?;
    let l = link::create_for_pending(&mut tx, t, now, actor, id).await?;
    let row: PendingRow = sqlx::query_as(PENDING_SELECT)
        .bind(now)
        .bind(Some(id))
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ok((from_pending_row(row), l)))
}

/// Cancels a pending registration and frees its address. `false` if there was none. If the firewall
/// had already used the link, the task waiting for the credentials removes its peer. It runs to the
/// end even if the client that made the request goes away.
pub async fn cancel(
    db: &SqlitePool,
    t: Option<&Arc<ActiveTunnel>>,
    id: i64,
) -> anyhow::Result<bool> {
    let (db, t) = (db.clone(), t.cloned());
    tokio::spawn(async move {
        let key: Option<Option<String>> =
            sqlx::query_scalar("DELETE FROM pending_registration WHERE id = ? RETURNING key")
                .bind(id)
                .fetch_optional(&db)
                .await?;
        let Some(key) = key else {
            return Ok(false);
        };
        if let (Some(t), Some(k)) = (t, key.as_deref().and_then(tunnel::key_from_text)) {
            link::interrupt(&t, &k);
        }
        Ok(true)
    })
    .await?
}

/// Removes a firewall from the fleet. If it is in Tunnel it also removes the peer, so that the
/// Tunnel closes at once and the local forward stops listening, and returns the link that serves
/// the script with `--remove`, to run on the firewall. It runs to the end even if the client that
/// made the request goes away: a deleted firewall must not keep its Tunnel open.
pub async fn remove(
    db: &SqlitePool,
    t: Option<&Arc<ActiveTunnel>>,
    now: i64,
    actor: &str,
    id: i64,
    confirm: &str,
) -> anyhow::Result<Result<(String, Option<Link>), firewall::ManagementError>> {
    let (db, t) = (db.clone(), t.cloned());
    let (actor, confirm) = (actor.to_owned(), confirm.to_owned());
    tokio::spawn(
        async move { remove_with_peer(&db, t.as_deref(), now, &actor, id, &confirm).await },
    )
    .await?
}

async fn remove_with_peer(
    db: &SqlitePool,
    t: Option<&ActiveTunnel>,
    now: i64,
    actor: &str,
    id: i64,
    confirm: &str,
) -> anyhow::Result<Result<(String, Option<Link>), firewall::ManagementError>> {
    // A single transaction: firewall, audit log entry and removal link. The peers are removed
    // afterwards, when nobody can restore them any more (`link::Waiting` looks at the DB under the
    // lock).
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let address: Option<String> = sqlx::query_scalar(
        "SELECT tunnel_address FROM firewall WHERE id = ? AND transport = 'tunnel'",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .flatten();
    let name = match firewall::remove_in(&mut tx, now, actor, id, confirm).await? {
        Ok(n) => n,
        Err(e) => return Ok(Err(e)),
    };
    let (Some(t), Some(address)) = (t, address) else {
        tx.commit().await?;
        return Ok(Ok((name, None)));
    };
    let l = link::removal_link(&mut tx, t, now, actor).await?;
    tx.commit().await?;
    // By address and not by key: during Regenerate credentials the active peer has the new key,
    // which is not in the DB yet. The dashboard stops waiting for its credentials.
    let address = address.parse::<Ipv4Addr>().ok();
    for (k, p) in t.tunnel.peer() {
        if Some(p.address) == address {
            link::interrupt(t, &k);
            t.tunnel.remove_peer(&k);
        }
    }
    Ok(Ok((name, Some(l))))
}

/// If the Tunnel of a firewall is down, the reason to show instead of the connection error.
pub fn tunnel_down(state: Option<&PeerState>, now: SystemTime) -> Option<String> {
    let Some(s) = state else {
        return Some("Tunnel connection: firewall not loaded in the Tunnel".into());
    };
    match s.last_handshake {
        None => Some(
            "Tunnel not active: no handshake from the firewall since the dashboard started or since the last Regenerate credentials"
                .into(),
        ),
        Some(h) => {
            let age = now.duration_since(h).unwrap_or_default();
            (age > EXPIRED_HANDSHAKE).then(|| {
                format!(
                    "Tunnel not active: last handshake {} min ago{}",
                    age.as_secs() / 60,
                    s.endpoint.map(|e| format!(" (from {e})")).unwrap_or_default()
                )
            })
        }
    }
}

/// Saves the endpoint and last handshake seen by the Tunnel, for the next start and for the page.
pub async fn save_state(db: &SqlitePool, firewall_id: i64, s: &PeerState) -> anyhow::Result<()> {
    let handshake = s
        .last_handshake
        .and_then(|h| h.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    sqlx::query(
        "UPDATE firewall SET tunnel_endpoint = COALESCE(?, tunnel_endpoint),
                tunnel_handshake = COALESCE(?, tunnel_handshake)
          WHERE id = ? AND transport = 'tunnel'",
    )
    .bind(s.endpoint.map(|e: SocketAddr| e.to_string()))
    .bind(handshake)
    .bind(firewall_id)
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn tunnel_down_after_180_s_without_handshake() {
        let now = SystemTime::now();
        let s = |h: Option<u64>| PeerState {
            address: Ipv4Addr::new(10, 254, 0, 7),
            local: "127.0.0.1:1".parse().unwrap(),
            endpoint: Some("198.51.100.7:4500".parse().unwrap()),
            last_handshake: h.map(|s| now - Duration::from_secs(s)),
            dropped: 0,
        };
        assert!(tunnel_down(None, now).is_some());
        assert!(tunnel_down(Some(&s(None)), now).is_some());
        assert!(tunnel_down(Some(&s(Some(30))), now).is_none());
        assert!(tunnel_down(Some(&s(Some(179))), now).is_none());
        let m = tunnel_down(Some(&s(Some(600))), now).unwrap();
        assert!(
            m.contains("10 min") && m.contains("198.51.100.7:4500"),
            "{m}"
        );
    }
}
