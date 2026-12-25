//! Registration link (ADR 0005): registration in Tunnel, credential rotation and removal take a
//! single line in the firewall shell, `fetch -qo- https://<dashboard>/r/<token> | sh`.
//!
//! 1. `GET /r/<token>` (public port) serves the script with its parameters already filled in.
//! 2. The script generates the WireGuard key on the firewall and sends it with `POST /r/<token>`:
//!    the link is used up and the dashboard adds the peer (`deliver_key`).
//! 3. With the Tunnel open, the script delivers key, secret and fingerprint **inside the Tunnel**,
//!    on port `RECEIVER_PORT` of the dashboard (`router_receiver`). The checks are the usual ones;
//!    the response goes back to the script, which prints it.
//!
//! Everything after the key delivery runs in a task with a deadline
//! (`ConfigTunnel::credentials_timeout`), which cleans up in every case: credentials that never
//! arrive, failed checks, cancelled registration.

use crate::{
    audit::{self, Action},
    cipher::Encryptor,
    firewall::{self, NewFirewall, NewTunnel, RegistrationError},
    health::Access,
    opnsense::{self, Client, Error},
    transport::ActiveTunnel,
    tunnel::{self, Key, Peer, TunnelError},
};
use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::oneshot;

/// How long a registration or rotation link is valid before use.
pub const LINK_DURATION: i64 = 3600;
/// How long a removal link is valid: it only serves the script with `--remove`, without secrets.
pub const REMOVAL_LINK_DURATION: i64 = 24 * 3600;
/// Port of the dashboard address in the Tunnel on which the scripts deliver the credentials.
pub const RECEIVER_PORT: u16 = 8080;
/// After an error response to the script, how long to wait before removing the peer: the response
/// needs time to leave the Tunnel.
const PAUSE_BEFORE_CLOSE: Duration = Duration::from_secs(2);
/// How long to wait before saving the outcome of a link again if the DB refuses it: it doubles at
/// every attempt up to the maximum, so as not to fill the logs.
const OUTCOME_RETRY: Duration = Duration::from_secs(2);
const OUTCOME_RETRY_MAX: Duration = Duration::from_secs(60);

const ACL: &str = include_str!("../acl/install-acl.sh");
const REGISTER: &str = include_str!("../acl/register-tunnel.sh");

/// The link just created: the clear-text token only exists here and in the command.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Link {
    /// The line to paste into the firewall shell.
    pub command: String,
    pub expires_at: i64,
}

pub fn hash_token(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// 256 random bits in lowercase hexadecimal: the only form that the script and the public port
/// accept.
fn new_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("system random generator not available");
    hex(&b)
}

pub fn valid_token(t: &str) -> bool {
    t.len() == 64
        && t.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl ActiveTunnel {
    pub fn url_link(&self, token: &str) -> String {
        format!("{}/r/{token}", self.link)
    }

    /// The line to paste into the firewall shell.
    pub fn command(&self, token: &str) -> String {
        format!("fetch -qo- {} | sh", self.url_link(token))
    }
}

/// Creates a link in the transaction `tx` and returns the command. Links that expired more than a
/// day ago are deleted here.
async fn create(
    tx: &mut sqlx::SqliteConnection,
    t: &ActiveTunnel,
    now: i64,
    actor: &str,
    purpose: &str,
    pending: Option<i64>,
    firewall: Option<i64>,
) -> anyhow::Result<Link> {
    sqlx::query("DELETE FROM link_tunnel WHERE expires_at <= ?")
        .bind(now - 24 * 3600)
        .execute(&mut *tx)
        .await?;
    let token = new_token();
    let duration = if purpose == "removal" {
        REMOVAL_LINK_DURATION
    } else {
        LINK_DURATION
    };
    sqlx::query(
        "INSERT INTO link_tunnel (hash, purpose, pending_id, firewall_id, created_by, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&token))
    .bind(purpose)
    .bind(pending)
    .bind(firewall)
    .bind(actor)
    .bind(now)
    .bind(now + duration)
    .execute(&mut *tx)
    .await?;
    Ok(Link {
        command: t.command(&token),
        expires_at: now + duration,
    })
}

/// The link of a pending registration just created (same transaction).
pub(crate) async fn create_for_pending(
    tx: &mut sqlx::SqliteConnection,
    t: &ActiveTunnel,
    now: i64,
    actor: &str,
    pending: i64,
) -> anyhow::Result<Link> {
    create(tx, t, now, actor, "registration", Some(pending), None).await
}

/// A new link for a pending registration: the old one is no longer valid. Refused if the firewall
/// has already used the link and the dashboard is waiting for the credentials.
pub async fn new_link(
    db: &SqlitePool,
    t: &ActiveTunnel,
    now: i64,
    actor: &str,
    pending: i64,
) -> anyhow::Result<Result<Link, RegistrationError>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT key FROM pending_registration WHERE id = ? AND expires_at > ?")
            .bind(pending)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
    match row {
        None => return Ok(Err(RegistrationError::PendingNotFound)),
        Some(Some(_)) => return Ok(Err(RegistrationError::LinkInUse)),
        Some(None) => {}
    }
    sqlx::query("DELETE FROM link_tunnel WHERE pending_id = ?")
        .bind(pending)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE pending_registration SET error = NULL WHERE id = ?")
        .bind(pending)
        .execute(&mut *tx)
        .await?;
    let l = create_for_pending(&mut tx, t, now, actor, pending).await?;
    tx.commit().await?;
    Ok(Ok(l))
}

/// Regenerate credentials: a link bound to the firewall. Refused if a rotation is already in
/// progress.
pub async fn rotation_link(
    db: &SqlitePool,
    t: &ActiveTunnel,
    now: i64,
    actor: &str,
    firewall_id: i64,
) -> anyhow::Result<Result<Link, RegistrationError>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let transport: Option<String> =
        sqlx::query_scalar("SELECT transport FROM firewall WHERE id = ?")
            .bind(firewall_id)
            .fetch_optional(&mut *tx)
            .await?;
    match transport.as_deref() {
        None => return Ok(Err(RegistrationError::FirewallNotFound)),
        Some("tunnel") => {}
        Some(_) => return Ok(Err(RegistrationError::NotInTunnel)),
    }
    let in_progress: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM link_tunnel WHERE firewall_id = ? AND used_at IS NOT NULL
                                                    AND outcome IS NULL)",
    )
    .bind(firewall_id)
    .fetch_one(&mut *tx)
    .await?;
    if in_progress {
        return Ok(Err(RegistrationError::LinkInUse));
    }
    sqlx::query("DELETE FROM link_tunnel WHERE firewall_id = ?")
        .bind(firewall_id)
        .execute(&mut *tx)
        .await?;
    let l = create(&mut tx, t, now, actor, "rotation", None, Some(firewall_id)).await?;
    tx.commit().await?;
    Ok(Ok(l))
}

/// The link that serves the script with `--remove`, in the transaction that removes the firewall.
pub(crate) async fn removal_link(
    tx: &mut sqlx::SqliteConnection,
    t: &ActiveTunnel,
    now: i64,
    actor: &str,
) -> anyhow::Result<Link> {
    create(tx, t, now, actor, "removal", None, None).await
}

/// How the last rotation of a firewall went, for the page.
#[derive(Debug, Clone, serde::Serialize, PartialEq)]
pub struct RotationState {
    /// `waiting` (link not used yet), `in_progress`, `succeeded`, `failed`, `expired`.
    pub state: &'static str,
    pub error: Option<String>,
    pub expires_at: i64,
}

pub async fn rotation_state(
    db: &SqlitePool,
    now: i64,
    firewall_id: i64,
) -> anyhow::Result<Option<RotationState>> {
    let row: Option<(i64, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT expires_at, used_at, outcome FROM link_tunnel WHERE firewall_id = ?
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(firewall_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(expires_at, used, outcome)| {
        let (state, error) = match (used, outcome) {
            (None, _) if expires_at <= now => ("expired", None),
            (None, _) => ("waiting", None),
            (Some(_), None) => ("in_progress", None),
            (Some(_), Some(e)) if e == "ok" => ("succeeded", None),
            (Some(_), Some(e)) => ("failed", Some(e)),
        };
        RotationState {
            state,
            error,
            expires_at,
        }
    }))
}

/// The script served by the link. The body is in functions that only the last line calls: an
/// interrupted download leaves an open function (syntax error) or an incomplete command name, and
/// runs nothing. With `| sh` the script comes from stdin: `exec </dev/null` keeps commands from
/// reading the rest of it.
fn compose(with_acl: bool, main: &str) -> String {
    let acl = if with_acl {
        format!("opnsdash_acl() {{\n{ACL}\n}}\n\n")
    } else {
        String::new()
    };
    format!(
        "#!/bin/sh\n\
         # opnsdash: script served by a registration link (ADR 0005).\n\
         # Run it on the firewall as root: fetch -qo- <link> | sh\n\
         # The body is in functions that only the last line calls: an interrupted download runs\n\
         # nothing.\n\
         \n\
         {acl}opnsdash_register() {{\n{REGISTER}\n}}\n\
         \n\
         opnsdash_main() {{\n  exec </dev/null\n{main}}}\n\
         \n\
         opnsdash_main \"$@\"\n"
    )
}

/// Registration or rotation script: same parameters, the only difference is what the dashboard does
/// with the key and the credentials.
pub fn script_registration(t: &ActiveTunnel, token: &str, address: Ipv4Addr) -> String {
    // Every value has already been validated in a strict form (config, network, token): the quotes
    // are enough.
    compose(
        true,
        &format!(
            "  OPTIONS=\"\"\n  \
               for o in \"$@\"; do\n    \
                 case \"$o\" in\n      \
                   --force|--haproxy) OPTIONS=\"$OPTIONS $o\";;\n      \
                   *) echo \"error: unknown option: $o\" >&2; exit 2;;\n    \
                 esac\n  \
               done\n  \
               opnsdash_register --dashboard '{}' --key '{}' --address '{}' --dashboard-ip '{}' \
             --link '{}' --receiver '{}' $OPTIONS\n",
            t.endpoint,
            tunnel::key_in_text(&t.tunnel.public_key()),
            address,
            t.tunnel.network().dashboard(),
            t.url_link(token),
            RECEIVER_PORT,
        ),
    )
}

pub fn script_removal(t: &ActiveTunnel) -> String {
    compose(
        false,
        &format!(
            "  opnsdash_register --remove --key '{}' --dashboard-ip '{}'\n",
            tunnel::key_in_text(&t.tunnel.public_key()),
            t.tunnel.network().dashboard(),
        ),
    )
}

/// The link if still valid (not expired, not used), with what is needed to compose the script.
async fn valid(
    db: &mut sqlx::SqliteConnection,
    now: i64,
    token: &str,
) -> anyhow::Result<Option<(String, Option<i64>, Option<i64>, String)>> {
    if !valid_token(token) {
        return Ok(None);
    }
    Ok(sqlx::query_as(
        "SELECT purpose, pending_id, firewall_id, created_by FROM link_tunnel
          WHERE hash = ? AND expires_at > ? AND used_at IS NULL",
    )
    .bind(hash_token(token))
    .bind(now)
    .fetch_optional(&mut *db)
    .await?)
}

/// `GET /r/<token>`: the script, or `None` if the link does not exist, has expired or was used.
pub async fn script(
    db: &SqlitePool,
    t: &ActiveTunnel,
    now: i64,
    token: &str,
) -> anyhow::Result<Option<String>> {
    let mut c = db.acquire().await?;
    let Some((purpose, pending, firewall_id, _)) = valid(&mut c, now, token).await? else {
        return Ok(None);
    };
    let address: Option<String> =
        match purpose.as_str() {
            "removal" => return Ok(Some(script_removal(t))),
            "registration" => sqlx::query_scalar(
                "SELECT tunnel_address FROM pending_registration WHERE id = ? AND expires_at > ?",
            )
            .bind(pending)
            .bind(now)
            .fetch_optional(&mut *c)
            .await?,
            _ => sqlx::query_scalar(
                "SELECT tunnel_address FROM firewall WHERE id = ? AND transport = 'tunnel'",
            )
            .bind(firewall_id)
            .fetch_optional(&mut *c)
            .await?
            .flatten(),
        };
    Ok(address
        .and_then(|i| i.parse().ok())
        .map(|ip| script_registration(t, token, ip)))
}

/// Why `POST /r/<token>` failed.
#[derive(Debug, PartialEq)]
pub enum LinkRefusal {
    /// Link unknown, expired, already used, or for removal: always the same 404.
    NotFound,
    /// The link was valid but the key cannot be used; the link stays valid.
    Error(String),
}

/// The credentials that the script delivers inside the Tunnel. They are a secret: `Debug` does not
/// show key and secret, and they are never written to the logs.
#[derive(Clone, Deserialize)]
pub struct Credentials {
    pub format: u32,
    pub opnsense: String,
    pub key: String,
    pub secret: String,
    pub fingerprint: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("opnsense", &self.opnsense)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

fn valid_fingerprint(i: &str) -> bool {
    let parts: Vec<&str> = i.split(':').collect();
    parts.len() == 32
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn valid_credential(s: &str) -> bool {
    // They only end up in the Authorization header (in base64): printable is enough.
    (1..=256).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
}

/// Decodes the credentials received in the Tunnel. Messages never contain key or secret.
pub fn decode(body: &[u8]) -> Result<Credentials, String> {
    let mut c: Credentials = serde_json::from_slice(body).map_err(|_| {
        "credentials not recognized: is the script from another version?".to_string()
    })?;
    if c.format != 1 {
        return Err(format!(
            "credentials format {} not supported: update the dashboard",
            c.format
        ));
    }
    if !valid_credential(&c.key) || !valid_credential(&c.secret) {
        return Err("API key or secret not valid".into());
    }
    c.fingerprint = c.fingerprint.trim().to_ascii_uppercase();
    if !valid_fingerprint(&c.fingerprint) {
        return Err("certificate fingerprint not valid".into());
    }
    Ok(c)
}

/// What the receiver hands to the waiting task: the credentials (or why they are not valid) and
/// where to send the outcome that goes back to the script.
pub struct Delivery {
    credentials: Result<Credentials, String>,
    response: oneshot::Sender<Result<String, String>>,
}

/// What to do when the credentials arrive.
enum Purpose {
    Registration {
        pending: i64,
        name: String,
        site_id: i64,
    },
    Rotation {
        firewall_id: i64,
        name: String,
        old: Peer,
        approved: String,
        link: String,
    },
}

/// `POST /r/<token>` with the WireGuard public key generated on the firewall: uses up the link,
/// adds the peer and starts the task that waits for the credentials. If the peer cannot be added
/// the transaction is not committed and the link stays valid.
///
/// DB and Tunnel change together: it runs to the end even if the client that made the request goes
/// away.
pub async fn deliver_key(
    db: &SqlitePool,
    cipher: &Encryptor,
    t: &Arc<ActiveTunnel>,
    now: i64,
    token: &str,
    key_text: &str,
    gui_port: u16,
) -> anyhow::Result<Result<(), LinkRefusal>> {
    let (db, cipher, t) = (db.clone(), cipher.clone(), t.clone());
    let (token, key_text) = (token.to_owned(), key_text.to_owned());
    tokio::spawn(async move { use_link(&db, &cipher, &t, now, &token, &key_text, gui_port).await })
        .await?
}

async fn use_link(
    db: &SqlitePool,
    cipher: &Encryptor,
    t: &Arc<ActiveTunnel>,
    now: i64,
    token: &str,
    key_text: &str,
    gui_port: u16,
) -> anyhow::Result<Result<(), LinkRefusal>> {
    // The form before the link: the response to a malformed request does not tell if the link
    // exists.
    let Some(key) = tunnel::key_from_text(key_text) else {
        return Ok(Err(LinkRefusal::Error("WireGuard key not valid".into())));
    };
    let key_text = tunnel::key_in_text(&key);
    if gui_port == 0 {
        return Ok(Err(LinkRefusal::Error("GUI port not valid".into())));
    }
    // A read first: whoever sends made-up tokens must not take the write lock, which the poller and
    // the UI need. It is checked again inside the transaction.
    if valid(&mut *db.acquire().await?, now, token)
        .await?
        .is_none()
    {
        return Ok(Err(LinkRefusal::NotFound));
    }
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let Some((purpose, pending, firewall_id, actor)) = valid(&mut tx, now, token).await? else {
        return Ok(Err(LinkRefusal::NotFound));
    };
    if purpose == "removal" {
        return Ok(Err(LinkRefusal::NotFound));
    }
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM firewall WHERE tunnel_key = ?1)
             OR EXISTS(SELECT 1 FROM pending_registration WHERE key = ?1)",
    )
    .bind(&key_text)
    .fetch_one(&mut *tx)
    .await?;
    if used {
        return Ok(Err(LinkRefusal::Error(
            RegistrationError::KeyTunnelInUse.to_string(),
        )));
    }
    sqlx::query("UPDATE link_tunnel SET used_at = ? WHERE hash = ?")
        .bind(now)
        .bind(hash_token(token))
        .execute(&mut *tx)
        .await?;

    let (address, what) = if purpose == "registration" {
        let row: Option<(String, i64, String)> = sqlx::query_as(
            "SELECT name, site_id, tunnel_address FROM pending_registration
              WHERE id = ? AND expires_at > ?",
        )
        .bind(pending)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((name, site_id, address)) = row else {
            return Ok(Err(LinkRefusal::NotFound));
        };
        sqlx::query(
            "UPDATE pending_registration SET key = ?, gui_port = ?, error = NULL WHERE id = ?",
        )
        .bind(&key_text)
        .bind(gui_port)
        .bind(pending)
        .execute(&mut *tx)
        .await?;
        let pending = pending.expect("CHECK on registration links");
        (
            address,
            Purpose::Registration {
                pending,
                name,
                site_id,
            },
        )
    } else {
        type Row = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<String>,
            String,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT name, transport, tunnel_address, tunnel_key, tunnel_gui_port,
                    tunnel_endpoint, approved_fingerprint
               FROM firewall WHERE id = ?",
        )
        .bind(firewall_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((name, transport, Some(address), Some(old), Some(port), endpoint, approved)) = row
        else {
            return Ok(Err(LinkRefusal::NotFound));
        };
        if transport != "tunnel" {
            return Ok(Err(LinkRefusal::NotFound));
        }
        let old = (|| {
            Some(Peer {
                key: tunnel::key_from_text(&old)?,
                address: address.parse().ok()?,
                gui_port: u16::try_from(port).ok()?,
                endpoint: endpoint.as_deref().and_then(|e| e.parse().ok()),
            })
        })()
        .ok_or_else(|| anyhow::anyhow!("Tunnel data not valid in the DB for {name}"))?;
        let firewall_id = firewall_id.expect("CHECK on rotation links");
        (
            address,
            Purpose::Rotation {
                firewall_id,
                name,
                old,
                approved,
                link: hash_token(token),
            },
        )
    };
    let address: Ipv4Addr = address.parse()?;
    let fresh = Peer {
        key,
        address,
        gui_port,
        endpoint: None,
    };
    // Rotation: same address, the old peer leaves before the new one enters.
    if let Purpose::Rotation { old, .. } = &what {
        t.tunnel.remove_peer(&old.key);
    }
    let local = match t.tunnel.add_peer(fresh) {
        Ok(l) => l,
        Err(e) => {
            if let Purpose::Rotation { old, name, .. } = &what {
                restore(t, old.clone(), name);
            }
            return match e {
                TunnelError::Io(_) | TunnelError::Stopped => Err(anyhow::anyhow!("Tunnel: {e}")),
                e => Ok(Err(LinkRefusal::Error(e.to_string()))),
            };
        }
    };
    let (sender, receiver) = oneshot::channel();
    t.awaited.lock().unwrap().insert(key, sender);
    if let Err(e) = tx.commit().await {
        t.awaited.lock().unwrap().remove(&key);
        t.tunnel.remove_peer(&key);
        if let Purpose::Rotation { old, name, .. } = &what {
            restore(t, old.clone(), name);
        }
        return Err(e.into());
    }
    let task = Waiting {
        db: db.clone(),
        cipher: cipher.clone(),
        t: t.clone(),
        now,
        started: Instant::now(),
        actor,
        key,
        key_text,
        address,
        gui_port,
        local,
        what,
    };
    tokio::spawn(task.run(receiver));
    Ok(Ok(()))
}

fn restore(t: &ActiveTunnel, old: Peer, name: &str) {
    // Already restored by an earlier attempt.
    if t.tunnel.state(&old.key).is_some() {
        return;
    }
    if let Err(e) = t.tunnel.add_peer(old) {
        tracing::error!(firewall = %name, error = %e, "old peer not restored in the Tunnel");
    }
}

/// The task that, once the key is delivered, waits for the credentials and always runs to the end.
struct Waiting {
    db: SqlitePool,
    cipher: Encryptor,
    t: Arc<ActiveTunnel>,
    now: i64,
    started: Instant,
    actor: String,
    key: Key,
    key_text: String,
    address: Ipv4Addr,
    gui_port: u16,
    local: SocketAddr,
    what: Purpose,
}

impl Waiting {
    async fn run(self, receiver: oneshot::Receiver<Delivery>) {
        let outcome = match tokio::time::timeout(self.t.credentials_timeout, receiver).await {
            Err(_) => Err(format!(
                "the firewall used the link but did not deliver the credentials within {} minutes: \
                 check the output of the script and that the firewall can reach {} over UDP",
                self.t.credentials_timeout.as_secs().div_ceil(60),
                self.t.endpoint
            )),
            // The sender was removed: registration cancelled.
            Ok(Err(_)) => Err("registration cancelled".to_string()),
            Ok(Ok(Delivery {
                credentials,
                response,
            })) => {
                let outcome = match credentials {
                    Err(e) => Err(e),
                    Ok(c) => match self.verify(&c).await {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::error!(error = %e, "credential checks");
                            Err("internal error of the dashboard: check its logs".to_string())
                        }
                    },
                };
                let failed = outcome.is_err();
                let _ = response.send(outcome.clone());
                if failed {
                    tokio::time::sleep(PAUSE_BEFORE_CLOSE).await;
                }
                outcome
            }
        };
        self.t.awaited.lock().unwrap().remove(&self.key);
        if let Err(error) = &outcome {
            self.t.tunnel.remove_peer(&self.key);
            match &self.what {
                Purpose::Registration { name, .. } => {
                    tracing::warn!(firewall = %name, %error, "registration via Tunnel failed");
                }
                Purpose::Rotation { name, .. } => {
                    tracing::warn!(firewall = %name, %error, "credential rotation failed");
                }
            }
            // Until the outcome is saved the link looks in use and nobody can ask for another one.
            let mut pause = OUTCOME_RETRY;
            while let Err(e) = self.save_failure(error).await {
                tracing::error!(error = %e, "link outcome not saved, retrying");
                if self.db.is_closed() {
                    break;
                }
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(OUTCOME_RETRY_MAX);
            }
        } else if let Some(p) = self.t.poller.get() {
            let id = match &self.what {
                Purpose::Rotation { firewall_id, .. } => Some(*firewall_id),
                Purpose::Registration { name, .. } => {
                    sqlx::query_scalar("SELECT id FROM firewall WHERE name = ?")
                        .bind(name)
                        .fetch_optional(&self.db)
                        .await
                        .ok()
                        .flatten()
                }
            };
            if let Some(id) = id {
                p.poll_immediately(id).await;
            }
        }
    }

    /// Writes the failure to the DB, where the page can see it. It can be repeated.
    async fn save_failure(&self, error: &str) -> anyhow::Result<()> {
        match &self.what {
            Purpose::Registration { pending, .. } => {
                sqlx::query(
                    "UPDATE pending_registration SET key = NULL, gui_port = NULL, error = ?
                      WHERE id = ? AND key = ?",
                )
                .bind(error)
                .bind(pending)
                .bind(&self.key_text)
                .execute(&self.db)
                .await?;
                Ok(())
            }
            Purpose::Rotation {
                old,
                name,
                link,
                firewall_id,
                ..
            } => {
                self.cancel_rotation(*firewall_id, name, old, link, error)
                    .await
            }
        }
    }

    /// Failed rotation: the old peer comes back, unless the firewall was removed in the meantime.
    /// The write lock keeps the removal out between the check and the peer.
    async fn cancel_rotation(
        &self,
        firewall_id: i64,
        name: &str,
        old: &Peer,
        link: &str,
        error: &str,
    ) -> anyhow::Result<()> {
        let mut tx = match self.db.begin_with("BEGIN IMMEDIATE").await {
            Ok(tx) => tx,
            Err(e) => {
                // DB out of order: a reachable firewall is better.
                restore(&self.t, old.clone(), name);
                return Err(e.into());
            }
        };
        let still: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM firewall WHERE id = ? AND tunnel_key = ?)",
        )
        .bind(firewall_id)
        .bind(tunnel::key_in_text(&old.key))
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(true);
        if still {
            restore(&self.t, old.clone(), name);
        } else {
            // An earlier attempt may have restored it without being able to look at the DB.
            self.t.tunnel.remove_peer(&old.key);
        }
        sqlx::query("UPDATE link_tunnel SET outcome = ? WHERE hash = ?")
            .bind(error)
            .bind(link)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The time now: the time of the key delivery plus the time elapsed since then.
    fn now(&self) -> i64 {
        self.now + self.started.elapsed().as_secs() as i64
    }

    /// The checks: `Ok(Ok(text for the script))`, `Ok(Err(why))`.
    async fn verify(&self, c: &Credentials) -> anyhow::Result<Result<String, String>> {
        let endpoint = self.t.tunnel.state(&self.key).and_then(|s| s.endpoint);
        match &self.what {
            Purpose::Registration {
                pending,
                name,
                site_id,
            } => {
                let r = firewall::register(
                    &self.db,
                    &self.cipher,
                    self.now(),
                    &self.actor,
                    NewFirewall {
                        name,
                        site_id: *site_id,
                        url: &format!("https://{}", self.local),
                        api_key: &c.key,
                        api_secret: &c.secret,
                        fingerprint: Some(&c.fingerprint),
                        tunnel: Some(NewTunnel {
                            address: self.address,
                            key: self.key_text.clone(),
                            gui_port: self.gui_port,
                            endpoint,
                            pending: Some(*pending),
                        }),
                    },
                    opnsense::TIMEOUT,
                )
                .await?;
                Ok(match r {
                    Ok(r) => {
                        let mut text = format!(
                            "Registered in the dashboard as {} (OPNsense {}, {}).",
                            r.name,
                            r.version,
                            access_text(r.access)
                        );
                        for v in &r.checks {
                            text.push_str(&format!("\n  [{}] {}: {}", v.level, v.title, v.details));
                        }
                        Ok(text)
                    }
                    Err(RegistrationError::Contact(Error::ChangedFingerprint { seen })) => {
                        Err(RegistrationError::DifferentFingerprint { seen }.to_string())
                    }
                    Err(e) => Err(e.to_string()),
                })
            }
            Purpose::Rotation {
                firewall_id,
                name,
                approved,
                link,
                ..
            } => {
                self.rotate(c, *firewall_id, name, approved, link, endpoint)
                    .await
            }
        }
    }

    /// Regenerate credentials: the checks in the Tunnel with the new key, then WireGuard key, API
    /// key, secret, access and fingerprint in one transaction with the audit log entry.
    async fn rotate(
        &self,
        c: &Credentials,
        id: i64,
        name: &str,
        approved: &str,
        link: &str,
        endpoint: Option<SocketAddr>,
    ) -> anyhow::Result<Result<String, String>> {
        let client = match Client::new(
            &format!("https://{}", self.local),
            &c.key,
            &c.secret,
            Some(c.fingerprint.clone()),
            opnsense::TIMEOUT,
        ) {
            Ok(cl) => cl,
            Err(e) => return Ok(Err(RegistrationError::Contact(e).to_string())),
        };
        match client.info().await {
            Ok(i) if !firewall::supported_version(&i.version) => {
                return Ok(Err(
                    RegistrationError::VersionNotSupported(i.version).to_string()
                ));
            }
            Ok(_) => {}
            Err(Error::ChangedFingerprint { seen }) => {
                return Ok(Err(
                    RegistrationError::DifferentFingerprint { seen }.to_string()
                ));
            }
            Err(e) => return Ok(Err(RegistrationError::Contact(e).to_string())),
        }
        let access = match client.dedicated_privilege().await {
            Ok(true) => Some(Access::Full),
            Ok(false) => Some(Access::Limited),
            Err(_) => None,
        };
        let access_code = match access {
            Some(Access::Full) => Some("full"),
            Some(Access::Limited) => Some("limited"),
            _ => None,
        };
        let names = client.published_names().await;
        let fingerprint_changed = c.fingerprint != approved;
        let handshake = self
            .t
            .tunnel
            .state(&self.key)
            .and_then(|s| s.last_handshake)
            .and_then(|h| h.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        // The AAD of the secret contains the key: key and secret change together. The access is
        // overwritten (even with NULL), because the old one belonged to the old key; for the same
        // reason the published names are read again at the next poll.
        let r = sqlx::query(
            "UPDATE firewall SET tunnel_key = ?, api_key = ?, api_secret = ?, url = ?,
                    tunnel_gui_port = ?, tunnel_endpoint = COALESCE(?, tunnel_endpoint),
                    tunnel_handshake = COALESCE(?, tunnel_handshake), access = ?,
                    approved_fingerprint = ?, seen_fingerprint = NULL,
                    failed_polls = 0, last_error = NULL, haproxy_read_at = NULL
              WHERE id = ? AND transport = 'tunnel'",
        )
        .bind(&self.key_text)
        .bind(&c.key)
        .bind(
            self.cipher
                .cipher(&firewall::context_secret(&c.key), c.secret.as_bytes()),
        )
        .bind(format!("https://{}:{}", self.address, self.gui_port))
        .bind(self.gui_port)
        .bind(endpoint.map(|e| e.to_string()))
        .bind(handshake)
        .bind(access_code)
        .bind(&c.fingerprint)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() != 1 {
            return Ok(Err(RegistrationError::FirewallNotFound.to_string()));
        }
        if fingerprint_changed {
            sqlx::query(
                "UPDATE event SET closed_at = ? WHERE firewall_id = ? AND kind = ? AND closed_at IS NULL",
            )
            .bind(self.now())
            .bind(id)
            .bind(crate::health::kind::FINGERPRINT)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE link_tunnel SET outcome = 'ok' WHERE hash = ?")
            .bind(link)
            .execute(&mut *tx)
            .await?;
        audit::register(
            &mut *tx,
            self.now(),
            Some(&self.actor),
            Action::CredentialsTunnelRegenerated,
            Some(name),
            Some(&format!(
                "new WireGuard key, API key …{}, {}{}{}",
                firewall::last4(&c.key),
                access_text(access),
                crate::published_names::in_audit(&names),
                if fingerprint_changed {
                    format!(
                        "; fingerprint from {approved} to {} (sent by the script on the firewall)",
                        c.fingerprint
                    )
                } else {
                    String::new()
                }
            )),
        )
        .await?;
        tx.commit().await?;
        Ok(Ok(format!(
            "Credentials replaced in the dashboard for {name} ({}).",
            access_text(access)
        )))
    }
}

fn access_text(a: Option<Access>) -> &'static str {
    match a {
        Some(Access::Full) => "Full access",
        Some(Access::Limited) => "Limited access",
        _ => "access to be verified",
    }
}

/// Drops the wait bound to a key: the waiting task ends at once and cleans up (registration
/// cancelled).
pub fn interrupt(t: &ActiveTunnel, key: &Key) {
    t.awaited.lock().unwrap().remove(key);
}

/// At startup: the waits were in memory. Registrations left halfway go back to having no key (the
/// peer is not loaded, because the key is not in `firewall`) and rotations in progress count as
/// failed: the firewall already has the new key, the dashboard the old one.
pub async fn after_restart(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE pending_registration SET key = NULL, gui_port = NULL,
                error = 'the dashboard restarted during the registration: generate a new link and run the command again'
          WHERE key IS NOT NULL",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "UPDATE link_tunnel SET outcome = 'the dashboard restarted during the rotation: generate a new link and run the command again'
          WHERE purpose = 'rotation' AND used_at IS NOT NULL AND outcome IS NULL",
    )
    .execute(db)
    .await?;
    Ok(())
}

// --- HTTP ---

/// State of the receiver: `Weak`, so that the Tunnel stops when it is released even if the loopback
/// service is still alive.
#[derive(Clone)]
struct ReceiverState {
    t: Weak<ActiveTunnel>,
}

fn text(state: StatusCode, t: impl Into<String>) -> Response {
    let mut t = t.into();
    t.push('\n');
    (
        state,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        t,
    )
        .into_response()
}

/// The service behind `Tunnel::receive`, on loopback: only `POST /credentials`, and only from a
/// firewall that used a link and whose credentials the dashboard is waiting for.
pub(crate) fn router_receiver(t: Weak<ActiveTunnel>) -> Router {
    Router::new()
        .route("/credentials", post(receive_credentials))
        .fallback(|| async { text(StatusCode::NOT_FOUND, "not found") })
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(ReceiverState { t })
}

async fn receive_credentials(
    State(r): State<ReceiverState>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let Some(t) = r.t.upgrade() else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "Tunnel stopped");
    };
    let waiting = t
        .tunnel
        .connection_peer(client)
        .and_then(|k| t.awaited.lock().unwrap().remove(&k));
    let Some(waiting) = waiting else {
        return text(
            StatusCode::NOT_FOUND,
            "the dashboard is not waiting for credentials from this firewall: generate a new link",
        );
    };
    let (response, outcome) = oneshot::channel();
    let deliver = Delivery {
        credentials: decode(&body),
        response,
    };
    if waiting.send(deliver).is_err() {
        return text(StatusCode::NOT_FOUND, "registration cancelled");
    }
    match outcome.await {
        Ok(Ok(t)) => text(StatusCode::OK, t),
        Ok(Err(e)) => text(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(_) => text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error of the dashboard",
        ),
    }
}

/// Starts the loopback service and opens the receiving port in the Tunnel.
pub(crate) async fn start_receiver(t: &Arc<ActiveTunnel>) -> anyhow::Result<()> {
    let l = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let to = l.local_addr()?;
    let app =
        router_receiver(Arc::downgrade(t)).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(l, app).await {
            tracing::error!(error = %e, "credential receiving service");
        }
    });
    t.tunnel
        .receive(RECEIVER_PORT, to)
        .map_err(|e| anyhow::anyhow!("Tunnel receiving port: {e}"))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn token() {
        let a = new_token();
        assert!(valid_token(&a));
        assert_ne!(a, new_token());
        assert_eq!(hash_token(&a).len(), 64);
        assert_ne!(hash_token(&a), a);
        for bad in [
            "",
            "abc",
            &"A".repeat(64),
            &"g".repeat(64),
            &format!("{}/", &a[..63]),
            &format!("{a}0"),
        ] {
            assert!(!valid_token(bad), "{bad}");
        }
    }

    const FINGERPRINT: &str = "A8:94:4D:49:16:66:47:7E:73:2B:01:D6:A5:C5:72:46:B3:11:2F:DB:E6:F5:2D:D5:F1:30:32:00:0C:9B:CC:D6";

    fn valid() -> String {
        format!(
            r#"{{"format":1,"opnsense":"26.7.10p2","key":"AbC+/=","secret":"topsecret123","fingerprint":"{}"}}"#,
            FINGERPRINT.to_lowercase()
        )
    }

    #[test]
    fn credentials() {
        let c = decode(valid().as_bytes()).unwrap();
        assert_eq!(c.fingerprint, FINGERPRINT, "normalized");
        let debug = format!("{c:?}");
        assert!(
            !debug.contains("topsecret123") && !debug.contains("AbC+/="),
            "{debug}"
        );
        for bad in [
            "".to_string(),
            "{}".into(),
            valid().replace("\"format\":1", "\"format\":2"),
            valid().replace("topsecret123", "secret with spaces"),
            valid().replace(&FINGERPRINT.to_lowercase(), "AA:BB"),
        ] {
            let e = decode(bad.as_bytes()).unwrap_err();
            assert!(
                !e.contains("secret with") && !e.contains("topsecret"),
                "{e}"
            );
        }
    }
}
