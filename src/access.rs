//! Sign-in to the dashboard: local users with an argon2id password and mandatory TOTP,
//! sessions that expire after 12 h or after 1 h of inactivity, a 15-minute lockout after
//! 5 failed attempts.
//!
//! First sign-in: a new user (temporary password) or one whose TOTP was reset only gets a
//! **setup** session, which the server restricts to choosing a password and setting up TOTP.
//! It becomes **full** only when TOTP is confirmed in that same session.

use crate::{
    audit::{self, Action},
    cipher::Encryptor,
    clock::Clock,
    totp,
};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{Arc, Mutex, OnceLock},
};
use tokio::sync::Semaphore;

pub const ATTEMPTS_MAX: i64 = 5;
pub const LOCKOUT_SECONDS: i64 = 15 * 60;
pub const SESSION_MAX_SECONDS: i64 = 12 * 3600;
pub const IDLE_MAX_SECONDS: i64 = 3600;
pub const PASSWORD_MIN: usize = 12;
pub const PASSWORD_MAX: usize = 256;
/// Sign-ins processed at the same time: beyond this the answer is "busy", so work never piles up.
pub const MAX_CONCURRENT_LOGINS: usize = 32;
/// Attempts with a name that does not exist written to the audit log per `LOCKOUT_SECONDS` period.
/// The audit log is never deleted: without a cap, anyone who can reach the sign-in page could
/// fill the disk.
pub const UNKNOWN_AUDIT_MAX: u32 = 10;
/// Names that do not exist whose attempts are counted.
const UNKNOWN_MAX: usize = 10_000;
/// Shown in the audit log for a name that does not exist. The typed text is not stored: people
/// sometimes type their password in the name field.
pub const UNKNOWN_NAME: &str = "(unknown)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Can only choose a password, set up TOTP and sign out.
    Setup,
    Full,
}

impl SessionState {
    fn db(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub token_sha256: String,
    pub user_id: i64,
    pub name: String,
    pub state: SessionState,
    pub must_change_password: bool,
    pub totp_active: bool,
}

#[derive(Debug)]
pub enum AccessOutcome {
    Entered {
        token: String,
        state: SessionState,
    },
    /// The password is right, the TOTP code is missing: not counted as a failed attempt.
    NeedsCode,
}

#[derive(Debug)]
pub enum AccessError {
    CredentialsNotValid,
    Blocked {
        until: i64,
    },
    /// Too many sign-ins in progress at once.
    Busy,
    Internal(anyhow::Error),
}

#[derive(Debug, PartialEq, Eq)]
pub enum UserError {
    NameNotValid,
    Exists,
    NotFound,
    OwnUser,
}

impl std::fmt::Display for UserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NameNotValid => {
                "user name not valid: 2 to 32 characters among lowercase letters, digits, dot, hyphen and underscore"
            }
            Self::Exists => "a user with this name already exists",
            Self::NotFound => "user not found",
            Self::OwnUser => "you cannot do this to your own user: ask a colleague",
        })
    }
}

impl std::error::Error for UserError {}

#[derive(Debug, PartialEq, Eq)]
pub enum PasswordError {
    TooShort,
    TooLong,
    SameAsName,
    AlreadyChosen,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => {
                write!(
                    f,
                    "the password must have at least {PASSWORD_MIN} characters"
                )
            }
            Self::TooLong => write!(f, "the password can have at most {PASSWORD_MAX} characters"),
            Self::SameAsName => write!(f, "the password cannot be the same as the user name"),
            Self::AlreadyChosen => write!(f, "the password has already been chosen"),
        }
    }
}

impl std::error::Error for PasswordError {}

#[derive(Debug, PartialEq, Eq)]
pub enum TotpError {
    AlreadyActive,
    PasswordFirst,
    NotPrepared,
    WrongCode,
}

impl std::fmt::Display for TotpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AlreadyActive => "TOTP is already set up",
            Self::PasswordFirst => "choose your password first",
            Self::NotPrepared => "generate the QR code first",
            Self::WrongCode => "code not valid: check the time on your phone and try again",
        })
    }
}

impl std::error::Error for TotpError {}

#[derive(Debug, serde::Serialize)]
pub struct UserEntry {
    pub name: String,
    pub totp_active: bool,
    pub must_change_password: bool,
    pub last_access: Option<i64>,
    pub created_at: i64,
    pub blocked_until: Option<i64>,
}

pub struct NewTotp {
    pub secret_base32: String,
    pub uri: String,
    pub qr_svg: String,
}

#[derive(Clone)]
pub struct Access {
    db: SqlitePool,
    cipher: Encryptor,
    clock: Arc<dyn Clock>,
    limits: Arc<Limits>,
}

/// Limits on sign-in attempts, in memory and of fixed size.
struct Limits {
    in_progress: Semaphore,
    /// One attempt at a time per name (names share buckets): this way the lockout after five
    /// failures also holds for requests sent all at once.
    turns: Vec<tokio::sync::Mutex<()>>,
    unknown: Mutex<Unknown>,
}

/// Names that do not exist get locked like real ones: the answer does not reveal who exists.
#[derive(Default)]
struct Unknown {
    /// SHA-256 of the name → (failed attempts, blocked until).
    names: HashMap<String, (i64, i64)>,
    period: i64,
    registered: u32,
}

impl Limits {
    fn new() -> Self {
        Self {
            in_progress: Semaphore::new(MAX_CONCURRENT_LOGINS),
            turns: (0..64).map(|_| tokio::sync::Mutex::new(())).collect(),
            unknown: Mutex::default(),
        }
    }

    fn turn(&self, name: &str) -> &tokio::sync::Mutex<()> {
        let mut h = DefaultHasher::new();
        name.hash(&mut h);
        &self.turns[h.finish() as usize % self.turns.len()]
    }
}

impl Unknown {
    fn blocked(&self, key: &str, now: i64) -> Option<i64> {
        self.names
            .get(key)
            .map(|(_, until)| *until)
            .filter(|f| *f > now)
    }

    fn failed(&mut self, key: String, now: i64) {
        if self.names.len() >= UNKNOWN_MAX && !self.names.contains_key(&key) {
            self.names.clear();
        }
        let n = self.names.entry(key).or_default();
        n.0 += 1;
        if n.0 >= ATTEMPTS_MAX {
            *n = (0, now + LOCKOUT_SECONDS);
        }
    }

    /// The text to write to the audit log, or `None` beyond the cap for the period.
    fn audit_reason(&mut self, now: i64) -> Option<&'static str> {
        if now - self.period >= LOCKOUT_SECONDS || now < self.period {
            self.period = now;
            self.registered = 0;
        }
        self.registered = self.registered.saturating_add(1);
        match self.registered {
            n if n < UNKNOWN_AUDIT_MAX => Some("unknown user"),
            UNKNOWN_AUDIT_MAX => {
                Some("unknown user; further attempts like this are not logged for 15 minutes")
            }
            _ => None,
        }
    }
}

struct UserRow {
    id: i64,
    name: String,
    hash_password: String,
    totp_secret: Option<String>,
    totp_active: bool,
    last_totp_step: i64,
    blocked_until: i64,
    must_change_password: bool,
}

fn totp_context(user_id: i64) -> String {
    format!("totp:user:{user_id}")
}

fn sha256_hex(t: &str) -> String {
    Sha256::digest(t.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    (2..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
        })
}

fn check_password(name: &str, password: &str) -> Result<(), PasswordError> {
    let n = password.chars().count();
    if n < PASSWORD_MIN {
        return Err(PasswordError::TooShort);
    }
    if n > PASSWORD_MAX {
        return Err(PasswordError::TooLong);
    }
    if password.eq_ignore_ascii_case(name) {
        return Err(PasswordError::SameAsName);
    }
    Ok(())
}

/// Temporary password: 20 characters without ambiguous symbols (about 99 bits).
fn temporary_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 20];
    getrandom::fill(&mut b).expect("system random generator not available");
    b.iter()
        .map(|x| ALPHABET[*x as usize % ALPHABET.len()] as char)
        .collect()
}

/// Each argon2 run takes 19 MiB: at most four at once, or many simultaneous sign-in requests
/// would exhaust the memory.
static ARGON2: Semaphore = Semaphore::const_new(4);

async fn hash_password(password: String) -> anyhow::Result<String> {
    let _slot = ARGON2.acquire().await?;
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| anyhow::anyhow!("argon2: {e}"))
    })
    .await?
}

async fn verify_password(password: String, hash: String) -> bool {
    let Ok(_slot) = ARGON2.acquire().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash)
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

/// Hash of a random password: an unknown name still goes through an argon2 verification,
/// so the response time does not reveal which users exist.
fn fake_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        Argon2::default()
            .hash_password(temporary_password().as_bytes())
            .expect("argon2")
            .to_string()
    })
}

impl Access {
    pub fn new(db: SqlitePool, cipher: Encryptor, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            cipher,
            clock,
            limits: Arc::new(Limits::new()),
        }
    }

    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    pub async fn has_users(&self) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user")
            .fetch_one(&self.db)
            .await?
            > 0)
    }

    /// Creates a user and returns their temporary password, to be shown only once.
    /// `actor` is who creates it (`None` = command line of the container).
    pub async fn create_user(
        &self,
        actor: Option<&str>,
        name: &str,
    ) -> anyhow::Result<Result<String, UserError>> {
        if !valid_name(name) {
            return Ok(Err(UserError::NameNotValid));
        }
        let password = temporary_password();
        let hash = hash_password(password.clone()).await?;
        let r = sqlx::query(
            "INSERT INTO user (name, hash_password, must_change_password, created_at) VALUES (?, ?, 1, ?)",
        )
        .bind(name)
        .bind(hash)
        .bind(self.now())
        .execute(&self.db)
        .await;
        match r {
            Ok(_) => {
                audit::register(
                    &self.db,
                    self.now(),
                    actor,
                    Action::UserCreated,
                    Some(name),
                    None,
                )
                .await?;
                Ok(Ok(password))
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(Err(UserError::Exists)),
            Err(e) => Err(e.into()),
        }
    }

    /// Resets TOTP (lost phone) and closes all the sessions of the user.
    pub async fn reset_totp(
        &self,
        actor: Option<&str>,
        name: &str,
    ) -> anyhow::Result<Result<(), UserError>> {
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let r = sqlx::query(
            "UPDATE user SET totp_secret = NULL, totp_active = 0, last_totp_step = 0 WHERE name = ?",
        )
        .bind(name)
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() == 0 {
            return Ok(Err(UserError::NotFound));
        }
        sqlx::query("DELETE FROM session WHERE user_id = (SELECT id FROM user WHERE name = ?)")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        audit::register(
            &mut *tx,
            self.now(),
            actor,
            Action::TotpReset,
            Some(name),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(Ok(()))
    }

    pub async fn users_list(&self) -> anyhow::Result<Vec<UserEntry>> {
        let now = self.now();
        let rows = sqlx::query_as::<_, (String, bool, bool, Option<i64>, i64, i64)>(
            "SELECT name, totp_active, must_change_password, last_access, created_at, blocked_until
             FROM user ORDER BY name",
        )
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(name, totp_active, must_change_password, last_access, created_at, blocked)| {
                    UserEntry {
                        name,
                        totp_active,
                        must_change_password,
                        last_access,
                        created_at,
                        blocked_until: (blocked > now).then_some(blocked),
                    }
                },
            )
            .collect())
    }

    /// Removes a user and their sessions. Nobody can remove themselves.
    pub async fn remove_user(
        &self,
        actor: &str,
        name: &str,
    ) -> anyhow::Result<Result<(), UserError>> {
        if actor == name {
            return Ok(Err(UserError::OwnUser));
        }
        let r = sqlx::query("DELETE FROM user WHERE name = ?")
            .bind(name)
            .execute(&self.db)
            .await?;
        if r.rows_affected() == 0 {
            return Ok(Err(UserError::NotFound));
        }
        audit::register(
            &self.db,
            self.now(),
            Some(actor),
            Action::UserRemoved,
            Some(name),
            None,
        )
        .await?;
        Ok(Ok(()))
    }

    async fn user_by_name(&self, name: &str) -> anyhow::Result<Option<UserRow>> {
        let r = sqlx::query_as::<_, (i64, String, String, Option<String>, bool, i64, i64, bool)>(
            "SELECT id, name, hash_password, totp_secret, totp_active, last_totp_step, blocked_until, must_change_password
             FROM user WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.db)
        .await?;
        Ok(r.map(
            |(
                id,
                name,
                hash_password,
                totp_secret,
                totp_active,
                last_totp_step,
                blocked_until,
                must_change_password,
            )| {
                UserRow {
                    id,
                    name,
                    hash_password,
                    totp_secret,
                    totp_active,
                    last_totp_step,
                    blocked_until,
                    must_change_password,
                }
            },
        ))
    }

    /// Counts and logs a failed attempt; the fifth one locks the account for 15 minutes.
    async fn failed_attempt(&self, u: &UserRow, reason: &str) -> anyhow::Result<()> {
        let now = self.now();
        audit::register(
            &self.db,
            now,
            Some(&u.name),
            Action::FailedAccess,
            None,
            Some(reason),
        )
        .await?;
        let blocked_until: i64 = sqlx::query_scalar(
            "UPDATE user SET
                failed_attempts = CASE WHEN failed_attempts + 1 >= ?1 THEN 0 ELSE failed_attempts + 1 END,
                blocked_until = CASE WHEN failed_attempts + 1 >= ?1 THEN ?2 ELSE blocked_until END
             WHERE id = ?3
             RETURNING blocked_until",
        )
        .bind(ATTEMPTS_MAX)
        .bind(now + LOCKOUT_SECONDS)
        .bind(u.id)
        .fetch_one(&self.db)
        .await?;
        if blocked_until > now {
            audit::register(
                &self.db,
                now,
                Some(&u.name),
                Action::BlockedAccount,
                None,
                Some("15 minutes"),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn login(
        &self,
        name: &str,
        password: &str,
        code: Option<&str>,
    ) -> Result<AccessOutcome, AccessError> {
        let internal = AccessError::Internal;
        let Ok(_slot) = self.limits.in_progress.try_acquire() else {
            return Err(AccessError::Busy);
        };
        // The user is read inside the turn, so it sees the failures of earlier attempts.
        let _turn = self.limits.turn(name).lock().await;
        let now = self.now();
        let Some(u) = self.user_by_name(name).await.map_err(internal)? else {
            let key = sha256_hex(name);
            let blocked = self.limits.unknown.lock().unwrap().blocked(&key, now);
            if let Some(until) = blocked {
                return Err(AccessError::Blocked { until });
            }
            verify_password(password.to_owned(), fake_hash().to_owned()).await;
            let reason = {
                let mut s = self.limits.unknown.lock().unwrap();
                s.failed(key, now);
                s.audit_reason(now)
            };
            if let Some(reason) = reason {
                audit::register(
                    &self.db,
                    now,
                    Some(UNKNOWN_NAME),
                    Action::FailedAccess,
                    None,
                    Some(reason),
                )
                .await
                .map_err(internal)?;
            }
            return Err(AccessError::CredentialsNotValid);
        };
        if u.blocked_until > now {
            // Not logged: the lockout is already in the audit log, and these attempts have no cap.
            return Err(AccessError::Blocked {
                until: u.blocked_until,
            });
        }
        if !verify_password(password.to_owned(), u.hash_password.clone()).await {
            self.failed_attempt(&u, "wrong password")
                .await
                .map_err(internal)?;
            return Err(AccessError::CredentialsNotValid);
        }

        let state = if u.totp_active {
            let Some(code) = code.filter(|c| !c.trim().is_empty()) else {
                return Ok(AccessOutcome::NeedsCode);
            };
            let encrypted = u.totp_secret.as_deref().ok_or_else(|| {
                internal(anyhow::anyhow!(
                    "TOTP active without a secret for {}",
                    u.name
                ))
            })?;
            // A secret that cannot be decrypted (wrong master key) is a server error, not a
            // failed attempt: it must not lock accounts.
            let secret = self
                .cipher
                .decrypt(&totp_context(u.id), encrypted)
                .map_err(|e| internal(e.into()))?;
            // The code is consumed in the database: it works once even for two parallel sign-ins.
            let consumed = match totp::verify(&secret, code, now, u.last_totp_step) {
                Some(step) => {
                    sqlx::query(
                        "UPDATE user SET last_totp_step = ?1
                          WHERE id = ?2 AND totp_active = 1 AND last_totp_step < ?1",
                    )
                    .bind(step)
                    .bind(u.id)
                    .execute(&self.db)
                    .await
                    .map_err(|e| internal(e.into()))?
                    .rows_affected()
                        == 1
                }
                None => false,
            };
            if !consumed {
                self.failed_attempt(&u, "wrong TOTP code")
                    .await
                    .map_err(internal)?;
                return Err(AccessError::CredentialsNotValid);
            }
            if u.must_change_password {
                SessionState::Setup
            } else {
                SessionState::Full
            }
        } else {
            SessionState::Setup
        };

        sqlx::query("UPDATE user SET failed_attempts = 0, last_access = ? WHERE id = ?")
            .bind(now)
            .bind(u.id)
            .execute(&self.db)
            .await
            .map_err(|e| internal(e.into()))?;
        let Some(token) = self.new_session(&u, state).await.map_err(internal)? else {
            return Err(AccessError::CredentialsNotValid);
        };
        let details = (state == SessionState::Setup).then_some("first sign-in to complete");
        audit::register(&self.db, now, Some(&u.name), Action::Access, None, details)
            .await
            .map_err(internal)?;
        Ok(AccessOutcome::Entered { token, state })
    }

    /// `None` if the password or TOTP of the user changed in the meantime (for example a reset,
    /// which closes the sessions): the verification just made no longer holds.
    async fn new_session(
        &self,
        u: &UserRow,
        state: SessionState,
    ) -> anyhow::Result<Option<String>> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("system random generator not available");
        let token = URL_SAFE_NO_PAD.encode(b);
        let now = self.now();
        let r = sqlx::query(
            "INSERT INTO session (token_sha256, user_id, state, created_at, last_activity)
             SELECT ?1, id, ?2, ?3, ?3 FROM user
              WHERE id = ?4 AND hash_password = ?5 AND totp_active = ?6 AND totp_secret IS ?7",
        )
        .bind(sha256_hex(&token))
        .bind(state.db())
        .bind(now)
        .bind(u.id)
        .bind(&u.hash_password)
        .bind(u.totp_active)
        .bind(&u.totp_secret)
        .execute(&self.db)
        .await?;
        Ok((r.rows_affected() == 1).then_some(token))
    }

    /// The session for the token, if it has not expired; updates its last activity.
    pub async fn session(&self, token: &str) -> anyhow::Result<Option<Session>> {
        self.read_session(token, true).await
    }

    /// Like `session`, but not counted as activity: an open page refreshing by itself.
    pub async fn session_without_activity(&self, token: &str) -> anyhow::Result<Option<Session>> {
        self.read_session(token, false).await
    }

    async fn read_session(
        &self,
        token: &str,
        real_activity: bool,
    ) -> anyhow::Result<Option<Session>> {
        let now = self.now();
        let hash = sha256_hex(token);
        let r = sqlx::query_as::<_, (i64, String, String, i64, i64, bool, bool)>(
            "SELECT s.user_id, u.name, s.state, s.created_at, s.last_activity, u.must_change_password, u.totp_active
             FROM session s JOIN user u ON u.id = s.user_id WHERE s.token_sha256 = ?",
        )
        .bind(&hash)
        .fetch_optional(&self.db)
        .await?;
        let Some((user_id, name, state, created, activity, must_change_password, totp_active)) = r
        else {
            return Ok(None);
        };
        if now - created >= SESSION_MAX_SECONDS || now - activity >= IDLE_MAX_SECONDS {
            sqlx::query("DELETE FROM session WHERE token_sha256 = ?")
                .bind(&hash)
                .execute(&self.db)
                .await?;
            return Ok(None);
        }
        // At most one write per minute: every request goes through here.
        if real_activity && now - activity >= 60 {
            sqlx::query("UPDATE session SET last_activity = ? WHERE token_sha256 = ?")
                .bind(now)
                .bind(&hash)
                .execute(&self.db)
                .await?;
        }
        Ok(Some(Session {
            token_sha256: hash,
            user_id,
            name,
            state: if state == "full" {
                SessionState::Full
            } else {
                SessionState::Setup
            },
            must_change_password,
            totp_active,
        }))
    }

    pub async fn logout(&self, token: &str) -> anyhow::Result<()> {
        let name: Option<String> = sqlx::query_scalar(
            "DELETE FROM session WHERE token_sha256 = ?
             RETURNING (SELECT name FROM user WHERE id = user_id)",
        )
        .bind(sha256_hex(token))
        .fetch_optional(&self.db)
        .await?;
        if let Some(name) = name {
            audit::register(
                &self.db,
                self.now(),
                Some(&name),
                Action::SignedOut,
                None,
                None,
            )
            .await?;
        }
        Ok(())
    }

    /// First sign-in: replaces the temporary password. Closes the other sessions.
    pub async fn choose_password(
        &self,
        s: &Session,
        fresh: &str,
    ) -> anyhow::Result<Result<(), PasswordError>> {
        if !s.must_change_password {
            return Ok(Err(PasswordError::AlreadyChosen));
        }
        if let Err(e) = check_password(&s.name, fresh) {
            return Ok(Err(e));
        }
        let hash = hash_password(fresh.to_owned()).await?;
        sqlx::query("UPDATE user SET hash_password = ?, must_change_password = 0 WHERE id = ?")
            .bind(hash)
            .bind(s.user_id)
            .execute(&self.db)
            .await?;
        sqlx::query("DELETE FROM session WHERE user_id = ? AND token_sha256 <> ?")
            .bind(s.user_id)
            .bind(&s.token_sha256)
            .execute(&self.db)
            .await?;
        Ok(Ok(()))
    }

    /// Generates a new TOTP secret (encrypted, not active yet) and the QR code to scan.
    pub async fn prepare_totp(&self, s: &Session) -> anyhow::Result<Result<NewTotp, TotpError>> {
        if s.totp_active {
            return Ok(Err(TotpError::AlreadyActive));
        }
        if s.must_change_password {
            return Ok(Err(TotpError::PasswordFirst));
        }
        let secret = totp::generate_secret();
        sqlx::query("UPDATE user SET totp_secret = ? WHERE id = ? AND totp_active = 0")
            .bind(self.cipher.cipher(&totp_context(s.user_id), &secret))
            .bind(s.user_id)
            .execute(&self.db)
            .await?;
        let uri = totp::uri(&secret, &s.name);
        Ok(Ok(NewTotp {
            secret_base32: totp::secret_base32(&secret),
            qr_svg: totp::qr_svg(&uri),
            uri,
        }))
    }

    /// Confirms TOTP with a code: activates it, makes this session full and closes the others.
    pub async fn confirm_totp(
        &self,
        s: &Session,
        code: &str,
    ) -> anyhow::Result<Result<(), TotpError>> {
        if s.totp_active {
            return Ok(Err(TotpError::AlreadyActive));
        }
        if s.must_change_password {
            return Ok(Err(TotpError::PasswordFirst));
        }
        let encrypted: Option<String> =
            sqlx::query_scalar("SELECT totp_secret FROM user WHERE id = ?")
                .bind(s.user_id)
                .fetch_one(&self.db)
                .await?;
        let Some(encrypted) = encrypted else {
            return Ok(Err(TotpError::NotPrepared));
        };
        let secret = self.cipher.decrypt(&totp_context(s.user_id), &encrypted)?;
        let Some(step) = totp::verify(&secret, code, self.now(), 0) else {
            return Ok(Err(TotpError::WrongCode));
        };
        // Only if the secret is still the verified one: a reset may have just arrived.
        let r = sqlx::query(
            "UPDATE user SET totp_active = 1, last_totp_step = ?
              WHERE id = ? AND totp_active = 0 AND totp_secret = ?",
        )
        .bind(step)
        .bind(s.user_id)
        .bind(&encrypted)
        .execute(&self.db)
        .await?;
        if r.rows_affected() == 0 {
            return Ok(Err(TotpError::NotPrepared));
        }
        audit::register(
            &self.db,
            self.now(),
            Some(&s.name),
            Action::TotpConfigured,
            None,
            None,
        )
        .await?;
        sqlx::query("UPDATE session SET state = 'full' WHERE token_sha256 = ?")
            .bind(&s.token_sha256)
            .execute(&self.db)
            .await?;
        sqlx::query("DELETE FROM session WHERE user_id = ? AND token_sha256 <> ?")
            .bind(s.user_id)
            .bind(&s.token_sha256)
            .execute(&self.db)
            .await?;
        Ok(Ok(()))
    }
}

/// Checks at startup that the master key is the one of the database. With a different key the
/// service would start anyway, with the old secrets unreadable and the new ones encrypted with
/// the other key: better to stop right away.
pub async fn check_master_key(db: &SqlitePool, cipher: &Encryptor) -> anyhow::Result<()> {
    const TEST: &str = "master_key_check";
    let test: Option<String> = sqlx::query_scalar("SELECT value FROM setting WHERE key = ?")
        .bind(TEST)
        .fetch_optional(db)
        .await?;
    let right = match &test {
        Some(p) => cipher.decrypt(TEST, p).is_ok(),
        // Database from an earlier version: any TOTP secret will do.
        None => sqlx::query_as::<_, (i64, String)>(
            "SELECT id, totp_secret FROM user WHERE totp_secret IS NOT NULL LIMIT 1",
        )
        .fetch_optional(db)
        .await?
        .is_none_or(|(id, s)| cipher.decrypt(&totp_context(id), &s).is_ok()),
    };
    anyhow::ensure!(
        right,
        "the master key is not the one of this database: restore the key used so far (README, Backup)"
    );
    if test.is_none() {
        sqlx::query("INSERT INTO setting (key, value) VALUES (?, ?)")
            .bind(TEST)
            .bind(cipher.cipher(TEST, b"opnsdash"))
            .execute(db)
            .await?;
    }
    Ok(())
}
