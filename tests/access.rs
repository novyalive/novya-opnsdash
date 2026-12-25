//! Sign-in logic with a controlled clock.

use data_encoding::BASE32_NOPAD;
use opnsdash::{
    access::{
        Access, AccessError, AccessOutcome, IDLE_MAX_SECONDS, SESSION_MAX_SECONDS, SessionState,
    },
    cipher::Encryptor,
    clock::Manual,
    db,
    key::MasterKey,
    totp,
};
use std::sync::Arc;

const START: i64 = 1_800_000_000;
const PASSWORD: &str = "a long password of my own";

struct Bench {
    acc: Access,
    clock: Manual,
    db: sqlx::SqlitePool,
    key: MasterKey,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let db = db::open(&dir.path().join("a.db")).await.unwrap();
    let key = MasterKey::generate();
    let clock = Manual::a(START);
    let acc = Access::new(db.clone(), Encryptor::new(&key), Arc::new(clock.clone()));
    Bench {
        acc,
        clock,
        db,
        key,
        _dir: dir,
    }
}

fn token(e: AccessOutcome) -> (String, SessionState) {
    match e {
        AccessOutcome::Entered { token, state } => (token, state),
        AccessOutcome::NeedsCode => panic!("expected a sign-in, got a request for the code"),
    }
}

fn current_code(secret: &[u8], now: i64) -> String {
    format!("{:06}", totp::code(secret, totp::step(now)))
}

/// Completes the first sign-in; returns the TOTP secret and the session token.
async fn ready_user(b: &Bench, name: &str) -> (Vec<u8>, String) {
    let temporary = b.acc.create_user(None, name).await.unwrap().unwrap();
    let (t, state) = token(b.acc.login(name, &temporary, None).await.unwrap());
    assert_eq!(state, SessionState::Setup);
    let s = b.acc.session(&t).await.unwrap().unwrap();
    assert!(s.must_change_password);
    b.acc.choose_password(&s, PASSWORD).await.unwrap().unwrap();
    let s = b.acc.session(&t).await.unwrap().unwrap();
    let fresh = b.acc.prepare_totp(&s).await.unwrap().unwrap();
    let secret = BASE32_NOPAD.decode(fresh.secret_base32.as_bytes()).unwrap();
    b.acc
        .confirm_totp(&s, &current_code(&secret, b.acc.now()))
        .await
        .unwrap()
        .unwrap();
    let s = b.acc.session(&t).await.unwrap().unwrap();
    assert_eq!(s.state, SessionState::Full);
    (secret, t)
}

#[tokio::test]
async fn first_sign_in_then_password_and_code() {
    let b = bench().await;
    assert!(!b.acc.has_users().await.unwrap());
    let (secret, _) = ready_user(&b, "alice").await;
    assert!(b.acc.has_users().await.unwrap());

    // The temporary password no longer works; the chosen one does, but the code is needed too.
    b.clock.advance(60);
    assert!(matches!(
        b.acc.login("alice", PASSWORD, None).await.unwrap(),
        AccessOutcome::NeedsCode
    ));
    let (_, state) = token(
        b.acc
            .login("alice", PASSWORD, Some(&current_code(&secret, b.acc.now())))
            .await
            .unwrap(),
    );
    assert_eq!(state, SessionState::Full);
}

#[tokio::test]
async fn a_code_does_not_work_twice() {
    let b = bench().await;
    let (secret, _) = ready_user(&b, "alice").await;
    b.clock.advance(60);
    let c = current_code(&secret, b.acc.now());
    token(b.acc.login("alice", PASSWORD, Some(&c)).await.unwrap());
    b.clock.advance(5);
    assert!(matches!(
        b.acc.login("alice", PASSWORD, Some(&c)).await,
        Err(AccessError::CredentialsNotValid)
    ));
}

#[tokio::test]
async fn five_failed_attempts_lock_for_15_minutes() {
    let b = bench().await;
    let (secret, _) = ready_user(&b, "alice").await;
    for i in 0..5 {
        let e = b.acc.login("alice", "wrong password", None).await;
        assert!(
            matches!(e, Err(AccessError::CredentialsNotValid)),
            "attempt {i}"
        );
    }
    // Even with the right credentials, the account stays locked for 15 minutes.
    let right = current_code(&secret, b.acc.now());
    match b.acc.login("alice", PASSWORD, Some(&right)).await {
        Err(AccessError::Blocked { until }) => assert_eq!(until, START + 15 * 60),
        other => panic!("expected the lockout, got {other:?}"),
    }
    b.clock.advance(15 * 60 - 1);
    assert!(matches!(
        b.acc.login("alice", PASSWORD, None).await,
        Err(AccessError::Blocked { .. })
    ));
    b.clock.advance(1);
    let c = current_code(&secret, b.acc.now());
    token(b.acc.login("alice", PASSWORD, Some(&c)).await.unwrap());
}

#[tokio::test]
async fn a_wrong_code_counts_as_an_attempt_and_a_success_resets_the_count() {
    let b = bench().await;
    let (secret, _) = ready_user(&b, "alice").await;
    for _ in 0..4 {
        assert!(
            b.acc
                .login("alice", PASSWORD, Some("000000"))
                .await
                .is_err()
        );
    }
    b.clock.advance(31);
    token(
        b.acc
            .login("alice", PASSWORD, Some(&current_code(&secret, b.acc.now())))
            .await
            .unwrap(),
    );
    // After a successful sign-in the count restarts: 4 more failures do not lock.
    for _ in 0..4 {
        assert!(matches!(
            b.acc.login("alice", "wrong", None).await,
            Err(AccessError::CredentialsNotValid)
        ));
    }
    assert!(matches!(
        b.acc.login("alice", PASSWORD, None).await.unwrap(),
        AccessOutcome::NeedsCode
    ));
}

#[tokio::test]
async fn an_unknown_user_gets_the_same_error() {
    let b = bench().await;
    assert!(matches!(
        b.acc.login("none", "anything", None).await,
        Err(AccessError::CredentialsNotValid)
    ));
}

#[tokio::test]
async fn expires_after_an_hour_of_inactivity() {
    let b = bench().await;
    let (_, t) = ready_user(&b, "alice").await;
    b.clock.advance(IDLE_MAX_SECONDS - 1);
    assert!(
        b.acc.session(&t).await.unwrap().is_some(),
        "still active, and renewed"
    );
    b.clock.advance(IDLE_MAX_SECONDS - 1);
    assert!(
        b.acc.session(&t).await.unwrap().is_some(),
        "use restarts the inactivity period"
    );
    b.clock.advance(IDLE_MAX_SECONDS);
    assert!(
        b.acc.session(&t).await.unwrap().is_none(),
        "an hour without use closes it"
    );
    b.clock.advance(-IDLE_MAX_SECONDS);
    assert!(
        b.acc.session(&t).await.unwrap().is_none(),
        "and it is deleted"
    );
}

#[tokio::test]
async fn expires_after_12_hours_even_if_used() {
    let b = bench().await;
    let (_, t) = ready_user(&b, "alice").await;
    let mut elapsed = 0;
    while elapsed + 1800 < SESSION_MAX_SECONDS {
        b.clock.advance(1800);
        elapsed += 1800;
        assert!(
            b.acc.session(&t).await.unwrap().is_some(),
            "after {elapsed} s"
        );
    }
    b.clock.advance(SESSION_MAX_SECONDS - elapsed);
    assert!(b.acc.session(&t).await.unwrap().is_none());
}

#[tokio::test]
async fn the_totp_secret_is_encrypted_in_the_database() {
    let b = bench().await;
    let (secret, _) = ready_user(&b, "alice").await;
    let in_db: String = sqlx::query_scalar("SELECT totp_secret FROM user WHERE name = 'alice'")
        .fetch_one(&b.db)
        .await
        .unwrap();
    let base32 = BASE32_NOPAD.encode(&secret);
    assert!(!in_db.contains(&base32));
    assert!(
        !in_db
            .as_bytes()
            .windows(secret.len())
            .any(|w| w == secret.as_slice())
    );
    // Only the right master key decrypts it, and only for that user.
    let id: i64 = sqlx::query_scalar("SELECT id FROM user WHERE name = 'alice'")
        .fetch_one(&b.db)
        .await
        .unwrap();
    let ctx = format!("totp:user:{id}");
    assert_eq!(
        Encryptor::new(&b.key).decrypt(&ctx, &in_db).unwrap(),
        secret
    );
    assert!(
        Encryptor::new(&MasterKey::generate())
            .decrypt(&ctx, &in_db)
            .is_err()
    );
}

#[tokio::test]
async fn a_wrong_master_key_does_not_lock_the_account() {
    let b = bench().await;
    let (secret, _) = ready_user(&b, "alice").await;
    let other = Access::new(
        b.db.clone(),
        Encryptor::new(&MasterKey::generate()),
        Arc::new(b.clock.clone()),
    );
    for _ in 0..6 {
        b.clock.advance(31);
        let c = current_code(&secret, b.acc.now());
        assert!(matches!(
            other.login("alice", PASSWORD, Some(&c)).await,
            Err(AccessError::Internal(_))
        ));
    }
    // With the right key the account works: no lockout.
    b.clock.advance(31);
    let c = current_code(&secret, b.acc.now());
    token(b.acc.login("alice", PASSWORD, Some(&c)).await.unwrap());
}

#[tokio::test]
async fn resetting_totp_closes_the_sessions_and_requires_a_new_setup() {
    let b = bench().await;
    let (_, t) = ready_user(&b, "alice").await;
    b.acc.reset_totp(None, "alice").await.unwrap().unwrap();
    assert!(b.acc.session(&t).await.unwrap().is_none());
    let (t2, state) = token(b.acc.login("alice", PASSWORD, None).await.unwrap());
    assert_eq!(state, SessionState::Setup);
    let s = b.acc.session(&t2).await.unwrap().unwrap();
    assert!(!s.must_change_password && !s.totp_active);
    assert!(b.acc.reset_totp(None, "none").await.unwrap().is_err());
}

#[tokio::test]
async fn names_and_passwords_are_checked() {
    let b = bench().await;
    assert!(b.acc.create_user(None, "A").await.unwrap().is_err());
    assert!(b.acc.create_user(None, "Uppercase").await.unwrap().is_err());
    let temp = b.acc.create_user(None, "carol").await.unwrap().unwrap();
    assert!(
        b.acc.create_user(None, "carol").await.unwrap().is_err(),
        "duplicate"
    );
    let (t, _) = token(b.acc.login("carol", &temp, None).await.unwrap());
    let s = b.acc.session(&t).await.unwrap().unwrap();
    assert!(b.acc.choose_password(&s, "short").await.unwrap().is_err());
    assert!(
        b.acc.prepare_totp(&s).await.unwrap().is_err(),
        "the password comes first"
    );
}

#[tokio::test]
async fn sign_ins_are_written_to_the_audit_log() {
    use opnsdash::audit;
    let b = bench().await;
    let (secret, t) = ready_user(&b, "alice").await;
    b.clock.advance(60);
    assert!(b.acc.login("alice", "wrong", None).await.is_err());
    assert!(b.acc.login("alcie", "typo", None).await.is_err());
    let c = current_code(&secret, b.acc.now());
    token(b.acc.login("alice", PASSWORD, Some(&c)).await.unwrap());
    b.acc.logout(&t).await.unwrap();
    for _ in 0..5 {
        let _ = b.acc.login("alice", "wrong", None).await;
    }
    b.acc
        .reset_totp(Some("bob"), "alice")
        .await
        .unwrap()
        .unwrap();

    let entries = audit::list(&b.db, None, 100).await.unwrap();
    let summary: Vec<String> = entries
        .iter()
        .rev()
        .map(|v| {
            format!(
                "{} {} {} {}",
                v.user.as_deref().unwrap_or("-"),
                v.action,
                v.subject.as_deref().unwrap_or("-"),
                v.details.as_deref().unwrap_or("-")
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            "- user_created alice -",
            "alice access - first sign-in to complete",
            "alice totp_set_up - -",
            "alice failed_access - wrong password",
            "(unknown) failed_access - unknown user",
            "alice access - -",
            "alice signed_out - -",
            "alice failed_access - wrong password",
            "alice failed_access - wrong password",
            "alice failed_access - wrong password",
            "alice failed_access - wrong password",
            "alice failed_access - wrong password",
            "alice blocked_account - 15 minutes",
            "bob totp_reset alice -",
        ]
    );
    assert!(entries.iter().all(|v| v.at >= START));
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_attempts_do_not_bypass_the_lockout() {
    let b = bench().await;
    ready_user(&b, "alice").await;
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let acc = b.acc.clone();
        attempts.spawn(async move { acc.login("alice", "wrong", None).await });
    }
    let (mut wrong, mut blocked) = (0, 0);
    while let Some(r) = attempts.join_next().await {
        match r.unwrap() {
            Err(AccessError::CredentialsNotValid) => wrong += 1,
            Err(AccessError::Blocked { .. }) => blocked += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((wrong, blocked), (5, 15));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_works_once_even_in_parallel() {
    let b = bench().await;
    let (secret, _) = ready_user(&b, "alice").await;
    b.clock.advance(60);
    let code = current_code(&secret, b.acc.now());
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..4 {
        // One `Access` each, like separate processes: the check in the database is what counts.
        let acc = Access::new(
            b.db.clone(),
            Encryptor::new(&b.key),
            Arc::new(b.clock.clone()),
        );
        let code = code.clone();
        attempts.spawn(async move { acc.login("alice", PASSWORD, Some(&code)).await });
    }
    let mut entered = 0;
    while let Some(r) = attempts.join_next().await {
        entered += i32::from(matches!(r.unwrap(), Ok(AccessOutcome::Entered { .. })));
    }
    assert_eq!(entered, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn too_many_simultaneous_sign_ins_get_busy() {
    let b = bench().await;
    let mut attempts = tokio::task::JoinSet::new();
    for i in 0..200 {
        let acc = b.acc.clone();
        attempts.spawn(async move { acc.login(&format!("name{i}"), "wrong", None).await });
    }
    let mut busy = 0;
    while let Some(r) = attempts.join_next().await {
        busy += i32::from(matches!(r.unwrap(), Err(AccessError::Busy)));
    }
    assert!(busy > 0);
    assert!(matches!(
        b.acc.login("after", "wrong", None).await,
        Err(AccessError::CredentialsNotValid)
    ));
}

#[tokio::test]
async fn an_unknown_name_is_locked_like_a_real_one_and_does_not_fill_the_audit_log() {
    use opnsdash::audit;
    let b = bench().await;
    for _ in 0..5 {
        assert!(matches!(
            b.acc.login("none", "x", None).await,
            Err(AccessError::CredentialsNotValid)
        ));
    }
    assert!(matches!(
        b.acc.login("none", "x", None).await,
        Err(AccessError::Blocked { .. })
    ));
    for i in 0..30 {
        let _ = b.acc.login(&format!("secret{i}"), "x", None).await;
    }
    let entries = audit::list(&b.db, None, 100).await.unwrap();
    assert_eq!(entries.len(), 10);
    assert!(
        entries
            .iter()
            .all(|v| v.user.as_deref() == Some("(unknown)"))
    );
}

#[tokio::test]
async fn an_idle_page_does_not_keep_the_session_alive() {
    let b = bench().await;
    let (_, t) = ready_user(&b, "alice").await;
    b.clock.advance(IDLE_MAX_SECONDS - 1);
    assert!(b.acc.session_without_activity(&t).await.unwrap().is_some());
    b.clock.advance(1);
    assert!(b.acc.session(&t).await.unwrap().is_none());
}

#[tokio::test]
async fn does_not_start_with_the_master_key_of_another_database() {
    use opnsdash::access::check_master_key;
    let b = bench().await;
    let (right, other) = (
        Encryptor::new(&b.key),
        Encryptor::new(&MasterKey::generate()),
    );
    // Database from an earlier version, with a TOTP secret but without the test value.
    ready_user(&b, "alice").await;
    assert!(check_master_key(&b.db, &other).await.is_err());
    check_master_key(&b.db, &right).await.unwrap();
    // Now the test value is there, and it is enough by itself.
    b.acc.reset_totp(None, "alice").await.unwrap().unwrap();
    assert!(check_master_key(&b.db, &other).await.is_err());
    check_master_key(&b.db, &right).await.unwrap();
}
