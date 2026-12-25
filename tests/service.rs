//! Tests of the binary and the router, without external network.

mod fake_opnsense;

use axum::{body::Body, http::Request};
use data_encoding::BASE32_NOPAD;
use http_body_util::BodyExt;
use opnsdash::{access::Access, cipher::Encryptor, clock::Manual, db, key::MasterKey, totp, web};
use serde_json::json;
use std::{
    collections::HashMap,
    io::Read,
    net::TcpListener,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use tower::ServiceExt;

const BIN: &str = env!("CARGO_BIN_EXE_opnsdash");

fn command(dir: &std::path::Path) -> Command {
    let mut c = Command::new(BIN);
    c.env_remove("OPNSDASH_KEY")
        .env_remove("OPNSDASH_KEY_FILE")
        .env("OPNSDASH_DB", dir.join("t.db"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

#[test]
fn does_not_start_without_a_master_key() {
    let dir = tempfile::tempdir().unwrap();
    let out = command(dir.path())
        .env("OPNSDASH_KEY_FILE", dir.path().join("not-exists"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("master key missing"), "stderr: {err}");
    assert!(
        !dir.path().join("t.db").exists(),
        "the database must not be created without a key"
    );
}

#[test]
fn key_generate_prints_a_valid_key() {
    let out = Command::new(BIN)
        .args(["key", "generate"])
        .output()
        .unwrap();
    assert!(out.status.success());
    MasterKey::from_base64(&String::from_utf8(out.stdout).unwrap()).unwrap();
}

#[test]
fn user_create_and_reset_totp_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let key = MasterKey::generate().to_base64();
    let run = |args: &[&str]| {
        command(dir.path())
            .env("OPNSDASH_KEY", &key)
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["user", "create", "alice"]);
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let password = text
        .lines()
        .find_map(|l| l.strip_prefix("Temporary password (shown only now): "))
        .expect("temporary password printed");
    assert_eq!(password.len(), 20);

    let out = run(&["user", "create", "alice"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));

    let out = run(&["user", "reset-totp", "alice"]);
    assert!(out.status.success(), "{out:?}");
    let out = run(&["user", "reset-totp", "none"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
}

#[test]
fn starts_with_a_key_and_answers() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = command(dir.path())
        .env("OPNSDASH_KEY", MasterKey::generate().to_base64())
        .env("OPNSDASH_LISTEN", format!("127.0.0.1:{port}"))
        .spawn()
        .unwrap();

    let started = Instant::now();
    let response = loop {
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            use std::io::Write;
            write!(
                s,
                "GET /api/state HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut r = String::new();
            s.read_to_string(&mut r).unwrap();
            break r;
        }
        if let Some(state) = child.try_wait().unwrap() {
            let mut err = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            panic!("the service exited ({state}): {err}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the service does not answer"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    child.kill().unwrap();
    let _ = child.wait();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains(r#""database":true"#), "{response}");
    assert!(dir.path().join("t.db").exists());
}

#[test]
fn starts_with_the_tunnel_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let link_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = command(dir.path())
        .env("OPNSDASH_KEY", MasterKey::generate().to_base64())
        .env("OPNSDASH_LISTEN", format!("127.0.0.1:{port}"))
        .env("OPNSDASH_TUNNEL_LISTEN", "127.0.0.1:0")
        .env("OPNSDASH_TUNNEL_ENDPOINT", "dash.example.com:51820")
        .env("OPNSDASH_TUNNEL_LINK", "https://dash.example.com")
        .env(
            "OPNSDASH_TUNNEL_LINK_LISTEN",
            format!("127.0.0.1:{link_port}"),
        )
        // Everything the dashboard can write to the logs: the token must not end up there.
        .env("RUST_LOG", "opnsdash=trace,info")
        .spawn()
        .unwrap();
    let started = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(child.try_wait().unwrap().is_none(), "the service exited");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the service does not answer"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // The link port only knows /r/: neither the API nor the pages.
    let with_body = |method: &str, path: &str, body: &str| {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", link_port)).unwrap();
        use std::io::Write;
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        r
    };
    let raw = |method: &str, path: &str| with_body(method, path, "");
    let none = format!("/r/{}", "0".repeat(64));
    let responses: Vec<(&str, String)> = ["/api/state", "/", "/firewall/register", &none, "/r/x"]
        .into_iter()
        .map(|p| (p, raw("GET", p)))
        .collect();
    // A real link, written to the database as the dashboard would: used, then refused.
    let token = "5e".repeat(32);
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let db = db::open(&dir.path().join("t.db")).await.unwrap();
        for q in [
            "INSERT INTO site (id, name, created_at) VALUES (1, 'Office', 0)".to_owned(),
            "INSERT INTO pending_registration (id, name, site_id, tunnel_address, created_by, created_at, expires_at)
             VALUES (1, 'fw', 1, '10.254.0.2', 'alice', 0, 99999999999)".to_owned(),
            format!(
                "INSERT INTO link_tunnel (hash, purpose, pending_id, created_by, created_at, expires_at)
                 VALUES ('{}', 'registration', 1, 'alice', 0, 99999999999)",
                opnsdash::link::hash_token(&token)
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(q)).execute(&db).await.unwrap();
        }
        db.close().await;
    });
    let real = format!("/r/{token}");
    let key = opnsdash::tunnel::key_in_text(&opnsdash::tunnel::public_key(
        &opnsdash::tunnel::generate_key(),
    ));
    let body = json!({"key": key, "gui_port": 443}).to_string();
    let script = raw("GET", &real);
    let malformed = with_body("POST", &real, "not json");
    let used = with_body("POST", &real, &body);
    let used_again = with_body("POST", &real, &body);
    let other_method = raw("PUT", &real);
    // Stop the service first, then check: a failed assertion does not leave it running.
    child.kill().unwrap();
    for (p, r) in &responses {
        assert!(r.starts_with("HTTP/1.1 404"), "{p}: {r}");
        assert!(
            r.to_ascii_lowercase().contains("cache-control: no-store"),
            "{r}"
        );
    }
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let _ = child.wait();
    assert!(err.contains("Tunnel active"), "{err}");
    assert!(script.starts_with("HTTP/1.1 200"), "{script}");
    assert!(malformed.starts_with("HTTP/1.1 400"), "{malformed}");
    assert!(used.starts_with("HTTP/1.1 200"), "{used}");
    assert!(used_again.starts_with("HTTP/1.1 404"), "{used_again}");
    assert!(other_method.starts_with("HTTP/1.1 404"), "{other_method}");
    assert!(!err.contains(&token), "the token is in the logs:\n{err}");

    // Missing endpoint: it does not start, and says why.
    let out = command(dir.path())
        .env("OPNSDASH_KEY", MasterKey::generate().to_base64())
        .env("OPNSDASH_TUNNEL_LISTEN", "127.0.0.1:0")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("OPNSDASH_TUNNEL_ENDPOINT"));

    // Missing link: the command for the firewalls could not be written.
    let out = command(dir.path())
        .env("OPNSDASH_KEY", MasterKey::generate().to_base64())
        .env("OPNSDASH_TUNNEL_LISTEN", "127.0.0.1:0")
        .env("OPNSDASH_TUNNEL_ENDPOINT", "dash.example.com:51820")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("OPNSDASH_TUNNEL_LINK"));
}

struct App {
    app: axum::Router,
    /// The public port of the registration links.
    public: axum::Router,
    pool: sqlx::SqlitePool,
    access: Access,
    clock: Manual,
    _dir: tempfile::TempDir,
}

async fn router() -> App {
    router_with(false).await
}

/// With `tunnel` the router has the Tunnel connection on (any UDP port).
async fn router_with(tunnel: bool) -> App {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("r.db")).await.unwrap();
    let clock = Manual::a(1_800_000_000);
    let cipher = Encryptor::new(&MasterKey::generate());
    let access = Access::new(pool.clone(), cipher.clone(), Arc::new(clock.clone()));
    let poller =
        opnsdash::poller::Poller::new(pool.clone(), cipher.clone(), Arc::new(clock.clone()));
    let tunnel = if tunnel {
        let cfg = opnsdash::config::ConfigTunnel {
            listen: "127.0.0.1:0".parse().unwrap(),
            endpoint: "dash.example.com:51820".into(),
            network: "10.254.0.0/16".parse().unwrap(),
            link: "https://dash.example.com".into(),
            link_listen: "127.0.0.1:0".parse().unwrap(),
            credentials_timeout: Duration::from_secs(5),
        };
        Some(
            opnsdash::transport::start(&pool, &cipher, &cfg, 1_800_000_000)
                .await
                .unwrap(),
        )
    } else {
        None
    };
    let state = web::Status {
        db: pool.clone(),
        access: access.clone(),
        cipher,
        poller,
        tunnel,
    };
    App {
        public: opnsdash::api_link::router(state.clone()),
        app: web::router(state),
        pool,
        access,
        clock,
        _dir: dir,
    }
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<serde_json::Value>,
) -> (u16, String, axum::http::HeaderMap) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let req = match body {
        Some(j) => b
            .header("content-type", "application/json")
            .body(Body::from(j.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let r = app.clone().oneshot(req).await.unwrap();
    let code = r.status().as_u16();
    let h = r.headers().clone();
    let text =
        String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned();
    (code, text, h)
}

async fn get(app: &axum::Router, uri: &str) -> (u16, String, axum::http::HeaderMap) {
    call(app, "GET", uri, None, None).await
}

/// "opnsdash_session=..." from Set-Cookie, checking the flags.
fn cookie_from(h: &axum::http::HeaderMap) -> String {
    let sc = h["set-cookie"].to_str().unwrap();
    for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(sc.contains(flag), "{flag} missing in {sc}");
    }
    sc.split(';').next().unwrap().to_owned()
}

fn now_code(secret: &[u8], acc: &Access) -> String {
    format!("{:06}", totp::code(secret, totp::step(acc.now())))
}

#[tokio::test]
async fn api_state_is_public_and_the_rest_is_denied_by_default() {
    let a = router().await;
    let (c, body, h) = get(&a.app, "/api/state").await;
    assert_eq!(c, 200);
    assert_eq!(body, r#"{"database":true}"#, "no version without a session");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");

    // Without a session: 401 even on URLs that do not exist, for GET and POST.
    for (m, u) in [
        ("GET", "/api/not-exists"),
        ("POST", "/api/logout"),
        ("GET", "/api"),
        ("POST", "/api/first-access/totp"),
    ] {
        let (c, body, _) = call(&a.app, m, u, None, None).await;
        assert_eq!(c, 401, "{m} {u}: {body}");
    }
    let (c, body, _) = get(&a.app, "/api/session").await;
    assert_eq!(c, 401);
    assert!(body.contains(r#""no_users":true"#), "{body}");
}

#[tokio::test]
async fn first_sign_in_via_api() {
    let a = router().await;
    let temp = a.access.create_user(None, "alice").await.unwrap().unwrap();
    let password = "a long password of my own";
    let post = |u: &'static str, ck: Option<String>, j: Option<serde_json::Value>| {
        let app = a.app.clone();
        async move { call(&app, "POST", u, ck.as_deref(), j).await }
    };

    let (c, _, _) = post(
        "/api/access",
        None,
        Some(json!({"name": "alice", "password": "wrong"})),
    )
    .await;
    assert_eq!(c, 401);
    let (c, body, h) = post(
        "/api/access",
        None,
        Some(json!({"name": " Alice ", "password": temp})),
    )
    .await;
    assert_eq!(c, 200, "{body}");
    assert!(body.contains("setup"));
    let ck = cookie_from(&h);

    // Setup session: only the first sign-in routes, everything else is forbidden.
    for u in ["/api/anything", "/api/firewall"] {
        let (c, _, _) = call(&a.app, "GET", u, Some(&ck), None).await;
        assert_eq!(c, 403, "{u}");
    }
    let (c, body, _) = call(&a.app, "GET", "/api/session", Some(&ck), None).await;
    assert_eq!(c, 200);
    assert!(body.contains(r#""must_change_password":true"#), "{body}");

    let (c, _, _) = post("/api/first-access/totp", Some(ck.clone()), None).await;
    assert_eq!(c, 409, "the password comes first");
    let (c, _, _) = post(
        "/api/first-access/password",
        Some(ck.clone()),
        Some(json!({"password": "short"})),
    )
    .await;
    assert_eq!(c, 422);
    let (c, _, _) = post(
        "/api/first-access/password",
        Some(ck.clone()),
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(c, 204);
    let (c, body, _) = post("/api/first-access/totp", Some(ck.clone()), None).await;
    assert_eq!(c, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["qr_svg"].as_str().unwrap().contains("<svg"));
    let secret = BASE32_NOPAD
        .decode(v["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let right = now_code(&secret, &a.access);
    let wrong = if right == "000000" {
        "111111"
    } else {
        "000000"
    };
    let (c, _, _) = post(
        "/api/first-access/totp/confirm",
        Some(ck.clone()),
        Some(json!({"code": wrong})),
    )
    .await;
    assert_eq!(c, 422);
    let (c, _, _) = post(
        "/api/first-access/totp/confirm",
        Some(ck.clone()),
        Some(json!({"code": right})),
    )
    .await;
    assert_eq!(c, 204);

    // Full session: protected routes pass (404 here, because this one does not exist).
    let (c, _, _) = call(&a.app, "GET", "/api/anything", Some(&ck), None).await;
    assert_eq!(c, 404);
    let (c, body, _) = call(&a.app, "GET", "/api/session", Some(&ck), None).await;
    assert!(c == 200 && body.contains(r#""state":"full""#), "{body}");

    // An hour of inactivity closes the session.
    a.clock.advance(3600);
    let (c, _, _) = call(&a.app, "GET", "/api/anything", Some(&ck), None).await;
    assert_eq!(c, 401);

    // Sign in with the code, then sign out.
    a.clock.advance(60);
    let (c, body, _) = post(
        "/api/access",
        None,
        Some(json!({"name": "alice", "password": password})),
    )
    .await;
    assert!(c == 401 && body.contains(r#""step":"code""#), "{body}");
    let code = now_code(&secret, &a.access);
    let (c, _, h) = post(
        "/api/access",
        None,
        Some(json!({"name": "alice", "password": password, "code": code})),
    )
    .await;
    assert_eq!(c, 200);
    let ck = cookie_from(&h);
    let (c, _, _) = post("/api/logout", Some(ck.clone()), None).await;
    assert_eq!(c, 204);
    let (c, _, _) = call(&a.app, "GET", "/api/anything", Some(&ck), None).await;
    assert_eq!(c, 401);
}

#[tokio::test]
async fn lockout_via_api() {
    let a = router().await;
    let temp = a.access.create_user(None, "alice").await.unwrap().unwrap();
    for _ in 0..5 {
        let (c, _, _) = call(
            &a.app,
            "POST",
            "/api/access",
            None,
            Some(json!({"name": "alice", "password": "wrong"})),
        )
        .await;
        assert_eq!(c, 401);
    }
    let (c, body, h) = call(
        &a.app,
        "POST",
        "/api/access",
        None,
        Some(json!({"name": "alice", "password": temp})),
    )
    .await;
    assert_eq!(c, 429, "{body}");
    assert_eq!(h["retry-after"], "900");
    assert!(body.contains("15 minutes"), "{body}");
}

#[tokio::test]
async fn pages_and_static_files() {
    let a = router().await;
    let frontend_built = std::path::Path::new("web/build/200.html").exists();
    let (c, body, _) = get(&a.app, "/firewall").await;
    if frontend_built {
        assert_eq!(c, 200);
        assert!(body.contains("<html"), "{body}");
    } else {
        assert_eq!(c, 503);
        assert!(body.contains("Frontend not built"));
    }
    let (c, _, _) = get(&a.app, "/not-exists.js").await;
    assert_eq!(c, 404);
}

#[tokio::test]
async fn audit_log_via_api_and_reads_are_not_logged() {
    let a = router().await;
    let temp = a.access.create_user(None, "alice").await.unwrap().unwrap();
    let (_, _, h) = call(
        &a.app,
        "POST",
        "/api/access",
        None,
        Some(json!({"name": "alice", "password": temp})),
    )
    .await;
    let ck = cookie_from(&h);
    // The audit log cannot be read with a setup session.
    let (c, _, _) = call(&a.app, "GET", "/api/audit", Some(&ck), None).await;
    assert_eq!(c, 403);

    // Complete the first sign-in directly through the logic.
    let s = a
        .access
        .session(ck.split('=').nth(1).unwrap())
        .await
        .unwrap()
        .unwrap();
    a.access
        .choose_password(&s, "a long password of my own")
        .await
        .unwrap()
        .unwrap();
    let s = a
        .access
        .session(ck.split('=').nth(1).unwrap())
        .await
        .unwrap()
        .unwrap();
    let t = a.access.prepare_totp(&s).await.unwrap().unwrap();
    let secret = BASE32_NOPAD.decode(t.secret_base32.as_bytes()).unwrap();
    a.access
        .confirm_totp(&s, &now_code(&secret, &a.access))
        .await
        .unwrap()
        .unwrap();

    let read = |q: &'static str| {
        let app = a.app.clone();
        let ck = ck.clone();
        async move {
            let (c, body, _) = call(&app, "GET", q, Some(&ck), None).await;
            assert_eq!(c, 200, "{body}");
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        }
    };
    let all = read("/api/audit").await;
    let n = all["entries"].as_array().unwrap().len();
    assert_eq!(n, 3, "{all}"); // created, signed in, TOTP set up
    assert_eq!(
        all["entries"][0]["action"], "totp_set_up",
        "the most recent first"
    );
    assert_eq!(all["entries"][2]["text"], "created the user");
    assert_eq!(all["has_more"], false);

    // Reading pages and the audit log adds no entries.
    for u in ["/api/session", "/api/audit", "/api/audit"] {
        call(&a.app, "GET", u, Some(&ck), None).await;
    }
    assert_eq!(
        read("/api/audit").await["entries"]
            .as_array()
            .unwrap()
            .len(),
        n
    );

    // Pagination.
    let p1 = read("/api/audit?limit=2").await;
    assert_eq!(p1["entries"].as_array().unwrap().len(), 2);
    assert_eq!(p1["has_more"], true);
    let last = p1["entries"][1]["id"].as_i64().unwrap();
    let p2 = read(Box::leak(
        format!("/api/audit?limit=2&before={last}").into_boxed_str(),
    ))
    .await;
    assert_eq!(p2["entries"].as_array().unwrap().len(), 1);
    assert_eq!(p2["has_more"], false);
}

/// A user with the first sign-in completed and a full session: returns the cookie.
async fn full_sign_in(a: &App, name: &str) -> String {
    let temp = a.access.create_user(None, name).await.unwrap().unwrap();
    let (_, _, h) = call(
        &a.app,
        "POST",
        "/api/access",
        None,
        Some(json!({"name": name, "password": temp})),
    )
    .await;
    let ck = cookie_from(&h);
    let token = ck.split('=').nth(1).unwrap().to_owned();
    let s = a.access.session(&token).await.unwrap().unwrap();
    a.access
        .choose_password(&s, "a long password of my own")
        .await
        .unwrap()
        .unwrap();
    let s = a.access.session(&token).await.unwrap().unwrap();
    let t = a.access.prepare_totp(&s).await.unwrap().unwrap();
    let secret = BASE32_NOPAD.decode(t.secret_base32.as_bytes()).unwrap();
    a.access
        .confirm_totp(&s, &now_code(&secret, &a.access))
        .await
        .unwrap()
        .unwrap();
    ck
}

#[tokio::test]
async fn users_via_api() {
    let a = router().await;
    let alice = full_sign_in(&a, "alice").await;
    let bob = full_sign_in(&a, "bob").await;

    let (c, body, _) = call(&a.app, "GET", "/api/users", Some(&alice), None).await;
    assert_eq!(c, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["me"], "alice");
    assert_eq!(v["users"].as_array().unwrap().len(), 2);
    assert_eq!(v["users"][0]["totp_active"], true);

    // Add: the temporary password arrives only here.
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/users",
        Some(&alice),
        Some(json!({"name": "Carol"})),
    )
    .await;
    assert_eq!(c, 201, "{body}");
    let fresh: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(fresh["name"], "carol");
    assert_eq!(fresh["password"].as_str().unwrap().len(), 20);
    let (_, body, _) = call(&a.app, "GET", "/api/users", Some(&alice), None).await;
    assert!(
        !body.contains(fresh["password"].as_str().unwrap()),
        "the password cannot be read again"
    );
    assert!(body.contains(r#""must_change_password":true"#));
    let (c, _, _) = call(
        &a.app,
        "POST",
        "/api/users",
        Some(&alice),
        Some(json!({"name": "carol"})),
    )
    .await;
    assert_eq!(c, 409);
    let (c, _, _) = call(
        &a.app,
        "POST",
        "/api/users",
        Some(&alice),
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(c, 422);

    // On oneself: refused by the API.
    let (c, body, _) = call(&a.app, "DELETE", "/api/users/alice", Some(&alice), None).await;
    assert_eq!(c, 403, "{body}");
    let (c, _, _) = call(
        &a.app,
        "POST",
        "/api/users/alice/reset-totp",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(c, 403);

    // On a colleague: TOTP reset and removal; their sessions are closed.
    let (c, _, _) = call(
        &a.app,
        "POST",
        "/api/users/bob/reset-totp",
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(c, 204);
    let (c, _, _) = call(&a.app, "GET", "/api/session", Some(&bob), None).await;
    assert_eq!(c, 401, "bob's session is closed");
    let (c, _, _) = call(&a.app, "DELETE", "/api/users/bob", Some(&alice), None).await;
    assert_eq!(c, 204);
    let (c, _, _) = call(&a.app, "DELETE", "/api/users/bob", Some(&alice), None).await;
    assert_eq!(c, 404);

    let (_, body, _) = call(&a.app, "GET", "/api/audit?limit=3", Some(&alice), None).await;
    let r: serde_json::Value = serde_json::from_str(&body).unwrap();
    let latest: Vec<String> = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            format!(
                "{} {} {}",
                v["user"].as_str().unwrap(),
                v["action"].as_str().unwrap(),
                v["subject"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        latest,
        [
            "alice user_removed bob",
            "alice totp_reset bob",
            "alice user_created carol"
        ]
    );
}

#[tokio::test]
async fn sites_and_firewall_management_via_api() {
    let f = fake_opnsense::start("26.1.2", fake_opnsense::Behavior::default()).await;
    let a = router().await;
    let ck = full_sign_in(&a, "alice").await;
    let json = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap();

    // Without a session: nothing.
    for (m, u) in [
        ("GET", "/api/sites"),
        ("POST", "/api/sites"),
        ("DELETE", "/api/sites/1"),
        ("PATCH", "/api/firewall/1"),
        ("DELETE", "/api/firewall/1"),
        ("POST", "/api/firewall/1/api-key"),
    ] {
        assert_eq!(call(&a.app, m, u, None, None).await.0, 401, "{m} {u}");
    }

    let create = |name: &'static str| {
        call(
            &a.app,
            "POST",
            "/api/sites",
            Some(&ck),
            Some(json!({ "name": name })),
        )
    };
    let (c, body, _) = create("Office").await;
    assert_eq!(c, 201, "{body}");
    let office = json(&body)["id"].as_i64().unwrap();
    assert_eq!(create("OFFICE").await.0, 409);
    assert_eq!(create(" ").await.0, 422);
    let warehouse = json(&create("Warehouse").await.1)["id"].as_i64().unwrap();

    // Registration requires a site that exists.
    // First the certificate, without credentials; then registration with the approved fingerprint.
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/registration/certificate",
        Some(&ck),
        Some(json!({ "url": f.url() })),
    )
    .await;
    assert_eq!(c, 200, "{body}");
    let fingerprint = json(&body)["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fingerprint, f.fingerprint);
    assert!(f.requests.lock().unwrap().is_empty(), "no HTTP request");
    let without = call(
        &a.app,
        "POST",
        "/api/firewall",
        Some(&ck),
        Some(json!({
            "name": "fw", "site_id": office, "url": f.url(),
            "api_key": fake_opnsense::KEY, "api_secret": fake_opnsense::SECRET
        })),
    )
    .await;
    assert_eq!(without.0, 422, "the approved fingerprint is mandatory");
    let register = |site: i64| {
        call(
            &a.app,
            "POST",
            "/api/firewall",
            Some(&ck),
            Some(json!({
                "name": "fw", "site_id": site, "url": f.url(),
                "api_key": fake_opnsense::KEY, "api_secret": fake_opnsense::SECRET,
                "fingerprint": fingerprint
            })),
        )
    };
    assert_eq!(register(999).await.0, 422);
    let (c, body, _) = register(office).await;
    assert_eq!(c, 201, "{body}");
    let fw = json(&body)["id"].as_i64().unwrap();

    // Not empty: refused by the API.
    let (c, body, _) = call(
        &a.app,
        "DELETE",
        &format!("/api/sites/{office}"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 409, "{body}");
    assert!(
        json(&body)["error"]
            .as_str()
            .unwrap()
            .contains("1 firewall")
    );
    let (_, body, _) = call(&a.app, "GET", "/api/sites", Some(&ck), None).await;
    assert_eq!(json(&body)["sites"][0]["firewall"], 1);

    // Move and rename.
    let (c, body, _) = call(
        &a.app,
        "PATCH",
        &format!("/api/firewall/{fw}"),
        Some(&ck),
        Some(json!({ "name": "fw-warehouse", "site_id": warehouse })),
    )
    .await;
    assert_eq!(c, 200, "{body}");
    let (_, body, _) = call(
        &a.app,
        "GET",
        &format!("/api/firewall/{fw}"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(json(&body)["firewall"]["site"], "Warehouse");
    let (c, _, _) = call(
        &a.app,
        "PATCH",
        &format!("/api/sites/{warehouse}"),
        Some(&ck),
        Some(json!({ "name": "North warehouse" })),
    )
    .await;
    assert_eq!(c, 204);
    let (c, _, _) = call(
        &a.app,
        "DELETE",
        &format!("/api/sites/{office}"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 204, "now it is empty");

    // New address with another certificate: 409 with the fingerprint to approve.
    let other = fake_opnsense::start("26.1.2", fake_opnsense::Behavior::default()).await;
    let (c, body, _) = call(
        &a.app,
        "PATCH",
        &format!("/api/firewall/{fw}"),
        Some(&ck),
        Some(json!({ "url": other.url() })),
    )
    .await;
    assert_eq!(c, 409, "{body}");
    assert_eq!(json(&body)["seen_fingerprint"], other.fingerprint.as_str());
    let (c, _, _) = call(
        &a.app,
        "PATCH",
        &format!("/api/firewall/{fw}"),
        Some(&ck),
        Some(json!({ "url": other.url(), "approve_fingerprint": other.fingerprint })),
    )
    .await;
    assert_eq!(c, 200);

    // API key: a wrong secret is refused, the right one accepted.
    let (c, _, _) = call(
        &a.app,
        "POST",
        &format!("/api/firewall/{fw}/api-key"),
        Some(&ck),
        Some(json!({ "api_key": fake_opnsense::KEY, "api_secret": "no" })),
    )
    .await;
    assert_eq!(c, 502);
    let (c, body, _) = call(
        &a.app,
        "POST",
        &format!("/api/firewall/{fw}/api-key"),
        Some(&ck),
        Some(json!({ "api_key": fake_opnsense::KEY, "api_secret": fake_opnsense::SECRET })),
    )
    .await;
    assert_eq!(c, 200, "{body}");
    assert_eq!(json(&body)["access"], "full");

    // Removal: the name must be typed again for the API too.
    let uri_fw = format!("/api/firewall/{fw}");
    let remove = |confirm: &'static str| {
        call(
            &a.app,
            "DELETE",
            &uri_fw,
            Some(&ck),
            Some(json!({ "confirm": confirm })),
        )
    };
    assert_eq!(remove("fw").await.0, 422);
    assert_eq!(remove("fw-warehouse").await.0, 204);
    assert_eq!(
        call(
            &a.app,
            "GET",
            &format!("/api/firewall/{fw}"),
            Some(&ck),
            None
        )
        .await
        .0,
        404
    );

    let (_, body, _) = call(&a.app, "GET", "/api/audit?limit=20", Some(&ck), None).await;
    let actions: Vec<String> = json(&body)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["action"].as_str().unwrap().to_owned())
        .filter(|a| a != "access" && a != "totp_set_up")
        .collect();
    assert_eq!(
        actions,
        [
            "firewall_removed",
            "api_key_replaced",
            "changed_address",
            "site_deleted",
            "site_renamed",
            "firewall_moved",
            "firewall_renamed",
            "registered_firewall",
            "site_created",
            "site_created",
            "user_created",
        ]
    );
}

#[tokio::test]
async fn thresholds_via_api() {
    let a = router().await;
    let ck = full_sign_in(&a, "alice").await;
    let json = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap();
    assert_eq!(
        call(&a.app, "GET", "/api/thresholds", None, None).await.0,
        401
    );
    let (c, body, _) = call(&a.app, "GET", "/api/thresholds", Some(&ck), None).await;
    assert_eq!(c, 200);
    let v = json(&body);
    assert_eq!(v["fleet"].as_array().unwrap().len(), 6);
    assert_eq!(v["fleet"][0]["key"], "disk_warning");
    assert_eq!(v["fleet"][0]["value"], 85.0);
    let (c, body, _) = call(
        &a.app,
        "PUT",
        "/api/thresholds",
        Some(&ck),
        Some(json!({ "values": { "disk_warning": 80, "memory": 150 } })),
    )
    .await;
    assert_eq!(c, 422, "{body}");
    let (c, body, _) = call(
        &a.app,
        "PUT",
        "/api/thresholds",
        Some(&ck),
        Some(json!({ "values": { "disk_warning": 80, "memory": 90 } })),
    )
    .await;
    assert_eq!((c, json(&body)["modified"].as_i64()), (200, Some(1)));
    let site = opnsdash::sites::create(&a.pool, 1, "alice", "Office")
        .await
        .unwrap()
        .unwrap();
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/thresholds/exceptions",
        Some(&ck),
        Some(json!({ "scope": "site", "id": site, "key": "memory", "value": 75 })),
    )
    .await;
    assert_eq!(c, 200, "{body}");
    let (_, body, _) = call(&a.app, "GET", "/api/thresholds", Some(&ck), None).await;
    let e = &json(&body)["exceptions"][0];
    assert_eq!(
        (
            e["scope"].as_str(),
            e["name"].as_str(),
            e["value"].as_f64(),
            e["fleet"].as_f64()
        ),
        (Some("site"), Some("Office"), Some(75.0), Some(90.0))
    );
    let (c, _, _) = call(
        &a.app,
        "POST",
        "/api/thresholds/exceptions",
        Some(&ck),
        Some(json!({ "scope": "fleet", "id": 0, "key": "memory", "value": 75 })),
    )
    .await;
    assert_eq!(c, 422);
    let (c, _, _) = call(
        &a.app,
        "POST",
        "/api/thresholds/exceptions",
        Some(&ck),
        Some(json!({ "scope": "site", "id": site, "key": "memory", "value": null })),
    )
    .await;
    assert_eq!(c, 200);
    let (_, body, _) = call(&a.app, "GET", "/api/thresholds", Some(&ck), None).await;
    assert!(json(&body)["exceptions"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn tunnel_via_api() {
    let json = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
    // Off: it says so, Tunnel registration is refused and the link port knows nothing.
    let a = router().await;
    let ck = full_sign_in(&a, "alice").await;
    let (c, body, _) = call(&a.app, "GET", "/api/tunnel", Some(&ck), None).await;
    assert_eq!(c, 200);
    assert_eq!(json(&body)["active"], false);
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/tunnel/pending",
        Some(&ck),
        Some(json!({"name": "fw", "site_id": 1})),
    )
    .await;
    assert_eq!(c, 422, "{body}");
    assert!(body.contains("is not active"), "{body}");
    let r = format!("/r/{}", "a".repeat(64));
    assert_eq!(get(&a.public, &r).await.0, 404);

    // On.
    let a = router_with(true).await;
    let (c, _, _) = call(&a.app, "GET", "/api/tunnel", None, None).await;
    assert_eq!(c, 401, "a session is required");
    for (m, u) in [
        ("POST", "/api/tunnel/pending"),
        ("GET", "/api/tunnel/pending/1"),
        ("DELETE", "/api/tunnel/pending/1"),
        ("POST", "/api/tunnel/pending/1/link"),
        ("POST", "/api/firewall/1/tunnel/link"),
        ("GET", "/api/firewall/1/tunnel/rotation"),
    ] {
        assert_eq!(call(&a.app, m, u, None, None).await.0, 401, "{m} {u}");
    }
    let ck = full_sign_in(&a, "alice").await;
    let (c, body, _) = call(&a.app, "GET", "/api/tunnel", Some(&ck), None).await;
    assert_eq!(c, 200);
    let v = json(&body);
    assert_eq!(v["active"], true);
    assert_eq!(v["pending"], json!([]));
    assert_eq!(v["link"], "https://dash.example.com");
    assert_eq!(v["endpoint"], "dash.example.com:51820");
    let key = v["public_key"].as_str().unwrap().to_owned();
    // The routes of the old registration code are gone.
    for (m, u) in [
        ("GET", "/api/tunnel/script"),
        ("POST", "/api/firewall/tunnel"),
        ("POST", "/api/firewall/1/tunnel/credentials"),
    ] {
        let c = call(&a.app, m, u, Some(&ck), Some(json!({}))).await.0;
        assert!(c == 404 || c == 405, "{m} {u}: {c}");
    }

    // Step 1: name and site reserve an address and give the command with the link.
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/sites",
        Some(&ck),
        Some(json!({"name": "Office"})),
    )
    .await;
    assert_eq!(c, 201, "{body}");
    let site = json(&body)["id"].as_i64().unwrap();
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/tunnel/pending",
        Some(&ck),
        Some(json!({"name": "fw-one", "site_id": site})),
    )
    .await;
    assert_eq!(c, 201, "{body}");
    let v = json(&body);
    let s = &v["pending"];
    assert_eq!(s["address"], "10.254.0.2");
    assert_eq!(s["site"], "Office");
    assert_eq!(s["state"], "waiting");
    let now = a.access.now();
    assert_eq!(v["link_expires_at"], now + 3600);
    assert_eq!(s["link_expires_at"], now + 3600);
    let command = v["command"].as_str().unwrap();
    let token = command
        .strip_prefix("fetch -qo- https://dash.example.com/r/")
        .and_then(|r| r.strip_suffix(" | sh"))
        .unwrap_or_else(|| panic!("{command}"));
    assert_eq!(token.len(), 64);
    assert!(!body.contains("code"), "{body}");
    let id = s["id"].as_i64().unwrap();
    let (c, body, _) = call(
        &a.app,
        "GET",
        &format!("/api/tunnel/pending/{id}"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 200, "{body}");
    assert_eq!(json(&body)["name"], "fw-one");
    assert!(!body.contains(token), "the token is never returned again");

    // The script from the link, on the public port: with the parameters, without cache.
    let (c, script, h) = get(&a.public, &format!("/r/{token}")).await;
    assert_eq!(c, 200, "{script}");
    assert!(script.starts_with("#!/bin/sh\n"));
    assert!(script.contains(&format!("--key '{key}'")));
    assert!(script.contains("--address '10.254.0.2' --dashboard-ip '10.254.0.1'"));
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["x-content-type-options"], "nosniff");
    // The public port does not know the interface routes; the interface does not know /r/.
    for u in ["/api/tunnel", "/api/state", "/", "/firewall/register"] {
        assert_eq!(get(&a.public, u).await.0, 404, "{u}");
    }
    let (c, body, _) = get(&a.app, &format!("/r/{token}")).await;
    assert!(!body.contains("#!/bin/sh"), "{c}");

    // Unknown or malformed token: the same 404, for both GET and POST.
    let fw_key = opnsdash::tunnel::key_in_text(&opnsdash::tunnel::public_key(
        &opnsdash::tunnel::generate_key(),
    ));
    let key_body = json!({"key": fw_key, "gui_port": 443});
    let (_, expected, _) = get(&a.public, &format!("/r/{}", "0".repeat(64))).await;
    for u in [
        format!("/r/{}", "0".repeat(64)),
        "/r/short".into(),
        "/r/%FF".into(),
        format!("/r/{}", token.to_uppercase()),
    ] {
        let (c, body, _) = get(&a.public, &u).await;
        assert_eq!((c, &body), (404, &expected), "GET {u}");
        let (c, body, _) = call(&a.public, "POST", &u, None, Some(key_body.clone())).await;
        assert_eq!((c, &body), (404, &expected), "POST {u}");
    }
    // A key that is not valid: 409 with the reason, and the link stays usable.
    let (c, body, _) = call(
        &a.public,
        "POST",
        &format!("/r/{token}"),
        None,
        Some(json!({"key": "short", "gui_port": 443})),
    )
    .await;
    assert_eq!(c, 409, "{body}");
    // Key not valid or malformed body: the same response with a real token and a made-up one,
    // so nobody can tell whether the link exists.
    let unknown = format!("/r/{}", "0".repeat(64));
    let (c2, body2, _) = call(
        &a.public,
        "POST",
        &unknown,
        None,
        Some(json!({"key": "short", "gui_port": 443})),
    )
    .await;
    assert_eq!((c2, &body2), (c, &body));
    let malformed = |u: String| {
        let app = a.public.clone();
        async move {
            let r = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(u)
                        .body(Body::from("not json"))
                        .unwrap(),
                )
                .await
                .unwrap();
            let c = r.status().as_u16();
            let b = r.into_body().collect().await.unwrap().to_bytes();
            (c, b)
        }
    };
    let real = malformed(format!("/r/{token}")).await;
    assert_eq!(real.0, 400);
    assert_eq!(malformed(unknown).await, real);
    let (c, body, _) = call(
        &a.public,
        "POST",
        &format!("/r/{token}"),
        None,
        Some(json!({"key": "x".repeat(2000), "gui_port": 443})),
    )
    .await;
    assert_eq!(c, 413, "body over 1 KB: {body}");
    // The right key consumes the link: after that, 404.
    let (c, body, _) = call(
        &a.public,
        "POST",
        &format!("/r/{token}"),
        None,
        Some(key_body.clone()),
    )
    .await;
    assert_eq!((c, body.as_str()), (200, "ok\n"));
    let (c, body, _) = get(&a.public, &format!("/r/{token}")).await;
    assert_eq!((c, &body), (404, &expected));
    let (c, body, _) = call(
        &a.app,
        "GET",
        &format!("/api/tunnel/pending/{id}"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(json(&body)["state"], "in_progress", "{c} {body}");
    // While the dashboard waits for the credentials, no new link is given.
    let (c, body, _) = call(
        &a.app,
        "POST",
        &format!("/api/tunnel/pending/{id}/link"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 409, "{body}");

    // Another registration: name already pending, new link, cancel.
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/tunnel/pending",
        Some(&ck),
        Some(json!({"name": "fw-one", "site_id": site})),
    )
    .await;
    assert_eq!(c, 409, "{body}");
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/tunnel/pending",
        Some(&ck),
        Some(json!({"name": "fw-two", "site_id": site})),
    )
    .await;
    assert_eq!(c, 201, "{body}");
    let v = json(&body);
    assert_eq!(v["pending"]["address"], "10.254.0.3");
    let two = v["pending"]["id"].as_i64().unwrap();
    let old = v["command"].as_str().unwrap().to_owned();
    let (c, body, _) = call(
        &a.app,
        "POST",
        &format!("/api/tunnel/pending/{two}/link"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 201, "{body}");
    let fresh = json(&body)["command"].as_str().unwrap().to_owned();
    assert_ne!(fresh, old);
    let path = |c: &str| c[c.find("/r/").unwrap()..c.len() - " | sh".len()].to_owned();
    assert_eq!(get(&a.public, &path(&old)).await.0, 404);
    assert_eq!(get(&a.public, &path(&fresh)).await.0, 200);
    let (_, body, _) = call(&a.app, "GET", "/api/tunnel", Some(&ck), None).await;
    assert_eq!(json(&body)["pending"].as_array().unwrap().len(), 2);
    for expected in [204, 404] {
        let (c, _, _) = call(
            &a.app,
            "DELETE",
            &format!("/api/tunnel/pending/{two}"),
            Some(&ck),
            None,
        )
        .await;
        assert_eq!(c, expected);
    }
    assert_eq!(get(&a.public, &path(&fresh)).await.0, 404);
    let (c, _, _) = call(
        &a.app,
        "GET",
        &format!("/api/tunnel/pending/{two}"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 404);
    let (c, _, _) = call(
        &a.app,
        "POST",
        &format!("/api/tunnel/pending/{two}/link"),
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 404);

    // Regenerate credentials: only for a firewall that exists and uses the Tunnel.
    let (c, body, _) = call(
        &a.app,
        "POST",
        "/api/firewall/999/tunnel/link",
        Some(&ck),
        None,
    )
    .await;
    assert_eq!(c, 404, "{body}");
    let (c, body, _) = call(
        &a.app,
        "GET",
        "/api/firewall/999/tunnel/rotation",
        Some(&ck),
        None,
    )
    .await;
    assert_eq!((c, body.as_str()), (200, "null"));

    // No token in the audit log.
    let details: Vec<String> =
        sqlx::query_scalar("SELECT COALESCE(details, '') FROM audit_actions")
            .fetch_all(&a.pool)
            .await
            .unwrap();
    assert!(!details.join("\n").contains(token));
}

/// Published names: next to the devices, in the firewall detail, in the search.
#[tokio::test]
async fn published_names_via_api() {
    let conf = "\
frontend f
    bind 10.0.0.1:443 ssl
    mode http
    acl nas hdr(host) -i nas.example.test media.example.test
    acl k8s hdr_end(host) -i .k8s.example.test
    acl remote hdr(host) -i remote.example.test
    acl gui hdr(host) -i fw.example.test
    acl mail hdr(host) -i mail.example.test
    use_backend nas if nas
    use_backend k8s if k8s
    use_backend remote if remote
    use_backend gui if gui
    use_backend mail if mail
    default_backend gui
backend nas
    server s 10.99.0.2:5001
backend k8s
    server s [FE80::1234:5678:9abc:def0]:443
backend remote
    server s 10.20.0.99:80
backend gui
    server s 127.0.0.1:8443
backend mail
    server s mail.internal.test:443
";
    let export = "api/haproxy/export/config".to_owned();
    let arp = "api/diagnostics/interface/get_arp".to_owned();
    let fa = |codes: Vec<(String, u16)>, conf: Option<&str>| fake_opnsense::Behavior {
        codes: codes.into_iter().collect(),
        bodies: Arc::new(std::sync::Mutex::new(
            conf.map(|c| (export.clone(), json!({ "response": c }).to_string()))
                .into_iter()
                .collect(),
        )),
        ..Default::default()
    };
    // A list that is too long is cut, and this is reported.
    let names: String = (0..5_001).map(|i| format!(" n{i}.huge.test")).collect();
    let huge = format!(
        "frontend f\n    bind :443\n    acl a hdr(host) -i{names}\n    use_backend b if a\nbackend b\n    server s 127.0.0.1:80\n"
    );
    // "all" has the three privileges; "only-haproxy" lacks Devices; "base" lacks HAProxy.
    let firewall = [
        ("huge", fa(vec![], Some(&huge))),
        ("all", fa(vec![], Some(conf))),
        ("only-haproxy", fa(vec![(arp.clone(), 403)], Some(conf))),
        ("base", fa(vec![(export.clone(), 403)], None)),
    ];
    let a = router().await;
    let ck = full_sign_in(&a, "alice").await;
    let (_, body, _) = call(
        &a.app,
        "POST",
        "/api/sites",
        Some(&ck),
        Some(json!({ "name": "Office" })),
    )
    .await;
    let json = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap();
    let office = json(&body)["id"].as_i64().unwrap();
    let mut id = HashMap::new();
    let mut running = Vec::new();
    for (name, behavior) in firewall {
        let f = fake_opnsense::start("26.7.7", behavior).await;
        let (c, body, _) = call(
            &a.app,
            "POST",
            "/api/firewall",
            Some(&ck),
            Some(json!({
                "name": name, "site_id": office, "url": f.url(),
                "api_key": fake_opnsense::KEY, "api_secret": fake_opnsense::SECRET,
                "fingerprint": f.fingerprint
            })),
        )
        .await;
        assert_eq!(c, 201, "{body}");
        id.insert(name, json(&body)["id"].as_i64().unwrap());
        running.push(f);
    }
    let read = |u: String| {
        let (app, ck) = (a.app.clone(), ck.clone());
        async move {
            let (c, body, _) = call(&app, "GET", &u, Some(&ck), None).await;
            assert_eq!(c, 200, "{body}");
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        }
    };
    // Devices arrive with the first poll, which starts by itself after registration.
    let started = Instant::now();
    let all = loop {
        let v = read("/api/devices".into()).await;
        let firewalls = v["firewall"].as_array().unwrap();
        if firewalls.iter().all(|f| !f["read_at"].is_null()) {
            break v;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Each device has the names that lead to own_names address, only from own_names own firewall.
    let names = |x: &serde_json::Value| -> Vec<String> {
        x["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].as_str().unwrap().to_owned())
            .collect()
    };
    // A device says where own_names names are: `names[d.names]`.
    let with_names = |v: &serde_json::Value, fw: &str| -> Vec<(String, Vec<String>)> {
        v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["firewall_id"] == id[fw])
            .filter_map(|d| {
                let slot = d["names"].as_u64()? as usize;
                let ip = d["ip"].as_str().unwrap().to_owned();
                Some((ip, names(&json!({ "names": v["names"][slot] }))))
            })
            .collect()
    };
    let mut found = with_names(&all, "all");
    found.sort();
    assert_eq!(
        found,
        [
            (
                "10.99.0.2".into(),
                vec!["media.example.test".to_owned(), "nas.example.test".into()]
            ),
            (
                "fe80::1234:5678:9abc:def0".into(),
                vec!["*.k8s.example.test".to_owned()]
            ),
        ]
    );
    assert!(
        with_names(&all, "base").is_empty(),
        "the column stays empty"
    );
    let devices = all["devices"].as_array().unwrap();
    assert!(devices.iter().any(|d| d["firewall_id"] == id["base"]));
    let nas = devices
        .iter()
        .find(|d| d["firewall_id"] == id["all"] && d["ip"] == "10.99.0.2")
        .unwrap();
    assert_eq!(
        all["names"][nas["names"].as_u64().unwrap() as usize][1],
        json!({
            "name": "nas.example.test", "kind": "exact", "port": 443, "web": true,
            "address": "10.99.0.2", "server_port": 5001
        })
    );
    // Several devices with the same IP: the names are sent only once. A compromised firewall
    // can declare thousands of MACs on one address with thousands of names.
    sqlx::query(
        "INSERT INTO device (firewall_id, mac, ip, interface, first, last)
         SELECT firewall_id, '02:00:5e:00:00:99', ip, interface, first, last
           FROM device WHERE firewall_id = ? AND ip = '10.99.0.2' LIMIT 1",
    )
    .bind(id["all"])
    .execute(&a.pool)
    .await
    .unwrap();
    let v = read("/api/devices".into()).await;
    let duplicates = with_names(&v, "all");
    assert_eq!(
        duplicates
            .iter()
            .filter(|(ip, _)| ip == "10.99.0.2")
            .count(),
        2
    );
    assert_eq!(v["names"], all["names"]);

    // "HAProxy only": addresses that are not devices of that firewall. Not the firewall itself.
    let only = |v: &serde_json::Value, fw: &str| -> Vec<(String, Vec<String>)> {
        v["haproxy_only"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["firewall_id"] == id[fw])
            .map(|s| {
                assert_eq!((&s["firewall"], &s["site"]), (&json!(fw), &json!("Office")));
                (s["address"].as_str().unwrap().to_owned(), names(s))
            })
            .collect()
    };
    let expected = [
        (
            "10.20.0.99".to_owned(),
            vec!["remote.example.test".to_owned()],
        ),
        (
            "mail.internal.test".into(),
            vec!["mail.example.test".into()],
        ),
    ];
    assert_eq!(only(&all, "all"), expected);
    // Without the Devices privilege the names remain, with their address.
    let v = read(format!("/api/devices?firewall={}", id["only-haproxy"])).await;
    assert_eq!(v["devices"], json!([]));
    let addresses: Vec<String> = only(&v, "only-haproxy").into_iter().map(|x| x.0).collect();
    assert_eq!(
        addresses,
        [
            "10.20.0.99",
            "10.99.0.2",
            "fe80::1234:5678:9abc:def0",
            "mail.internal.test"
        ]
    );
    let states: Vec<(&str, &str, bool)> = all["firewall"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["name"].as_str().unwrap(),
                f["haproxy_privilege"].as_str().unwrap(),
                f["incomplete_names"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        states,
        [
            ("all", "enabled", false),
            ("base", "not_enabled", false),
            ("huge", "enabled", true),
            ("only-haproxy", "enabled", false)
        ]
    );

    // Devices privilege lost: the earlier devices stay, but the names go back to a separate
    // list, because nothing confirms any more who has that address.
    sqlx::query("UPDATE firewall SET devices_privilege = 'lost' WHERE name = 'all'")
        .execute(&a.pool)
        .await
        .unwrap();
    let v = read("/api/devices".into()).await;
    assert!(with_names(&v, "all").is_empty());
    assert_eq!(only(&v, "all").len(), 4);

    // 127.0.0.1: in the firewall detail.
    let v = read(format!("/api/firewall/{}", id["all"])).await;
    assert_eq!(v["firewall"]["haproxy_privilege"], "enabled");
    let own_names: Vec<&str> = v["published_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(own_names, ["fw.example.test", "*"]);
    let v = read(format!("/api/firewall/{}", id["base"])).await;
    assert_eq!(v["published_names"], json!([]));

    // Search by FQDN across the fleet.
    let v = read("/api/search?q=NAS.example".into()).await;
    assert_eq!(
        v["names"],
        json!([
            {"firewall_id": id["all"], "firewall": "all", "name": "nas.example.test",
             "kind": "exact", "port": 443, "web": true, "address": "10.99.0.2", "of_firewall": false},
            {"firewall_id": id["only-haproxy"], "firewall": "only-haproxy", "name": "nas.example.test",
             "kind": "exact", "port": 443, "web": true, "address": "10.99.0.2", "of_firewall": false}
        ])
    );
    // The names of the firewall itself are not in the Devices page: the search says so, and
    // leads to own_names detail.
    let v = read("/api/search?q=fw.example".into()).await;
    let found: Vec<_> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["address"].as_str(), n["of_firewall"].as_bool()))
        .collect();
    assert_eq!(found, [(Some("127.0.0.1"), Some(true)); 2]);
    // A full FQDN also finds the suffix that publishes it.
    let v = read(format!("/api/search?q={}", "grafana.k8s.example.test")).await;
    let found: Vec<&str> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(found, ["*.k8s.example.test", "*.k8s.example.test"]);
    // As shown in the page, with the port.
    let v = read("/api/search?q=nas.example.test:443".into()).await;
    assert_eq!(v["names"].as_array().unwrap().len(), 2);
    // The exact name comes before the many that contain it: only a few results are returned.
    sqlx::query(
        "INSERT INTO published_name (firewall_id, name, kind, port, web, address)
         VALUES (?, 'uge.test', 'exact', 443, 1, '10.99.0.2')",
    )
    .bind(id["base"])
    .execute(&a.pool)
    .await
    .unwrap();
    let v = read("/api/search?q=uge.test".into()).await;
    assert_eq!(v["names"][0]["name"], "uge.test");
    assert_eq!(v["names"].as_array().unwrap().len(), 6);
    // The typed port wins over the one in the link, even when it is a prefix of it.
    sqlx::query(
        "INSERT INTO published_name (firewall_id, name, kind, port, web, address)
         VALUES (?, 'uge.test', 'exact', 44, 0, '10.99.0.2')",
    )
    .bind(id["base"])
    .execute(&a.pool)
    .await
    .unwrap();
    for (q, port, web) in [("uge.test:44", 44, false), ("uge.test", 443, true)] {
        let v = read(format!("/api/search?q={q}")).await;
        let n = &v["names"][0];
        assert_eq!(n["name"], "uge.test", "{q}");
        assert_eq!((&n["port"], &n["web"]), (&json!(port), &json!(web)), "{q}");
    }
    for empty in ["n", "*", "not-exists", "otherk8s.example.test", ":443"] {
        let v = read(format!("/api/search?q={empty}")).await;
        assert_eq!(v["names"], json!([]), "{empty}");
    }
}

#[tokio::test]
async fn a_write_from_another_origin_is_refused() {
    let a = router().await;
    for (origin, expected) in [
        (Some("same-site"), 403),
        (Some("cross-site"), 403),
        (Some("same-origin"), 401),
        (None, 401),
    ] {
        let mut b = Request::builder().method("POST").uri("/api/logout");
        if let Some(s) = origin {
            b = b.header("sec-fetch-site", s);
        }
        let r = a
            .app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), expected, "{origin:?}");
    }
}
