//! Sign-in API and session check on everything under `/api`.

use crate::{
    VERSION,
    access::{AccessError, AccessOutcome, Session, SessionState},
    web::Status,
};
use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const COOKIE: &str = "opnsdash_session";

/// Routes reachable without a session.
const PUBLIC: &[&str] = &["/state", "/session", "/access"];
/// Routes reachable with a setup session (first sign-in, TOTP reset).
const SETUP_ROUTES: &[&str] = &[
    "/logout",
    "/first-access/password",
    "/first-access/totp",
    "/first-access/totp/confirm",
];

fn error(code: StatusCode, text: &str) -> Response {
    (code, Json(json!({ "error": text }))).into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "internal error");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Internal service error: check the logs.",
    )
}

fn session_cookie(token: String) -> Cookie<'static> {
    Cookie::build((COOKIE, token))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .path("/")
        .build()
}

async fn read_session(state: &Status, token: &str, idle: bool) -> anyhow::Result<Option<Session>> {
    if idle {
        state.access.session_without_activity(token).await
    } else {
        state.access.session(token).await
    }
}

/// Denies by default: every request under `/api` goes through here. Public routes pass;
/// the others need a valid session, and a full one except for the first sign-in routes.
pub async fn require_session(
    State(state): State<Status>,
    jar: CookieJar,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    // `SameSite=Strict` does not stop another application on a subdomain of the same site.
    // Browsers say where the request comes from; a client that does not is not a browser.
    if !req.method().is_safe()
        && req
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|v| v != "same-origin")
    {
        return error(StatusCode::FORBIDDEN, "Request from another site.");
    }
    // The page is open but nobody is using it: automatic refreshes do not keep the session alive.
    let idle = req.headers().contains_key("x-idle-page");
    if PUBLIC.contains(&path.as_str()) {
        if let Some(c) = jar.get(COOKIE) {
            match read_session(&state, c.value(), idle).await {
                Ok(Some(s)) => {
                    req.extensions_mut().insert(s);
                }
                Ok(None) => {}
                Err(e) => return internal(e),
            }
        }
        return next.run(req).await;
    }
    let Some(c) = jar.get(COOKIE) else {
        return error(StatusCode::UNAUTHORIZED, "Sign-in required.");
    };
    let s = match read_session(&state, c.value(), idle).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return error(StatusCode::UNAUTHORIZED, "Session expired: sign in again.");
        }
        Err(e) => return internal(e),
    };
    if s.state == SessionState::Setup && !SETUP_ROUTES.contains(&path.as_str()) {
        return error(
            StatusCode::FORBIDDEN,
            "Complete the first sign-in first: password and TOTP.",
        );
    }
    req.extensions_mut().insert(s);
    next.run(req).await
}

#[derive(Serialize)]
struct SessionResponse {
    name: String,
    state: &'static str,
    must_change_password: bool,
    totp_active: bool,
    version: &'static str,
}

pub async fn session(State(state): State<Status>, s: Option<Extension<Session>>) -> Response {
    match s {
        Some(Extension(s)) => Json(SessionResponse {
            state: match s.state {
                SessionState::Full => "full",
                SessionState::Setup => "setup",
            },
            name: s.name,
            must_change_password: s.must_change_password,
            totp_active: s.totp_active,
            version: VERSION,
        })
        .into_response(),
        None => match state.access.has_users().await {
            Ok(has_users) => (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Sign-in required.", "no_users": !has_users })),
            )
                .into_response(),
            Err(e) => internal(e),
        },
    }
}

#[derive(Deserialize)]
pub struct Credentials {
    name: String,
    password: String,
    code: Option<String>,
}

pub async fn login(
    State(state): State<Status>,
    jar: CookieJar,
    Json(c): Json<Credentials>,
) -> Response {
    let name = c.name.trim().to_lowercase();
    match state
        .access
        .login(&name, &c.password, c.code.as_deref())
        .await
    {
        Ok(AccessOutcome::Entered { token, state: st }) => (
            jar.add(session_cookie(token)),
            Json(json!({ "state": match st {
                SessionState::Full => "full",
                SessionState::Setup => "setup",
            } })),
        )
            .into_response(),
        Ok(AccessOutcome::NeedsCode) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "step": "code", "error": "Enter the code from your authenticator app." })),
        )
            .into_response(),
        Err(AccessError::CredentialsNotValid) => error(
            StatusCode::UNAUTHORIZED,
            "User name, password or code not valid.",
        ),
        Err(AccessError::Blocked { until }) => {
            let minutes = ((until - state.access.now()) as f64 / 60.0).ceil().max(1.0) as i64;
            (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, (until - state.access.now()).max(1).to_string())],
                Json(json!({
                    "error": format!("Too many failed attempts: account locked, try again in {minutes} minutes."),
                    "blocked_until": until
                })),
            )
                .into_response()
        }
        Err(AccessError::Busy) => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "2")],
            Json(json!({ "error": "Too many sign-ins in progress: try again in a few seconds." })),
        )
            .into_response(),
        Err(AccessError::Internal(e)) => internal(e),
    }
}

pub async fn logout(State(state): State<Status>, jar: CookieJar) -> Response {
    if let Some(c) = jar.get(COOKIE)
        && let Err(e) = state.access.logout(c.value()).await
    {
        return internal(e);
    }
    (
        jar.remove(Cookie::build(COOKIE).path("/")),
        StatusCode::NO_CONTENT,
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct NewPassword {
    password: String,
}

pub async fn choose_password(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(p): Json<NewPassword>,
) -> Response {
    match state.access.choose_password(&s, &p.password).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
        Err(e) => internal(e),
    }
}

pub async fn prepare_totp(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
) -> Response {
    match state.access.prepare_totp(&s).await {
        Ok(Ok(t)) => Json(json!({
            "secret": t.secret_base32,
            "uri": t.uri,
            "qr_svg": t.qr_svg,
        }))
        .into_response(),
        Ok(Err(e)) => error(StatusCode::CONFLICT, &e.to_string()),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct Code {
    code: String,
}

pub async fn confirm_totp(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(c): Json<Code>,
) -> Response {
    match state.access.confirm_totp(&s, &c.code).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
        Err(e) => internal(e),
    }
}
