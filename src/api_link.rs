//! Public port of the registration links (ADR 0005): a separate listener that only knows
//! `/r/<token>`. Even if the ingress in front were misconfigured, neither the UI nor the API can be
//! reached from here.
//!
//! - `GET /r/<token>`: the script, with the registration parameters already filled in.
//! - `POST /r/<token>`: the WireGuard public key generated on the firewall; uses up the link.
//!
//! Link unknown, expired, already used or of the wrong form: always the same 404, without
//! distinction. A POST with a malformed body (400) or a key that is not valid (409) gets the same
//! response whatever the token: the form is checked before the link. The path contains the token:
//! it is never written to the logs here.

use crate::{
    link::{self, LinkRefusal},
    web::Status,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State, rejection::PathRejection},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;

fn response(state: StatusCode, kind: &'static str, body: String) -> Response {
    (
        state,
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "no-store"),
            (
                header::HeaderName::from_static("x-content-type-options"),
                "nosniff",
            ),
        ],
        body,
    )
        .into_response()
}

fn text(state: StatusCode, t: &str) -> Response {
    response(state, "text/plain; charset=utf-8", format!("{t}\n"))
}

fn not_found() -> Response {
    text(StatusCode::NOT_FOUND, "not found")
}

fn internal(e: anyhow::Error) -> Response {
    // Without the token: the error comes from the DB or the Tunnel, not from the request.
    tracing::error!(error = %e, "registration link: internal error");
    text(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error of the dashboard",
    )
}

pub fn router(state: Status) -> Router {
    Router::new()
        .route(
            "/r/{token}",
            get(script).post(key).fallback(|| async { not_found() }),
        )
        .fallback(|| async { not_found() })
        .layer(DefaultBodyLimit::max(1024))
        .with_state(state)
}

/// The token from the path. An unreadable one (e.g. `%FF`) is not a separate error: it is an
/// unknown link.
type Token = Result<Path<String>, PathRejection>;

async fn script(State(state): State<Status>, token: Token) -> Response {
    let (Some(t), Ok(Path(token))) = (&state.tunnel, token) else {
        return not_found();
    };
    match link::script(&state.db, t, state.access.now(), &token).await {
        Ok(Some(s)) => response(StatusCode::OK, "text/plain; charset=utf-8", s),
        Ok(None) => not_found(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct Key {
    key: String,
    gui_port: u16,
}

async fn key(State(state): State<Status>, token: Token, body: Bytes) -> Response {
    let (Some(t), Ok(Path(token))) = (&state.tunnel, token) else {
        return not_found();
    };
    if !link::valid_token(&token) {
        return not_found();
    }
    let Ok(c) = serde_json::from_slice::<Key>(&body) else {
        return text(StatusCode::BAD_REQUEST, "request not valid");
    };
    match link::deliver_key(
        &state.db,
        &state.cipher,
        t,
        state.access.now(),
        &token,
        &c.key,
        c.gui_port,
    )
    .await
    {
        Ok(Ok(())) => text(StatusCode::OK, "ok"),
        Ok(Err(LinkRefusal::NotFound)) => not_found(),
        Ok(Err(LinkRefusal::Error(e))) => text(StatusCode::CONFLICT, &e),
        Err(e) => internal(e),
    }
}
