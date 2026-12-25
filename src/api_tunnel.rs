//! API of the Tunnel connection: state, pending registrations with their registration link,
//! credential rotation.

use crate::{
    access::Session,
    firewall::RegistrationError,
    link::{self, Link},
    transport, tunnel,
    web::Status,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

fn internal(e: anyhow::Error) -> Response {
    tracing::error!(error = %e, "internal error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "Internal service error: check the logs." })),
    )
        .into_response()
}

/// Tunnel state and pending registrations. The link for a new firewall only comes with the address
/// reservation (`prepare`), so two users never get the same one.
pub async fn state(State(state): State<Status>) -> Response {
    let Some(t) = &state.tunnel else {
        return Json(json!({ "active": false })).into_response();
    };
    let pending = match transport::list_pending(&state.db, state.access.now()).await {
        Ok(s) => s,
        Err(e) => return internal(e),
    };
    Json(json!({
        "active": true,
        "endpoint": t.endpoint,
        "link": t.link,
        "network": t.tunnel.network().to_string(),
        "dashboard_address": t.tunnel.network().dashboard().to_string(),
        "public_key": tunnel::key_in_text(&t.tunnel.public_key()),
        "pending": pending,
    }))
    .into_response()
}

pub(crate) fn registration_error(e: RegistrationError) -> Response {
    let code = match e {
        RegistrationError::Exists
        | RegistrationError::AlreadyPending
        | RegistrationError::NetworkExhausted(_)
        | RegistrationError::AddressTunnelInUse(_)
        | RegistrationError::KeyTunnelInUse
        | RegistrationError::LinkInUse => StatusCode::CONFLICT,
        RegistrationError::PendingNotFound | RegistrationError::FirewallNotFound => {
            StatusCode::NOT_FOUND
        }
        RegistrationError::Contact(_) | RegistrationError::DifferentFingerprint { .. } => {
            StatusCode::BAD_GATEWAY
        }
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    (code, Json(json!({ "error": e.to_string() }))).into_response()
}

fn down() -> Response {
    registration_error(RegistrationError::TunnelDown)
}

fn with_link(state: StatusCode, l: Link, other: serde_json::Value) -> Response {
    let mut v = json!({ "command": l.command, "link_expires_at": l.expires_at });
    if let (Some(v), serde_json::Value::Object(a)) = (v.as_object_mut(), other) {
        v.extend(a);
    }
    (state, Json(v)).into_response()
}

#[derive(Deserialize)]
pub struct NewPending {
    name: String,
    site_id: i64,
}

/// Step 1: name and site; reserves the address and returns the command with the link.
pub async fn prepare(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(n): Json<NewPending>,
) -> Response {
    let Some(t) = &state.tunnel else {
        return down();
    };
    match transport::prepare(
        &state.db,
        t,
        state.access.now(),
        &s.name,
        &n.name,
        n.site_id,
    )
    .await
    {
        Ok(Ok((pending, l))) => with_link(StatusCode::CREATED, l, json!({ "pending": pending })),
        Ok(Err(e)) => registration_error(e),
        Err(e) => internal(e),
    }
}

/// A pending registration: the page polls it to follow the firewall. 404 when it is gone: completed
/// (the firewall is in the fleet), cancelled or expired.
pub async fn pending(State(state): State<Status>, Path(id): Path<i64>) -> Response {
    match transport::pending(&state.db, state.access.now(), id).await {
        Ok(Some(s)) => Json(s).into_response(),
        Ok(None) => registration_error(RegistrationError::PendingNotFound),
        Err(e) => internal(e),
    }
}

/// A new link for a pending registration: the old one is no longer valid.
pub async fn new_link(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Path(id): Path<i64>,
) -> Response {
    let Some(t) = &state.tunnel else {
        return down();
    };
    match link::new_link(&state.db, t, state.access.now(), &s.name, id).await {
        Ok(Ok(l)) => with_link(StatusCode::CREATED, l, json!({})),
        Ok(Err(e)) => registration_error(e),
        Err(e) => internal(e),
    }
}

/// Cancels a pending registration: the address becomes free again.
pub async fn cancel(State(state): State<Status>, Path(id): Path<i64>) -> Response {
    match transport::cancel(&state.db, state.tunnel.as_ref(), id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => registration_error(RegistrationError::PendingNotFound),
        Err(e) => internal(e),
    }
}

/// Regenerate credentials: the link for the firewall.
pub async fn link_rotation(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Path(id): Path<i64>,
) -> Response {
    let Some(t) = &state.tunnel else {
        return down();
    };
    match link::rotation_link(&state.db, t, state.access.now(), &s.name, id).await {
        Ok(Ok(l)) => with_link(StatusCode::CREATED, l, json!({})),
        Ok(Err(e)) => registration_error(e),
        Err(e) => internal(e),
    }
}

/// How the last rotation of the firewall went (`null` if there was none).
pub async fn rotation_state(State(state): State<Status>, Path(id): Path<i64>) -> Response {
    match link::rotation_state(&state.db, state.access.now(), id).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => internal(e),
    }
}
