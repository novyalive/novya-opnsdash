//! Firewall API: list, guided registration, detail, management (edit, API key replacement,
//! removal).

use crate::{
    access::Session,
    firewall::{self, Edit, ManagementError, NewFirewall, NewKey, RegistrationError},
    opnsense,
    web::Status,
};
use axum::{
    Extension, Json,
    extract::State,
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

pub async fn list(State(state): State<Status>) -> Response {
    match firewall::list(&state.db).await {
        Ok(f) => Json(json!({ "firewall": f, "now": state.access.now() })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct Registration {
    name: String,
    site_id: i64,
    url: String,
    api_key: String,
    api_secret: String,
    /// The fingerprint approved by the user after reading the certificate: required.
    fingerprint: Option<String>,
}

pub async fn register(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(r): Json<Registration>,
) -> Response {
    let Some(fingerprint) = r.fingerprint.as_deref().filter(|i| !i.trim().is_empty()) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "the approved certificate fingerprint is missing: read it and approve it before registering" })),
        )
            .into_response();
    };
    let outcome = firewall::register(
        &state.db,
        &state.cipher,
        state.access.now(),
        &s.name,
        NewFirewall {
            name: &r.name,
            site_id: r.site_id,
            url: &r.url,
            api_key: &r.api_key,
            api_secret: &r.api_secret,
            fingerprint: Some(fingerprint),
            tunnel: None,
        },
        opnsense::TIMEOUT,
    )
    .await;
    match outcome {
        Ok(Ok(f)) => {
            // First poll right away, so health and resources show up without waiting for the round.
            poll_immediately(&state, f.id);
            (StatusCode::CREATED, Json(f)).into_response()
        }
        Ok(Err(e)) => {
            let code = match e {
                RegistrationError::Exists => StatusCode::CONFLICT,
                RegistrationError::Contact(_) => StatusCode::BAD_GATEWAY,
                _ => StatusCode::UNPROCESSABLE_ENTITY,
            };
            (code, Json(json!({ "error": e.to_string() }))).into_response()
        }
        Err(e) => internal(e),
    }
}

/// Detail: firewall, latest measurements, events.
pub async fn detail(
    State(state): State<Status>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Response {
    let fw = match firewall::one(&state.db, id).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "firewall not found" })),
            )
                .into_response();
        }
        Err(e) => return internal(e),
    };
    let measurements = match crate::measurements::latest(&state.db, id).await {
        Ok(m) => m,
        Err(e) => return internal(e),
    };
    let events = match crate::events::list(&state.db, Some(id), 100).await {
        Ok(e) => e,
        Err(e) => return internal(e),
    };
    let firmware = match crate::firmware::list(&state.db).await {
        Ok(v) => v.into_iter().find(|r| r.id == id),
        Err(e) => return internal(e),
    };
    let thresholds = match state.db.acquire().await {
        Ok(mut c) => match crate::thresholds::effective(&mut c, id).await {
            Ok(s) => s,
            Err(e) => return internal(e),
        },
        Err(e) => return internal(e.into()),
    };
    let thresholds: serde_json::Map<String, serde_json::Value> = crate::thresholds::KEYS
        .iter()
        .map(|k| {
            (
                k.key.to_owned(),
                json!(crate::thresholds::value(&thresholds, k.key)),
            )
        })
        .collect();
    let gateway = match crate::gateway::detail(&state.db, id, state.access.now() - 24 * 3600).await
    {
        Ok(g) => g,
        Err(e) => return internal(e),
    };
    let names = match crate::published_names::of_firewall(&state.db, id).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    Json(json!({
        "firewall": fw, "measurements": measurements, "events": events, "firmware": firmware,
        "gateway": gateway, "now": state.access.now(), "thresholds": thresholds,
        "published_names": names,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct FilterEvents {
    limit: Option<i64>,
}

/// Events of the whole fleet: open ones first, then closed ones, newest first.
pub async fn events(
    State(state): State<Status>,
    axum::extract::Query(q): axum::extract::Query<FilterEvents>,
) -> Response {
    match crate::events::list(&state.db, None, q.limit.unwrap_or(1000)).await {
        Ok(e) => Json(json!({ "events": e, "now": state.access.now() })).into_response(),
        Err(e) => internal(e),
    }
}

fn from_error_management(e: ManagementError) -> Response {
    let code = match &e {
        ManagementError::NotFound => StatusCode::NOT_FOUND,
        ManagementError::Exists
        | ManagementError::FingerprintToApprove { .. }
        | ManagementError::NotBlocked
        | ManagementError::FingerprintMismatch => StatusCode::CONFLICT,
        ManagementError::NameNotValid
        | ManagementError::SiteNotFound
        | ManagementError::MissingKey
        | ManagementError::WrongConfirm
        | ManagementError::TransportTunnel => StatusCode::UNPROCESSABLE_ENTITY,
        ManagementError::Contact(_) => StatusCode::BAD_GATEWAY,
    };
    let mut body = json!({ "error": e.to_string() });
    if let ManagementError::FingerprintToApprove { seen } = &e {
        body["seen_fingerprint"] = json!(seen);
    }
    (code, Json(body)).into_response()
}

fn poll_immediately(state: &Status, id: i64) {
    let poller = state.poller.clone();
    tokio::spawn(async move { poller.poll_immediately(id).await });
}

#[derive(Deserialize)]
pub struct EditBody {
    name: Option<String>,
    site_id: Option<i64>,
    url: Option<String>,
    approve_fingerprint: Option<String>,
}

/// Edits name, site and address. 409 with `seen_fingerprint` if the new address has a
/// certificate to approve.
pub async fn edit(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    axum::extract::Path(id): axum::extract::Path<i64>,
    Json(m): Json<EditBody>,
) -> Response {
    let outcome = firewall::edit(
        &state.db,
        &state.cipher,
        state.access.now(),
        &s.name,
        id,
        Edit {
            name: m.name.as_deref(),
            site_id: m.site_id,
            url: m.url.as_deref(),
            approve_fingerprint: m.approve_fingerprint.as_deref(),
        },
        opnsense::TIMEOUT,
    )
    .await;
    match outcome {
        Ok(Ok(r)) => {
            if r.changed_address {
                poll_immediately(&state, id);
            }
            Json(r).into_response()
        }
        Ok(Err(e)) => from_error_management(e),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct KeyBody {
    api_key: String,
    api_secret: String,
}

pub async fn replace_api_key(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    axum::extract::Path(id): axum::extract::Path<i64>,
    Json(c): Json<KeyBody>,
) -> Response {
    let outcome = firewall::replace_api_key(
        &state.db,
        &state.cipher,
        state.access.now(),
        &s.name,
        id,
        NewKey {
            api_key: &c.api_key,
            api_secret: &c.api_secret,
        },
        opnsense::TIMEOUT,
    )
    .await;
    match outcome {
        Ok(Ok(access)) => {
            poll_immediately(&state, id);
            let access = access.map(|a| match a {
                crate::health::Access::Full => "full",
                crate::health::Access::Limited => "limited",
                crate::health::Access::Denied => "denied",
            });
            Json(json!({ "access": access })).into_response()
        }
        Ok(Err(e)) => from_error_management(e),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct RemovalBody {
    /// The firewall's name, typed again by the user.
    confirm: String,
}

pub async fn remove(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    axum::extract::Path(id): axum::extract::Path<i64>,
    Json(c): Json<RemovalBody>,
) -> Response {
    // Tunnel connection: the peer is removed too, so the Tunnel closes at once.
    let outcome = crate::transport::remove(
        &state.db,
        state.tunnel.as_ref(),
        state.access.now(),
        &s.name,
        id,
        &c.confirm,
    )
    .await;
    match outcome {
        // In a Tunnel: the link that serves the script in removal mode, to run on the firewall.
        Ok(Ok((_, Some(l)))) => Json(json!({
            "removal_command": l.command,
            "link_expires_at": l.expires_at,
        }))
        .into_response(),
        Ok(Ok((_, None))) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => from_error_management(e),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct FilterTraffic {
    hours: Option<i64>,
}

/// Traffic per interface over the last `hours` (24 by default, up to 30 days): the granularity
/// follows the period (raw, 5 minutes, hourly).
pub async fn traffic(
    State(state): State<Status>,
    axum::extract::Path(id): axum::extract::Path<i64>,
    axum::extract::Query(q): axum::extract::Query<FilterTraffic>,
) -> Response {
    let now = state.access.now();
    let hours = q.hours.unwrap_or(24).clamp(1, 30 * 24);
    let g = crate::maintenance::Granularity::per_period(hours * 3600);
    match crate::traffic::series(&state.db, id, now - hours * 3600, g).await {
        Ok(s) => Json(json!({ "interfaces": s, "now": now, "hours": hours, "step": g.step() }))
            .into_response(),
        Err(e) => internal(e),
    }
}

/// Updates page: update status of every firewall.
pub async fn updates(State(state): State<Status>) -> Response {
    match crate::firmware::list(&state.db).await {
        Ok(f) => Json(json!({ "firewall": f, "now": state.access.now() })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct FingerprintBody {
    /// The fingerprint the user compared and approves.
    fingerprint: String,
}

/// Approves the new fingerprint of a blocked firewall.
pub async fn approve_fingerprint(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    axum::extract::Path(id): axum::extract::Path<i64>,
    Json(c): Json<FingerprintBody>,
) -> Response {
    match firewall::approve_fingerprint(&state.db, state.access.now(), &s.name, id, &c.fingerprint)
        .await
    {
        Ok(Ok(())) => {
            poll_immediately(&state, id);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(e)) => from_error_management(e),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct CertificateBody {
    url: String,
}

/// First step of the registration: certificate fingerprint and expiry, read with a bare TLS
/// handshake. No credentials are sent to the firewall.
pub async fn certificate(Json(c): Json<CertificateBody>) -> Response {
    match opnsense::read_certificate(&c.url, opnsense::TIMEOUT).await {
        Ok(cert) => Json(cert).into_response(),
        Err(e) => {
            let code = match e {
                opnsense::Error::Address(_) => StatusCode::UNPROCESSABLE_ENTITY,
                _ => StatusCode::BAD_GATEWAY,
            };
            (code, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

/// The script that installs the ACL file (the same as `acl/install-acl.sh`).
pub async fn script_acl() -> Response {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/x-shellscript; charset=utf-8",
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"opnsdash-install-acl.sh\"",
            ),
        ],
        include_str!("../acl/install-acl.sh"),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct FilterDevices {
    firewall: Option<i64>,
}

/// Devices of the fleet or of one firewall, with the published names that lead to each, the
/// addresses only HAProxy sees and the state of every firewall's privileges.
pub async fn devices(
    State(state): State<Status>,
    axum::extract::Query(q): axum::extract::Query<FilterDevices>,
) -> Response {
    let now = state.access.now();
    let (devices, firewall) = match crate::devices::list(&state.db, q.firewall, now).await {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let names = match crate::published_names::list(&state.db, q.firewall).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    let a = crate::published_names::pair(devices, names, &firewall);
    Json(json!({
        "devices": a.devices, "names": a.names, "haproxy_only": a.haproxy_only,
        "firewall": firewall, "now": now,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct FilterOverview {
    site: Option<i64>,
    hours: Option<i64>,
}

/// Overview of the whole fleet or of a single site.
pub async fn overview(
    State(state): State<Status>,
    axum::extract::Query(q): axum::extract::Query<FilterOverview>,
) -> Response {
    match crate::overview::compute(&state.db, state.access.now(), q.site, q.hours.unwrap_or(24))
        .await
    {
        Ok(p) => Json(p).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct Question {
    q: Option<String>,
}

/// Quick search (Ctrl+K).
pub async fn search(
    State(state): State<Status>,
    axum::extract::Query(d): axum::extract::Query<Question>,
) -> Response {
    match crate::search::search(&state.db, d.q.as_deref().unwrap_or(""), state.access.now()).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => internal(e),
    }
}
