//! API of Settings > Sites.

use crate::{
    access::Session,
    sites::{self, SiteError},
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

fn from_error(e: SiteError) -> Response {
    let code = match e {
        SiteError::NameNotValid => StatusCode::UNPROCESSABLE_ENTITY,
        SiteError::Exists | SiteError::NotEmpty(_) => StatusCode::CONFLICT,
        SiteError::NotFound => StatusCode::NOT_FOUND,
    };
    (code, Json(json!({ "error": e.to_string() }))).into_response()
}

pub async fn list(State(state): State<Status>) -> Response {
    match sites::list(&state.db).await {
        Ok(i) => Json(json!({ "sites": i })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct Name {
    name: String,
}

pub async fn create(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(n): Json<Name>,
) -> Response {
    match sites::create(&state.db, state.access.now(), &s.name, &n.name).await {
        Ok(Ok(id)) => (
            StatusCode::CREATED,
            Json(json!({ "id": id, "name": n.name.trim() })),
        )
            .into_response(),
        Ok(Err(e)) => from_error(e),
        Err(e) => internal(e),
    }
}

pub async fn rename(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Path(id): Path<i64>,
    Json(n): Json<Name>,
) -> Response {
    match sites::rename(&state.db, state.access.now(), &s.name, id, &n.name).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => from_error(e),
        Err(e) => internal(e),
    }
}

/// Refused with 409 if the site still contains firewalls.
pub async fn remove(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Path(id): Path<i64>,
) -> Response {
    match sites::remove(&state.db, state.access.now(), &s.name, id).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => from_error(e),
        Err(e) => internal(e),
    }
}
