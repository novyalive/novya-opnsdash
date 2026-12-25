//! API of Settings > Thresholds.

use crate::{
    access::Session,
    thresholds::{self, Scope, ThresholdError},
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
use std::collections::BTreeMap;

fn internal(e: anyhow::Error) -> Response {
    tracing::error!(error = %e, "internal error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "Internal service error: check the logs." })),
    )
        .into_response()
}

fn outcome(r: anyhow::Result<Result<usize, ThresholdError>>) -> Response {
    match r {
        Ok(Ok(n)) => Json(json!({ "modified": n })).into_response(),
        Ok(Err(e)) => {
            let code = match e {
                ThresholdError::ScopeNotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::UNPROCESSABLE_ENTITY,
            };
            (code, Json(json!({ "error": e.to_string() }))).into_response()
        }
        Err(e) => internal(e),
    }
}

pub async fn list(State(state): State<Status>) -> Response {
    match thresholds::list(&state.db).await {
        Ok(e) => Json(e).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct FleetBody {
    values: BTreeMap<String, f64>,
}

/// Fleet thresholds: only the changed values go to the audit log.
pub async fn fleet(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(c): Json<FleetBody>,
) -> Response {
    let values: Vec<(&str, Option<f64>)> = c
        .values
        .iter()
        .map(|(k, v)| (k.as_str(), Some(*v)))
        .collect();
    outcome(
        thresholds::set(
            &state.db,
            state.access.now(),
            &s.name,
            Scope::Fleet,
            &values,
        )
        .await,
    )
}

#[derive(Deserialize)]
pub struct ExceptionBody {
    #[serde(flatten)]
    scope: Scope,
    key: String,
    /// `null` removes the exception.
    value: Option<f64>,
}

pub async fn exception(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(c): Json<ExceptionBody>,
) -> Response {
    if c.scope == Scope::Fleet {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "an exception applies to a site or a firewall" })),
        )
            .into_response();
    }
    outcome(
        thresholds::set(
            &state.db,
            state.access.now(),
            &s.name,
            c.scope,
            &[(c.key.as_str(), c.value)],
        )
        .await,
    )
}
