//! API of Settings > Users: list, add, TOTP reset, removal. All users have the same
//! permissions; nobody acts on themselves.

use crate::{
    access::{Session, UserError},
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

fn error(code: StatusCode, text: &str) -> Response {
    (code, Json(json!({ "error": text }))).into_response()
}

fn internal(e: anyhow::Error) -> Response {
    tracing::error!(error = %e, "internal error");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Internal service error: check the logs.",
    )
}

fn user_error(e: UserError) -> Response {
    let code = match e {
        UserError::NameNotValid => StatusCode::UNPROCESSABLE_ENTITY,
        UserError::Exists => StatusCode::CONFLICT,
        UserError::NotFound => StatusCode::NOT_FOUND,
        UserError::OwnUser => StatusCode::FORBIDDEN,
    };
    error(code, &e.to_string())
}

pub async fn list(State(state): State<Status>, Extension(s): Extension<Session>) -> Response {
    match state.access.users_list().await {
        Ok(users) => Json(json!({ "users": users, "me": s.name })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct NewUser {
    name: String,
}

/// The temporary password appears only in this response: it cannot be read again.
pub async fn add(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Json(n): Json<NewUser>,
) -> Response {
    let name = n.name.trim().to_lowercase();
    match state.access.create_user(Some(&s.name), &name).await {
        Ok(Ok(password)) => (
            StatusCode::CREATED,
            Json(json!({ "name": name, "password": password })),
        )
            .into_response(),
        Ok(Err(e)) => user_error(e),
        Err(e) => internal(e),
    }
}

pub async fn reset_totp(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Path(name): Path<String>,
) -> Response {
    if name == s.name {
        return user_error(UserError::OwnUser);
    }
    match state.access.reset_totp(Some(&s.name), &name).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => user_error(e),
        Err(e) => internal(e),
    }
}

pub async fn remove(
    State(state): State<Status>,
    Extension(s): Extension<Session>,
    Path(name): Path<String>,
) -> Response {
    match state.access.remove_user(&s.name, &name).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => user_error(e),
        Err(e) => internal(e),
    }
}
