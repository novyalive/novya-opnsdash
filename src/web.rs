//! HTTP server: JSON API under `/api` and the embedded SvelteKit frontend.
//!
//! Everything under `/api` requires a session (see `api_access::require_session`): new routes
//! are protected without having to remember it.

use crate::{
    access::Access, api_access, api_firewall, api_sites, api_thresholds, api_users, audit,
    cipher::Encryptor, poller::Poller,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Query, State},
    http::{HeaderValue, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{any, delete, get, patch, post},
};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

/// Built frontend (`npm run build` in `web/`).
#[derive(RustEmbed)]
#[folder = "web/build"]
struct Frontend;

/// SPA page served for every path that is not a file (adapter-static `fallback`).
const SPA_PAGE: &str = "200.html";

#[derive(Clone)]
pub struct Status {
    pub db: SqlitePool,
    pub access: Access,
    pub cipher: Encryptor,
    pub poller: Poller,
    /// `None` = Tunnel connection off.
    pub tunnel: Option<std::sync::Arc<crate::transport::ActiveTunnel>>,
}

pub fn router(state: Status) -> Router {
    let api = Router::new()
        .route("/state", get(api_state))
        .route("/session", get(api_access::session))
        .route("/access", post(api_access::login))
        .route("/logout", post(api_access::logout))
        .route("/first-access/password", post(api_access::choose_password))
        .route("/first-access/totp", post(api_access::prepare_totp))
        .route("/first-access/totp/confirm", post(api_access::confirm_totp))
        .route("/audit", get(api_audit))
        .route(
            "/firewall",
            get(api_firewall::list).post(api_firewall::register),
        )
        .route(
            "/firewall/{id}",
            get(api_firewall::detail)
                .patch(api_firewall::edit)
                .delete(api_firewall::remove),
        )
        .route("/firewall/{id}/traffic", get(api_firewall::traffic))
        .route(
            "/firewall/{id}/fingerprint",
            post(api_firewall::approve_fingerprint),
        )
        .route(
            "/firewall/{id}/api-key",
            post(api_firewall::replace_api_key),
        )
        .route("/sites", get(api_sites::list).post(api_sites::create))
        .route(
            "/sites/{id}",
            patch(api_sites::rename).delete(api_sites::remove),
        )
        .route("/events", get(api_firewall::events))
        .route("/updates", get(api_firewall::updates))
        .route("/devices", get(api_firewall::devices))
        .route("/overview", get(api_firewall::overview))
        .route("/search", get(api_firewall::search))
        .route("/registration/certificate", post(api_firewall::certificate))
        .route("/registration/script-acl", get(api_firewall::script_acl))
        .route("/tunnel", get(crate::api_tunnel::state))
        .route("/tunnel/pending", post(crate::api_tunnel::prepare))
        .route(
            "/tunnel/pending/{id}",
            get(crate::api_tunnel::pending).delete(crate::api_tunnel::cancel),
        )
        .route(
            "/tunnel/pending/{id}/link",
            post(crate::api_tunnel::new_link),
        )
        .route(
            "/firewall/{id}/tunnel/link",
            post(crate::api_tunnel::link_rotation),
        )
        .route(
            "/firewall/{id}/tunnel/rotation",
            get(crate::api_tunnel::rotation_state),
        )
        .route(
            "/thresholds",
            get(api_thresholds::list).put(api_thresholds::fleet),
        )
        .route("/thresholds/exceptions", post(api_thresholds::exception))
        .route("/users", get(api_users::list).post(api_users::add))
        .route("/users/{name}", delete(api_users::remove))
        .route("/users/{name}/reset-totp", post(api_users::reset_totp))
        .route("/", any(unknown_api))
        .route("/{*rest}", any(unknown_api))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_access::require_session,
        ));
    Router::new()
        .nest("/api", api)
        .fallback(static_asset)
        .with_state(state)
        .layer(middleware::map_response(security_headers))
}

/// Public, for health probes: only says whether the database answers.
#[derive(Serialize)]
struct StateResponse {
    database: bool,
}

async fn api_state(State(state): State<Status>) -> (StatusCode, Json<StateResponse>) {
    let ok = sqlx::query("SELECT 1").execute(&state.db).await.is_ok();
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(StateResponse { database: ok }))
}

#[derive(Deserialize)]
struct AuditPage {
    before: Option<i64>,
    limit: Option<i64>,
}

/// Audit log from the most recent entry. Reading it does not change it.
async fn api_audit(State(state): State<Status>, Query(q): Query<AuditPage>) -> Response {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    // One extra entry tells whether there are more to load.
    match audit::list(&state.db, q.before, limit + 1).await {
        Ok(mut entries) => {
            let others = entries.len() as i64 > limit;
            entries.truncate(limit as usize);
            Json(serde_json::json!({ "entries": entries, "has_more": others })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "reading the audit log");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "Internal service error: check the logs." })),
            )
                .into_response()
        }
    }
}

async fn unknown_api() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "unknown API resource" })),
    )
}

async fn static_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if !path.is_empty() {
        if let Some(file) = Frontend::get(path) {
            let immutable = path.starts_with("_app/immutable/");
            return file_response(file, immutable);
        }
        // A missing file with an extension is a real 404, not a page of the app.
        if path.rsplit('/').next().is_some_and(|n| n.contains('.')) {
            return (StatusCode::NOT_FOUND, "not found").into_response();
        }
    }
    match Frontend::get(SPA_PAGE) {
        Some(file) => file_response(file, false),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Frontend not built: run `npm run build` in web/ and rebuild the binary.",
        )
            .into_response(),
    }
}

fn file_response(file: rust_embed::EmbeddedFile, immutable: bool) -> Response {
    let cache = if immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Response::builder()
        .header(header::CONTENT_TYPE, file.metadata.mimetype())
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(file.data.into_owned()))
        .expect("valid response")
}

/// Content-Security-Policy: no external resources. The only inline script is the SvelteKit
/// bootstrap in the SPA page: it is allowed by hash, computed at startup from the embedded
/// page, so scripts do not need `'unsafe-inline'`. Inline styles stay allowed because Svelte
/// sets `style` attributes (dot colors, bar widths): no external styles.
pub fn csp() -> &'static str {
    static CSP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CSP.get_or_init(|| {
        let page = Frontend::get(SPA_PAGE)
            .map(|f| String::from_utf8_lossy(&f.data).into_owned())
            .unwrap_or_default();
        let hash: String = inline_scripts(&page)
            .iter()
            .map(|s| {
                use base64::{Engine, engine::general_purpose::STANDARD};
                use sha2::{Digest, Sha256};
                format!(" 'sha256-{}'", STANDARD.encode(Sha256::digest(s.as_bytes())))
            })
            .collect();
        format!(
            "default-src 'self'; script-src 'self'{hash}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
    })
}

/// The content of the `<script>` tags without `src` in an HTML page.
fn inline_scripts(html: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("<script") {
        let after = &rest[i..];
        let Some(end_tag) = after.find('>') else {
            break;
        };
        let tag = &after[..end_tag];
        let body = &after[end_tag + 1..];
        let Some(closing) = body.find("</script>") else {
            break;
        };
        if !tag.contains("src=") {
            out.push(&body[..closing]);
        }
        rest = &body[closing..];
    }
    out
}

/// Headers common to all responses.
async fn security_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(csp()) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    r
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn inline_scripts_and_csp() {
        let html = "<head><script src=\"/a.js\"></script><script>
	start();
</script></head>";
        assert_eq!(
            inline_scripts(html),
            ["
	start();
"]
        );
        let c = csp();
        assert!(c.contains("default-src 'self'"));
        assert!(!c.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!c.contains("http"), "no external origin: {c}");
        assert!(c.contains("frame-ancestors 'none'"));
    }
}
