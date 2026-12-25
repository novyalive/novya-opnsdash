#![allow(dead_code)] // shared module: each test file uses part of it
//! A fake OPNsense for the tests: HTTPS with a self-signed certificate, answers with the
//! fixtures recorded on real firewalls and notes every request (method, path, credentials).

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_server::tls_rustls::RustlsConfig;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub const KEY: &str = "test-key";
pub const SECRET: &str = "test-secret";

#[derive(Debug, Clone)]
pub struct IncomingRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
}

#[derive(Default)]
pub struct Behavior {
    /// Path (without "/") → code to return instead of the fixture.
    pub codes: HashMap<String, u16>,
    /// Path → delay before answering.
    pub delays: HashMap<String, Duration>,
    /// Pause between events of the CPU stream (1 s on a real OPNsense). Like the real one, the
    /// stream never closes. `None` = 200 ms.
    pub stream_step: Option<Duration>,
    /// Other key/secret pairs accepted besides KEY/SECRET.
    pub keys_extra: Vec<(&'static str, &'static str)>,
    /// Path → JSON body instead of the fixture; the test changes it between polls.
    pub bodies: Arc<Mutex<HashMap<String, String>>>,
    /// Like `codes`, but the test changes them between polls.
    pub codes_variables: Arc<Mutex<HashMap<String, u16>>>,
    /// End of the certificate's validity (year, month, day); `None` = rcgen's default.
    pub expiry: Option<(i32, u8, u8)>,
}

pub struct Fake {
    pub address: SocketAddr,
    pub fingerprint: String,
    pub requests: Arc<Mutex<Vec<IncomingRequest>>>,
    pub concurrent_max: Arc<AtomicUsize>,
    _handle: axum_server::Handle<SocketAddr>,
}

impl Fake {
    pub fn url(&self) -> String {
        format!("https://{}", self.address)
    }
}

#[derive(Clone)]
struct Status {
    fixture: PathBuf,
    behavior: Arc<Behavior>,
    requests: Arc<Mutex<Vec<IncomingRequest>>>,
    in_progress: Arc<AtomicUsize>,
    concurrent_max: Arc<AtomicUsize>,
}

fn file_fixture(path: &str) -> String {
    let p = path.trim_start_matches("api/").replace('/', "__");
    if p.ends_with("stream") {
        format!("{p}.txt")
    } else {
        format!("{p}.json")
    }
}

async fn reply(State(s): State<Status>, headers: HeaderMap, req: Request) -> Response {
    let path = req.uri().path().trim_start_matches('/').to_owned();
    let full = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().trim_start_matches('/').to_owned())
        .unwrap_or_default();
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    s.requests.lock().unwrap().push(IncomingRequest {
        method: req.method().to_string(),
        path: full,
        authorization: authorization.clone(),
    });
    // Concurrency measured on the reachability request: one per polled firewall.
    let count = path == "api/diagnostics/system/system_information";
    if count {
        let now = s.in_progress.fetch_add(1, Ordering::SeqCst) + 1;
        s.concurrent_max.fetch_max(now, Ordering::SeqCst);
    }
    let response = async {
        if let Some(r) = s.behavior.delays.get(&path) {
            tokio::time::sleep(*r).await;
        }
        use base64::{Engine, engine::general_purpose::STANDARD};
        let valid = std::iter::once((KEY, SECRET))
            .chain(s.behavior.keys_extra.iter().copied())
            .any(|(k, v)| {
                authorization.as_deref()
                    == Some(format!("Basic {}", STANDARD.encode(format!("{k}:{v}"))).as_str())
            });
        if !valid {
            return (StatusCode::UNAUTHORIZED, "{\"status\":401}").into_response();
        }
        if let Some(c) = s.behavior.codes.get(&path) {
            return (StatusCode::from_u16(*c).unwrap(), "{}").into_response();
        }
        let variable = s
            .behavior
            .codes_variables
            .lock()
            .unwrap()
            .get(&path)
            .copied();
        if let Some(c) = variable {
            return (StatusCode::from_u16(c).unwrap(), "{}").into_response();
        }
        if let Some(body) = s.behavior.bodies.lock().unwrap().get(&path) {
            return Response::builder()
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
        }
        if path.ends_with("/stream") {
            // Like OPNsense: one event at a time, and the stream stays open.
            let text =
                std::fs::read_to_string(s.fixture.join(file_fixture(&path))).unwrap_or_default();
            let events: Vec<String> = text
                .split("\n\n")
                .filter(|e| !e.trim().is_empty())
                .map(|e| format!("{}\n\n", e.trim_start_matches('\n')))
                .collect();
            let step = s.behavior.stream_step.unwrap_or(Duration::from_millis(200));
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
            tokio::spawn(async move {
                for e in events.into_iter().cycle() {
                    if tx.send(Ok(e)).await.is_err() {
                        return; // the client has closed
                    }
                    tokio::time::sleep(step).await;
                }
            });
            return Response::builder()
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
                .unwrap();
        }
        // HTTP code recorded in index.json, e.g. 404 for Hostwatch on 25.7.
        let index: serde_json::Value = std::fs::read(s.fixture.join("index.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let code = index["url"][&path]["code"].as_u64().unwrap_or(404) as u16;
        match std::fs::read(s.fixture.join(file_fixture(&path))) {
            Ok(b) => Response::builder()
                .status(code)
                .header("content-type", "application/json")
                .body(Body::from(b))
                .unwrap(),
            Err(_) => (StatusCode::NOT_FOUND, "{}").into_response(),
        }
    }
    .await;
    if count {
        s.in_progress.fetch_sub(1, Ordering::SeqCst);
    }
    response
}

/// Starts the fake OPNsense with the fixtures of a recorded version.
pub async fn start(version: &str, behavior: Behavior) -> Fake {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut params = rcgen::CertificateParams::new(vec!["OPNsense.internal".to_owned()]).unwrap();
    if let Some((a, m, g)) = behavior.expiry {
        params.not_after = rcgen::date_time_ymd(a, m, g);
    }
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertifiedKey {
        cert: params.self_signed(&key).unwrap(),
        signing_key: key,
    };
    let fingerprint = opnsdash::opnsense::fingerprint(cert.cert.der());
    let config = RustlsConfig::from_pem(
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
    .await
    .unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let concurrent_max = Arc::new(AtomicUsize::new(0));
    let state = Status {
        fixture: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixture/opnsense")
            .join(version),
        behavior: Arc::new(behavior),
        requests: requests.clone(),
        in_progress: Arc::new(AtomicUsize::new(0)),
        concurrent_max: concurrent_max.clone(),
    };
    let app = Router::new().fallback(reply).with_state(state);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(listener, config)
        .unwrap()
        .handle(handle.clone());
    tokio::spawn(server.serve(app.into_make_service()));
    Fake {
        address,
        fingerprint,
        requests,
        concurrent_max,
        _handle: handle,
    }
}
