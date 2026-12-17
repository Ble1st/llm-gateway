mod config;
mod guard;
mod handler;
mod media;
mod state;
mod validators;

use axum::body::Body;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use config::{get as cfg_get, get_u as cfg_get_u};
use handler::{chat, err, VERSION};
use serde_json::{json, Value};
use state::{Koeder, Ledger, Metrics, Notifier, SessionGuard};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Semaphore;

#[derive(Clone)]
struct Ctx {
    st: handler::St,
}

async fn healthz(axum::extract::State(c): axum::extract::State<Ctx>) -> Response {
    let ok = !handler::killswitch(&c.st)
        && !c.st.koeder.locked.load(std::sync::atomic::Ordering::SeqCst);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"ok": ok, "version": VERSION}).to_string(),
        ))
        .unwrap()
}

async fn metrics(
    axum::extract::State(c): axum::extract::State<Ctx>,
    headers: HeaderMap,
) -> Response {
    if handler::authenticate(&c.st, &headers).is_none() {
        return err(401, "unauthorized", "auth");
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
        .body(Body::from(c.st.metrics.render()))
        .unwrap()
}

macro_rules! media_route {
    ($name:ident, $f:path) => {
        async fn $name(
            axum::extract::State(c): axum::extract::State<Ctx>,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> Response {
            let Some(client) = handler::authenticate(&c.st, &headers) else {
                c.st.metrics.inc("auth_fail_total", 1);
                return err(401, "unauthorized", "auth");
            };
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return err(400, "kein JSON", "invalid_request");
            };
            c.st.metrics
                .requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            $f(c.st.clone(), client, v).await
        }
    };
}
media_route!(images_route, media::images);
media_route!(ocr_route, media::ocr);
media_route!(transcribe_route, media::transcribe);
media_route!(embeddings_route, media::embeddings);

async fn chat_route(
    axum::extract::State(c): axum::extract::State<Ctx>,
    headers: HeaderMap,
    body: axum::extract::Json<Value>,
) -> Response {
    let Some(client) = handler::authenticate(&c.st, &headers) else {
        let had = headers.get("authorization").is_some();
        if had {
            c.st.notifier.send(
                "Auth-Fehler am llmproxy (falsches/fehlendes Token)",
                "auth_fail",
                "warn",
            );
        }
        c.st.metrics.inc("auth_fail_total", 1);
        return err(401, "unauthorized", "auth");
    };
    c.st.metrics
        .requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    chat(c.st.clone(), client, body.0).await
}

async fn not_found() -> Response {
    err(404, "not found", "not_found")
}

fn read_secret(dir: &str, name: &str, required: bool) -> Option<String> {
    let p = std::path::Path::new(dir).join(name);
    match std::fs::read_to_string(&p) {
        Ok(s) => Some(s.trim().to_string()),
        Err(_) if !required => None,
        Err(_) => {
            eprintln!("Secret {name} fehlt ({})", p.display());
            std::process::exit(1);
        }
    }
}

#[tokio::main]
async fn main() {
    let cfg_path =
        std::env::var("LLMPROXY_CONFIG").unwrap_or_else(|_| "/etc/privatius/llmproxy.json".into());
    let cfg = match config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config ungültig: {e}");
            std::process::exit(1);
        }
    };
    if let Some(rf) = cfg_get(&cfg, &["rules_file"]).as_str() {
        if let Err(e) = guard::apply_rules_file(rf) {
            eprintln!("rules_file ungültig: {e}");
            std::process::exit(1);
        }
    }
    let secrets_dir = std::env::var("LLMPROXY_SECRETS_DIR")
        .or_else(|_| std::env::var("CREDENTIALS_DIRECTORY"))
        .unwrap_or_default();
    let upstream_key = read_secret(&secrets_dir, "mistral-api-key", true).unwrap_or_default();
    let dlp_extra = read_secret(&secrets_dir, "dlp-secrets", false).unwrap_or_default();
    let known_secrets: Vec<String> = dlp_extra
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let db_path = cfg_get(&cfg, &["db_path"])
        .as_str()
        .unwrap_or("")
        .to_string();
    let ledger = Ledger::open(&db_path).unwrap_or_else(|e| {
        eprintln!("ledger: {e}");
        std::process::exit(1);
    });
    let notify_socket = cfg_get(&cfg, &["notify_socket"])
        .as_str()
        .unwrap_or("")
        .to_string();
    let notify_window = cfg_get_u(&cfg, &["notify_window_s"], 3600);
    let max_upstream = cfg_get_u(&cfg, &["limits", "max_concurrent_upstream"], 6) as usize;
    let canary = if cfg_get(&cfg, &["guardrails", "canary"])
        .as_bool()
        .unwrap_or(true)
    {
        Some(format!(
            "CNRY-{}",
            (0..12)
                .map(|_| format!("{:02x}", rand_8()))
                .collect::<Vec<_>>()
                .join("")
                .chars()
                .take(24)
                .collect::<String>()
        ))
    } else {
        None
    };
    let client_http = reqwest::Client::builder().build().unwrap_or_default();

    let st = Arc::new(handler::AppState {
        canary,
        cfg,
        upstream_key,
        known_secrets,
        ledger,
        notifier: Notifier::new(notify_socket, notify_window),
        koeder: if secrets_dir.is_empty() {
            Koeder::load(None)
        } else {
            Koeder::load(Some(&secrets_dir))
        },
        metrics: Metrics::new(),
        cache: Mutex::new(HashMap::new()),
        session: SessionGuard {
            events: Mutex::new(HashMap::new()),
            alarmed: Mutex::new(HashMap::new()),
        },
        rate_global: Mutex::new(VecDeque::new()),
        rate_client: Mutex::new(HashMap::new()),
        loops: Mutex::new(HashMap::new()),
        reserved: Mutex::new(HashMap::new()),
        budget_alerted: Mutex::new(std::collections::HashSet::new()),
        upstream_busy: Semaphore::new(max_upstream),
        circuit_open_until: Mutex::new(Instant::now()),
        client_http,
    });

    let host = cfg_get(&st.cfg, &["listen", "host"])
        .as_str()
        .unwrap_or("127.0.0.1")
        .to_string();
    let port = cfg_get_u(&st.cfg, &["listen", "port"], 8090) as u16;
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/v1/chat/completions", post(chat_route).get(not_found))
        .route("/v1/privatius/images", post(images_route))
        .route("/v1/embeddings", post(embeddings_route))
        // 20 MB Datei = rund 27 MB Base64
        .route(
            "/v1/audio/transcriptions",
            post(transcribe_route).layer(axum::extract::DefaultBodyLimit::max(28_000_000)),
        )
        .route(
            "/v1/ocr",
            post(ocr_route).layer(axum::extract::DefaultBodyLimit::max(28_000_000)),
        )
        .fallback(not_found)
        .with_state(Ctx { st });
    let addr = format!("{host}:{port}");
    println!("llmproxy {VERSION} (rust) listening on {addr}",);
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
}

fn rand_8() -> u8 {
    rand::random()
}
