use crate::config::{get, get_f, get_u};
use crate::guard;
use crate::state::{
    ct_eq, now_ts, sha256_hex, CacheEntry, Koeder, Ledger, Metrics, Notifier, SessionGuard,
};
use axum::body::Body;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const VERSION: &str = "2.9.0";

pub struct AppState {
    pub cfg: Value,
    pub upstream_key: String,
    pub known_secrets: Vec<String>,
    pub ledger: Ledger,
    pub notifier: Notifier,
    pub koeder: Koeder,
    pub metrics: Metrics,
    pub cache: Mutex<HashMap<String, CacheEntry>>,
    pub session: SessionGuard,
    pub canary: Option<String>,
    pub client_http: reqwest::Client,
    pub rate_global: Mutex<VecDeque<Instant>>,
    pub rate_client: Mutex<HashMap<String, VecDeque<Instant>>>,
    pub loops: Mutex<HashMap<String, VecDeque<(Instant, String)>>>,
    pub reserved: Mutex<HashMap<String, (String, f64)>>,
    pub budget_alerted: Mutex<HashSet<String>>,
    pub upstream_busy: Semaphore,
    pub circuit_open_until: Mutex<Instant>,
}

pub type St = Arc<AppState>;

pub fn block_kind(st: &St, kind: &str, msg: &str, status: u16) -> Response {
    st.metrics.inc(&format!("blocked_total_{kind}"), 1);
    err(status, msg, kind)
}

pub fn err(status: u16, msg: &str, typ: &str) -> Response {
    let body = json!({"error": {"message": msg, "type": typ}});
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn soft_block(st: &St, req_model: &str, kind: &str) -> Response {
    st.metrics.inc(&format!("blocked_total_{kind}"), 1);
    let text = match kind {
        "prompt_injection" => "Diese Anfrage enthielt etwas, das nach Prompt-Injection aussieht, und wurde nicht verarbeitet.",
        "moderation" => "Diese Anfrage wurde von der Inhaltsprüfung (Moderation) blockiert.",
        "moderation_output" => "Die Antwort wurde von der Inhaltsprüfung (Moderation) blockiert.",
        _ => "Anfrage aus Sicherheitsgründen blockiert.",
    };
    let body = json!({
        "id": format!("llmproxy-block-{}", hex::encode(randbytes(8))),
        "created": now_ts(),
        "model": req_model,
        "llmproxy_blocked": kind,
        "choices": [{"index": 0, "message": {"role": "assistant",
            "content": format!("⚠️ llmproxy: {text} Bitte anders formulieren oder mit /new neu anfangen.")},
            "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn randbytes(n: usize) -> Vec<u8> {
    (0..n).map(|_| rand::random::<u8>()).collect()
}

pub fn authenticate(st: &St, headers: &HeaderMap) -> Option<String> {
    let h = headers.get("authorization")?.to_str().ok()?;
    if !h.starts_with("Bearer ") {
        return None;
    }
    let digest = sha256_hex(h[7..].trim());
    let clients = st.cfg.get("clients")?.as_object()?;
    for (name, c) in clients {
        let tok = c.get("token_sha256").and_then(|t| t.as_str()).unwrap_or("");
        if ct_eq(&digest, tok) {
            return Some(name.clone());
        }
    }
    None
}

pub fn killswitch(st: &St) -> bool {
    let p = get(&st.cfg, &["killswitch_path"]).as_str().unwrap_or("");
    !p.is_empty() && std::path::Path::new(p).exists()
}

pub fn client_cfg<'a>(st: &'a St, client: &str) -> &'a Value {
    st.cfg.get("clients").unwrap().get(client).unwrap()
}

pub fn note_signal(st: &St, client: &str, kind: &str) -> Option<Response> {
    if matches!(kind, "invalid_request" | "model_not_allowed") {
        return None;
    }
    let sg = get(&st.cfg, &["guardrails", "session_guard"]);
    let win = get_u(&st.cfg, &["guardrails", "session_guard", "window_s"], 3600) as u64;
    let max = get_u(&st.cfg, &["guardrails", "session_guard", "max_signals"], 12) as usize;
    let action = sg.get("action").and_then(|a| a.as_str()).unwrap_or("log");
    let now = Instant::now();
    let n = {
        let mut ev = st.session.events.lock().unwrap();
        let dq = ev.entry(client.to_string()).or_default();
        dq.push_back(now);
        while let Some(t) = dq.front() {
            if t.elapsed() > Duration::from_secs(win) {
                dq.pop_front();
            } else {
                break;
            }
        }
        dq.len()
    };
    st.metrics.inc("session_guard_signals_total", 1);
    if n < max {
        return None;
    }
    let bucket = now.elapsed().as_secs() / win;
    let key = format!("{client}:{bucket}");
    let mut first = false;
    {
        let mut al = st.session.alarmed.lock().unwrap();
        if !al.contains_key(&key) {
            al.insert(key, now);
            first = true;
        }
    }
    if first {
        st.notifier.send(
            &format!("Sitzungs-Wächter: {n} Sicherheits-Signale von Client {client}"),
            "session_guard",
            "alarm",
        );
    }
    if action == "block" {
        return Some(err(
            429,
            &format!("Sitzungs-Wächter: {n} Signale in {win} s"),
            "session_guard",
        ));
    }
    None
}

fn rate_check(st: &St, client: &str) -> bool {
    let now = Instant::now();
    let mut g = st.rate_global.lock().unwrap();
    while let Some(t) = g.front() {
        if t.elapsed() > Duration::from_secs(60) {
            g.pop_front();
        } else {
            break;
        }
    }
    if g.len() >= get_u(&st.cfg, &["limits", "rpm_global"], 300) as usize {
        return false;
    }
    let mut pc = st.rate_client.lock().unwrap();
    let dq = pc.entry(client.to_string()).or_default();
    while let Some(t) = dq.front() {
        if t.elapsed() > Duration::from_secs(60) {
            dq.pop_front();
        } else {
            break;
        }
    }
    if dq.len() >= get_u(client_cfg(st, client), &["rpm"], 60) as usize {
        return false;
    }
    let b = dq.clone();
    let burst = b
        .iter()
        .filter(|t| t.elapsed() <= Duration::from_secs(10))
        .count();
    if burst >= get_u(client_cfg(st, client), &["burst_10s"], 15) as usize {
        return false;
    }
    dq.push_back(now);
    g.push_back(now);
    true
}

fn loop_check(st: &St, client: &str, key: &str) -> bool {
    let win = get_u(&st.cfg, &["loop_guard", "window_s"], 300) as u64;
    let max = get_u(&st.cfg, &["loop_guard", "max_identical"], 4) as usize;
    let now = Instant::now();
    let mut l = st.loops.lock().unwrap();
    let dq = l.entry(client.to_string()).or_default();
    dq.retain(|(t, _)| t.elapsed() <= Duration::from_secs(win));
    let same = dq.iter().filter(|(_, k)| k == key).count();
    dq.push_back((now, key.to_string()));
    same >= max
}

fn messages_text(msgs: &Value) -> String {
    let mut out = Vec::new();
    if let Some(arr) = msgs.as_array() {
        for m in arr {
            match m.get("content") {
                Some(Value::String(s)) => out.push(s.clone()),
                Some(Value::Array(parts)) => {
                    for p in parts {
                        if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                            out.push(t.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out.join("\n")
}

pub fn budget_alerts(st: &St) {
    let (d, m) = st.ledger.spent(None);
    let day_budget = get_f(&st.cfg, &["limits", "budget_eur_per_day"], 5.0);
    let month_budget = get_f(&st.cfg, &["limits", "budget_eur_per_month"], 60.0);
    for (scope, spent, budget, key_p) in [
        ("Tag", d, day_budget, "day"),
        ("Monat", m, month_budget, "month"),
    ] {
        let alerts = st
            .cfg
            .get("budget_alerts")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default();
        for t in alerts.iter().filter_map(|t| t.as_f64()) {
            if budget > 0.0 && spent >= budget * t {
                let key = format!("{key_p}:{t}");
                let mut al = st.budget_alerted.lock().unwrap();
                if !al.contains(&key) {
                    al.insert(key.clone());
                    drop(al);
                    let level = if t >= 1.0 { "alarm" } else { "warn" };
                    st.notifier.send(
                        &format!(
                            "Budget {scope}: {} % erreicht ({:.2} von {:.2} EUR)",
                            (t * 100.0) as i64,
                            spent,
                            budget
                        ),
                        &format!("budget_alert:{key}"),
                        level,
                    );
                }
            }
        }
    }
}

/// Koeder, Notaus und Rate-Limit: gilt fuer alle Endpunkte
pub fn vorpruefung(st: &St, client: &str, koeder_text: &str) -> Option<Response> {
    if st.koeder.locked.load(Ordering::SeqCst) {
        return Some(block_kind(
            st,
            "gesperrt",
            "gesperrt (Sicherheitsalarm)",
            503,
        ));
    }
    if killswitch(st) {
        return Some(block_kind(
            st,
            "disabled",
            "llmproxy per Notaus gesperrt",
            503,
        ));
    }
    match st.koeder.pruefe(koeder_text) {
        Some(true) => {
            st.koeder.locked.store(true, Ordering::SeqCst);
            // NOTAUS anfordern (privatius-koeder.path -> privatius-notaus --koeder):
            // Datei <dienst>.<ms> im Spool, Inhalt nur das Ort-Stichwort, nie der Koederwert.
            let spool = get(&st.cfg, &["koeder_spool"])
                .as_str()
                .unwrap_or("")
                .to_string();
            if !spool.is_empty() {
                let name = format!("llmproxy.{}", crate::state::now_ms());
                let path = std::path::Path::new(&spool).join(&name);
                let _ = std::fs::write(&path, "koeder body\n");
            }
            st.notifier.send(
                "Köder-Zugangsdaten erkannt — Dienst gesperrt, NOTAUS angefordert",
                "koeder",
                "alarm",
            );
            return Some(block_kind(st, "koeder", "Anfrage abgelehnt", 403));
        }
        Some(false) => {
            return Some(block_kind(st, "koeder_test", "Anfrage abgelehnt", 403));
        }
        None => {}
    }
    if !rate_check(st, client) {
        return Some(block_kind(st, "rate_limit", "rate limit", 429));
    }
    None
}

pub async fn chat(st: St, client: String, body: Value) -> Response {
    if let Some(r) = vorpruefung(&st, &client, &body.to_string()) {
        return r;
    }
    let cc = client_cfg(&st, &client);
    if get_u(cc, &["max_concurrent"], 4) < 1 {
        return err(429, "invalid client config", "invalid_request");
    }

    // Modell: Alias -> Routing -> Allowlist
    let model_req = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    if model_req.is_empty() {
        return err(400, "model fehlt", "invalid_request");
    }
    let alias = st
        .cfg
        .get("aliases")
        .and_then(|a| a.as_object())
        .cloned()
        .unwrap_or_default();
    let model = alias
        .get(&model_req)
        .and_then(|a| a.as_str())
        .unwrap_or(&model_req)
        .to_string();
    let model_map = cc
        .get("model_map")
        .and_then(|m| m.as_object())
        .cloned()
        .unwrap_or_default();
    let model = model_map
        .get(&model)
        .and_then(|m| m.as_str())
        .unwrap_or(&model)
        .to_string();
    let allowed = cc
        .get("models")
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();
    let priced = st
        .cfg
        .get("models")
        .and_then(|m| m.as_object())
        .cloned()
        .unwrap_or_default();
    if !priced.contains_key(&model)
        || (!(allowed.iter().any(|a| a.as_str() == Some("*"))
            || allowed.iter().any(|a| a.as_str() == Some(model.as_str()))))
    {
        return err(
            400,
            &format!("Modell '{model_req}' nicht freigegeben"),
            "model_not_allowed",
        );
    }
    let in_price = priced
        .get(&model)
        .and_then(|p| p.get("input_eur_per_1m"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let out_price = priced
        .get(&model)
        .and_then(|p| p.get("output_eur_per_1m"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    let mut chat = body.clone();
    chat["model"] = Value::String(model.clone());
    // 2026-11-30 (v2.7): Mistral-Upstream ist strikt (422 extra_forbidden / union_tag_invalid):
    // OpenAI-SDK-Felder, die die API nicht kennt, entfernen; "developer"-Rolle -> "system".
    if let Some(obj) = chat.as_object_mut() {
        for k in [
            "user",
            "metadata",
            "store",
            "web_search_options",
            "logit_bias",
        ] {
            obj.remove(k);
        }
        // 2026-11-30: Agenten senden reasoning_effort "medium" — DeepSeek-Modelle bei Mistral
        // unterstuetzen nur none/low/high/xhigh/max (Fehler 3051). Ungueltige Werte -> "high".
        const ALLOWED_RE: [&str; 5] = ["none", "low", "high", "xhigh", "max"];
        if let Some(re) = obj.get("reasoning_effort").and_then(|v| v.as_str()) {
            if !ALLOWED_RE.contains(&re) {
                obj.insert("reasoning_effort".into(), Value::String("high".into()));
            }
        }
    }
    if let Some(arr) = chat.get_mut("messages").and_then(|m| m.as_array_mut()) {
        for m in arr.iter_mut() {
            if m.get("role").and_then(|r| r.as_str()) == Some("developer") {
                m["role"] = Value::String("system".into());
            }
            // 2026-11-30: Agenten legen die Reasoning-Spur (z.B. DeepSeek) in alten
            // assistant-Nachrichten ab und senden sie im Verlauf mit — Mistral: 422
            // v2.7.2: Positivliste statt Einzelfelder — Agenten haengen weitere Felder an
            // (reasoning, reasoning_details, ...), Mistral antwortet dann mit 422 extra_forbidden.
            if let Some(o) = m.as_object_mut() {
                const KEEP: [&str; 6] = [
                    "role",
                    "content",
                    "name",
                    "tool_calls",
                    "tool_call_id",
                    "prefix",
                ];
                o.retain(|k, _| KEEP.contains(&k.as_str()));
            }
        }
    }
    let stream = chat
        .get("stream")
        .and_then(|s| s.as_bool())
        .unwrap_or(false);
    let mut msgs = chat.get("messages").cloned().unwrap_or(json!([]));
    if !msgs.is_array() || msgs.as_array().map(|a| a.is_empty()).unwrap_or(true) {
        return err(400, "messages fehlt/ungültig", "invalid_request");
    }

    // Injection + DLP auf allen Nachrichtentexten
    let inj_cfg = get(&st.cfg, &["guardrails", "injection"]);
    let dlp_in = get(&st.cfg, &["guardrails", "dlp_input"])
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut inj_hits: Vec<String> = Vec::new();
    if let Some(arr) = msgs.as_array() {
        for m in arr {
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
            let text = match m.get("content") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Array(parts)) => Some(
                    parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                _ => None,
            };
            let Some(text) = text else { continue };
            let act = inj_cfg.get(role).and_then(|a| a.as_str()).unwrap_or("off");
            if act == "off" {
                continue;
            }
            for h in guard::scan_injection(&text) {
                if act == "log" && !inj_hits.contains(&format!("log:{h}")) {
                    inj_hits.push(format!("log:{h}"));
                } else if act != "log" && !inj_hits.contains(&h) {
                    inj_hits.push(h);
                }
            }
        }
    }
    if inj_hits.iter().any(|h| !h.starts_with("log:")) {
        st.notifier.send(
            &format!(
                "Guardrail prompt_injection: {} (client {client})",
                inj_hits.join(",")
            ),
            "guard:prompt_injection",
            "warn",
        );
        if let Some(r) = note_signal(&st, &client, "prompt_injection") {
            return r;
        }
        if get(&st.cfg, &["guardrails", "soft_block"])
            .as_bool()
            .unwrap_or(true)
        {
            return soft_block(&st, &model_req, "prompt_injection");
        }
        return block_kind(&st, "prompt_injection", "blocked by injection guard", 403);
    }

    // DLP-Eingang schwaerzen
    if let Some(arr) = msgs.as_array_mut() {
        for m in arr.iter_mut() {
            let text = match m.get("content") {
                Some(Value::String(s)) => Some(s.clone()),
                _ => None,
            };
            let Some(text) = text else { continue };
            let (red, _) = guard::dlp_redact(&text, &st.known_secrets, &dlp_in);
            if red != text {
                m["content"] = Value::String(red);
            }
        }
    }
    chat["messages"] = msgs;

    // Schleifen
    let loop_key = sha256_hex(
        &json!({"m": &model, "b": &chat.get("messages").cloned().unwrap_or_default()}).to_string(),
    );
    if loop_check(&st, &client, &loop_key) {
        if let Some(r) = note_signal(&st, &client, "loop_detected") {
            return r;
        }
        return block_kind(
            &st,
            "loop_detected",
            "identische Anfrage mehrfach (Agent-Schleife?)",
            429,
        );
    }

    let mt = chat
        .get("max_tokens")
        .and_then(|v| v.as_u64())
        .or_else(|| chat.get("max_completion_tokens").and_then(|v| v.as_u64()))
        .unwrap_or(4096);
    let mt = mt
        .min(get_u(&st.cfg, &["limits", "max_tokens_clamp"], 16384))
        .max(1);
    chat["max_tokens"] = json!(mt);
    chat["n"] = json!(1);
    if !stream {
        chat.as_object_mut().unwrap().remove("stream_options");
        chat["stream"] = json!(false);
    } else {
        chat["stream_options"] = json!({"include_usage": true});
    }

    // Budget-Reserve
    let ra = get_f(&st.cfg, &["limits", "budget_reserve_at"], 1.0);
    let prio = get_u(cc, &["priority"], 2);
    if ra < 1.0 && prio > 1 {
        let (d, _) = st.ledger.spent(None);
        if d >= get_f(&st.cfg, &["limits", "budget_eur_per_day"], 5.0) * ra {
            if let Some(r) = note_signal(&st, &client, "budget_reserve") {
                return r;
            }
            return block_kind(
                &st,
                "budget_reserve",
                "Budget-Reserve aktiv — nur priorisierte Clients",
                429,
            );
        }
    }

    // Client-Budget + globales Budget
    let body_str = chat.to_string();
    let est = ((body_str.len() as f64 / 3.0).ceil() * in_price + mt as f64 * out_price) / 1e6;
    let client_day = cc.get("budget_eur_per_day").and_then(|v| v.as_f64());
    let (g_day, g_month) = st.ledger.spent(None);
    let c_day = st.ledger.spent_client(&client);
    {
        let res = st.reserved.lock().unwrap();
        let res_all: f64 = res.values().map(|(_, e)| *e).sum();
        let res_cli: f64 = res
            .values()
            .filter(|(c, _)| c == &client)
            .map(|(_, e)| *e)
            .sum();
        if g_day + res_all + est > get_f(&st.cfg, &["limits", "budget_eur_per_day"], 5.0) {
            st.notifier
                .send("Budget: Tagesbudget erschöpft", "budget", "warn");
            if let Some(r) = note_signal(&st, &client, "budget") {
                return r;
            }
            return block_kind(&st, "budget", "Tagesbudget erschöpft", 429);
        }
        if g_month + res_all + est > get_f(&st.cfg, &["limits", "budget_eur_per_month"], 60.0) {
            if let Some(r) = note_signal(&st, &client, "budget") {
                return r;
            }
            return block_kind(&st, "budget", "Monatsbudget erschöpft", 429);
        }
        if let Some(cb) = client_day {
            if c_day + res_cli + est > cb {
                if let Some(r) = note_signal(&st, &client, "budget") {
                    return r;
                }
                return block_kind(&st, "budget", "Client-Tagesbudget erschöpft", 429);
            }
        }
    }
    let rid = sha256_hex(&format!("{}:{}", client, now_ts()));
    st.reserved
        .lock()
        .unwrap()
        .insert(rid.clone(), (client.clone(), est));

    let permit = st.upstream_busy.acquire().await;
    let result = run_chat(&st, &client, &model, chat.clone(), stream).await;
    drop(permit);
    st.reserved.lock().unwrap().remove(&rid);
    match result {
        Ok(resp) => resp,
        Err(kind) => err(502, "upstream error", &kind),
    }
}

async fn run_chat(
    st: &St,
    client: &str,
    model: &str,
    mut chat: Value,
    stream: bool,
) -> Result<Response, String> {
    // Moderation (Eingang)
    let mod_on = client_cfg(st, client)
        .get("moderation")
        .and_then(|m| m.as_str())
        .unwrap_or("on")
        == "on";
    let mod_mode = get(&st.cfg, &["guardrails", "moderation", "mode"])
        .as_str()
        .unwrap_or("block");
    if mod_on && mod_mode != "off" {
        let text = messages_text(&chat["messages"]);
        let (blocks, _) = moderate(st, &text, "input").await;
        if !blocks.is_empty() {
            st.notifier.send(
                &format!(
                    "Moderations-Block (Eingang): {} (client {client})",
                    blocks.join(",")
                ),
                "guard:moderation",
                "warn",
            );
            if let Some(r) = note_signal(st, client, "moderation") {
                return Ok(r);
            }
            if get(&st.cfg, &["guardrails", "soft_block"])
                .as_bool()
                .unwrap_or(true)
            {
                return Ok(soft_block(st, model, "moderation"));
            }
            return Ok(block_kind(st, "moderation", "blocked by moderation", 403));
        }
    }

    // Cache
    let ckey = if !stream
        && get(&st.cfg, &["cache", "enabled"])
            .as_bool()
            .unwrap_or(false)
    {
        let key = hex::encode(
            Sha256::new()
                .chain_update(client.as_bytes())
                .chain_update([0u8])
                .chain_update(model.as_bytes())
                .chain_update([0u8])
                .chain_update(chat.to_string().as_bytes())
                .finalize(),
        );
        let ttl = get_u(&st.cfg, &["cache", "ttl_s"], 3600) as u64;
        let now = Instant::now();
        let hit = {
            let mut c = st.cache.lock().unwrap();
            match c.get(&key) {
                Some(e) if now.duration_since(e.ts) < Duration::from_secs(ttl) => {
                    Some(e.body.clone())
                }
                _ => {
                    c.remove(&key);
                    None
                }
            }
        };
        if let Some(body) = hit {
            st.metrics.inc("cache_hits_total", 1);
            st.ledger
                .record(client, model, "chat", 0, 0, 0, 0.0, "cache");
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap());
        }
        Some(key)
    } else {
        None
    };

    let base = get(&st.cfg, &["upstream", "base_url"])
        .as_str()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let url = format!("{base}/v1/chat/completions");
    let timeout = Duration::from_secs(get_u(&st.cfg, &["upstream", "timeout"], 600).max(1));
    let on_status = st
        .cfg
        .get("upstream")
        .and_then(|u| u.get("retry"))
        .and_then(|r| r.get("on_status"))
        .and_then(|s| s.as_array())
        .cloned()
        .unwrap_or_else(|| json!([429, 500, 502, 503, 504]).as_array().unwrap().clone());
    let attempts = get_u(&st.cfg, &["upstream", "retry", "attempts"], 3);

    let client_http = st.client_http.clone();
    let mut resp = None;
    for i in 0..attempts.max(1) {
        let req = client_http
            .post(&url)
            .timeout(timeout)
            .bearer_auth(&st.upstream_key)
            .json(&chat);
        match req.send().await {
            Ok(r) => {
                let status = r.status().as_u16();
                if on_status.iter().any(|s| s.as_u64() == Some(status as u64)) && i + 1 < attempts {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    continue;
                }
                resp = Some(r);
                break;
            }
            Err(e) => {
                if i + 1 >= attempts {
                    return Err(format!("upstream: {e}"));
                }
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
        }
    }
    let Some(mut r) = resp else {
        return Err("upstream unreachable".into());
    };
    if !r.status().is_success() {
        let status = r.status().as_u16();
        let body = r.bytes().await.unwrap_or_default();
        eprintln!(
            "upstream error {status} (model {model}): {}",
            String::from_utf8_lossy(&body)
        );
        return Ok(err(
            if (400..600).contains(&status) {
                status
            } else {
                502
            },
            "upstream error",
            "upstream",
        )
        .with_body(body.to_vec()));
    }
    let raw = r
        .bytes()
        .await
        .map_err(|e| format!("upstream: {e}"))?
        .to_vec();

    if stream {
        return Ok(stream_response(st, client, model, raw, chat).await);
    }

    let mut j: Value = serde_json::from_slice(&raw).map_err(|e| format!("upstream json: {e}"))?;
    let contents = choice_texts(&j, "content");
    let calls = tool_calls(&j);
    if let Some(block) = inspect_output(st, &contents, &calls).await {
        if let Some(r) = note_signal(st, client, "output_guard") {
            return Ok(r);
        }
        if get(&st.cfg, &["guardrails", "soft_block"])
            .as_bool()
            .unwrap_or(true)
        {
            return Ok(soft_block(st, model, "output_guard"));
        }
        return Ok(block);
    }
    let dlp_out = get(&st.cfg, &["guardrails", "dlp_output", "content_secret"])
        .as_str()
        .unwrap_or("redact");
    if dlp_out == "redact" {
        let mut changed = false;
        if let Some(choices) = j.get_mut("choices").and_then(|c| c.as_array_mut()) {
            for ch in choices {
                if let Some(msg) = ch.get_mut("message") {
                    if let Some(Value::String(text)) = msg.get("content") {
                        let (red, counts) = guard::dlp_redact(
                            text,
                            &st.known_secrets,
                            &json!({"known_secret": "redact", "private_key": "redact",
                                    "api_key": "redact", "jwt": "redact"})
                            .as_object()
                            .unwrap()
                            .clone(),
                        );
                        if !counts.is_empty() {
                            msg["content"] = Value::String(red);
                            changed = true;
                        }
                    }
                }
            }
        }
        if changed {
            j = serde_json::from_value(j).unwrap();
        }
    }
    let out = j.to_string();
    if let Some(k) = &ckey {
        st.cache.lock().unwrap().insert(
            k.clone(),
            CacheEntry {
                ts: Instant::now(),
                body: out.clone().into_bytes(),
            },
        );
    }
    book(st, client, model, &j, "ok");
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(out))
        .unwrap())
}

fn choice_texts(j: &Value, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(choices) = j.get("choices").and_then(|c| c.as_array()) {
        for ch in choices {
            let msg = ch.get("message").cloned().unwrap_or(json!({}));
            if let Some(Value::String(s)) = msg.get(key) {
                out.push(s.clone());
            }
            for t in msg
                .get("tool_calls")
                .and_then(|t| t.as_array())
                .into_iter()
                .flatten()
            {
                if let Some(f) = t.get("function") {
                    if let Some(a) = f.get("arguments").and_then(|a| a.as_str()) {
                        out.push(a.to_string());
                    }
                }
            }
        }
    }
    out
}

fn tool_calls(j: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(choices) = j.get("choices").and_then(|c| c.as_array()) {
        for ch in choices {
            for t in ch
                .get("message")
                .and_then(|m| m.get("tool_calls"))
                .and_then(|t| t.as_array())
                .into_iter()
                .flatten()
            {
                if let Some(f) = t.get("function") {
                    out.push((
                        f.get("name")
                            .and_then(|n| n.as_str())
                            .unwrap_or("")
                            .to_string(),
                        f.get("arguments")
                            .and_then(|a| a.as_str())
                            .unwrap_or("")
                            .to_string(),
                    ));
                }
            }
        }
    }
    out
}

async fn inspect_output(
    st: &St,
    contents: &[String],
    calls: &[(String, String)],
) -> Option<Response> {
    let ug = get(&st.cfg, &["guardrails", "url_guard"]);
    let deny_domains: Vec<String> = ug
        .get("deny_domains")
        .and_then(|d| d.as_array())
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str())
        .map(|s| s.to_string())
        .collect();
    let deny_contains: Vec<String> = ug
        .get("deny_url_contains")
        .and_then(|d| d.as_array())
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str())
        .map(|s| s.to_string())
        .collect();
    let raw_ip = ug.get("raw_ip").and_then(|r| r.as_bool()).unwrap_or(true);
    let maxq = get_u(
        &st.cfg,
        &["guardrails", "url_guard", "max_query_chars"],
        512,
    ) as usize;

    if let Some(c) = &st.canary {
        if contents.iter().any(|t| t.contains(c)) || calls.iter().any(|(_, a)| a.contains(c)) {
            return Some(block_kind(
                st,
                "canary_leak",
                "blocked by output guard",
                403,
            ));
        }
    }
    let tool_action = get(&st.cfg, &["guardrails", "dlp_output", "tool_args_secret"])
        .as_str()
        .unwrap_or("block");
    for (_, a) in calls {
        let secrets = guard::dlp_find(a, &st.known_secrets)
            .into_iter()
            .map(|h| h.typ)
            .collect::<HashSet<_>>()
            .intersection(
                &[
                    "known_secret".into(),
                    "private_key".into(),
                    "api_key".into(),
                    "jwt".into(),
                ]
                .into_iter()
                .collect::<HashSet<String>>(),
            )
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        if !secrets.is_empty() {
            if tool_action == "block" {
                return Some(block_kind(
                    st,
                    "secret_in_tool_args",
                    "blocked by output guard",
                    403,
                ));
            }
        }
        if get(&st.cfg, &["guardrails", "command_guard"])
            .as_str()
            .unwrap_or("block")
            == "block"
        {
            let cmds = guard::scan_commands(a);
            if !cmds.is_empty() {
                return Some(block_kind(
                    st,
                    "command_guard",
                    "blocked by output guard",
                    403,
                ));
            }
        }
        if ug
            .get("tool_args")
            .and_then(|t| t.as_str())
            .unwrap_or("block")
            == "block"
        {
            let urls = guard::scan_urls(a, &deny_domains, &deny_contains, raw_ip, maxq);
            if !urls.is_empty() {
                return Some(block_kind(st, "url_guard", "blocked by output guard", 403));
            }
        }
    }
    for t in contents {
        if ug.get("content").and_then(|c| c.as_str()).unwrap_or("log") == "block" {
            let urls = guard::scan_urls(t, &deny_domains, &deny_contains, raw_ip, maxq);
            if !urls.is_empty() {
                return Some(block_kind(st, "url_guard", "blocked by output guard", 403));
            }
        }
    }
    let mod_out = get(&st.cfg, &["guardrails", "moderation", "output"])
        .as_str()
        .unwrap_or("block");
    if mod_out == "block" {
        let text = contents.join("\n");
        let (blocks, _) = moderate(st, &text, "output").await;
        if !blocks.is_empty() {
            return Some(block_kind(
                st,
                "moderation_output",
                "blocked by moderation",
                403,
            ));
        }
    }
    None
}

pub async fn moderate(st: &St, text: &str, direction: &str) -> (Vec<String>, Vec<String>) {
    let mode = get(&st.cfg, &["guardrails", "moderation", "mode"])
        .as_str()
        .unwrap_or("block");
    if mode == "off" || text.trim().is_empty() {
        return (vec![], vec![]);
    }
    let scan_max = get_u(
        &st.cfg,
        &["guardrails", "moderation", "scan_max_chars"],
        20000,
    ) as usize;
    let max_win = get_u(&st.cfg, &["guardrails", "moderation", "max_windows"], 6) as usize;
    let mut wins = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= scan_max {
        wins.push(text.to_string());
    } else {
        let n = ((chars.len() + scan_max - 1) / scan_max).min(max_win);
        for i in 0..n {
            let start = chars.len() * i / n;
            let end = (chars.len() * (i + 1) / n).min(chars.len());
            wins.push(chars[start..end].iter().collect());
        }
    }
    let model = get(&st.cfg, &["guardrails", "moderation", "model"])
        .as_str()
        .unwrap_or("mistral-moderation-2603");
    let base = get(&st.cfg, &["upstream", "base_url"])
        .as_str()
        .unwrap_or("")
        .trim_end_matches('/');
    let url = format!("{base}/v1/moderations");
    let inp = if wins.len() == 1 {
        json!(wins[0])
    } else {
        json!(wins)
    };
    let req = st
        .client_http
        .post(&url)
        .timeout(Duration::from_secs(30))
        .bearer_auth(&st.upstream_key)
        .json(&json!({"model": model, "input": inp}));
    let results = match req.send().await {
        Ok(r) if r.status().is_success() => match r.json::<Value>().await {
            Ok(j) => j.get("results").cloned().unwrap_or(json!([])),
            Err(_) => return (vec![], vec![]),
        },
        _ => {
            if get(&st.cfg, &["guardrails", "moderation", "on_error"]).as_str() == Some("block") {
                return (vec!["moderation_unavailable".into()], vec![]);
            }
            return (vec![], vec![]);
        }
    };
    let mut thr: HashMap<String, f64> = st
        .cfg
        .get("guardrails")
        .and_then(|g| g.get("moderation"))
        .and_then(|m| m.get("block_thresholds"))
        .and_then(|t| t.as_object())
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v.as_f64().map(|f| (k.clone(), f)))
        .collect();
    if direction != "output" {
        if let Some(jb) = get(
            &st.cfg,
            &["guardrails", "moderation", "jailbreaking_threshold"],
        )
        .as_f64()
        {
            thr.entry("jailbreaking".to_string()).or_insert(jb);
        }
    }
    let mut blocks = Vec::new();
    let mut logged = Vec::new();
    for r in results.as_array().into_iter().flatten() {
        if let Some(scores) = r.get("category_scores").and_then(|s| s.as_object()) {
            for (cat, v) in scores {
                let Some(v) = v.as_f64() else { continue };
                let cat = if cat == "dangerous" || cat == "criminal" {
                    "dangerous_and_criminal_content"
                } else {
                    cat.as_str()
                };
                match thr.get(cat) {
                    Some(t) if v >= *t => {
                        if !blocks.contains(&cat.to_string()) {
                            blocks.push(cat.to_string());
                        }
                    }
                    _ => {
                        if !logged.contains(&cat.to_string()) {
                            logged.push(cat.to_string());
                        }
                    }
                }
            }
        }
    }
    (blocks, logged)
}

fn book(st: &St, client: &str, model: &str, j: &Value, outcome: &str) {
    let usage = j.get("usage").cloned().unwrap_or(json!({}));
    let pt = usage
        .get("prompt_tokens")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let ct = usage
        .get("completion_tokens")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let priced = st
        .cfg
        .get("models")
        .and_then(|m| m.get(model))
        .cloned()
        .unwrap_or(json!({}));
    let in_price = priced
        .get("input_eur_per_1m")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let out_price = priced
        .get("output_eur_per_1m")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let cost = (pt as f64 * in_price + ct as f64 * out_price) / 1e6;
    st.ledger
        .record(client, model, "chat", pt, ct, 0, cost, outcome);
    st.metrics.inc("requests_total", 1);
    st.metrics.inc("cost_eur_total", cost as u64);
    budget_alerts(st);
}

// 2026-11-30 (v2.7.1): Upstream-Stream vollstaendig auswerten. Vorher wurden nur String-Deltas
// in "content" gesammelt — tool_calls-Deltas und Array-Content (Mistral-Thinking-Bloecke) gingen
// verloren, finish_reason war immer "stop" => Agent sah "Empty response".
fn delta_text_parts(c: &Value, text: &mut String, think: &mut String) {
    match c {
        Value::String(s) => text.push_str(s),
        Value::Array(parts) => {
            for p in parts {
                match p.get("type").and_then(|t| t.as_str()) {
                    Some("text") => {
                        if let Some(s) = p.get("text").and_then(|t| t.as_str()) {
                            text.push_str(s)
                        }
                    }
                    Some("thinking") => {
                        if let Some(inner) = p.get("thinking") {
                            let mut dummy = String::new();
                            delta_text_parts(inner, think, &mut dummy);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

async fn stream_response(
    st: &St,
    client: &str,
    model: &str,
    raw: Vec<u8>,
    _chat: Value,
) -> Response {
    let text = String::from_utf8_lossy(&raw);
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut usage = json!({});
    let mut finish_reason = String::from("stop");
    // index -> (id, type, name, arguments)
    let mut calls: std::collections::BTreeMap<u64, (String, String, String, String)> =
        Default::default();
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data:").map(|d| d.trim_start()) else {
            continue;
        };
        if data.trim() == "[DONE]" {
            continue;
        }
        let Ok(j) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        if let Some(u) = j.get("usage").filter(|u| !u.is_null()) {
            usage = u.clone();
        }
        let Some(ch) = j
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
        else {
            continue;
        };
        if let Some(fr) = ch.get("finish_reason").and_then(|f| f.as_str()) {
            finish_reason = fr.to_string();
        }
        let Some(d) = ch.get("delta") else { continue };
        if let Some(c) = d.get("content") {
            delta_text_parts(c, &mut content, &mut reasoning);
        }
        for k in ["reasoning_content", "reasoning"] {
            if let Some(r) = d.get(k).and_then(|r| r.as_str()) {
                reasoning.push_str(r);
            }
        }
        for (pos, t) in d
            .get("tool_calls")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
            .enumerate()
        {
            let idx = t
                .get("index")
                .and_then(|i| i.as_u64())
                .unwrap_or(pos as u64);
            let e = calls.entry(idx).or_default();
            if let Some(id) = t.get("id").and_then(|v| v.as_str()) {
                if !id.is_empty() {
                    e.0 = id.to_string();
                }
            }
            if let Some(ty) = t.get("type").and_then(|v| v.as_str()) {
                e.1 = ty.to_string();
            }
            if let Some(f) = t.get("function") {
                if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
                    e.2.push_str(n);
                }
                match f.get("arguments") {
                    Some(Value::String(a)) => e.3.push_str(a),
                    Some(v @ Value::Object(_)) => e.3.push_str(&v.to_string()),
                    _ => {}
                }
            }
        }
    }
    let call_pairs: Vec<(String, String)> =
        calls.values().map(|c| (c.2.clone(), c.3.clone())).collect();
    let mut contents = vec![content.clone()];
    contents.extend(call_pairs.iter().map(|(_, a)| a.clone()));
    if let Some(block) = inspect_output(st, &contents, &call_pairs).await {
        if let Some(r) = note_signal(st, client, "output_guard") {
            return r;
        }
        if get(&st.cfg, &["guardrails", "soft_block"])
            .as_bool()
            .unwrap_or(true)
        {
            return soft_block(st, model, "output_guard");
        }
        return block;
    }
    let cached = st.known_secrets.clone();
    let rules = json!({"known_secret": "redact", "private_key": "redact", "api_key": "redact", "jwt": "redact"})
        .as_object().unwrap().clone();
    let (red, counts) = guard::dlp_redact(&content, &cached, &rules);
    let final_content = if counts.is_empty() {
        content.clone()
    } else {
        red
    };
    let rid = hex::encode(randbytes(8));
    let tool_json: Vec<Value> = calls.iter().map(|(i, c)| {
        let (ared, acnt) = guard::dlp_redact(&c.3, &cached, &rules);
        json!({"index": i,
               "id": if c.0.is_empty() { format!("call_{rid}_{i}") } else { c.0.clone() },
               "type": if c.1.is_empty() { "function".to_string() } else { c.1.clone() },
               "function": {"name": c.2, "arguments": if acnt.is_empty() { c.3.clone() } else { ared }}})
    }).collect();
    if !tool_json.is_empty() && finish_reason == "stop" {
        finish_reason = "tool_calls".into();
    }
    let mut delta = serde_json::Map::new();
    delta.insert("role".into(), json!("assistant"));
    delta.insert("content".into(), json!(final_content));
    if !reasoning.is_empty() {
        delta.insert("reasoning_content".into(), json!(reasoning));
    }
    if !tool_json.is_empty() {
        delta.insert("tool_calls".into(), Value::Array(tool_json));
    }
    let zero = json!({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0});
    let mk = |delta: Value, finish: Value, usage: &Value| -> String {
        json!({
            "id": format!("chatcmpl-{rid}"), "object": "chat.completion.chunk", "created": now_ts(),
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            "usage": usage
        })
        .to_string()
    };
    let sse = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        mk(Value::Object(delta), Value::Null, &zero),
        mk(json!({}), json!(finish_reason), &usage)
    );
    book(st, client, model, &json!({"usage": usage}), "ok");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(sse))
        .unwrap()
}

trait WithBody {
    fn with_body(self, body: Vec<u8>) -> Response;
}

impl WithBody for Response {
    fn with_body(self, _body: Vec<u8>) -> Response {
        self
    }
}
