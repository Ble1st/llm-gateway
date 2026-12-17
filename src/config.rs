use serde_json::{json, Value};

pub fn defaults() -> Value {
    serde_json::from_str(DEFAULTS_JSON).unwrap()
}

const DEFAULTS_JSON: &str = r####"{        "listen": {"host": "127.0.0.1", "port": 8090},
        "upstream": {"base_url": "https://api.eu.mistral.ai", "allowed_hosts": ["api.eu.mistral.ai"],
                     "timeout": 600,
                     "retry": {"attempts": 3, "backoff_s": 1.5, "on_status": [429, 500, 502, 503, 504]},
                     "circuit": {"failures": 5, "open_s": 60}},
        "timezone": "Europe/Berlin",
        "db_path": "/var/lib/llmproxy/usage.db",
        "audit_path": "/var/lib/llmproxy/audit.jsonl",
        "audit_max_bytes": 20000000,
        "audit_keep": 5,
        "notify_socket": "/run/signal-broker/notify.sock",
        "notify_window_s": 3600,
        "killswitch_path": "/etc/privatius/llmproxy.disabled",
        "koeder_spool": "/run/privatius-koeder",
        "rules_file": null,
        "cache": {"enabled": false, "ttl_s": 3600, "max_entries": 128},
        "prompt_cache_key": true,
        "cache_discount": 0.1,
        "models": {},
        "aliases": {},
        "fallback_models": {},
        "clients": {},
        "budget_alerts": [0.5, 0.8, 1.0],
        "limits": {
            "budget_eur_per_day": 5.0, "budget_eur_per_month": 60.0,
            "max_request_bytes": 2000000,
            "max_messages": 500, "default_max_tokens": 4096, "max_tokens_clamp": 16384,
            "max_concurrent_upstream": 6, "upstream_queue_wait_s": 20,
            "max_connections": 32, "rpm_global": 300, "read_timeout_s": 30,
            "budget_reserve_at": 1.0
        },
        "loop_guard": {"window_s": 300, "max_identical": 4},
        "client_defaults": {
            "models": [], "endpoints": ["chat"], "tools": ["*"], "budget_eur_per_day": null,
            "rpm": 60, "burst_10s": 15, "max_concurrent": 4, "moderation": "on",
            "stream_mode": null, "spotlight": null, "priority": 2, "model_map": {}
        },
        "guardrails": {
            "injection": {"user": "block", "tool": "block", "assistant": "off", "system": "off"},
            "soft_block": true,
            "encoded_injection": "block",
            "ascii_smuggling": "block",
            "strip_invisible": true,
            "dlp_input": {"known_secret": "redact", "private_key": "redact", "api_key": "redact",
                          "jwt": "redact", "credential": "redact", "credit_card": "redact",
                          "iban": "redact", "email": "log", "phone": "log",
                          "steuer_id": "redact", "ust_id": "log", "kvnr": "redact", "rvnr": "redact",
                          "personalausweis": "redact"},
            "dlp_output": {"content_secret": "redact", "tool_args_secret": "block"},
            "canary": true,
            "tool_not_offered": "block",
            "command_guard": "block",
            "url_guard": {"tool_args": "block", "content": "log",
                          "deny_domains": ["webhook.site", "requestbin.com", "requestbin.net", "pipedream.net",
                                           "ngrok.io", "ngrok.app", "ngrok-free.app", "interact.sh", "oast.fun",
                                           "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me",
                                           "burpcollaborator.net", "pastebin.com", "paste.ee", "hastebin.com",
                                           "transfer.sh", "0x0.st", "file.io", "termbin.com", "temp.sh",
                                           "trycloudflare.com", "serveo.net", "localhost.run", "bashupload.com"],
                          "deny_url_contains": ["discord.com/api/webhooks", "discordapp.com/api/webhooks",
                                                "hooks.slack.com", "api.telegram.org/bot"],
                          "raw_ip": true, "max_query_chars": 512},
            "repetition_guard": "log",
            "session_guard": {"window_s": 3600, "max_signals": 12, "action": "log"},
            "stream_mode": "buffered",
            "moderation": {
                "mode": "block", "output": "block", "model": "mistral-moderation-2603",
                "on_error": "allow", "scan_max_chars": 20000,
                "endpoint": "text", "jailbreaking_threshold": 0.85,
                "max_windows": 6,
                "suspect_review": "off",
                "block_thresholds": {"sexual": 0.8, "hate_and_discrimination": 0.8,
                                     "violence_and_threats": 0.8, "selfharm": 0.7,
                                     "dangerous_and_criminal_content": 0.9}
            }
        },
        "images": {"model": "mistral-medium-latest", "per_hour": 5, "per_day": 15, "price_eur": 0.10,
                   "max_bytes": 10000000, "max_prompt_chars": 2000, "timeout": 120,
                   "instructions": "Erzeuge mit dem Werkzeug image_generation genau ein Bild nach der Beschreibung. Stelle keine Rückfragen. Bilde keine realen Personen nach. Schreibe keine persönlichen Daten ins Bild. Antworte außer dem Bild nur mit einer kurzen Bildunterschrift auf Deutsch (ein Satz)."},
        "metrics": {"buckets_s": [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600]},
        "selftest": {"on_check_config": "warn"}}"####;

pub fn merge(base: &Value, over: &Value) -> Value {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            let mut out = b.clone();
            for (k, v) in o {
                if k == "block_thresholds" {
                    out.insert(k.clone(), v.clone());
                } else {
                    let merged = out.get(k).map(|b| merge(b, v)).unwrap_or_else(|| v.clone());
                    out.insert(k.clone(), merged);
                }
            }
            Value::Object(out)
        }
        _ => over.clone(),
    }
}

pub fn load(path: &str) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let user: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let mut cfg = merge(&defaults(), &user);
    let clients = cfg
        .get("clients")
        .and_then(|c| c.as_object())
        .cloned()
        .unwrap_or_default();
    if clients.is_empty() {
        return Err("keine clients konfiguriert".into());
    }
    let cd = cfg.get("client_defaults").cloned().unwrap_or(json!({}));
    let mut merged = serde_json::Map::new();
    for (name, c) in &clients {
        let token = c.get("token_sha256").and_then(|t| t.as_str()).unwrap_or("");
        if token.len() != 64 || !token.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(format!("client {name}: token_sha256 fehlt/ungültig"));
        }
        merged.insert(name.clone(), merge(&cd, c));
    }
    cfg["clients"] = Value::Object(merged);
    for (name, c) in cfg["clients"].as_object().unwrap() {
        let allowed = c
            .get("models")
            .and_then(|m| m.as_array())
            .cloned()
            .unwrap_or_default();
        for (src, dst) in c
            .get("model_map")
            .and_then(|m| m.as_object())
            .into_iter()
            .flatten()
        {
            let dst = dst.as_str().unwrap_or("");
            if dst.is_empty()
                || (!allowed.is_empty()
                    && !allowed.iter().any(|a| a == "*")
                    && !allowed.iter().any(|a| a.as_str() == Some(dst)))
            {
                return Err(format!(
                    "client {name}: model_map {src} -> {dst}: Ziel nicht freigegeben"
                ));
            }
        }
    }
    Ok(cfg)
}

pub fn get<'a>(cfg: &'a Value, path: &[&str]) -> &'a Value {
    let mut v = cfg;
    for k in path {
        v = v.get(k).unwrap_or(&Value::Null);
    }
    v
}

pub fn get_f(cfg: &Value, path: &[&str], d: f64) -> f64 {
    get(cfg, path).as_f64().unwrap_or(d)
}

pub fn get_u(cfg: &Value, path: &[&str], d: u64) -> u64 {
    get(cfg, path).as_u64().unwrap_or(d)
}

pub fn get_s(cfg: &Value, path: &[&str], d: &str) -> String {
    get(cfg, path).as_str().unwrap_or(d).to_string()
}
