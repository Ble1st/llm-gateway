//! v2.8.0 (2026-12-02): Bilder, OCR und Embeddings ueber den llmproxy (Port aus der Python-Fassung).
//! v2.9.0 (2026-12-04): Spracherkennung (/v1/audio/transcriptions, Voxtral), Freigabe "audio".
//! Freigabe je Client ueber "endpoints" (deny by default), Koeder/Notaus/Rate/Budget wie beim Chat.
use crate::config::{get, get_f, get_u};
use crate::guard;
use crate::handler::{
    block_kind, budget_alerts, client_cfg, err, killswitch, moderate, vorpruefung, St,
};
use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::Response;
use base64::Engine;
use serde_json::{json, Value};
use std::time::Duration;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Ein Bild zur Zeit: damit ist die Zaehlung pro Stunde/Tag ohne Wettlauf.
static BILD_SPERRE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ok_json(v: &Value) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(v.to_string()))
        .unwrap()
}

fn endpoint_ok(st: &St, client: &str, ep: &str) -> bool {
    client_cfg(st, client)
        .get("endpoints")
        .and_then(|e| e.as_array())
        .map(|a| a.iter().any(|x| x.as_str() == Some(ep)))
        .unwrap_or(false)
}

/// Budget-Reservierung; wird beim Verlassen (auch bei Fehlern) wieder freigegeben.
struct Reserve {
    st: St,
    id: String,
}
impl Drop for Reserve {
    fn drop(&mut self) {
        self.st.reserved.lock().unwrap().remove(&self.id);
    }
}

fn reservieren(st: &St, client: &str, est: f64) -> Result<Reserve, Response> {
    let (day, month) = st.ledger.spent(None);
    let c_day = st.ledger.spent_client(client);
    let mut res = st.reserved.lock().unwrap();
    let all: f64 = res.values().map(|(_, e)| *e).sum();
    let cli: f64 = res
        .values()
        .filter(|(c, _)| c == client)
        .map(|(_, e)| *e)
        .sum();
    let client_max = client_cfg(st, client)
        .get("budget_eur_per_day")
        .and_then(|v| v.as_f64());
    if day + all + est > get_f(&st.cfg, &["limits", "budget_eur_per_day"], 5.0)
        || month + all + est > get_f(&st.cfg, &["limits", "budget_eur_per_month"], 60.0)
        || client_max.map(|m| c_day + cli + est > m).unwrap_or(false)
    {
        return Err(block_kind(st, "budget", "Budget erschöpft", 429));
    }
    let id = format!("media-{:032x}", rand::random::<u128>());
    res.insert(id.clone(), (client.to_string(), est));
    Ok(Reserve { st: st.clone(), id })
}

fn preis(st: &St, model: &str, feld: &str) -> Option<f64> {
    st.cfg
        .get("models")
        .and_then(|m| m.get(model))
        .and_then(|m| m.get(feld))
        .and_then(|v| v.as_f64())
}

fn modell_frei(st: &St, client: &str, model: &str) -> bool {
    client_cfg(st, client)
        .get("models")
        .and_then(|m| m.as_array())
        .map(|a| {
            a.iter()
                .any(|x| x.as_str() == Some("*") || x.as_str() == Some(model))
        })
        .unwrap_or(false)
}

fn url(st: &St, pfad: &str) -> String {
    format!(
        "{}{pfad}",
        get(&st.cfg, &["upstream", "base_url"])
            .as_str()
            .unwrap_or("")
            .trim_end_matches('/')
    )
}

async fn lesen(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    loop {
        match r.chunk().await {
            Ok(Some(c)) => {
                if out.len() + c.len() > max {
                    return Err("Antwort zu groß");
                }
                out.extend_from_slice(&c);
            }
            Ok(None) => return Ok(out),
            Err(_) => return Err("Lesefehler"),
        }
    }
}

async fn post_json(
    st: &St,
    pfad: &str,
    body: &Value,
    timeout_s: u64,
    max: usize,
) -> Result<Value, Response> {
    let _permit = st.upstream_busy.acquire().await;
    let r = st
        .client_http
        .post(url(st, pfad))
        .timeout(Duration::from_secs(timeout_s))
        .bearer_auth(&st.upstream_key)
        .json(body)
        .send()
        .await
        .map_err(|_| err(502, "upstream nicht erreichbar", "upstream"))?;
    let status = r.status().as_u16();
    if !r.status().is_success() {
        let b = lesen(r, 65536).await.unwrap_or_default();
        eprintln!(
            "upstream error {status} ({pfad}): {}",
            String::from_utf8_lossy(&b)
                .chars()
                .take(500)
                .collect::<String>()
        );
        return Err(if status == 429 {
            err(
                429,
                "Mistral ausgelastet, später erneut versuchen",
                "rate_limit",
            )
        } else {
            err(502, &format!("Upstream-Fehler (HTTP {status})"), "upstream")
        });
    }
    let raw = lesen(r, max).await.map_err(|e| err(502, e, "upstream"))?;
    serde_json::from_slice(&raw).map_err(|_| err(502, "ungültige Upstream-Antwort", "upstream"))
}

pub fn bildformat(raw: &[u8]) -> Option<&'static str> {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if raw.starts_with(b"\xff\xd8\xff") {
        Some("jpeg")
    } else if raw.len() > 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        Some("webp")
    } else {
        None
    }
}

pub fn file_id_ok(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Text und Datei-Kennungen aus der Antwort von /v1/conversations
pub fn bild_ausgabe(j: &Value) -> (String, Vec<String>) {
    let (mut texte, mut ids) = (Vec::new(), Vec::new());
    for e in j
        .get("outputs")
        .and_then(|o| o.as_array())
        .into_iter()
        .flatten()
    {
        if e.get("type").and_then(|t| t.as_str()) != Some("message.output") {
            continue;
        }
        match e.get("content") {
            Some(Value::String(s)) => texte.push(s.trim().to_string()),
            Some(Value::Array(a)) => {
                for c in a {
                    match c.get("type").and_then(|t| t.as_str()) {
                        Some("text") => {
                            if let Some(t) = c.get("text").and_then(|t| t.as_str()) {
                                texte.push(t.trim().to_string())
                            }
                        }
                        Some("tool_file") => {
                            if let Some(f) = c.get("file_id").and_then(|t| t.as_str()) {
                                if file_id_ok(f) {
                                    ids.push(f.to_string())
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    (texte.join(" ").trim().to_string(), ids)
}

/// Bildunterschrift ohne Markdown-Bild und Links: das Modell haengt die signierte URL an
pub fn ohne_links(s: &str) -> String {
    let ende = ["![", "](", "http://", "https://"]
        .iter()
        .filter_map(|m| s.find(m))
        .min()
        .unwrap_or(s.len());
    s[..ende].trim().to_string()
}

/// Einziger Host, von dem eine signierte Bild-URL abgerufen wird (Freigabe des Besitzers 2026-12-03)
const BILD_HOST: &str = "mistralaiblackforestprod.blob.core.windows.net";

/// Nur https, genau dieser Host, Standard-Port, keine Zugangsdaten in der URL
pub fn bild_url_ok(s: &str) -> Option<reqwest::Url> {
    let u = reqwest::Url::parse(s).ok()?;
    (s.len() <= 4096
        && u.scheme() == "https"
        && u.host_str() == Some(BILD_HOST)
        && u.port().is_none()
        && u.username().is_empty()
        && u.password().is_none())
    .then_some(u)
}

/// Signierte Bild-URLs aus den tool.execution-Eintraegen; "result" kann Text oder JSON als Text sein
pub fn bild_urls(j: &Value) -> Vec<reqwest::Url> {
    fn sammeln(v: &Value, tiefe: u8, out: &mut Vec<reqwest::Url>) {
        if tiefe == 0 {
            return;
        }
        match v {
            Value::Object(o) => o.values().for_each(|x| sammeln(x, tiefe - 1, out)),
            Value::Array(a) => a.iter().for_each(|x| sammeln(x, tiefe - 1, out)),
            Value::String(s) => {
                if let Ok(inner @ (Value::Object(_) | Value::Array(_))) =
                    serde_json::from_str::<Value>(s)
                {
                    return sammeln(&inner, tiefe - 1, out);
                }
                for (i, _) in s.match_indices("https://") {
                    let ende = s[i..]
                        .find(|c: char| c.is_whitespace() || "\"'<>()\\".contains(c))
                        .map_or(s.len(), |e| i + e);
                    if let Some(u) = bild_url_ok(&s[i..ende]) {
                        if !out.contains(&u) {
                            out.push(u);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for e in j
        .get("outputs")
        .and_then(|o| o.as_array())
        .into_iter()
        .flatten()
    {
        if e.get("type").and_then(|t| t.as_str()) == Some("tool.execution") {
            sammeln(e, 8, &mut out);
        }
    }
    out
}

/// Abruf ohne Schluessel, ohne Weiterleitungen, ohne Proxy. Die URL nie protokollieren (Signatur).
async fn bild_holen(u: reqwest::Url, t: u64, max: usize) -> Result<Vec<u8>, &'static str> {
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(t))
        .build()
        .map_err(|_| "Bild nicht abrufbar")?;
    match c.get(u).send().await {
        Ok(r) if r.status().is_success() => lesen(r, max).await,
        Ok(r) => {
            eprintln!("images: Bildspeicher HTTP {}", r.status().as_u16());
            Err("Bild nicht abrufbar")
        }
        Err(e) => {
            eprintln!("images: Bildspeicher nicht erreichbar: {}", e.without_url());
            Err("Bild nicht abrufbar")
        }
    }
}

/// Aufbau einer JSON-Antwort ohne Inhalte (fuer das Log): Feldnamen, Typen, Werte nur von "type"/"tool"/"name"
fn aufbau(v: &Value, tiefe: u8) -> String {
    match v {
        Value::Object(o) if tiefe > 0 => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, x)| match (k.as_str(), x) {
                    ("type" | "tool" | "name" | "object", Value::String(s)) =>
                        format!("{k}={}", s.chars().take(40).collect::<String>()),
                    _ => format!("{k}:{}", aufbau(x, tiefe - 1)),
                })
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Array(a) if tiefe > 0 => format!(
            "[{}]",
            a.iter()
                .take(6)
                .map(|x| aufbau(x, tiefe - 1))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::String(s) => format!("str{}", s.len()),
        Value::Null => "null".into(),
        _ => "…".into(),
    }
}

pub async fn images(st: St, client: String, body: Value) -> Response {
    if let Some(r) = vorpruefung(&st, &client, &body.to_string()) {
        return r;
    }
    if !endpoint_ok(&st, &client, "images") {
        return block_kind(&st, "endpoint", "Endpunkt images nicht freigegeben", 403);
    }
    let model = get(&st.cfg, &["images", "model"])
        .as_str()
        .unwrap_or("")
        .to_string();
    let (Some(pin), Some(pout)) = (
        preis(&st, &model, "input_eur_per_1m"),
        preis(&st, &model, "output_eur_per_1m"),
    ) else {
        return err(
            503,
            "Bildgenerierung nicht eingerichtet (Bildmodell ohne Preis)",
            "not_configured",
        );
    };
    let prompt = body
        .get("prompt")
        .and_then(|p| p.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if prompt.is_empty()
        || prompt.chars().count() > get_u(&st.cfg, &["images", "max_prompt_chars"], 2000) as usize
    {
        return err(400, "prompt fehlt oder ist zu lang", "invalid_request");
    }
    if st
        .canary
        .as_ref()
        .map(|c| prompt.contains(c.as_str()))
        .unwrap_or(false)
    {
        return block_kind(&st, "canary_echo", "Canary im Eingang", 403);
    }
    let acts = get(&st.cfg, &["guardrails", "dlp_input"])
        .as_object()
        .cloned()
        .unwrap_or_default();
    if guard::dlp_find(&prompt, &st.known_secrets)
        .iter()
        .any(|h| acts.get(&h.typ).and_then(|a| a.as_str()).unwrap_or("off") != "off")
    {
        return block_kind(
            &st,
            "dlp_block",
            "personenbezogene Daten oder Geheimnisse im Bild-Prompt",
            403,
        );
    }
    let (mb, _) = moderate(&st, &prompt, "input").await;
    if !mb.is_empty() {
        return block_kind(&st, "moderation", "blocked by moderation", 403);
    }

    // Eigener Task: bricht der Client ab, wird trotzdem gebucht und die Datei bei Mistral geloescht.
    tokio::spawn(async move {
        let _eins = BILD_SPERRE.lock().await;
        if st.ledger.count_since(&client, "images", 3600) >= get_u(&st.cfg, &["images", "per_hour"], 5) as i64
            || st.ledger.count_since(&client, "images", 86400) >= get_u(&st.cfg, &["images", "per_day"], 15) as i64 {
            return block_kind(&st, "rate_limit_images", "Bildlimit erreicht", 429);
        }
        let bildpreis = get_f(&st.cfg, &["images", "price_eur"], 0.10);
        let _res = match reservieren(&st, &client, bildpreis + (4000.0 * pin + 2000.0 * pout) / 1e6) { Ok(r) => r, Err(r) => return r };
        if killswitch(&st) { return block_kind(&st, "disabled", "llmproxy per Notaus gesperrt", 503); }
        let t = get_u(&st.cfg, &["images", "timeout"], 120);
        // 2026-12-02: Mistral liefert derzeit nur eine signierte Azure-URL statt einer file_id, mit store=true ebenso.
        // Standard deshalb store=false; bei store=true wird das Gespraech danach geloescht.
        let store = get(&st.cfg, &["images", "store"]).as_bool().unwrap_or(false);
        let anfrage = json!({"model": model, "inputs": prompt, "tools": [{"type": "image_generation"}],
            "store": store, "stream": false, "instructions": get(&st.cfg, &["images", "instructions"]),
            "completion_args": {"temperature": 0.3}});
        let j = match post_json(&st, "/v1/conversations", &anfrage, t, 2_000_000).await { Ok(j) => j, Err(r) => return r };
        let (text, ids) = bild_ausgabe(&j);
        let mut text = ohne_links(&text);
        let urls = bild_urls(&j);
        if ids.is_empty() && urls.is_empty() { eprintln!("images: keine Datei in der Antwort, Aufbau: {}", aufbau(&j, 6)); }
        let u = |k: &str| j.get("usage").and_then(|u| u.get(k)).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
        // Auch ohne abrufbare Datei berechnet Mistral das erzeugte Bild
        let erzeugt = j.get("usage").and_then(|u| u.get("connectors")).and_then(|c| c.get("image_generation"))
            .and_then(|v| v.as_u64()).unwrap_or(0).max(ids.len().max(urls.len()) as u64);
        let (pt, ct) = (u("prompt_tokens"), u("completion_tokens"));
        let kosten = (pt as f64 * pin + ct as f64 * pout) / 1e6 + bildpreis * erzeugt as f64;
        st.ledger.record(&client, &model, "images", pt, ct, 0, kosten, if ids.is_empty() && urls.is_empty() { "no_image" } else { "ok" });
        budget_alerts(&st);
        let max = get_u(&st.cfg, &["images", "max_bytes"], 10_000_000) as usize;
        let mut bild: Result<Vec<u8>, &'static str> = Err("Upstream lieferte kein Bild");
        if let Some(id) = ids.first() {
            if !killswitch(&st) {
                bild = match st.client_http.get(url(&st, &format!("/v1/files/{id}/content")))
                    .timeout(Duration::from_secs(t)).bearer_auth(&st.upstream_key).send().await {
                    Ok(r) if r.status().is_success() => lesen(r, max).await,
                    _ => Err("Bild nicht abrufbar"),
                };
            }
        }
        // Ohne file_id liefert Mistral eine signierte URL; dort gibt es nichts zu loeschen, sie laeuft ab
        if ids.is_empty() {
            if let Some(u) = urls.into_iter().next() {
                if !killswitch(&st) { bild = bild_holen(u, t, max).await; }
            }
        }
        for id in ids.iter().take(8) {
            if killswitch(&st) { eprintln!("images: Datei {id} bei Mistral nicht gelöscht (Notaus)"); continue; }
            let ok = st.client_http.delete(url(&st, &format!("/v1/files/{id}"))).timeout(Duration::from_secs(30))
                .bearer_auth(&st.upstream_key).send().await.map(|r| r.status().is_success()).unwrap_or(false);
            if !ok { eprintln!("images: Datei {id} bei Mistral nicht gelöscht"); }
        }
        if store {
            if let Some(cid) = j.get("conversation_id").and_then(|c| c.as_str())
                .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')) {
                let code = if killswitch(&st) { 0 } else {
                    st.client_http.delete(url(&st, &format!("/v1/conversations/{cid}"))).timeout(Duration::from_secs(30))
                        .bearer_auth(&st.upstream_key).send().await.map(|r| r.status().as_u16()).unwrap_or(0)
                };
                if !(200..300).contains(&code) { eprintln!("images: Gespräch {cid} bei Mistral nicht gelöscht ({code})"); }
            }
        }
        let raw = match bild { Ok(b) => b, Err(e) => return err(502, e, "upstream") };
        let Some(fmt) = bildformat(&raw) else { return err(502, "Upstream-Datei ist kein PNG/JPEG/WebP", "upstream") };
        // Bildunterschrift ist nur Beiwerk: bei Treffern weglassen
        if !text.is_empty() && (!guard::dlp_find(&text, &st.known_secrets).is_empty()
            || st.canary.as_ref().map(|c| text.contains(c.as_str())).unwrap_or(false)
            || !moderate(&st, &text, "output").await.0.is_empty()) { text.clear(); }
        if killswitch(&st) { return block_kind(&st, "disabled", "llmproxy per Notaus gesperrt", 503); }
        ok_json(&json!({"ok": true, "format": fmt, "image_b64": B64.encode(&raw),
            "caption": text.chars().take(300).collect::<String>(), "kosten_eur": (kosten * 1e6).round() / 1e6}))
    }).await.unwrap_or_else(|_| err(500, "interner Fehler", "internal"))
}

/// Audio-Format an den ersten Bytes erkennen (mp3, ogg, wav, flac, m4a/mp4, webm)
pub fn audioformat(raw: &[u8]) -> Option<(&'static str, &'static str)> {
    if raw.starts_with(b"ID3") || (raw.len() > 2 && raw[0] == 0xff && raw[1] & 0xe0 == 0xe0) {
        Some(("mp3", "audio/mpeg"))
    } else if raw.starts_with(b"OggS") {
        Some(("ogg", "audio/ogg"))
    } else if raw.len() > 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WAVE" {
        Some(("wav", "audio/wav"))
    } else if raw.starts_with(b"fLaC") {
        Some(("flac", "audio/flac"))
    } else if raw.len() > 8 && &raw[4..8] == b"ftyp" {
        Some(("m4a", "audio/mp4"))
    } else if raw.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
        Some(("webm", "audio/webm"))
    } else {
        None
    }
}

/// multipart/form-data von Hand (ohne zusaetzliche Abhaengigkeit): Textfelder + eine Datei
pub fn multipart(grenze: &str, felder: &[(&str, &str)], datei: (&str, &str, &[u8])) -> Vec<u8> {
    let mut b = Vec::new();
    for (k, v) in felder {
        b.extend_from_slice(
            format!("--{grenze}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    let (name, mime, raw) = datei;
    b.extend_from_slice(
        format!(
            "--{grenze}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
        Content-Type: {mime}\r\n\r\n"
        )
        .as_bytes(),
    );
    b.extend_from_slice(raw);
    b.extend_from_slice(format!("\r\n--{grenze}--\r\n").as_bytes());
    b
}

/// Spracherkennung: {"model", "audio_b64", "language"?} -> {"text", "sekunden", "kosten_eur"}.
/// Nur eingebettete Audiodaten, keine URLs. Preis: models.<model>.eur_per_minute.
pub async fn transcribe(st: St, client: String, body: Value) -> Response {
    if let Some(r) = vorpruefung(&st, &client, "") {
        return r;
    }
    if !endpoint_ok(&st, &client, "audio") {
        return block_kind(&st, "endpoint", "Endpunkt audio nicht freigegeben", 403);
    }
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let Some(rate) =
        preis(&st, &model, "eur_per_minute").filter(|_| modell_frei(&st, &client, &model))
    else {
        return err(400, "Audio-Modell nicht freigegeben", "model_not_allowed");
    };
    let Ok(raw) = B64.decode(body.get("audio_b64").and_then(|a| a.as_str()).unwrap_or("")) else {
        return err(400, "audio_b64 ungültig", "invalid_request");
    };
    if raw.is_empty()
        || raw.len() > get_u(&st.cfg, &["limits", "max_audio_bytes"], 20_000_000) as usize
    {
        return err(400, "Audio fehlt oder ist zu groß", "invalid_request");
    }
    let Some((ext, mime)) = audioformat(&raw) else {
        return err(400, "Audioformat nicht erkannt", "invalid_request");
    };
    let sprache = body
        .get("language")
        .and_then(|l| l.as_str())
        .filter(|l| l.len() == 2 && l.bytes().all(|b| b.is_ascii_lowercase()))
        .map(String::from);
    let max_min = get_u(&st.cfg, &["limits", "max_audio_minutes"], 15) as f64;
    tokio::spawn(async move {
        let _res = match reservieren(&st, &client, rate * max_min) {
            Ok(r) => r,
            Err(r) => return r,
        };
        let grenze = format!("privatius{:032x}", rand::random::<u128>());
        let mut felder = vec![("model", model.as_str())];
        if let Some(s) = sprache.as_deref() {
            felder.push(("language", s));
        }
        let daten = multipart(&grenze, &felder, (&format!("audio.{ext}"), mime, &raw));
        let _permit = st.upstream_busy.acquire().await;
        let r = match st
            .client_http
            .post(url(&st, "/v1/audio/transcriptions"))
            .timeout(Duration::from_secs(300))
            .bearer_auth(&st.upstream_key)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={grenze}"),
            )
            .body(daten)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return err(502, "upstream nicht erreichbar", "upstream"),
        };
        let status = r.status().as_u16();
        let antwort = lesen(r, 2_000_000).await.unwrap_or_default();
        if !(200..300).contains(&status) {
            eprintln!(
                "upstream error {status} (/v1/audio/transcriptions): {}",
                String::from_utf8_lossy(&antwort)
                    .chars()
                    .take(500)
                    .collect::<String>()
            );
            return err(502, &format!("Upstream-Fehler (HTTP {status})"), "upstream");
        }
        let Ok(j) = serde_json::from_slice::<Value>(&antwort) else {
            return err(502, "ungültige Upstream-Antwort", "upstream");
        };
        let sek = j
            .get("usage")
            .and_then(|u| u.get("prompt_audio_seconds"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            .max(0.0);
        let kosten = (sek / 60.0).max(1.0 / 60.0) * rate;
        st.ledger.record(
            &client,
            &model,
            "audio",
            sek.round() as i64,
            0,
            0,
            kosten,
            "ok",
        );
        budget_alerts(&st);
        let text = j
            .get("text")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        ok_json(&json!({"text": text, "sekunden": sek, "kosten_eur": (kosten * 1e6).round() / 1e6}))
    })
    .await
    .unwrap_or_else(|_| err(500, "interner Fehler", "internal"))
}

/// data:-URL pruefen -> (mime, Bytes). Fremde URLs sind verboten (Mistral wuerde sie selbst abrufen).
pub fn data_url(u: &str) -> Option<(String, Vec<u8>)> {
    let (mime, b64) = u.strip_prefix("data:")?.split_once(";base64,")?;
    let raw = B64.decode(b64).ok()?;
    let passt = match mime {
        "application/pdf" => raw.starts_with(b"%PDF-"),
        "image/png" => bildformat(&raw) == Some("png"),
        "image/jpeg" => bildformat(&raw) == Some("jpeg"),
        "image/webp" => bildformat(&raw) == Some("webp"),
        _ => false,
    };
    passt.then(|| (mime.to_string(), raw))
}

pub async fn ocr(st: St, client: String, body: Value) -> Response {
    if let Some(r) = vorpruefung(&st, &client, &body.to_string()) {
        return r;
    }
    if !endpoint_ok(&st, &client, "ocr") {
        return block_kind(&st, "endpoint", "Endpunkt ocr nicht freigegeben", 403);
    }
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let Some(rate) =
        preis(&st, &model, "eur_per_page").filter(|_| modell_frei(&st, &client, &model))
    else {
        return err(400, "OCR-Modell nicht freigegeben", "model_not_allowed");
    };
    let doc = &body["document"];
    let typ = doc.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if !["image_url", "document_url"].contains(&typ) {
        return err(
            400,
            "document.type image_url oder document_url",
            "invalid_request",
        );
    }
    let u = doc
        .get(typ)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Some((mime, _)) = data_url(&u) else {
        return err(
            400,
            "nur data:-URLs mit PDF/PNG/JPEG/WebP erlaubt",
            "invalid_request",
        );
    };
    let pdf = mime == "application/pdf";
    if pdf != (typ == "document_url") {
        return err(
            400,
            "PDF als document_url, Bilder als image_url",
            "invalid_request",
        );
    }
    let maxp = get_u(&st.cfg, &["limits", "max_ocr_pages"], 30).max(1);
    let mut up =
        json!({"model": model, "document": {"type": typ, typ: u}, "include_image_base64": false});
    if pdf {
        up["pages"] = json!(format!("0-{}", maxp - 1));
    }
    let est = rate * if pdf { maxp as f64 } else { 1.0 };
    tokio::spawn(async move {
        let _res = match reservieren(&st, &client, est) { Ok(r) => r, Err(r) => return r };
        let j = match post_json(&st, "/v1/ocr", &up, 300, 20_000_000).await { Ok(j) => j, Err(r) => return r };
        let seiten: Vec<Value> = j.get("pages").and_then(|p| p.as_array()).into_iter().flatten()
            .map(|p| json!({"index": p.get("index"), "markdown": p.get("markdown").and_then(|m| m.as_str()).unwrap_or("")})).collect();
        let n = j.get("usage_info").and_then(|u| u.get("pages_processed")).and_then(|v| v.as_i64()).unwrap_or(seiten.len() as i64);
        st.ledger.record(&client, &model, "ocr", n, 0, 0, n as f64 * rate, "ok");
        budget_alerts(&st);
        ok_json(&json!({"model": model, "usage_info": {"pages_processed": n}, "pages": seiten}))
    }).await.unwrap_or_else(|_| err(500, "interner Fehler", "internal"))
}

pub async fn embeddings(st: St, client: String, body: Value) -> Response {
    if let Some(r) = vorpruefung(&st, &client, &body.to_string()) {
        return r;
    }
    if !endpoint_ok(&st, &client, "embeddings") {
        return block_kind(
            &st,
            "endpoint",
            "Endpunkt embeddings nicht freigegeben",
            403,
        );
    }
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let Some(pin) =
        preis(&st, &model, "input_eur_per_1m").filter(|_| modell_frei(&st, &client, &model))
    else {
        return err(
            400,
            "Embedding-Modell nicht freigegeben",
            "model_not_allowed",
        );
    };
    let texte: Vec<String> = match &body["input"] {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) if a.len() <= 64 && a.iter().all(|x| x.is_string()) => a
            .iter()
            .filter_map(|x| x.as_str())
            .map(String::from)
            .collect(),
        _ => vec![],
    };
    if texte.is_empty() {
        return err(
            400,
            "input muss String oder Liste (höchstens 64) sein",
            "invalid_request",
        );
    }
    let acts = get(&st.cfg, &["guardrails", "dlp_input"])
        .as_object()
        .cloned()
        .unwrap_or_default();
    let texte: Vec<String> = texte
        .iter()
        .map(|t| guard::dlp_redact(t, &st.known_secrets, &acts).0)
        .collect();
    let est = texte.iter().map(|t| t.len()).sum::<usize>() as f64 / 3.0 * pin / 1e6;
    let _res = match reservieren(&st, &client, est) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let j = match post_json(
        &st,
        "/v1/embeddings",
        &json!({"model": model, "input": texte}),
        60,
        20_000_000,
    )
    .await
    {
        Ok(j) => j,
        Err(r) => return r,
    };
    let pt = j
        .get("usage")
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    st.ledger.record(
        &client,
        &model,
        "embeddings",
        pt,
        0,
        0,
        pt as f64 * pin / 1e6,
        "ok",
    );
    budget_alerts(&st);
    ok_json(&j)
}

#[cfg(test)]
mod media_tests {
    use super::*;
    #[test]
    fn nur_eingebettete_daten() {
        assert!(data_url("https://example.com/a.pdf").is_none());
        assert!(data_url(&format!(
            "data:application/pdf;base64,{}",
            B64.encode(b"%PDF-1.7 x")
        ))
        .is_some());
        assert!(data_url(&format!(
            "data:image/png;base64,{}",
            B64.encode(b"%PDF-1.7 x")
        ))
        .is_none());
        assert!(data_url(&format!("data:text/html;base64,{}", B64.encode(b"<html>"))).is_none());
    }
    #[test]
    fn audio_erkennen_und_multipart() {
        assert_eq!(audioformat(b"OggS\0\x02xxxx").map(|a| a.0), Some("ogg"));
        assert_eq!(audioformat(b"ID3\x04\0\0").map(|a| a.0), Some("mp3"));
        assert_eq!(audioformat(b"\0\0\0\x20ftypM4A ").map(|a| a.0), Some("m4a"));
        assert!(audioformat(b"<html>").is_none());
        let m = String::from_utf8(multipart(
            "G",
            &[("model", "v"), ("language", "de")],
            ("a.mp3", "audio/mpeg", b"XY"),
        ))
        .unwrap();
        assert!(m.starts_with("--G\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nv\r\n"));
        assert!(m.contains(
            "name=\"file\"; filename=\"a.mp3\"\r\nContent-Type: audio/mpeg\r\n\r\nXY\r\n--G--\r\n"
        ));
    }
    #[test]
    fn unterschrift_ohne_links() {
        assert_eq!(
            ohne_links("Ein Turm. ![Image](https://x.y/a?sig=1)"),
            "Ein Turm."
        );
        assert_eq!(ohne_links("Ein Turm."), "Ein Turm.");
        assert_eq!(ohne_links("https://x.y/a"), "");
    }
    #[test]
    fn bild_url_streng() {
        let h = "https://mistralaiblackforestprod.blob.core.windows.net";
        assert!(bild_url_ok(&format!("{h}/a/b.png?sig=x%2By&se=1")).is_some());
        for s in [
            "http://mistralaiblackforestprod.blob.core.windows.net/a",
            "https://evil.blob.core.windows.net/a",
            "https://mistralaiblackforestprod.blob.core.windows.net.evil.de/a",
            "https://127.0.0.1/a",
            "https://mistralaiblackforestprod.blob.core.windows.net:8443/a",
            "https://mistralaiblackforestprod.blob.core.windows.net@evil.de/a",
            "https://x:y@mistralaiblackforestprod.blob.core.windows.net/a",
        ] {
            assert!(bild_url_ok(s).is_none(), "{s}");
        }
        let als_json = json!({"url": format!("{h}/a.png?x=1&sig=2")})
            .to_string()
            .replace('&', "\\u0026");
        for res in [
            json!(als_json),
            json!(format!("Bild: {h}/a.png?x=1&sig=2\n")),
            json!([{"url": format!("{h}/a.png?x=1&sig=2")}]),
        ] {
            let j = json!({"outputs": [{"type": "tool.execution", "info": {"result": res}}]});
            let u = bild_urls(&j);
            assert_eq!(u.len(), 1);
            assert_eq!(u[0].query(), Some("x=1&sig=2"));
        }
        // URL im Modelltext zaehlt nicht
        assert!(bild_urls(
            &json!({"outputs": [{"type": "message.output", "content": format!("{h}/a.png")}]})
        )
        .is_empty());
    }
    #[test]
    fn datei_kennung_streng() {
        assert!(file_id_ok("3f2a9c10-aaaa-bbbb"));
        assert!(!file_id_ok("../../v1/models"));
        let j = json!({"outputs": [{"type": "tool.execution"}, {"type": "message.output", "content": [
            {"type": "text", "text": "Ein Hund."}, {"type": "tool_file", "tool": "image_generation", "file_id": "abcdef-12345"},
            {"type": "tool_file", "file_id": "a/../b/12345"}]}]});
        assert_eq!(
            bild_ausgabe(&j),
            ("Ein Hund.".to_string(), vec!["abcdef-12345".to_string()])
        );
    }
}
