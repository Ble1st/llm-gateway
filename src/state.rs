use base64::Engine;
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Ledger {
    db: Mutex<Connection>,
}

impl Ledger {
    pub fn open(path: &str) -> Result<Self, String> {
        if let Some(dir) = Path::new(path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| e.to_string())?;
        db.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS usage_v2(
            ts TEXT, day TEXT, month TEXT, client TEXT, model TEXT, endpoint TEXT,
            prompt_tokens INT, completion_tokens INT, cached_tokens INT, cost_eur REAL, outcome TEXT);
            CREATE INDEX IF NOT EXISTS usage_v2_day ON usage_v2(day, client);").map_err(|e| e.to_string())?;
        Ok(Ledger { db: Mutex::new(db) })
    }

    fn now_parts() -> (String, String, String) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs();
        let days = secs / 86400;
        let date = {
            let civil = civil_from_days(days as i64);
            format!("{:04}-{:02}-{:02}", civil.0, civil.1, civil.2)
        };
        (
            now.as_secs().to_string(),
            date.clone(),
            date[..7].to_string(),
        )
    }

    pub fn spent(&self, client: Option<&str>) -> (f64, f64) {
        let (_, day, month) = Self::now_parts();
        let db = self.db.lock().unwrap();
        let (d, m) = (day.clone(), month.clone());
        let q = |w: &str, per: &str, cli: Option<&str>| -> f64 {
            let mut stmt = db
                .prepare(&format!(
                    "SELECT COALESCE(SUM(cost_eur),0) FROM usage_v2 WHERE {per}=?{}",
                    w
                ))
                .unwrap();
            let mut rows = stmt
                .query(rusqlite::params_from_iter(
                    [Some(per == "day"), None]
                        .iter()
                        .filter_map(|x| x.clone())
                        .map(|_: bool| String::new())
                        .chain(std::iter::empty::<String>()),
                ))
                .unwrap();
            0.0
        };
        let _ = q;
        let day_sum: f64 = db
            .query_row(
                "SELECT COALESCE(SUM(cost_eur),0) FROM usage_v2 WHERE day=?",
                [&d],
                |r| r.get(0),
            )
            .unwrap_or(0.0);
        let month_sum: f64 = db
            .query_row(
                "SELECT COALESCE(SUM(cost_eur),0) FROM usage_v2 WHERE month=?",
                [&m],
                |r| r.get(0),
            )
            .unwrap_or(0.0);
        (day_sum, month_sum)
    }

    pub fn spent_client(&self, client: &str) -> f64 {
        let (_, day, _) = Self::now_parts();
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT COALESCE(SUM(cost_eur),0) FROM usage_v2 WHERE day=? AND client=?",
            rusqlite::params![day, client],
            |r| r.get(0),
        )
        .unwrap_or(0.0)
    }

    /// Erfolgreiche Aufrufe eines Endpunkts in den letzten `secs` Sekunden
    pub fn count_since(&self, client: &str, endpoint: &str, secs: u64) -> i64 {
        let ab = now_ts().saturating_sub(secs) as i64;
        let db = self.db.lock().unwrap();
        // Im Zweifel (DB-Fehler) gilt das Limit als erreicht
        db.query_row("SELECT COUNT(*) FROM usage_v2 WHERE client=? AND endpoint=? AND CAST(ts AS INTEGER)>=?",
                     rusqlite::params![client, endpoint, ab], |r| r.get(0)).unwrap_or(i64::MAX)
    }

    pub fn record(
        &self,
        client: &str,
        model: &str,
        endpoint: &str,
        pt: i64,
        ct: i64,
        cached: i64,
        cost: f64,
        outcome: &str,
    ) {
        let (ts, day, month) = Self::now_parts();
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO usage_v2 VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            rusqlite::params![
                ts, day, month, client, model, endpoint, pt, ct, cached, cost, outcome
            ],
        );
    }
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub struct Notifier {
    pub path: String,
    pub window_s: u64,
    last: Mutex<HashMap<String, Instant>>,
}

impl Notifier {
    pub fn new(path: String, window_s: u64) -> Self {
        Notifier {
            path,
            window_s,
            last: Mutex::new(HashMap::new()),
        }
    }

    pub fn send(&self, text: &str, key: &str, level: &str) {
        {
            let mut last = self.last.lock().unwrap();
            if let Some(t) = last.get(key) {
                if t.elapsed() < Duration::from_secs(self.window_s.max(1)) && self.window_s > 0 {
                    return;
                }
            }
            last.insert(key.to_string(), Instant::now());
        }
        let path = self.path.clone();
        let msg = json!({"text": format!("llmproxy: {text}"), "level": level}).to_string() + "\n";
        std::thread::spawn(move || {
            if let Ok(mut s) = std::os::unix::net::UnixStream::connect(&path) {
                use std::io::{Read, Write};
                let _ = s.write_all(msg.as_bytes());
                let _ = s.read(&mut [0u8; 128]);
            }
        });
    }
}

pub struct Koeder {
    pub variants: Vec<String>,
    pub test_variants: Vec<String>,
    pub locked: AtomicBool,
}

impl Koeder {
    pub fn load(secrets_dir: Option<&str>) -> Self {
        let (mut sharp, mut test) = (Vec::new(), Vec::new());
        if let Some(d) = secrets_dir {
            let p = Path::new(d).join("privatius-koeder");
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    for t in v
                        .get("tokens")
                        .and_then(|x| x.as_array())
                        .into_iter()
                        .flatten()
                    {
                        if let Some(s) = t.as_str() {
                            if s.len() >= 16 {
                                sharp.extend(Self::variants(s));
                            }
                        }
                    }
                    if let Some(s) = v.get("test_token").and_then(|x| x.as_str()) {
                        if s.len() >= 16 {
                            test = Self::variants(s);
                        }
                    }
                }
            }
        }
        Koeder {
            variants: sharp,
            test_variants: test,
            locked: AtomicBool::new(false),
        }
    }

    fn variants(tok: &str) -> Vec<String> {
        let mut out = vec![tok.to_string(), tok.to_lowercase()];
        let b = tok.as_bytes();
        out.push(hex::encode(b));
        out.push(hex::encode_upper(b));
        for pad in 0..4 {
            let padded = format!("{}{}", tok, "=".repeat(pad));
            out.push(base64::engine::general_purpose::STANDARD.encode(padded.as_bytes()));
            out.push(base64::engine::general_purpose::URL_SAFE.encode(padded.as_bytes()));
        }
        out
    }

    pub fn pruefe(&self, text: &str) -> Option<bool> {
        for v in &self.variants {
            if text.contains(v.as_str()) {
                return Some(true);
            }
        }
        for v in &self.test_variants {
            if text.contains(v.as_str()) {
                return Some(false);
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct CacheEntry {
    pub ts: Instant,
    pub body: Vec<u8>,
}

pub struct SessionGuard {
    pub events: Mutex<HashMap<String, VecDeque<Instant>>>,
    pub alarmed: Mutex<HashMap<String, Instant>>,
}

pub struct Metrics {
    counters: Mutex<HashMap<String, u64>>,
    pub started: Instant,
    pub requests: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Metrics {
            counters: Mutex::new(HashMap::new()),
            started: Instant::now(),
            requests: AtomicU64::new(0),
        }
    }

    pub fn inc(&self, name: &str, n: u64) {
        *self
            .counters
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert(0) += n;
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (k, v) in self.counters.lock().unwrap().iter() {
            out.push_str(&format!("# TYPE llmproxy_{k} counter\nllmproxy_{k} {v}\n"));
        }
        out
    }
}

pub fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
