//! Logging terstruktur: JSON Lines ke stderr, tanpa alokasi berat.
//! Format: {"ts":"...","level":"info","msg":"...","<field>":...}
//! Aturan: tidak pernah mengisi field dengan secret (lihat threat model T3).

use std::collections::VecDeque;
use std::io::Write;
use std::sync::Mutex;

use crate::config::Level;

const MAX_LOG_RING: usize = 500;

/// Entri log terstruktur di ring buffer in-memory untuk `/api/v1/workspaces/{id}/logs`.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub ts_ms: i64,
    pub ts: String,
    pub level: Level,
    pub msg: String,
    pub fields: Vec<(String, String)>,
}

/// Cek apakah nama field sensitif dan wajib diredaksi dari ring buffer / UI.
pub fn is_sensitive_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower == "key"
}

// Variants U/B (dan S statis) dipakai mulai F1 (telemetri queue/tool);
// Phase 0 belum memilikinya — bukan dead code permanen.
#[allow(dead_code)]
#[derive(Clone)]
pub enum Value {
    S(&'static str),
    SRef(String),
    I(i64),
    U(u64),
    B(bool),
}

#[derive(Clone)]
pub struct Field {
    pub name: &'static str,
    pub value: Value,
}

pub fn field(name: &'static str, v: &str) -> Field {
    Field {
        name,
        value: Value::SRef(v.to_string()),
    }
}

// Disiapkan untuk field string statis tanpa alokasi; dipakai lintas fase.
#[allow(dead_code)]
pub fn sfield(name: &'static str, v: &'static str) -> Field {
    Field {
        name,
        value: Value::S(v),
    }
}

pub fn int_field(name: &'static str, v: i64) -> Field {
    Field {
        name,
        value: Value::I(v),
    }
}

pub struct Logger {
    mutex: Mutex<()>,
    ring: Mutex<VecDeque<LogEntry>>,
    min: Level,
}

impl Logger {
    pub fn new(min: Level) -> Logger {
        Logger {
            mutex: Mutex::new(()),
            ring: Mutex::new(VecDeque::with_capacity(MAX_LOG_RING)),
            min,
        }
    }

    /// Ambil entri log terbaru dari ring buffer dengan filter level minimum & limit.
    pub fn recent(&self, min_level: Option<Level>, limit: usize) -> Vec<LogEntry> {
        let limit = limit.clamp(1, MAX_LOG_RING);
        let guard = mcp_studio_core::lock(&self.ring);
        guard
            .iter()
            .rev()
            .filter(|e| min_level.is_none_or(|m| e.level >= m))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn log(&self, level: Level, msg: &str, fields: &[Field]) {
        if level < self.min {
            return;
        }

        let ts_ms = now_ms();
        let ts = iso_timestamp(ts_ms);
        let mut out = String::with_capacity(256);
        out.push_str("{\"ts\":");
        push_quoted(&mut out, &ts);
        out.push_str(",\"level\":");
        push_quoted(&mut out, level.label());
        out.push_str(",\"msg\":");
        push_quoted(&mut out, msg);
        let mut ring_fields = Vec::with_capacity(fields.len());
        for f in fields {
            out.push(',');
            push_quoted(&mut out, f.name);
            out.push(':');
            let raw_val = match &f.value {
                Value::S(s) => {
                    push_quoted(&mut out, s);
                    (*s).to_string()
                }
                Value::SRef(s) => {
                    push_quoted(&mut out, s);
                    s.clone()
                }
                Value::I(v) => {
                    let s = v.to_string();
                    out.push_str(&s);
                    s
                }
                Value::U(v) => {
                    let s = v.to_string();
                    out.push_str(&s);
                    s
                }
                Value::B(v) => {
                    let s = if *v { "true" } else { "false" };
                    out.push_str(s);
                    s.to_string()
                }
            };
            let safe_val = if is_sensitive_key(f.name) {
                "[REDACTED]".to_string()
            } else {
                raw_val
            };
            ring_fields.push((f.name.to_string(), safe_val));
        }
        out.push_str("}\n");

        {
            let mut ring = mcp_studio_core::lock(&self.ring);
            if ring.len() >= MAX_LOG_RING {
                ring.pop_front();
            }
            ring.push_back(LogEntry {
                ts_ms,
                ts,
                level,
                msg: msg.to_string(),
                fields: ring_fields,
            });
        }

        let _guard = mcp_studio_core::lock(&self.mutex);
        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        // Penulisan stderr bersifat best-effort agar error pipe tidak menghentikan server.
        let _ = lock.write_all(out.as_bytes());
    }

    pub fn info(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Info, msg, fields);
    }

    pub fn warn(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Warn, msg, fields);
    }

    pub fn error(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Error, msg, fields);
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn push_quoted(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ISO-8601 UTC dari epoch ms; algoritma civil-from-days.
pub fn iso_timestamp(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1000);
    let millis = epoch_ms.rem_euclid(1000) as u32;
    let days = secs.div_euclid(86400);
    let secs_of_day = secs - days * 86400;

    // civilFromDays (valid untuk tahun > 0)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe.div_euclid(1460) + doe.div_euclid(36_524) - doe.div_euclid(146_096))
        .div_euclid(365); // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe.div_euclid(4) - yoe.div_euclid(100)); // [0, 365]
    let mp = (5 * doy + 2).div_euclid(153); // [0, 11]
    let d = doy - (153 * mp + 2).div_euclid(5) + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, m, d, hh, mm, ss, millis
    )
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_parse() {
        assert_eq!(Level::parse("debug"), Some(Level::Debug));
        assert_eq!(Level::parse("err"), Some(Level::Error));
        assert_eq!(Level::parse("error"), Some(Level::Error));
        assert_eq!(Level::parse("verbose"), None);
    }

    #[test]
    fn iso_timestamp_format() {
        // 2026-12-04T00:00:00Z = 1796342400 detik
        let out = iso_timestamp(1_796_342_400_000);
        assert_eq!(out, "2026-12-04T00:00:00.000Z");
    }

    #[test]
    fn log_line_json_valid() {
        let lg = Logger::new(Level::Debug);
        lg.info("hello", &[field("ws", "main"), int_field("port", 8787)]);
        // Tidak ada assert; yang penting tidak crash dan format terkomposisi.
    }
}
