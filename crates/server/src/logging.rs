//! Logging terstruktur: JSON Lines ke stderr, tanpa alokasi berat.
//! Format: {"ts":"...","level":"info","msg":"...","<field>":...}
//! Aturan: tidak pernah mengisi field dengan secret (lihat threat model T3).

use std::io::Write;
use std::sync::Mutex;

use crate::config::Level;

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
    min: Level,
}

impl Logger {
    pub fn new(min: Level) -> Logger {
        Logger {
            mutex: Mutex::new(()),
            min,
        }
    }

    pub fn log(&self, level: Level, msg: &str, fields: &[Field]) {
        if level < self.min {
            return;
        }

        let mut out = String::with_capacity(256);
        out.push_str("{\"ts\":");
        push_quoted(&mut out, &iso_timestamp(now_ms()));
        out.push_str(",\"level\":");
        push_quoted(&mut out, level.label());
        out.push_str(",\"msg\":");
        push_quoted(&mut out, msg);
        for f in fields {
            out.push(',');
            push_quoted(&mut out, f.name);
            out.push(':');
            match &f.value {
                Value::S(s) => push_quoted(&mut out, s),
                Value::SRef(s) => push_quoted(&mut out, s),
                Value::I(v) => out.push_str(&v.to_string()),
                Value::U(v) => out.push_str(&v.to_string()),
                Value::B(v) => out.push_str(if *v { "true" } else { "false" }),
            }
        }
        out.push_str("}\n");

        let _guard = mcp_studio_core::lock(&self.mutex);
        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        let _ = lock.write_all(out.as_bytes());
    }

    pub fn info(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Info, msg, fields);
    }

    #[allow(dead_code)]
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
