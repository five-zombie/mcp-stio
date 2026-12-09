//! Structured logging: JSON Lines to stderr, without heavy allocation.
//! Format: {"ts":"...","level":"info","msg":"...","<field>":...}
//! Rule: never fill a field with a secret (see threat model T3).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::Level;

const MAX_LOG_RING: usize = 500;

/// Structured log entry in the in-memory ring buffer for `/api/v1/workspaces/{id}/logs`.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub ts_ms: i64,
    pub ts: String,
    pub level: Level,
    pub msg: String,
    pub fields: Vec<(String, String)>,
}

/// Check whether a field name is sensitive and must be redacted from the ring buffer / UI.
pub fn is_sensitive_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("totp")
        || lower.contains("otpauth")
        || lower.contains("recovery_code")
        || lower == "otp"
        || lower == "key"
}

// Variants U/B (and the static S) are used starting in F1 (queue/tool telemetry);
// Phase 0 does not have them yet — this is not permanent dead code.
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

// Prepared for static string fields without allocation; used across phases.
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

/// Rotate a per-workspace JSONL log file once it exceeds 5 MiB.
const MAX_WS_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Maximum captured HTTP request/response traces retained per workspace.
/// Any request beyond this cap automatically evicts the oldest entry.
pub const MAX_WORKSPACE_REQUEST_TRACES: usize = 20;

/// Captured HTTP request + response entry for a workspace MCP listener.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HttpTraceEntry {
    pub id: u64,
    pub ts: String,
    pub ts_ms: i64,
    pub workspace_id: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub rpc_method: Option<String>,
    pub status: u16,
    pub duration_ms: u64,
    pub request_headers: Vec<(String, String)>,
    pub request_body: String,
    pub request_body_bytes: usize,
    pub request_body_truncated: bool,
    pub response_headers: Vec<(String, String)>,
    pub response_body: String,
    pub response_body_bytes: usize,
    pub response_body_truncated: bool,
}

/// Thread-safe per-workspace HTTP trace ring buffer (max 20 newest per workspace).
#[derive(Default)]
pub struct HttpTraceStore {
    next_id: AtomicU64,
    by_workspace: Mutex<HashMap<String, VecDeque<HttpTraceEntry>>>,
}

impl HttpTraceStore {
    pub fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn record(&self, entry: HttpTraceEntry) {
        let mut map = mcp_studio_core::lock(&self.by_workspace);
        let ring = map
            .entry(entry.workspace_id.clone())
            .or_insert_with(|| VecDeque::with_capacity(MAX_WORKSPACE_REQUEST_TRACES));
        while ring.len() >= MAX_WORKSPACE_REQUEST_TRACES {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    /// Return up to `MAX_WORKSPACE_REQUEST_TRACES` latest traces (newest first).
    pub fn recent(&self, workspace_id: &str) -> Vec<HttpTraceEntry> {
        let map = mcp_studio_core::lock(&self.by_workspace);
        map.get(workspace_id)
            .map(|ring| ring.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self, workspace_id: &str) {
        let mut map = mcp_studio_core::lock(&self.by_workspace);
        map.remove(workspace_id);
    }
}

type WorkspaceLogHook = Arc<dyn Fn(&str, &LogEntry) + Send + Sync>;

pub struct Logger {
    mutex: Mutex<()>,
    ring: Mutex<VecDeque<LogEntry>>,
    workspace_rings: Mutex<HashMap<String, VecDeque<LogEntry>>>,
    logs_dir: Mutex<Option<PathBuf>>,
    on_workspace_log: Mutex<Option<WorkspaceLogHook>>,
    min: Level,
}

impl Logger {
    pub fn new(min: Level) -> Logger {
        Logger {
            mutex: Mutex::new(()),
            ring: Mutex::new(VecDeque::with_capacity(MAX_LOG_RING)),
            workspace_rings: Mutex::new(HashMap::new()),
            logs_dir: Mutex::new(None),
            on_workspace_log: Mutex::new(None),
            min,
        }
    }

    /// Attach a real-time observer invoked whenever a workspace-scoped log is recorded.
    pub fn set_workspace_log_hook(&self, hook: WorkspaceLogHook) {
        let mut guard = mcp_studio_core::lock(&self.on_workspace_log);
        *guard = Some(hook);
    }

    /// Enable persistent per-workspace JSONL log files inside `dir` (e.g. `<data_dir>/logs`).
    pub fn set_logs_dir(&self, dir: PathBuf) {
        if let Err(e) = fs::create_dir_all(&dir) {
            eprintln!(
                "warning: failed to create workspace logs directory {}: {e}",
                dir.display()
            );
        }
        let mut guard = mcp_studio_core::lock(&self.logs_dir);
        *guard = Some(dir);
    }

    /// Resolve the sanitized per-workspace JSONL log file path (if `logs_dir` is configured).
    pub fn workspace_log_path(&self, workspace_id: &str) -> Option<PathBuf> {
        let dir = mcp_studio_core::lock(&self.logs_dir).clone()?;
        Some(workspace_log_file_path(&dir, workspace_id))
    }

    /// Take the latest global log entries from the ring buffer filtered by minimum level & limit.
    #[cfg(test)]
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

    /// Take the latest log entries scoped strictly to `workspace_id` (newest first).
    /// Falls back to the persisted `<logs_dir>/<workspace_id>.jsonl` file when the
    /// in-memory ring buffer does not yet hold `limit` entries (e.g. after a restart).
    pub fn recent_for_workspace(
        &self,
        workspace_id: &str,
        min_level: Option<Level>,
        limit: usize,
    ) -> Vec<LogEntry> {
        let limit = limit.clamp(1, MAX_LOG_RING);
        let mut out: Vec<LogEntry> = {
            let guard = mcp_studio_core::lock(&self.workspace_rings);
            guard
                .get(workspace_id)
                .map(|ring| {
                    ring.iter()
                        .rev()
                        .filter(|e| min_level.is_none_or(|m| e.level >= m))
                        .take(limit)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        };

        if out.len() < limit
            && let Some(path) = self.workspace_log_path(workspace_id)
            && let Ok(content) = fs::read_to_string(&path)
        {
            let seen_min_ts = out.last().map(|e| e.ts_ms);
            let mut from_disk = Vec::new();
            for line in content.lines().rev() {
                if let Some(entry) = parse_persisted_entry(line) {
                    if min_level.is_some_and(|m| entry.level < m) {
                        continue;
                    }
                    if seen_min_ts.is_some_and(|min_ts| entry.ts_ms >= min_ts)
                        && out
                            .iter()
                            .any(|e| e.ts_ms == entry.ts_ms && e.msg == entry.msg)
                    {
                        continue;
                    }
                    from_disk.push(entry);
                    if out.len() + from_disk.len() >= limit {
                        break;
                    }
                }
            }
            out.extend(from_disk);
        }

        out
    }

    pub fn log(&self, level: Level, msg: &str, fields: &[Field]) {
        let workspace_id = extract_workspace_id(fields);
        let emit_global = level >= self.min;
        if !emit_global && workspace_id.is_none() {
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

        let mut redacted_line = String::with_capacity(256);
        redacted_line.push_str("{\"ts\":");
        push_quoted(&mut redacted_line, &ts);
        redacted_line.push_str(",\"ts_ms\":");
        redacted_line.push_str(&ts_ms.to_string());
        redacted_line.push_str(",\"level\":");
        push_quoted(&mut redacted_line, level.label());
        redacted_line.push_str(",\"msg\":");
        push_quoted(&mut redacted_line, msg);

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
            redacted_line.push(',');
            push_quoted(&mut redacted_line, f.name);
            redacted_line.push(':');
            push_quoted(&mut redacted_line, &safe_val);
            ring_fields.push((f.name.to_string(), safe_val));
        }
        out.push_str("}\n");
        redacted_line.push_str("}\n");

        let entry = LogEntry {
            ts_ms,
            ts,
            level,
            msg: msg.to_string(),
            fields: ring_fields,
        };

        if let Some(ws_id) = workspace_id {
            {
                let mut rings = mcp_studio_core::lock(&self.workspace_rings);
                let ring = rings
                    .entry(ws_id.clone())
                    .or_insert_with(|| VecDeque::with_capacity(MAX_LOG_RING));
                if ring.len() >= MAX_LOG_RING {
                    ring.pop_front();
                }
                ring.push_back(entry.clone());
            }
            if let Some(path) = self.workspace_log_path(&ws_id) {
                let _guard = mcp_studio_core::lock(&self.mutex);
                append_workspace_log_file(&path, redacted_line.as_bytes());
            }
            let hook = mcp_studio_core::lock(&self.on_workspace_log).clone();
            if let Some(cb) = hook {
                cb(&ws_id, &entry);
            }
        }

        if emit_global {
            {
                let mut ring = mcp_studio_core::lock(&self.ring);
                if ring.len() >= MAX_LOG_RING {
                    ring.pop_front();
                }
                ring.push_back(entry);
            }

            let _guard = mcp_studio_core::lock(&self.mutex);
            let stderr = std::io::stderr();
            let mut lock = stderr.lock();
            // stderr writes are best-effort so a broken pipe does not stop the server.
            let _ = lock.write_all(out.as_bytes());
        }
    }

    pub fn debug(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Debug, msg, fields);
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

fn extract_workspace_id(fields: &[Field]) -> Option<String> {
    for f in fields {
        if f.name == "workspace_id" {
            let val = match &f.value {
                Value::S(s) => *s,
                Value::SRef(s) => s.as_str(),
                _ => continue,
            };
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn sanitize_ws_filename(workspace_id: &str) -> String {
    let mut out = String::with_capacity(workspace_id.len());
    for ch in workspace_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn workspace_log_file_path(dir: &Path, workspace_id: &str) -> PathBuf {
    dir.join(format!("{}.jsonl", sanitize_ws_filename(workspace_id)))
}

fn append_workspace_log_file(path: &Path, line: &[u8]) {
    if let Some(parent) = path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!(
            "failed to create workspace log directory {}: {e}",
            parent.display()
        );
        return;
    }
    if let Ok(meta) = fs::metadata(path)
        && meta.len() >= MAX_WS_LOG_BYTES
    {
        let backup = path.with_extension("jsonl.1");
        if let Err(e) = fs::rename(path, &backup) {
            eprintln!("failed to rotate workspace log {}: {e}", path.display());
        }
    }
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(mut file) => {
            if let Err(e) = file.write_all(line) {
                eprintln!("failed to write workspace log {}: {e}", path.display());
            }
        }
        Err(e) => {
            eprintln!("failed to open workspace log {}: {e}", path.display());
        }
    }
}

fn parse_persisted_entry(line: &str) -> Option<LogEntry> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = v.as_object()?;
    let ts = obj.get("ts")?.as_str()?.to_string();
    let ts_ms = obj.get("ts_ms").and_then(|x| x.as_i64()).unwrap_or(0);
    let level = Level::parse(obj.get("level")?.as_str()?)?;
    let msg = obj.get("msg")?.as_str()?.to_string();
    let mut fields = Vec::new();
    for (k, val) in obj {
        if matches!(k.as_str(), "ts" | "ts_ms" | "level" | "msg") {
            continue;
        }
        let s = match val {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        fields.push((k.clone(), s));
    }
    Some(LogEntry {
        ts_ms,
        ts,
        level,
        msg,
        fields,
    })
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

/// ISO-8601 UTC from epoch ms; civil-from-days algorithm.
pub fn iso_timestamp(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1000);
    let millis = epoch_ms.rem_euclid(1000) as u32;
    let days = secs.div_euclid(86400);
    let secs_of_day = secs - days * 86400;

    // civilFromDays (valid for year > 0)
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
        // 2026-12-04T00:00:00Z = 1796342400 seconds
        let out = iso_timestamp(1_796_342_400_000);
        assert_eq!(out, "2026-12-04T00:00:00.000Z");
    }

    #[test]
    fn log_line_json_valid() {
        let lg = Logger::new(Level::Debug);
        lg.info("hello", &[field("ws", "main"), int_field("port", 8787)]);
        // No assert; the point is that it does not crash and the format is composed.
    }
}
