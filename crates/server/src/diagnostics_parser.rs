//! Structured compiler & linter diagnostics parser (`T-15.4` / `D37`).
//!
//! Parses structured outputs from `cargo check --message-format=json`,
//! `tsc --noEmit`, and `ruff check --output-format=json` into concise
//! `(file, line, column, symbol)` records for `ticket.check`.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use mcp_studio_ast_engine::{AstLanguage, enclosing_symbol_in};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_CHECKER_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_CHECKER_TIMEOUT_MS: u64 = 30_000;

/// Single normalized compiler or linter diagnostic mapped to a file, line, and AST symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredDiagnostic {
    pub tool: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<String>,
}

/// Normalize a diagnostic file path to forward-slash relative path inside `project_dir`.
pub fn normalize_diag_path(raw: &str, project_dir: &Path) -> String {
    let trimmed = raw.trim();
    let candidate = Path::new(trimmed);
    let rel_buf: PathBuf = if candidate.is_absolute() {
        if let Ok(stripped) = candidate.strip_prefix(project_dir) {
            stripped.to_path_buf()
        } else if let (Ok(canon_file), Ok(canon_proj)) =
            (fs::canonicalize(candidate), fs::canonicalize(project_dir))
        {
            canon_file
                .strip_prefix(&canon_proj)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| candidate.to_path_buf())
        } else {
            candidate.to_path_buf()
        }
    } else {
        candidate.to_path_buf()
    };

    let mut parts = Vec::new();
    for comp in rel_buf.components() {
        match comp {
            Component::Normal(os) => parts.push(os.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    if parts.is_empty() {
        trimmed.replace('\\', "/")
    } else {
        parts.join("/")
    }
}

/// Parse line-delimited JSON output from `cargo check --message-format=json`.
pub fn parse_cargo_json(raw: &str, project_dir: &Path) -> Vec<StructuredDiagnostic> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if obj.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg_obj) = obj.get("message").and_then(|v| v.as_object()) else {
            continue;
        };
        let level = msg_obj
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("error")
            .to_ascii_lowercase();
        if level == "failure-note" {
            continue;
        }
        let message = msg_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if message.is_empty() {
            continue;
        }
        let code = msg_obj
            .get("code")
            .and_then(|v| v.get("code"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let spans = msg_obj
            .get("spans")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let primary = spans
            .iter()
            .find(|s| s.get("is_primary").and_then(|v| v.as_bool()) == Some(true))
            .or_else(|| spans.first());
        let Some(span) = primary else {
            continue;
        };
        let Some(file_raw) = span.get("file_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let line_start = span.get("line_start").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
        let col_start = span
            .get("column_start")
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as usize;
        let line_end = span
            .get("line_end")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let col_end = span
            .get("column_end")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);

        out.push(StructuredDiagnostic {
            tool: "cargo".to_string(),
            severity: level,
            code,
            message,
            file: normalize_diag_path(file_raw, project_dir),
            line: line_start.max(1),
            column: col_start.max(1),
            end_line: line_end,
            end_column: col_end,
            symbol: None,
            symbol_kind: None,
        });
    }
    out
}

/// Parse `tsc --noEmit` output lines:
/// - `src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.`
/// - `src/app.ts:12:5 - error TS2322: Type 'string' is not assignable to type 'number'.`
pub fn parse_tsc_output(raw: &str, project_dir: &Path) -> Vec<StructuredDiagnostic> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(diag) = parse_tsc_paren_line(trimmed, project_dir)
            .or_else(|| parse_tsc_colon_line(trimmed, project_dir))
        {
            out.push(diag);
        }
    }
    out
}

fn parse_tsc_paren_line(line: &str, project_dir: &Path) -> Option<StructuredDiagnostic> {
    let (file_part, rest) = line.split_once('(')?;
    let (coords, after_paren) = rest.split_once("): ")?;
    let (line_str, col_str) = coords.split_once(',')?;
    let line_num: usize = line_str.trim().parse().ok()?;
    let col_num: usize = col_str.trim().parse().ok()?;
    let (severity, code, message) = parse_tsc_tail(after_paren)?;
    Some(StructuredDiagnostic {
        tool: "tsc".to_string(),
        severity,
        code,
        message,
        file: normalize_diag_path(file_part, project_dir),
        line: line_num.max(1),
        column: col_num.max(1),
        end_line: None,
        end_column: None,
        symbol: None,
        symbol_kind: None,
    })
}

fn parse_tsc_colon_line(line: &str, project_dir: &Path) -> Option<StructuredDiagnostic> {
    let (loc_part, after_dash) = line.split_once(" - ")?;
    let (file_and_line, col_str) = loc_part.rsplit_once(':')?;
    let (file_part, line_str) = file_and_line.rsplit_once(':')?;
    let line_num: usize = line_str.trim().parse().ok()?;
    let col_num: usize = col_str.trim().parse().ok()?;
    let (severity, code, message) = parse_tsc_tail(after_dash)?;
    Some(StructuredDiagnostic {
        tool: "tsc".to_string(),
        severity,
        code,
        message,
        file: normalize_diag_path(file_part, project_dir),
        line: line_num.max(1),
        column: col_num.max(1),
        end_line: None,
        end_column: None,
        symbol: None,
        symbol_kind: None,
    })
}

fn parse_tsc_tail(tail: &str) -> Option<(String, Option<String>, String)> {
    let (head, msg_part) = tail.split_once(": ")?;
    let mut tokens = head.split_whitespace();
    let sev_raw = tokens.next()?.to_ascii_lowercase();
    if !matches!(sev_raw.as_str(), "error" | "warning" | "message") {
        return None;
    }
    let severity = if sev_raw == "message" {
        "note".to_string()
    } else {
        sev_raw
    };
    let code = tokens.next().map(str::to_string);
    let message = msg_part.trim().to_string();
    if message.is_empty() {
        return None;
    }
    Some((severity, code, message))
}

/// Parse JSON array output from `ruff check --output-format=json`.
pub fn parse_ruff_json(raw: &str, project_dir: &Path) -> Vec<StructuredDiagnostic> {
    let trimmed = raw.trim();
    let json_slice = if let (Some(start), Some(end)) = (trimmed.find('['), trimmed.rfind(']'))
        && start <= end
    {
        &trimmed[start..=end]
    } else {
        return Vec::new();
    };
    let Ok(items) = serde_json::from_str::<Vec<Value>>(json_slice) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(file_raw) = item.get("filename").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(message) = item.get("message").and_then(|v| v.as_str()) else {
            continue;
        };
        let code = item
            .get("code")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let line = item
            .get("location")
            .and_then(|v| v.get("row"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as usize;
        let column = item
            .get("location")
            .and_then(|v| v.get("column"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as usize;
        let end_line = item
            .get("end_location")
            .and_then(|v| v.get("row"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let end_column = item
            .get("end_location")
            .and_then(|v| v.get("column"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let severity = match code.as_deref() {
            Some(c) if c.starts_with('E') || c.starts_with('F') => "error",
            _ => "warning",
        };
        out.push(StructuredDiagnostic {
            tool: "ruff".to_string(),
            severity: severity.to_string(),
            code,
            message: message.trim().to_string(),
            file: normalize_diag_path(file_raw, project_dir),
            line: line.max(1),
            column: column.max(1),
            end_line,
            end_column,
            symbol: None,
            symbol_kind: None,
        });
    }
    out
}

/// Parse structured diagnostics automatically or according to an explicit checker hint.
pub fn parse_auto(
    checker_hint: Option<&str>,
    raw: &str,
    project_dir: &Path,
) -> (&'static str, Vec<StructuredDiagnostic>) {
    match checker_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("cargo" | "rustc") => ("cargo", parse_cargo_json(raw, project_dir)),
        Some("tsc" | "typescript") => ("tsc", parse_tsc_output(raw, project_dir)),
        Some("ruff" | "python") => ("ruff", parse_ruff_json(raw, project_dir)),
        _ => {
            if raw.contains("\"compiler-message\"") {
                ("cargo", parse_cargo_json(raw, project_dir))
            } else if raw.trim_start().starts_with('[') && raw.contains("\"filename\"") {
                ("ruff", parse_ruff_json(raw, project_dir))
            } else if raw.contains("): error TS")
                || raw.contains(" - error TS")
                || raw.contains("): warning TS")
                || raw.contains(" - warning TS")
            {
                ("tsc", parse_tsc_output(raw, project_dir))
            } else {
                ("auto", Vec::new())
            }
        }
    }
}

/// Map each diagnostic's `(file, line, column)` to the narrowest enclosing AST symbol
/// using the SQLite `workspace_symbols` index first, then on-disk `tree-sitter` fallback.
pub fn enrich_diagnostics_with_symbols(
    conn: &Connection,
    workspace_id: &str,
    project_dir: &Path,
    diags: &mut [StructuredDiagnostic],
) {
    for d in diags.iter_mut() {
        let indexed = conn
            .prepare(
                "SELECT name, kind FROM workspace_symbols
                 WHERE workspace_id = ?1 AND path = ?2
                   AND start_line <= ?3 AND end_line >= ?3
                 ORDER BY (end_line - start_line) ASC, start_byte DESC
                 LIMIT 1",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_row(params![workspace_id, d.file, d.line as i64], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .ok()
            });

        if let Some((sym_name, sym_kind)) = indexed {
            d.symbol = Some(sym_name);
            d.symbol_kind = Some(sym_kind);
            continue;
        }

        let Some(lang) = AstLanguage::from_path(&d.file) else {
            continue;
        };
        let abs = project_dir.join(&d.file);
        let Ok(src) = fs::read_to_string(&abs) else {
            continue;
        };
        let byte_offset = line_col_to_byte_offset(&src, d.line, d.column);
        if let Ok(Some(sym)) = enclosing_symbol_in(&src, byte_offset, lang) {
            d.symbol = Some(sym.name);
            d.symbol_kind = Some(sym.kind.as_str().to_string());
        }
    }
}

fn line_col_to_byte_offset(src: &str, line_1based: usize, col_1based: usize) -> usize {
    let target_row = line_1based.saturating_sub(1);
    let target_col = col_1based.saturating_sub(1);
    let mut row = 0usize;
    let mut line_start = 0usize;
    for (idx, b) in src.bytes().enumerate() {
        if row == target_row {
            line_start = idx;
            break;
        }
        if b == b'\n' {
            row += 1;
            line_start = idx + 1;
        }
    }
    if row < target_row {
        return src.len();
    }
    let rest = &src[line_start..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    let line_slice = &rest[..line_end];
    let mut col_bytes = 0usize;
    for (c_idx, ch) in line_slice.chars().enumerate() {
        if c_idx >= target_col {
            break;
        }
        col_bytes += ch.len_utf8();
    }
    (line_start + col_bytes).min(src.len())
}

struct ChildReaper(Option<Child>);

impl Drop for ChildReaper {
    fn drop(&mut self) {
        if let Some(mut ch) = self.0.take() {
            // Best-effort cleanup of timed-out checker process so no zombie remains.
            mcp_studio_core::terminate_child(&mut ch);
        }
    }
}

/// Execute a workspace type-checker/linter from a strict allowlist (`cargo`, `tsc`, `ruff`)
/// with bounded output capture and timeout protection.
pub fn run_workspace_checker(
    project_dir: &Path,
    checker_opt: Option<&str>,
) -> Result<(&'static str, String), String> {
    let (chosen, mut cmd): (&'static str, Command) = match checker_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("cargo") => {
            let mut c = Command::new("cargo");
            c.args(["check", "--message-format=json", "--quiet"]);
            ("cargo", c)
        }
        Some("tsc") => {
            let mut c = Command::new("tsc");
            c.args(["--noEmit", "--pretty", "false"]);
            ("tsc", c)
        }
        Some("ruff") => {
            let mut c = Command::new("ruff");
            c.args(["check", "--output-format=json", "."]);
            ("ruff", c)
        }
        Some("auto") | None => {
            if project_dir.join("Cargo.toml").is_file() {
                let mut c = Command::new("cargo");
                c.args(["check", "--message-format=json", "--quiet"]);
                ("cargo", c)
            } else if project_dir.join("tsconfig.json").is_file() {
                let mut c = Command::new("tsc");
                c.args(["--noEmit", "--pretty", "false"]);
                ("tsc", c)
            } else if project_dir.join("pyproject.toml").is_file()
                || project_dir.join("ruff.toml").is_file()
            {
                let mut c = Command::new("ruff");
                c.args(["check", "--output-format=json", "."]);
                ("ruff", c)
            } else {
                return Err(
                    "no supported checker config found (expected Cargo.toml, tsconfig.json, or pyproject.toml/ruff.toml)"
                        .to_string(),
                );
            }
        }
        Some(other) => {
            return Err(format!(
                "unsupported checker '{other}': expected auto, cargo, tsc, or ruff"
            ));
        }
    };

    let mut child = cmd
        .current_dir(project_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {chosen} checker: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (tx_out, rx_out) = mpsc::channel();
    if let Some(out) = stdout_pipe {
        thread::spawn(move || {
            let mut buf = Vec::new();
            if let Err(e) = out
                .take(MAX_CHECKER_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf)
            {
                eprintln!("mcp-studio: failed reading diagnostics stdout: {e}");
            }
            if tx_out.send(buf).is_err() {
                // Caller timed out and dropped receiver.
            }
        });
    }

    let (tx_err, rx_err) = mpsc::channel();
    if let Some(err) = stderr_pipe {
        thread::spawn(move || {
            let mut buf = Vec::new();
            if let Err(e) = err
                .take((MAX_CHECKER_OUTPUT_BYTES / 2) as u64)
                .read_to_end(&mut buf)
            {
                eprintln!("mcp-studio: failed reading diagnostics stderr: {e}");
            }
            if tx_err.send(buf).is_err() {
                // Caller timed out and dropped receiver.
            }
        });
    }

    let mut guard = ChildReaper(Some(child));
    let deadline = Instant::now() + Duration::from_millis(DEFAULT_CHECKER_TIMEOUT_MS);
    while let Some(ch) = guard.0.as_mut() {
        match ch.try_wait() {
            Ok(Some(_)) => {
                guard.0.take();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(guard);
                    return Err(format!(
                        "{chosen} checker timed out after {DEFAULT_CHECKER_TIMEOUT_MS}ms"
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                drop(guard);
                return Err(format!("failed waiting on {chosen} checker: {e}"));
            }
        }
    }

    let mut combined = String::new();
    if let Ok(bytes) = rx_out.recv_timeout(Duration::from_millis(250)) {
        combined.push_str(&String::from_utf8_lossy(&bytes));
    }
    if let Ok(bytes) = rx_err.recv_timeout(Duration::from_millis(250)) {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&bytes));
    }
    Ok((chosen, combined))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_json_compiler_messages() {
        let sample = r#"{"reason":"compiler-artifact","target":{"name":"demo"}}
{"reason":"compiler-message","message":{"code":{"code":"E0308"},"level":"error","message":"mismatched types","spans":[{"file_name":"src/lib.rs","line_start":14,"line_end":14,"column_start":12,"column_end":19,"is_primary":true}]}}
{"reason":"compiler-message","message":{"code":null,"level":"warning","message":"unused variable: `x`","spans":[{"file_name":"src/lib.rs","line_start":8,"line_end":8,"column_start":9,"column_end":10,"is_primary":true}]}}"#;

        let diags = parse_cargo_json(sample, Path::new("/workspace"));
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].tool, "cargo");
        assert_eq!(diags[0].severity, "error");
        assert_eq!(diags[0].code.as_deref(), Some("E0308"));
        assert_eq!(diags[0].file, "src/lib.rs");
        assert_eq!(diags[0].line, 14);
        assert_eq!(diags[0].column, 12);
        assert_eq!(diags[1].severity, "warning");
        assert_eq!(diags[1].code, None);
    }

    #[test]
    fn parses_tsc_paren_and_colon_diagnostics() {
        let sample = "src/pricing.ts(22,10): error TS2322: Type 'string' is not assignable to type 'number'.\n\
                      src/checkout.ts:7:3 - warning TS6133: 'unused' is declared but its value is never read.\n";
        let diags = parse_tsc_output(sample, Path::new("/workspace"));
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].tool, "tsc");
        assert_eq!(diags[0].file, "src/pricing.ts");
        assert_eq!(diags[0].line, 22);
        assert_eq!(diags[0].column, 10);
        assert_eq!(diags[0].code.as_deref(), Some("TS2322"));
        assert_eq!(diags[1].file, "src/checkout.ts");
        assert_eq!(diags[1].line, 7);
        assert_eq!(diags[1].severity, "warning");
    }

    #[test]
    fn parses_ruff_json_diagnostics() {
        let sample = r#"[
          {
            "code": "F401",
            "message": "`os` imported but unused",
            "filename": "/workspace/scripts/build.py",
            "location": { "row": 3, "column": 8 },
            "end_location": { "row": 3, "column": 10 }
          }
        ]"#;
        let diags = parse_ruff_json(sample, Path::new("/workspace"));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].tool, "ruff");
        assert_eq!(diags[0].severity, "error");
        assert_eq!(diags[0].code.as_deref(), Some("F401"));
        assert_eq!(diags[0].file, "scripts/build.py");
        assert_eq!(diags[0].line, 3);
        assert_eq!(diags[0].column, 8);
    }
}
