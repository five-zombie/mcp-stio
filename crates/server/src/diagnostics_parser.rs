//! Structured compiler & linter diagnostics parser (`T-15.4` / `D37` / `I2-B.3`).
//!
//! Parses structured outputs from `cargo check --message-format=json`,
//! `tsc --noEmit`, `ruff check --output-format=json`, and Go (`go build ./...`
//! and `go vet ./...`) into concise `(file, line, column, symbol)` records for
//! `ticket.check`.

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
const GO_VET_SECTION_MARKER: &str = "# [go-vet]";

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

/// Read the `module <path>` declaration from `<project_dir>/go.mod` if present.
fn read_go_module_path(project_dir: &Path) -> Option<String> {
    let content = fs::read_to_string(project_dir.join("go.mod")).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("module ") {
            let module_path = rest.split_whitespace().next()?.trim_matches('"');
            if !module_path.is_empty() {
                return Some(module_path.to_string());
            }
        }
    }
    None
}

/// Resolve a Go package import path + source filename (from an import-cycle chain)
/// to a workspace-relative path when it exists inside `project_dir`.
fn resolve_go_cycle_file(
    pkg: &str,
    from_file: Option<&str>,
    module_path: Option<&str>,
    project_dir: &Path,
) -> String {
    if let (Some(file_name), Some(mod_path)) = (from_file, module_path) {
        let candidate = if pkg == mod_path {
            file_name.to_string()
        } else if let Some(rel_pkg) = pkg.strip_prefix(mod_path).and_then(|s| s.strip_prefix('/')) {
            format!("{rel_pkg}/{file_name}")
        } else {
            String::new()
        };
        if !candidate.is_empty() && project_dir.join(&candidate).is_file() {
            return normalize_diag_path(&candidate, project_dir);
        }
    }
    "go.mod".to_string()
}

/// Parse a single Go compiler/vet diagnostic line:
/// - `pkg/b.go:3:16: cannot use "bad" ...`
/// - `pkg/b.go:3: syntax error: ...`
fn parse_go_file_line(
    line: &str,
    project_dir: &Path,
    severity: &str,
    code: &str,
) -> Option<StructuredDiagnostic> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let go_idx = trimmed.find(".go:")?;
    let file_part = trimmed[..go_idx + 3].trim();
    if file_part.is_empty() || file_part.contains(' ') {
        return None;
    }
    let rest = &trimmed[go_idx + 4..];
    let (coords, msg_part) = rest.split_once(": ")?;
    let message = msg_part.trim();
    if message.is_empty() {
        return None;
    }
    let (line_num, col_num) = if let Some((l_str, c_str)) = coords.split_once(':') {
        let l: usize = l_str.trim().parse().ok()?;
        let c: usize = c_str.trim().parse().ok()?;
        (l, c)
    } else {
        let l: usize = coords.trim().parse().ok()?;
        (l, 1)
    };
    Some(StructuredDiagnostic {
        tool: "go".to_string(),
        severity: severity.to_string(),
        code: Some(code.to_string()),
        message: message.to_string(),
        file: normalize_diag_path(file_part, project_dir),
        line: line_num.max(1),
        column: col_num.max(1),
        end_line: None,
        end_column: None,
        symbol: None,
        symbol_kind: None,
    })
}

/// Parse `go build ./...` and `go vet ./...` output into structured diagnostics (`I2-B.3`).
/// Handles standard `file.go:line:col: message` lines, multi-line `import cycle not allowed`
/// chains, and package-level Go build errors.
pub fn parse_go_output(raw: &str, project_dir: &Path) -> Vec<StructuredDiagnostic> {
    let mut out = Vec::new();
    let module_path = read_go_module_path(project_dir);
    let lines: Vec<&str> = raw.lines().collect();
    let mut idx = 0usize;
    let mut in_vet = false;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }
        if trimmed == GO_VET_SECTION_MARKER {
            in_vet = true;
            idx += 1;
            continue;
        }
        if trimmed.starts_with('#') {
            idx += 1;
            continue;
        }

        // Multi-line import cycle block emitted by `go build` / `go vet`:
        //   package example.com/mod/a
        //   	imports example.com/mod/b from a.go
        //   	imports example.com/mod/a from b.go: import cycle not allowed
        if let Some(root_pkg) = trimmed
            .strip_prefix("package ")
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains(' '))
        {
            let mut chain: Vec<String> = vec![root_pkg.to_string()];
            let mut first_from_file: Option<String> = None;
            let mut is_cycle = false;
            let mut j = idx + 1;
            while j < lines.len() {
                let sub = lines[j];
                let sub_trimmed = sub.trim();
                let is_indented_import = (sub.starts_with('\t') || sub.starts_with("  "))
                    && sub_trimmed.starts_with("imports ");
                if !is_indented_import {
                    break;
                }
                if sub_trimmed.contains("import cycle not allowed") {
                    is_cycle = true;
                }
                let clean = sub_trimmed
                    .strip_prefix("imports ")
                    .unwrap_or(sub_trimmed)
                    .split(": import cycle not allowed")
                    .next()
                    .unwrap_or(sub_trimmed)
                    .trim();
                if first_from_file.is_none()
                    && let Some((_, from_part)) = clean.split_once(" from ")
                {
                    let fname = from_part.trim();
                    if !fname.is_empty() {
                        first_from_file = Some(fname.to_string());
                    }
                }
                if !clean.is_empty() {
                    chain.push(clean.to_string());
                }
                j += 1;
            }
            if is_cycle {
                let file = resolve_go_cycle_file(
                    root_pkg,
                    first_from_file.as_deref(),
                    module_path.as_deref(),
                    project_dir,
                );
                out.push(StructuredDiagnostic {
                    tool: "go".to_string(),
                    severity: "error".to_string(),
                    code: Some("import_cycle".to_string()),
                    message: format!("import cycle not allowed: {}", chain.join(" -> ")),
                    file,
                    line: 1,
                    column: 1,
                    end_line: None,
                    end_column: None,
                    symbol: None,
                    symbol_kind: None,
                });
                idx = j;
                continue;
            }
        }

        if trimmed.contains("import cycle not allowed") {
            out.push(StructuredDiagnostic {
                tool: "go".to_string(),
                severity: "error".to_string(),
                code: Some("import_cycle".to_string()),
                message: trimmed.to_string(),
                file: "go.mod".to_string(),
                line: 1,
                column: 1,
                end_line: None,
                end_column: None,
                symbol: None,
                symbol_kind: None,
            });
            idx += 1;
            continue;
        }

        let (severity, code) = if in_vet {
            ("warning", "go_vet")
        } else {
            ("error", "go_build")
        };
        if let Some(diag) = parse_go_file_line(trimmed, project_dir, severity, code) {
            out.push(diag);
            idx += 1;
            continue;
        }

        if trimmed.starts_with("go: ")
            || trimmed.contains("cannot find package")
            || trimmed.contains("found packages ")
            || trimmed.contains("no Go files in ")
            || trimmed.contains("build constraints exclude all Go files")
        {
            out.push(StructuredDiagnostic {
                tool: "go".to_string(),
                severity: "error".to_string(),
                code: Some("go_build".to_string()),
                message: trimmed.to_string(),
                file: "go.mod".to_string(),
                line: 1,
                column: 1,
                end_line: None,
                end_column: None,
                symbol: None,
                symbol_kind: None,
            });
        }

        idx += 1;
    }

    out
}

fn looks_like_go_output(raw: &str, project_dir: &Path) -> bool {
    raw.contains(GO_VET_SECTION_MARKER)
        || raw.contains("import cycle not allowed")
        || raw
            .lines()
            .any(|l| parse_go_file_line(l, project_dir, "error", "go_build").is_some())
}

/// Parse `gdlint` (`path/to/file.gd:12: Error: message (rule-name)`) and Godot
/// `--check-only` (`ERROR: ... At: res://path/to/file.gd:12`) diagnostics.
pub fn parse_gdscript_output(raw: &str, project_dir: &Path) -> Vec<StructuredDiagnostic> {
    let mut out = Vec::new();
    let mut pending_godot_msg: Option<(&str, String)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Godot CLI: "ERROR: ..." / "WARNING: ..." followed by "At: res://foo.gd:12"
        if let Some(rest) = trimmed.strip_prefix("ERROR:") {
            pending_godot_msg = Some(("error", rest.trim().to_string()));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("WARNING:") {
            pending_godot_msg = Some(("warning", rest.trim().to_string()));
            continue;
        }
        if let Some((sev, msg)) = pending_godot_msg.take() {
            if let Some(at_rest) = trimmed.strip_prefix("At: ") {
                let loc = at_rest
                    .trim()
                    .strip_prefix("res://")
                    .unwrap_or(at_rest.trim());
                if let Some((file_part, line_str)) = loc.rsplit_once(':')
                    && let Ok(line_num) = line_str.trim().parse::<usize>()
                    && !file_part.trim().is_empty()
                {
                    out.push(StructuredDiagnostic {
                        tool: "godot".to_string(),
                        file: normalize_diag_path(file_part.trim(), project_dir),
                        line: line_num,
                        column: 1,
                        end_line: None,
                        end_column: None,
                        severity: sev.to_string(),
                        code: Some("godot_check".to_string()),
                        message: msg,
                        symbol: None,
                        symbol_kind: None,
                    });
                    continue;
                }
            }
        }

        // gdlint: "player.gd:12: Error: message (rule-name)"
        if let Some((file_part, rest)) = trimmed.split_once(':')
            && file_part.trim().ends_with(".gd")
            && let Some((line_str, tail)) = rest.split_once(':')
            && let Ok(line_num) = line_str.trim().parse::<usize>()
        {
            let tail = tail.trim();
            let (severity, msg_raw) = if let Some(m) = tail.strip_prefix("Error:") {
                ("error", m.trim())
            } else if let Some(m) = tail.strip_prefix("Warning:") {
                ("warning", m.trim())
            } else {
                ("error", tail)
            };
            let (message, code) = if let Some(open) = msg_raw.rfind(" (")
                && msg_raw.ends_with(')')
            {
                let rule = &msg_raw[open + 2..msg_raw.len() - 1];
                let msg = msg_raw[..open].trim();
                (msg.to_string(), Some(rule.to_string()))
            } else {
                (msg_raw.to_string(), Some("gdlint".to_string()))
            };
            out.push(StructuredDiagnostic {
                tool: "gdlint".to_string(),
                file: normalize_diag_path(file_part.trim(), project_dir),
                line: line_num,
                column: 1,
                end_line: None,
                end_column: None,
                severity: severity.to_string(),
                code,
                message,
                symbol: None,
                symbol_kind: None,
            });
        }
    }

    out
}

fn looks_like_gdscript_output(raw: &str) -> bool {
    raw.contains("res://") && (raw.contains(".gd:") || raw.contains("At: res://"))
        || raw
            .lines()
            .any(|l| l.contains(".gd:") && (l.contains("Error:") || l.contains("Warning:")))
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
        Some("go" | "golang") => ("go", parse_go_output(raw, project_dir)),
        Some("gdlint" | "gdscript" | "godot") => {
            ("gdlint", parse_gdscript_output(raw, project_dir))
        }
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
            } else if looks_like_go_output(raw, project_dir) {
                ("go", parse_go_output(raw, project_dir))
            } else if looks_like_gdscript_output(raw) {
                ("gdlint", parse_gdscript_output(raw, project_dir))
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

fn run_command_bounded(
    chosen: &str,
    cmd: &mut Command,
    project_dir: &Path,
    timeout_ms: u64,
) -> Result<(bool, String), String> {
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
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut succeeded = false;
    while let Some(ch) = guard.0.as_mut() {
        match ch.try_wait() {
            Ok(Some(status)) => {
                succeeded = status.success();
                guard.0.take();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(guard);
                    return Err(format!("{chosen} checker timed out after {timeout_ms}ms"));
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
    Ok((succeeded, combined))
}

fn go_build_null_output() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// Run `go build -o <null> ./...` followed by `go vet ./...` when the build succeeds (`I2-B.3`).
/// Writing build outputs to the OS null device avoids leaving compiled binaries in `project_dir`.
fn run_go_checker(project_dir: &Path) -> Result<(&'static str, String), String> {
    let started = Instant::now();
    let mut build_cmd = Command::new("go");
    build_cmd.args(["build", "-o", go_build_null_output(), "./..."]);
    let (build_ok, build_out) = run_command_bounded(
        "go",
        &mut build_cmd,
        project_dir,
        DEFAULT_CHECKER_TIMEOUT_MS,
    )?;
    if !build_ok {
        return Ok(("go", build_out));
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let remaining_ms = DEFAULT_CHECKER_TIMEOUT_MS
        .saturating_sub(elapsed_ms)
        .max(5_000);
    let mut vet_cmd = Command::new("go");
    vet_cmd.args(["vet", "./..."]);
    let (_, vet_out) = run_command_bounded("go", &mut vet_cmd, project_dir, remaining_ms)?;

    let mut combined = build_out;
    if !vet_out.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(GO_VET_SECTION_MARKER);
        combined.push('\n');
        combined.push_str(&vet_out);
    }
    Ok(("go", combined))
}

/// Execute a workspace type-checker/linter from a strict allowlist (`cargo`, `tsc`, `ruff`, `go`)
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
        Some("go" | "golang") => {
            return run_go_checker(project_dir);
        }
        Some("gdlint" | "gdscript" | "godot") => {
            let mut c = Command::new("gdlint");
            c.args(["."]);
            ("gdlint", c)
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
            } else if project_dir.join("go.mod").is_file() {
                return run_go_checker(project_dir);
            } else if project_dir.join("project.godot").is_file() {
                let mut c = Command::new("gdlint");
                c.args(["."]);
                ("gdlint", c)
            } else {
                return Err(
                    "no supported checker config found (expected Cargo.toml, tsconfig.json, pyproject.toml/ruff.toml, go.mod, or project.godot)"
                        .to_string(),
                );
            }
        }
        Some(other) => {
            return Err(format!(
                "unsupported checker '{other}': expected auto, cargo, tsc, ruff, go, or gdlint"
            ));
        }
    };

    let (_, combined) =
        run_command_bounded(chosen, &mut cmd, project_dir, DEFAULT_CHECKER_TIMEOUT_MS)?;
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

    #[test]
    fn i2_b3_parses_go_build_vet_and_import_cycle_diagnostics() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-diag-go-parse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("a")).unwrap();
        fs::write(dir.join("go.mod"), "module example.com/demo\n\ngo 1.22\n").unwrap();
        fs::write(dir.join("a/a.go"), "package a\n").unwrap();

        let sample = "# example.com/demo/pkg\n\
pkg/b.go:3:16: cannot use \"bad\" (untyped string constant) as int value in argument to Helper\n\
package example.com/demo/a\n\
\timports example.com/demo/b from a.go\n\
\timports example.com/demo/a from b.go: import cycle not allowed\n\
# [go-vet]\n\
pkg/foo.go:4:14: fmt.Printf format %d has arg \"x\" of wrong type string\n";

        let (tool, diags) = parse_auto(None, sample, &dir);
        assert_eq!(tool, "go");
        assert_eq!(diags.len(), 3);

        assert_eq!(diags[0].tool, "go");
        assert_eq!(diags[0].severity, "error");
        assert_eq!(diags[0].code.as_deref(), Some("go_build"));
        assert_eq!(diags[0].file, "pkg/b.go");
        assert_eq!(diags[0].line, 3);
        assert_eq!(diags[0].column, 16);

        assert_eq!(diags[1].tool, "go");
        assert_eq!(diags[1].severity, "error");
        assert_eq!(diags[1].code.as_deref(), Some("import_cycle"));
        assert_eq!(diags[1].file, "a/a.go");
        assert!(diags[1].message.contains("import cycle not allowed"));

        assert_eq!(diags[2].tool, "go");
        assert_eq!(diags[2].severity, "warning");
        assert_eq!(diags[2].code.as_deref(), Some("go_vet"));
        assert_eq!(diags[2].file, "pkg/foo.go");
        assert_eq!(diags[2].line, 4);
        assert_eq!(diags[2].column, 14);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn i2_b3_run_workspace_checker_go_detects_clean_vet_and_cycle_without_stray_binaries() {
        let base = std::env::temp_dir().join(format!(
            "mcp-diag-go-run-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        // 1. Clean single-main Go project: `checker=auto` detects `go.mod`, passes, and writes no binary.
        let clean = base.join("clean");
        fs::create_dir_all(&clean).unwrap();
        fs::write(
            clean.join("go.mod"),
            "module example.com/clean\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            clean.join("main.go"),
            "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"ok\") }\n",
        )
        .unwrap();
        let (tool, out) = run_workspace_checker(&clean, Some("auto")).unwrap();
        assert_eq!(tool, "go");
        assert!(parse_go_output(&out, &clean).is_empty(), "out={out}");
        assert!(
            !clean.join("clean").exists() && !clean.join("clean.exe").exists(),
            "go build checker must not leave compiled binaries inside workspace"
        );

        // 2. Import cycle: detected by both `auto` and explicit `go`.
        let cycle = base.join("cycle");
        fs::create_dir_all(cycle.join("a")).unwrap();
        fs::create_dir_all(cycle.join("b")).unwrap();
        fs::write(cycle.join("go.mod"), "module example.com/cyc\n\ngo 1.22\n").unwrap();
        fs::write(
            cycle.join("a/a.go"),
            "package a\nimport \"example.com/cyc/b\"\nfunc A() int { return b.B() }\n",
        )
        .unwrap();
        fs::write(
            cycle.join("b/b.go"),
            "package b\nimport \"example.com/cyc/a\"\nfunc B() int { return a.A() }\n",
        )
        .unwrap();
        let (tool_c, out_c) = run_workspace_checker(&cycle, Some("go")).unwrap();
        assert_eq!(tool_c, "go");
        let diags_c = parse_go_output(&out_c, &cycle);
        assert!(
            !diags_c.is_empty(),
            "expected cycle diagnostic, out={out_c}"
        );
        assert_eq!(diags_c[0].code.as_deref(), Some("import_cycle"));

        // 3. `go vet` finding on buildable code.
        let vet_ws = base.join("vet");
        fs::create_dir_all(vet_ws.join("pkg")).unwrap();
        fs::write(
            vet_ws.join("go.mod"),
            "module example.com/vetws\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            vet_ws.join("pkg/foo.go"),
            "package pkg\nimport \"fmt\"\nfunc Foo() {\n\tfmt.Printf(\"%d\", \"not-int\")\n}\n",
        )
        .unwrap();
        let (tool_v, out_v) = run_workspace_checker(&vet_ws, Some("auto")).unwrap();
        assert_eq!(tool_v, "go");
        let diags_v = parse_go_output(&out_v, &vet_ws);
        assert!(
            !diags_v.is_empty(),
            "expected go vet diagnostic, out={out_v}"
        );
        assert_eq!(diags_v[0].severity, "warning");
        assert_eq!(diags_v[0].code.as_deref(), Some("go_vet"));
        assert_eq!(diags_v[0].file, "pkg/foo.go");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn t_sh_15d_parses_gdlint_and_godot_check_diagnostics() {
        let proj = Path::new("/tmp/godot_demo");
        let raw_gdlint = "\
scripts/player.gd:14: Error: Line is longer than 100 characters (max-line-length)\n\
scripts/hud.gd:7: Warning: Unused argument 'delta' (unused-argument)\n";
        let (tool, diags) = parse_auto(None, raw_gdlint, proj);
        assert_eq!(tool, "gdlint");
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].file, "scripts/player.gd");
        assert_eq!(diags[0].line, 14);
        assert_eq!(diags[0].severity, "error");
        assert_eq!(diags[0].code.as_deref(), Some("max-line-length"));
        assert_eq!(diags[1].file, "scripts/hud.gd");
        assert_eq!(diags[1].line, 7);
        assert_eq!(diags[1].severity, "warning");
        assert_eq!(diags[1].code.as_deref(), Some("unused-argument"));

        let raw_godot = "\
ERROR: Parse Error: Identifier \"GameState\" not declared in the current scope.\n\
   At: res://scripts/ui.gd:22\n";
        let (tool2, diags2) = parse_auto(Some("godot"), raw_godot, proj);
        assert_eq!(tool2, "gdlint");
        assert_eq!(diags2.len(), 1);
        assert_eq!(diags2[0].file, "scripts/ui.gd");
        assert_eq!(diags2[0].line, 22);
        assert_eq!(diags2[0].severity, "error");
        assert_eq!(diags2[0].code.as_deref(), Some("godot_check"));
    }
}
