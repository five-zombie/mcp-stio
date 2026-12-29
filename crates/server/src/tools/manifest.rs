//! Ticket workspace directory lookup, lock checks, scope matching, and manifest validation.

use std::path::PathBuf;

use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use std::collections::HashSet;

use mcp_studio_core::capability::EffortEstimate;
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::srp::{
    SrpFinding, SrpGateConfig, SrpGateMode, evaluate_grab_bag_file, evaluate_multi_verb_scope,
    evaluate_ticket_blast_radius,
};
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;
use mcp_studio_storage::tickets::TicketError;

use super::{fail, manifest_symbol_resolver};

pub(super) fn workspace_project_dir(
    conn: &rusqlite::Connection,
    workspace_id: &str,
) -> Result<Option<PathBuf>, ToolFailure> {
    mcp_studio_storage::workspaces::get(conn, workspace_id)
        .map(|opt| {
            opt.map(|w| w.project_dir)
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from)
        })
        .map_err(|e| {
            ToolFailure::new(
                "db_error",
                format!("failed to load workspace project_dir: {e}"),
            )
        })
}

pub(super) fn workspace_knowledge_dir(
    conn: &rusqlite::Connection,
    workspace_id: &str,
) -> Result<String, ToolFailure> {
    mcp_studio_storage::workspaces::get(conn, workspace_id)
        .map(|opt| {
            opt.map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
                .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string())
        })
        .map_err(|e| {
            ToolFailure::new(
                "db_error",
                format!("failed to load workspace knowledge_dir: {e}"),
            )
        })
}

pub(super) fn resolve_effective_file_targets(
    ticket: &repo::Ticket,
    args: &Value,
) -> Vec<domain::FileTarget> {
    let parsed = repo::parse_ticket_files(&ticket.files_json);
    if !parsed.is_empty() {
        return parsed;
    }
    let scope_entries = args
        .get("scope_json")
        .or_else(|| args.get("scope"))
        .map(parse_scope_entries)
        .unwrap_or_default();
    scope_entries
        .into_iter()
        .map(|path| domain::FileTarget {
            op: domain::FileOp::Update,
            path,
            symbol: None,
        })
        .collect()
}

pub(super) fn ensure_ticket_lock(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    ticket_id: &str,
    path: &str,
    symbol: &str,
) -> Result<(), ToolFailure> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT ticket_id FROM ticket_locks WHERE workspace_id = ?1 AND path = ?2 AND symbol = ?3",
            params![workspace_id, path, symbol],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
    if existing.as_deref() == Some(ticket_id) {
        return Ok(());
    }
    repo::add_lock(conn, workspace_id, ticket_id, path, symbol).map_err(|e| match e {
        TicketError::Duplicate(msg) => ToolFailure::new("lock_conflict", msg),
        other => fail(other),
    })
}

pub(super) fn verify_ticket_holds_lock(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    ticket_id: &str,
    path: &str,
    lock_symbol: &str,
) -> Result<(), ToolFailure> {
    // Check if ticket holds a whole-file lock `(path, "")` or matching symbol lock on `path`.
    let mut stmt = conn
        .prepare(
            "SELECT symbol FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2 AND path = ?3",
        )
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
    let rows = stmt
        .query_map(params![workspace_id, ticket_id, path], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
    let mut held_symbols: Vec<String> = Vec::new();
    for row in rows {
        held_symbols.push(row.map_err(|e| ToolFailure::new("db_error", e.to_string()))?);
    }

    if held_symbols.iter().any(|s| s.is_empty()) {
        return Ok(());
    }
    if !lock_symbol.is_empty() && held_symbols.iter().any(|s| s == lock_symbol) {
        return Ok(());
    }
    if lock_symbol.is_empty() && !held_symbols.is_empty() {
        // Symbol-locked files reject whole-file edits in VirtualEditorManager with a descriptive error.
        return Ok(());
    }
    Err(ToolFailure::new(
        "scope_denied",
        if lock_symbol.is_empty() {
            format!("ticket '{ticket_id}' does not hold a lock on '{path}'")
        } else {
            format!("ticket '{ticket_id}' does not hold a lock on '{path}#{lock_symbol}'")
        },
    ))
}

/// Truncate `text` safely at a UTF-8 character boundary within `max_chars` (`T-10.4`).
pub fn truncate_utf8_chars(text: &str, max_chars: usize) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_string(), false);
    }
    let suffix = format!("...[truncated to {max_chars} chars]");
    let keep = max_chars.saturating_sub(suffix.chars().count());
    let prefix: String = text.chars().take(keep).collect();
    (format!("{prefix}{suffix}"), true)
}

pub(super) fn parse_scope_entries(val: &Value) -> Vec<String> {
    match val {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => match serde_json::from_str::<Vec<String>>(s) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "invalid JSON string for scope entries; ignoring",
                        "error": e.to_string(),
                    })
                );
                Vec::new()
            }
        }
        .into_iter()
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect(),
        _ => Vec::new(),
    }
}

pub(super) fn path_in_scope(rel_path: &str, scope: &[String]) -> bool {
    let norm = rel_path.trim().trim_start_matches("./");
    for entry in scope {
        let e = entry.trim().trim_start_matches("./").trim_end_matches('/');
        if e.is_empty() {
            continue;
        }
        if e == "*" || norm == e || norm.starts_with(&format!("{e}/")) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)] // manifest validator receives workspace policy + AST context directly
pub(crate) fn validate_bugfix_manifest_targets(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
    targets: &[domain::FileTarget],
    ignored_paths: &[String],
    symbol_source_mode: &str,
    lsp_allowed: bool,
    trusted_dir_projects: &[PathBuf],
    tool_label: &str,
) -> Result<(), ToolFailure> {
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    for target in targets {
        if crate::virtual_editor::is_knowledges_path_in(&target.path, &kdir) {
            return Err(ToolFailure::new(
                "scope_denied",
                format!("{tool_label} files cannot include {kdir}/"),
            ));
        }
    }
    let Some(dir) = proj_dir else {
        return Ok(());
    };
    let enforce_trusted = !trusted_dir_projects.is_empty();
    let manifest_paths = domain::scope_paths_from_manifest(targets);
    let mode =
        mcp_studio_ast_engine::SymbolSourceMode::parse(symbol_source_mode).unwrap_or_default();
    use mcp_studio_ast_engine::SymbolSource;

    for target in targets {
        let safe_abs = mcp_studio_core::policy::resolve_safe_path(
            dir,
            &target.path,
            ignored_paths,
            enforce_trusted,
            trusted_dir_projects,
        )
        .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
        match target.op {
            domain::FileOp::Create => {
                if safe_abs.exists() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!(
                            "cannot create '{}': file already exists on disk",
                            target.path
                        ),
                    ));
                }
            }
            domain::FileOp::Update | domain::FileOp::Delete => {
                if !safe_abs.exists() {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("target file '{}' does not exist on disk", target.path),
                    ));
                }
                if let Some(ref sym) = target.symbol {
                    let src = std::fs::read_to_string(&safe_abs).map_err(|e| {
                        ToolFailure::new(
                            "io_error",
                            format!("failed to read '{}': {e}", target.path),
                        )
                    })?;
                    let resolver = manifest_symbol_resolver(mode, dir, &target.path, lsp_allowed);
                    let found = resolver
                        .find_definition(&src, sym)
                        .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                    if found.is_none() {
                        return Err(ToolFailure::new(
                            "symbol_not_found",
                            format!("symbol '{}' not found in '{}'", sym, target.path),
                        ));
                    }
                } else if target.op == domain::FileOp::Delete {
                    let dangling = crate::virtual_editor::find_dangling_rust_module_refs(
                        dir,
                        &target.path,
                        &manifest_paths,
                    );
                    if !dangling.is_empty() {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            format!(
                                "cannot delete '{}': active Rust module/import references remain at {} (include referring files in this ticket or remove references first)",
                                target.path,
                                dangling.join(", ")
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn normalize_ticket_knowledge_refs(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
    raw_refs: &[String],
) -> Result<Vec<String>, ToolFailure> {
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    let prefix = format!("{kdir}/");
    let mut normalized_refs = Vec::with_capacity(raw_refs.len());
    for r in raw_refs {
        if let Some(dir) = proj_dir {
            let (norm, _) = crate::knowledges::validate_ticket_knowledge_ref_in(dir, &kdir, r)
                .map_err(|e| ToolFailure::new("invalid_params", e))?;
            normalized_refs.push(norm);
        } else {
            let rest = r.strip_prefix(&prefix).unwrap_or("");
            if !r.starts_with(&prefix)
                || rest.trim().is_empty()
                || r.contains("..")
                || r.contains('\0')
                || r.contains('\\')
                || r.contains(".knl-data")
            {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("invalid_knowledge_ref: '{r}' must be a relative path under {kdir}/"),
                ));
            }
            normalized_refs.push(r.clone());
        }
    }
    Ok(normalized_refs)
}

const DEFAULT_REUSE_CANDIDATES_LIMIT: usize = 10;
const MAX_REUSE_TOKENS: usize = 12;
const MIN_REUSE_TOKEN_LEN: usize = 3;
const REUSE_STOP_WORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "with",
    "from",
    "into",
    "that",
    "this",
    "not",
    "new",
    "add",
    "fix",
    "set",
    "get",
    "run",
    "use",
    "via",
    "src",
    "lib",
    "mod",
    "pkg",
    "app",
    "cmd",
    "bin",
    "core",
    "file",
    "files",
    "code",
    "create",
    "update",
    "delete",
    "remove",
    "refactor",
    "implement",
    "build",
    "make",
    "test",
    "tests",
    "dan",
    "untuk",
    "yang",
    "dari",
    "dengan",
    "buat",
    "tambah",
    "perbaiki",
    "hapus",
    "ubah",
    "ganti",
    "kode",
    "baru",
    "pada",
    "ke",
    "di",
];

fn srp_finding_json(f: &SrpFinding) -> Value {
    json!({
        "rule": f.rule.as_str(),
        "severity": f.severity.as_str(),
        "target": f.target,
        "message": f.message,
        "actionable_fix": f.actionable_fix,
    })
}

/// Resolve the effective SRP gate configuration from `<knowledge_dir>/project-profile.md`,
/// with `mode` overridden by `<knowledge_dir>/workspace-gates.json` when present.
///
/// Missing profile/gate files fall back to [`SrpGateConfig::default()`] (`balanced`), while
/// unreadable, malformed, or invalid files fail closed with `profile_error`.
pub(super) fn load_effective_srp_config(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
) -> Result<SrpGateConfig, ToolFailure> {
    let Some(dir) = proj_dir else {
        return Ok(SrpGateConfig::default());
    };
    let mut cfg = match crate::knowledges::read_project_profile_in(dir, knowledge_dir) {
        Ok(Some(profile)) => profile.effective_srp_config(),
        Ok(None) => SrpGateConfig::default(),
        Err(e) => {
            return Err(ToolFailure::new(
                "profile_error",
                format!("failed to read project profile: {e}"),
            ));
        }
    };
    if let Some(gates) =
        crate::knowledges::read_workspace_gates_in(dir, knowledge_dir).map_err(|e| {
            ToolFailure::new(
                "profile_error",
                format!("failed to read workspace gates: {e}"),
            )
        })?
    {
        cfg.mode = gates.srp_gate;
    }
    Ok(cfg)
}

/// Resolve the unified workspace quality gates from `<knowledge_dir>/workspace-gates.json`
/// (with read-only fallback to `<knowledge_dir>/project-profile.md` for legacy workspaces).
///
/// Missing files fall back to [`mcp_studio_core::profile::WorkspaceGates::default()`]
/// (all toggleable quality gates ON; `commit_comment_required` & `auto_git_commit` are hard-locked per `D56`);
/// corrupt files fail closed with `profile_error`.
pub(super) fn load_effective_workspace_gates(
    proj_dir: Option<&std::path::Path>,
    knowledge_dir: &str,
) -> Result<mcp_studio_core::profile::WorkspaceGates, ToolFailure> {
    let Some(dir) = proj_dir else {
        return Ok(mcp_studio_core::profile::WorkspaceGates::default());
    };
    crate::knowledges::read_effective_workspace_gates_in(dir, knowledge_dir).map_err(|e| {
        ToolFailure::new(
            "profile_error",
            format!("failed to read workspace gates: {e}"),
        )
    })
}

/// Enforce `srp_grab_bag_file` on `op: "create"` targets in `balanced`/`strict` modes
/// and return non-blocking warnings otherwise (`FR-18.1`).
pub(super) fn check_ticket_create_srp_grab_bag(
    targets: &[domain::FileTarget],
    cfg: &SrpGateConfig,
) -> Result<Vec<Value>, ToolFailure> {
    let mut warnings = Vec::new();
    for target in targets {
        if target.op != domain::FileOp::Create {
            continue;
        }
        if let Some(finding) = evaluate_grab_bag_file(&target.path, cfg) {
            if finding.severity.is_blocking() {
                return Err(ToolFailure::new(
                    finding.rule.as_str(),
                    format!("{}. Fix: {}", finding.message, finding.actionable_fix),
                ));
            }
            warnings.push(srp_finding_json(&finding));
        }
    }
    Ok(warnings)
}

/// Evaluate `srp_ticket_blast_radius` (blocking in `strict` for `XS`/`S`/`M`) and
/// advisory-only `srp_multi_verb_scope` (`FR-18.8`).
pub(super) fn check_ticket_create_srp_scope(
    effort: EffortEstimate,
    file_count: usize,
    title: &str,
    description: &str,
    cfg: &SrpGateConfig,
) -> Result<Vec<Value>, ToolFailure> {
    let mut warnings = Vec::new();
    if let Some(finding) = evaluate_ticket_blast_radius(effort, file_count, cfg) {
        if finding.severity.is_blocking() {
            return Err(ToolFailure::new(
                finding.rule.as_str(),
                format!("{}. Fix: {}", finding.message, finding.actionable_fix),
            ));
        }
        warnings.push(srp_finding_json(&finding));
    }
    if let Some(finding) = evaluate_multi_verb_scope(title, description, cfg) {
        warnings.push(srp_finding_json(&finding));
    }
    Ok(warnings)
}

fn push_identifier_tokens(raw: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let mut push_one = |tok: &str| {
        if out.len() >= MAX_REUSE_TOKENS {
            return;
        }
        let lower = tok.trim().to_ascii_lowercase();
        if lower.chars().count() < MIN_REUSE_TOKEN_LEN
            || lower.chars().all(|c| c.is_ascii_digit())
            || REUSE_STOP_WORDS.contains(&lower.as_str())
        {
            return;
        }
        if seen.insert(lower.clone()) {
            out.push(lower);
        }
    };

    for segment in raw.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        let trimmed = segment.trim_matches('_');
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('_') {
            push_one(trimmed);
        }
        for snake_part in trimmed.split('_') {
            if snake_part.is_empty() {
                continue;
            }
            let mut word = String::new();
            let chars: Vec<char> = snake_part.chars().collect();
            for (i, &ch) in chars.iter().enumerate() {
                let starts_camel = i > 0
                    && ch.is_ascii_uppercase()
                    && (chars[i - 1].is_ascii_lowercase()
                        || chars[i - 1].is_ascii_digit()
                        || chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase()));
                if starts_camel && !word.is_empty() {
                    push_one(&word);
                    word.clear();
                }
                word.push(ch);
            }
            if !word.is_empty() {
                push_one(&word);
            }
        }
    }
}

/// Extract bounded normalized tokens from `op: "create"` targets, title, and first line of
/// description for proactive `reuse_candidates` lookup (`FR-18.2`).
pub(super) fn extract_reuse_tokens(
    title: &str,
    description: &str,
    targets: &[domain::FileTarget],
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for target in targets {
        if target.op != domain::FileOp::Create {
            continue;
        }
        if let Some(ref sym) = target.symbol {
            push_identifier_tokens(sym, &mut seen, &mut out);
        }
        let norm = target.path.replace('\\', "/");
        let file = norm.rsplit('/').next().unwrap_or(norm.as_str());
        let stem = file.rsplit_once('.').map_or(file, |(base, _)| base);
        push_identifier_tokens(stem, &mut seen, &mut out);
    }
    push_identifier_tokens(title, &mut seen, &mut out);
    if let Some(first_line) = description.lines().next() {
        push_identifier_tokens(first_line, &mut seen, &mut out);
    }
    out
}

/// Query proactive `reuse_candidates` strictly when `ticket.create` includes at least one
/// `op: "create"` target and `srp_gate_mode != Off` (`FR-18.2`).
pub(super) fn build_reuse_candidates_json(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    title: &str,
    description: &str,
    targets: &[domain::FileTarget],
    scope_paths: &[String],
    cfg: &SrpGateConfig,
) -> Result<Vec<Value>, ToolFailure> {
    if cfg.mode == SrpGateMode::Off || !targets.iter().any(|t| t.op == domain::FileOp::Create) {
        return Ok(Vec::new());
    }
    let tokens = extract_reuse_tokens(title, description, targets);
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let hits = mcp_studio_storage::symbol_index::find_reuse_candidates(
        conn,
        workspace_id,
        &tokens,
        scope_paths,
        DEFAULT_REUSE_CANDIDATES_LIMIT,
    )
    .map_err(|e| ToolFailure::new("db_error", format!("failed to query reuse candidates: {e}")))?;
    Ok(hits
        .into_iter()
        .map(|sym| {
            json!({
                "path": sym.path,
                "name": sym.name,
                "kind": sym.kind,
                "line": sym.start_line,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p1_verify_ticket_holds_lock_returns_db_error_when_query_fails() {
        let conn = rusqlite::Connection::open_in_memory().expect("open in-memory sqlite");
        let err = verify_ticket_holds_lock(&conn, "ws-dev-0001", "t-1", "src/lib.rs", "")
            .expect_err("missing ticket_locks table must return db_error, not scope_denied");
        assert_eq!(err.code, "db_error");
    }
}
