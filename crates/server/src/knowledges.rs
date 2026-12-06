//! `.knowledges/` canonical path guard, ticket-delete auto-sync (D27),
//! planning-first artifact check (D22), and dedicated MCP tools
//! (`knowledge.list`, `knowledge.read`, `knowledge.write`, D28 / T-9.5).
//!
//! All file reads and writes are strictly confined to `<project_dir>/.knowledges/`
//! using canonical path checks and symlink-escape protection.

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use mcp_studio_storage::tickets::Ticket;

const KNOWLEDGES_DIR: &str = ".knowledges";
const TICKET_HISTORY_REL: &str = ".knowledges/ticket-history.md";
const MAX_KNOWLEDGE_READ_BYTES: usize = 512 * 1024;
const MAX_KNOWLEDGE_WRITE_BYTES: usize = 512 * 1024;

/// Validate a `knowledge_refs` entry on `ticket.create` (D27):
/// - Must start with `.knowledges/`
/// - Must be relative, free of `..`, NUL, or backslashes
/// - Target file must exist on disk and reside strictly inside canonical `<project_dir>/.knowledges/`.
pub fn validate_ticket_knowledge_ref(
    project_dir: &Path,
    raw_ref: &str,
) -> Result<(String, PathBuf), String> {
    let trimmed = raw_ref.trim();
    if !trimmed.starts_with(".knowledges/") {
        return Err(format!(
            "knowledge_ref '{trimmed}' must be relative and start with '.knowledges/'"
        ));
    }
    resolve_knowledge_path(project_dir, trimmed, true)
}

/// Resolve a path within `<project_dir>/.knowledges/` (accepts either `.knowledges/foo.md`
/// or `foo.md`). Rejects traversal, absolute paths, and symlink escapes.
pub fn resolve_knowledge_path(
    project_dir: &Path,
    raw_path: &str,
    must_exist: bool,
) -> Result<(String, PathBuf), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err("invalid knowledge path".to_string());
    }
    let rel_under_knl = trimmed.strip_prefix(".knowledges/").unwrap_or(trimmed);
    let p = Path::new(rel_under_knl);
    if p.is_absolute() {
        return Err("knowledge path must be relative".to_string());
    }

    let mut clean_rel = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                if seg == ".knl-data" {
                    return Err("access to internal .knl-data directory is forbidden".to_string());
                }
                clean_rel.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal in knowledge path is rejected".to_string());
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err("knowledge path must point to a file inside .knowledges/".to_string());
    }

    let canon_project =
        fs::canonicalize(project_dir).map_err(|e| format!("project_dir is not accessible: {e}"))?;
    let knl_dir = canon_project.join(KNOWLEDGES_DIR);

    if must_exist {
        if !knl_dir.exists() {
            return Err("workspace does not have a .knowledges/ directory".to_string());
        }
    } else if !knl_dir.exists() {
        fs::create_dir_all(&knl_dir)
            .map_err(|e| format!("failed to create .knowledges/ directory: {e}"))?;
    }

    let canon_knl = fs::canonicalize(&knl_dir)
        .map_err(|e| format!("failed to canonicalize .knowledges/: {e}"))?;
    if !canon_knl.starts_with(&canon_project) || !canon_knl.is_dir() {
        return Err(".knowledges/ escapes project_dir boundary".to_string());
    }

    // Walk every existing component to catch symlinks escaping `<project_dir>/.knowledges/`.
    let mut cur = canon_knl.clone();
    let mut remaining = Vec::new();
    let mut missing = false;
    for comp in clean_rel.components() {
        let Component::Normal(seg) = comp else {
            return Err("path traversal in knowledge path is rejected".to_string());
        };
        if missing {
            remaining.push(seg.to_os_string());
            continue;
        }
        let next = cur.join(seg);
        match fs::symlink_metadata(&next) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    let resolved = fs::canonicalize(&next)
                        .map_err(|_| "symlink escaping .knowledges/ is rejected".to_string())?;
                    if !resolved.starts_with(&canon_knl) {
                        return Err("symlink escaping .knowledges/ is rejected".to_string());
                    }
                    cur = resolved;
                } else {
                    cur = next;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if must_exist {
                    return Err(format!(
                        "knowledge file '.knowledges/{}' does not exist",
                        clean_rel.to_string_lossy()
                    ));
                }
                missing = true;
                remaining.push(seg.to_os_string());
            }
            Err(e) => return Err(format!("failed to inspect knowledge path: {e}")),
        }
    }

    let mut final_path = if cur.exists() {
        fs::canonicalize(&cur).map_err(|e| format!("failed to canonicalize target: {e}"))?
    } else {
        cur
    };
    if !final_path.starts_with(&canon_knl) {
        return Err("target escapes .knowledges/ boundary".to_string());
    }
    for seg in remaining {
        final_path.push(seg);
    }
    if must_exist && !final_path.is_file() {
        return Err(format!(
            "knowledge ref '.knowledges/{}' is not a regular file",
            clean_rel.to_string_lossy()
        ));
    }

    let normalized = format!(
        "{KNOWLEDGES_DIR}/{}",
        clean_rel.to_string_lossy().replace('\\', "/")
    );
    Ok((normalized, final_path))
}

/// Returns `true` when `<project_dir>/.knowledges/` contains at least one `.md` file
/// outside internal `.knl-data` (used by the D22 planning-first gate).
pub fn has_planning_artifacts(project_dir: &Path) -> bool {
    match list_knowledge_files(project_dir) {
        Ok(files) => files.iter().any(|f| f.ends_with(".md")),
        Err(_) => false,
    }
}

/// List all files inside `<project_dir>/.knowledges/` (excluding `.knl-data/`).
pub fn list_knowledge_files(project_dir: &Path) -> Result<Vec<String>, String> {
    let canon_project =
        fs::canonicalize(project_dir).map_err(|e| format!("project_dir is not accessible: {e}"))?;
    let knl_dir = canon_project.join(KNOWLEDGES_DIR);
    if !knl_dir.exists() {
        return Ok(Vec::new());
    }
    let canon_knl = fs::canonicalize(&knl_dir)
        .map_err(|e| format!("failed to canonicalize .knowledges/: {e}"))?;
    if !canon_knl.starts_with(&canon_project) || !canon_knl.is_dir() {
        return Err(".knowledges/ escapes project_dir boundary".to_string());
    }

    let mut out = Vec::new();
    collect_files(&canon_knl, &canon_knl, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("failed to read directory: {e}"))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == ".knl-data" {
            continue;
        }
        let path = entry.path();
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        if md.file_type().is_symlink() {
            let Ok(resolved) = fs::canonicalize(&path) else {
                continue;
            };
            if !resolved.starts_with(root) {
                continue;
            }
            if resolved.is_dir() {
                collect_files(root, &resolved, out)?;
            } else if resolved.is_file()
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.push(format!(
                    "{KNOWLEDGES_DIR}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                ));
            }
        } else if md.is_dir() {
            collect_files(root, &path, out)?;
        } else if md.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(format!(
                "{KNOWLEDGES_DIR}/{}",
                rel.to_string_lossy().replace('\\', "/")
            ));
        }
    }
    Ok(())
}

/// Read a document inside `<project_dir>/.knowledges/`.
pub fn read_knowledge_file(project_dir: &Path, raw_path: &str) -> Result<(String, String), String> {
    let (norm, path) = resolve_knowledge_path(project_dir, raw_path, true)?;
    let bytes = fs::read(&path).map_err(|e| format!("failed to read {norm}: {e}"))?;
    if bytes.len() > MAX_KNOWLEDGE_READ_BYTES {
        return Err(format!("{norm} exceeds {MAX_KNOWLEDGE_READ_BYTES} bytes"));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{norm} is not valid UTF-8"))?;
    Ok((norm, text))
}

/// Write or append a document strictly inside `<project_dir>/.knowledges/` (T-9.5).
/// Detects whether `knl-view` is available in `PATH` and returns sync guidance.
pub fn write_knowledge_file(
    project_dir: &Path,
    raw_path: &str,
    content: &str,
    append: bool,
) -> Result<Value, String> {
    if content.len() > MAX_KNOWLEDGE_WRITE_BYTES {
        return Err(format!("content exceeds {MAX_KNOWLEDGE_WRITE_BYTES} bytes"));
    }
    let (norm, path) = resolve_knowledge_path(project_dir, raw_path, false)?;
    let final_content = if append && path.exists() {
        let mut existing =
            fs::read_to_string(&path).map_err(|e| format!("failed to read {norm}: {e}"))?;
        if !existing.is_empty() && !existing.ends_with('\n') {
            existing.push('\n');
        }
        existing.push_str(content);
        existing
    } else {
        content.to_string()
    };

    atomic_write(&path, final_content.as_bytes())?;
    let knl_view = is_knl_view_installed();
    Ok(json!({
        "path": norm,
        "bytes": final_content.len(),
        "append": append,
        "knl_view_detected": knl_view,
        "sync_hint": if knl_view {
            "knl-view detected in PATH; run `knl-view sources sync` after finishing edits."
        } else {
            "knowledge file written directly under .knowledges/."
        }
    }))
}

/// Auto-write ticket completion/deletion status and reason to every referenced
/// `.knowledges` document (`## Ticket Log`) plus `.knowledges/ticket-history.md` (D27).
pub fn sync_ticket_delete_to_knowledges(
    project_dir: &Path,
    ticket: &Ticket,
    actor_label: &str,
    final_status: &str,
    reason: &str,
    now_ms: i64,
) -> Result<Vec<String>, String> {
    let ts = format_utc_iso(now_ms);
    let safe_reason = reason.replace(['\r', '\n'], " ");
    let safe_title = ticket.title.replace(['\r', '\n'], " ");
    let log_line = format!(
        "- `{ts}` | `{}` | **{}** | status: `{final_status}` | by: `{actor_label}` | reason: {safe_reason}\n",
        ticket.id, safe_title
    );

    let refs: Vec<String> = serde_json::from_str(&ticket.knowledge_refs_json).unwrap_or_default();
    let mut updated = Vec::new();

    for r in &refs {
        let (norm, path) = validate_ticket_knowledge_ref(project_dir, r)?;
        let mut doc = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read referenced doc '{norm}': {e}"))?;
        if !doc.ends_with('\n') && !doc.is_empty() {
            doc.push('\n');
        }
        if !doc.contains("\n## Ticket Log") && !doc.starts_with("## Ticket Log") {
            if !doc.is_empty() {
                doc.push('\n');
            }
            doc.push_str("## Ticket Log\n\n");
        }
        doc.push_str(&log_line);
        atomic_write(&path, doc.as_bytes())?;
        updated.push(norm);
    }

    // Always append chronological archive entry to `.knowledges/ticket-history.md`.
    let (hist_norm, hist_path) = resolve_knowledge_path(project_dir, TICKET_HISTORY_REL, false)?;
    let mut hist = if hist_path.exists() {
        fs::read_to_string(&hist_path).map_err(|e| format!("failed to read '{hist_norm}': {e}"))?
    } else {
        "# Ticket History\n\n".to_string()
    };
    if !hist.ends_with('\n') && !hist.is_empty() {
        hist.push('\n');
    }
    hist.push_str(&log_line);
    atomic_write(&hist_path, hist.as_bytes())?;
    if !updated.contains(&hist_norm) {
        updated.push(hist_norm);
    }

    Ok(updated)
}

fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("failed to create parent dir: {e}"))?;
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("doc.md");
    let tmp = parent.join(format!(
        ".{file_name}.tmp.{}",
        mcp_studio_storage::tickets::new_id("k")
    ));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        // Best-effort cleanup of temp file; original write error is propagated.
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write temporary file: {e}"));
    }
    if let Err(e) = fs::rename(&tmp, target) {
        // Best-effort cleanup of temp file; original rename error is propagated.
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace target file: {e}"));
    }
    Ok(())
}

/// Summary of `.knowledges/` completeness across Tier 1 (docs), Tier 2 (features), and Tier 3 (roadmap) (D32).
#[derive(Debug, Clone)]
pub struct KnowledgeTierReport {
    pub tier1_ready: bool,
    pub tier1_present: Vec<String>,
    pub tier1_missing: Vec<String>,
    pub tier2_features: Vec<String>,
    pub tier3_roadmap: Vec<String>,
    pub missing_recommended: Vec<String>,
}

const TIER1_REQUIRED: &[&str] = &[
    ".knowledges/docs/prd.md",
    ".knowledges/docs/architecture.md",
];
const TIER1_RECOMMENDED: &[&str] = &[
    ".knowledges/docs/data-model.md",
    ".knowledges/docs/decisions.md",
];
const TIER3_RECOMMENDED: &[&str] = &[
    ".knowledges/roadmap/roadmap.md",
    ".knowledges/roadmap/execution-plan.md",
];

/// Inspect `.knowledges/` directory and classify documents by Tier 1 / Tier 2 / Tier 3 (`D32 / T-12.2`).
pub fn inspect_knowledge_tiers(project_dir: &Path) -> KnowledgeTierReport {
    let files = list_knowledge_files(project_dir).unwrap_or_default();
    let has = |p: &str| files.iter().any(|f| f == p);

    let mut tier1_present = Vec::new();
    let mut tier1_missing = Vec::new();
    for &req in TIER1_REQUIRED {
        if has(req) {
            tier1_present.push(req.to_string());
        } else {
            tier1_missing.push(req.to_string());
        }
    }

    let mut missing_recommended = tier1_missing.clone();
    for &rec in TIER1_RECOMMENDED {
        if has(rec) {
            tier1_present.push(rec.to_string());
        } else {
            missing_recommended.push(rec.to_string());
        }
    }

    let tier2_features: Vec<String> = files
        .iter()
        .filter(|f| f.starts_with(".knowledges/features/") && f.ends_with(".md"))
        .cloned()
        .collect();

    let tier3_roadmap: Vec<String> = files
        .iter()
        .filter(|f| f.starts_with(".knowledges/roadmap/") && f.ends_with(".md"))
        .cloned()
        .collect();
    for &rec in TIER3_RECOMMENDED {
        if !has(rec) {
            missing_recommended.push(rec.to_string());
        }
    }

    KnowledgeTierReport {
        tier1_ready: tier1_missing.is_empty(),
        tier1_present,
        tier1_missing,
        tier2_features,
        tier3_roadmap,
        missing_recommended,
    }
}

fn validate_kebab_slug(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches(".md");
    if s.is_empty()
        || s.len() > 64
        || s.starts_with('-')
        || s.ends_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("feature_slug must be 1..=64 kebab-case characters ([a-z0-9-])".to_string());
    }
    Ok(s.to_string())
}

fn title_from_slug(slug: &str) -> String {
    slug.split('-')
        .filter(|p| !p.is_empty())
        .map(|w| {
            let mut chs = w.chars();
            match chs.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chs.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Bootstrap `.knowledges/` templates by preset (`minimal`, `full`, `feature`) idempotently (`D32 / T-12.3`).
pub fn scaffold_knowledge(
    project_dir: &Path,
    preset: &str,
    feature_slug: Option<&str>,
    project_name: Option<&str>,
    overwrite: bool,
) -> Result<Value, String> {
    let proj = project_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Project");
    let preset_norm = preset.trim().to_ascii_lowercase();

    let mut templates: Vec<(String, String)> = Vec::new();
    match preset_norm.as_str() {
        "minimal" => {
            templates.push((
                ".knowledges/README.md".into(),
                format!(
                    "# {proj} Knowledge Base\n\nCentral product, architecture, feature, and roadmap documentation for `{proj}`.\n\n## Reading Map\n\n- `docs/prd.md` — Product Requirements Document (`FR-*`, `NFR-*`).\n- `docs/architecture.md` — System architecture, modules, and security boundaries.\n"
                ),
            ));
            templates.push((
                ".knowledges/docs/prd.md".into(),
                format!(
                    "# Product Requirements Document — {proj}\n\n- **Status:** Draft\n\n## 1. Problem & Goals\n\nDescribe the core problem this project solves and its target outcomes.\n\n## 2. Functional Requirements (`FR-*`)\n\n- **FR-1:** (describe the first functional requirement)\n\n## 3. Non-Functional Requirements (`NFR-*`)\n\n- **NFR-1:** (specify performance, security, or reliability bounds)\n"
                ),
            ));
            templates.push((
                ".knowledges/docs/architecture.md".into(),
                format!(
                    "# Architecture — {proj}\n\n- **Status:** Draft\n\n## 1. Module Structure\n\nList the primary modules/components and their responsibilities.\n\n## 2. Data Flow & Security Boundaries\n\nSummarize primary request flows, data storage, and trust boundaries.\n"
                ),
            ));
        }
        "full" => {
            templates.push((
                ".knowledges/README.md".into(),
                format!(
                    "# {proj} Knowledge Base\n\nCentral product, architecture, feature, and roadmap documentation for `{proj}`.\n\n## Reading Map\n\n- `docs/prd.md` — Product Requirements Document (`FR-*`, `NFR-*`).\n- `docs/architecture.md` — System architecture and module boundaries.\n- `docs/data-model.md` — Data storage schema and invariants.\n- `docs/decisions.md` — Architecture Decision Records (ADR).\n- `roadmap/roadmap.md` — Phases, deliverables, and exit criteria.\n- `roadmap/execution-plan.md` — Task breakdown and decision gates.\n- `features/` — Detailed per-feature specifications.\n"
                ),
            ));
            templates.push((
                ".knowledges/docs/prd.md".into(),
                format!(
                    "# Product Requirements Document — {proj}\n\n- **Status:** Draft\n\n## 1. Problem & Goals\n\nDescribe the core problem this project solves.\n\n## 2. Functional Requirements (`FR-*`)\n\n- **FR-1:** (describe functional requirement)\n\n## 3. Non-Functional Requirements (`NFR-*`)\n\n- **NFR-1:** (describe non-functional requirement)\n"
                ),
            ));
            templates.push((
                ".knowledges/docs/architecture.md".into(),
                format!(
                    "# Architecture — {proj}\n\n- **Status:** Draft\n\n## 1. Module Structure\n\nList primary modules and their responsibility boundaries.\n\n## 2. Data Flow & Security\n\nRequest flow, concurrency model, and security boundaries.\n"
                ),
            ));
            templates.push((
                ".knowledges/docs/data-model.md".into(),
                format!(
                    "# Data Model — {proj}\n\n- **Status:** Draft\n\n## 1. Entities & Schema\n\nList core tables/entities and their relationships.\n\n## 2. Invariants\n\n- (list mandatory data invariants)\n"
                ),
            ));
            templates.push((
                ".knowledges/docs/decisions.md".into(),
                format!(
                    "# Architecture Decision Records — {proj}\n\n- **Status:** Draft\n\n## D1 — Initial Decision\n\n**Context:** ...\n\n**Decision:** ...\n\n**Consequences:** ...\n"
                ),
            ));
            templates.push((
                ".knowledges/roadmap/roadmap.md".into(),
                format!(
                    "# Roadmap — {proj}\n\n- **Status:** Draft\n\n## Phase 1 — Foundation\n\n**Goal:** ...\n\n**Exit criteria:**\n- ...\n"
                ),
            ));
            templates.push((
                ".knowledges/roadmap/execution-plan.md".into(),
                format!(
                    "# Execution Plan — {proj}\n\n- **Status:** Draft\n\n## Phase 1\n\n| ID | Task | Output |\n| --- | --- | --- |\n| T-1.1 | Initialization | Core skeleton |\n"
                ),
            ));
            templates.push((
                ".knowledges/map.json".into(),
                serde_json::to_string_pretty(&json!({
                    "title": proj,
                    "sections": {
                        "docs": {
                            "title": "Docs",
                            "order": 1,
                            "docs": {
                                "prd.md": { "title": "PRD", "order": 1 },
                                "architecture.md": { "title": "Architecture", "order": 2 },
                                "data-model.md": { "title": "Data Model", "order": 3 },
                                "decisions.md": { "title": "Decisions", "order": 4 }
                            }
                        },
                        "roadmap": {
                            "title": "Roadmap",
                            "order": 2,
                            "docs": {
                                "roadmap.md": { "title": "Roadmap", "order": 1 },
                                "execution-plan.md": { "title": "Execution Plan", "order": 2 }
                            }
                        },
                        "features": {
                            "title": "Features",
                            "order": 3,
                            "docs": {}
                        }
                    }
                }))
                .unwrap_or_else(|_| "{}".to_string())
                    + "\n",
            ));
        }
        "feature" => {
            let slug =
                validate_kebab_slug(feature_slug.ok_or_else(|| {
                    "feature_slug is required when preset is 'feature'".to_string()
                })?)?;
            let title = title_from_slug(&slug);
            templates.push((
                format!(".knowledges/features/{slug}.md"),
                format!(
                    "# {title}\n\n- **Status:** Draft\n- **PRD:** FR-1\n\nSummary of goals and scope for the `{title}` feature.\n\n## Behavior & Contracts\n\n- (describe inputs, outputs, and primary contracts)\n\n## Edge Cases\n\n- (list important edge cases)\n\n## Acceptance Criteria\n\n- [ ] (first acceptance criterion)\n"
                ),
            ));
        }
        other => {
            return Err(format!(
                "invalid preset '{other}': must be one of minimal, full, or feature"
            ));
        }
    }

    let mut created = Vec::new();
    let mut skipped = Vec::new();
    for (rel, body) in templates {
        let (norm, abs) = resolve_knowledge_path(project_dir, &rel, false)?;
        if abs.exists() && !overwrite {
            skipped.push(norm);
            continue;
        }
        atomic_write(&abs, body.as_bytes())?;
        created.push(norm);
    }

    // For `feature` preset, register the new feature doc in `map.json` if `map.json` exists.
    if preset_norm == "feature"
        && let Some(raw_slug) = feature_slug
        && let Ok(slug) = validate_kebab_slug(raw_slug)
        && let Ok((_, map_path)) = resolve_knowledge_path(project_dir, ".knowledges/map.json", true)
        && let Ok(raw_map) = fs::read_to_string(&map_path)
        && let Ok(mut map_val) = serde_json::from_str::<Value>(&raw_map)
        && let Some(features_docs) = map_val
            .pointer_mut("/sections/features/docs")
            .and_then(|v| v.as_object_mut())
    {
        let fname = format!("{slug}.md");
        if !features_docs.contains_key(&fname) {
            let next_order = features_docs.len() + 1;
            features_docs.insert(
                fname,
                json!({ "title": title_from_slug(&slug), "order": next_order }),
            );
            if let Ok(pretty) = serde_json::to_string_pretty(&map_val) {
                atomic_write(&map_path, format!("{pretty}\n").as_bytes())?;
            }
        }
    }

    let knl_view = is_knl_view_installed();
    Ok(json!({
        "preset": preset_norm,
        "created": created,
        "skipped": skipped,
        "knl_view_detected": knl_view,
        "sync_hint": if knl_view {
            "knl-view detected in PATH; run `knl-view sources sync` after editing .knowledges/."
        } else {
            "knowledge scaffold written directly under .knowledges/."
        }
    }))
}

/// Detect whether `knl-view` is installed on `PATH`.
pub fn is_knl_view_installed() -> bool {
    let bin = if cfg!(windows) {
        "knl-view.exe"
    } else {
        "knl-view"
    };
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if let Ok(md) = fs::metadata(&cand)
            && md.is_file()
        {
            return true;
        }
    }
    false
}

/// Format epoch milliseconds as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_iso(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let h = sec_of_day / 3600;
    let m = (sec_of_day % 3600) / 60;
    let s = sec_of_day % 60;
    // Howard Hinnant civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{year:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_proj(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-knl-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join(".knowledges/docs")).unwrap();
        dir
    }

    #[test]
    fn validates_refs_rejects_traversal_and_syncs_ticket_delete() {
        let proj = temp_proj("sync");
        let doc = proj.join(".knowledges/docs/plan.md");
        fs::write(&doc, "# Plan\n\nInitial plan.\n").unwrap();

        // Valid ref passes; traversal & missing file fail.
        assert!(validate_ticket_knowledge_ref(&proj, ".knowledges/docs/plan.md").is_ok());
        assert!(validate_ticket_knowledge_ref(&proj, "docs/plan.md").is_err());
        assert!(validate_ticket_knowledge_ref(&proj, ".knowledges/../secret.txt").is_err());
        assert!(validate_ticket_knowledge_ref(&proj, ".knowledges/docs/missing.md").is_err());

        let ticket = Ticket {
            id: "t_01".into(),
            workspace_id: "ws-1".into(),
            plan_id: None,
            milestone: String::new(),
            title: "Build task board".into(),
            description: String::new(),
            ticket_type: None,
            state: "in_progress".into(),
            pending_reason: String::new(),
            owner_agent: Some("agent-a".into()),
            mcp_session_id: Some("sess-a".into()),
            scope_json: "[]".into(),
            files_json: "[]".into(),
            knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#.into(),
            claim_expires_at: None,
            expires_at: None,
            plan_version: 1,
            contract_mutations: 0,
            plan_frozen: false,
            plan_frozen_reason: String::new(),
            created_at: 0,
            updated_at: 0,
        };

        let updated = sync_ticket_delete_to_knowledges(
            &proj,
            &ticket,
            "AI (agent:agent-a)",
            "deleted",
            "superseded by Phase 9",
            1_764_920_000_000,
        )
        .unwrap();
        assert!(updated.contains(&".knowledges/docs/plan.md".to_string()));
        assert!(updated.contains(&".knowledges/ticket-history.md".to_string()));

        let after_doc = fs::read_to_string(&doc).unwrap();
        assert!(after_doc.contains("## Ticket Log"));
        assert!(after_doc.contains("t_01"));
        assert!(after_doc.contains("AI (agent:agent-a)"));
        assert!(after_doc.contains("superseded by Phase 9"));

        let hist = fs::read_to_string(proj.join(".knowledges/ticket-history.md")).unwrap();
        assert!(hist.contains("t_01"));

        // knowledge.list / read / write roundtrip
        let written = write_knowledge_file(&proj, "notes.md", "# Notes\n", false).unwrap();
        assert_eq!(written["path"], ".knowledges/notes.md");
        let (p, body) = read_knowledge_file(&proj, ".knowledges/notes.md").unwrap();
        assert_eq!(p, ".knowledges/notes.md");
        assert_eq!(body, "# Notes\n");
        let list = list_knowledge_files(&proj).unwrap();
        assert!(list.contains(&".knowledges/notes.md".to_string()));

        fs::remove_dir_all(&proj).ok();
    }
}
