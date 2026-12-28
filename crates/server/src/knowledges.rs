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

pub const KNOWLEDGES_DIR: &str = mcp_studio_storage::workspaces::DEFAULT_KNOWLEDGE_DIR;
const MAX_KNOWLEDGE_READ_BYTES: usize = 512 * 1024;
const MAX_KNOWLEDGE_WRITE_BYTES: usize = 512 * 1024;

pub fn effective_knowledge_dir(knowledge_dir: &str) -> String {
    mcp_studio_storage::workspaces::normalize_knowledge_dir(knowledge_dir)
        .unwrap_or_else(|_| KNOWLEDGES_DIR.to_string())
}

/// Validate a `knowledge_refs` entry on `ticket.create` (D27) for the default `.knowledges/` dir.
#[cfg(test)]
pub fn validate_ticket_knowledge_ref(
    project_dir: &Path,
    raw_ref: &str,
) -> Result<(String, PathBuf), String> {
    validate_ticket_knowledge_ref_in(project_dir, KNOWLEDGES_DIR, raw_ref)
}

/// Validate a `knowledge_refs` entry on `ticket.create` against a workspace's `knowledge_dir`:
/// - Must start with `<knowledge_dir>/`
/// - Must be relative, free of `..`, NUL, or backslashes
/// - Target file must exist on disk and reside strictly inside canonical `<project_dir>/<knowledge_dir>/`.
pub fn validate_ticket_knowledge_ref_in(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_ref: &str,
) -> Result<(String, PathBuf), String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let prefix = format!("{kdir}/");
    let trimmed = raw_ref.trim();
    if !trimmed.starts_with(&prefix) {
        return Err(format!(
            "knowledge_ref '{trimmed}' must be relative and start with '{prefix}'"
        ));
    }
    resolve_knowledge_path_in(project_dir, &kdir, trimmed, true)
}

/// Resolve a path within `<project_dir>/<knowledge_dir>/` (accepts either `<knowledge_dir>/foo.md`
/// or `foo.md`). Rejects traversal, absolute paths, and symlink escapes.
pub fn resolve_knowledge_path_in(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_path: &str,
    must_exist: bool,
) -> Result<(String, PathBuf), String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let prefix = format!("{kdir}/");
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err("invalid knowledge path".to_string());
    }
    let rel_under_knl = trimmed.strip_prefix(&prefix).unwrap_or(trimmed);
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
        return Err(format!(
            "knowledge path must point to a file inside {kdir}/"
        ));
    }

    let canon_project =
        fs::canonicalize(project_dir).map_err(|e| format!("project_dir is not accessible: {e}"))?;
    let knl_dir = canon_project.join(&kdir);

    if must_exist {
        if !knl_dir.exists() {
            return Err(format!("workspace does not have a {kdir}/ directory"));
        }
    } else if !knl_dir.exists() {
        fs::create_dir_all(&knl_dir)
            .map_err(|e| format!("failed to create {kdir}/ directory: {e}"))?;
    }

    let canon_knl =
        fs::canonicalize(&knl_dir).map_err(|e| format!("failed to canonicalize {kdir}/: {e}"))?;
    if !canon_knl.starts_with(&canon_project) || !canon_knl.is_dir() {
        return Err(format!("{kdir}/ escapes project_dir boundary"));
    }

    // Walk every existing component to catch symlinks escaping `<project_dir>/<knowledge_dir>/`.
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
                        .map_err(|_| format!("symlink escaping {kdir}/ is rejected"))?;
                    if !resolved.starts_with(&canon_knl) {
                        return Err(format!("symlink escaping {kdir}/ is rejected"));
                    }
                    cur = resolved;
                } else {
                    cur = next;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if must_exist {
                    return Err(format!(
                        "knowledge file '{kdir}/{}' does not exist",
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
        return Err(format!("target escapes {kdir}/ boundary"));
    }
    for seg in remaining {
        final_path.push(seg);
    }
    if must_exist && !final_path.is_file() {
        return Err(format!(
            "knowledge ref '{kdir}/{}' is not a regular file",
            clean_rel.to_string_lossy()
        ));
    }

    let normalized = format!("{kdir}/{}", clean_rel.to_string_lossy().replace('\\', "/"));
    Ok((normalized, final_path))
}

/// Returns `true` when `<project_dir>/<knowledge_dir>/` contains at least one `.md` file
/// outside internal `.knl-data` (used by the D22 planning-first gate).
pub fn has_planning_artifacts_in(project_dir: &Path, knowledge_dir: &str) -> bool {
    match list_knowledge_files_in(project_dir, knowledge_dir) {
        Ok(files) => files.iter().any(|f| f.ends_with(".md")),
        Err(_) => false,
    }
}

/// List all files inside `<project_dir>/.knowledges/` (excluding `.knl-data/`).
#[cfg(test)]
pub fn list_knowledge_files(project_dir: &Path) -> Result<Vec<String>, String> {
    list_knowledge_files_in(project_dir, KNOWLEDGES_DIR)
}

/// List all files inside `<project_dir>/<knowledge_dir>/` (excluding `.knl-data/`).
pub fn list_knowledge_files_in(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<Vec<String>, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let canon_project =
        fs::canonicalize(project_dir).map_err(|e| format!("project_dir is not accessible: {e}"))?;
    let knl_dir = canon_project.join(&kdir);
    if !knl_dir.exists() {
        return Ok(Vec::new());
    }
    let canon_knl =
        fs::canonicalize(&knl_dir).map_err(|e| format!("failed to canonicalize {kdir}/: {e}"))?;
    if !canon_knl.starts_with(&canon_project) || !canon_knl.is_dir() {
        return Err(format!("{kdir}/ escapes project_dir boundary"));
    }

    let mut out = Vec::new();
    collect_files(&canon_knl, &canon_knl, &kdir, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files(root: &Path, dir: &Path, kdir: &str, out: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("failed to read directory: {e}"))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == ".knl-data" || (dir == root && name == crate::raw_assets::RAW_ASSETS_DIR) {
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
                collect_files(root, &resolved, kdir, out)?;
            } else if resolved.is_file()
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.push(format!(
                    "{kdir}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                ));
            }
        } else if md.is_dir() {
            collect_files(root, &path, kdir, out)?;
        } else if md.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(format!(
                "{kdir}/{}",
                rel.to_string_lossy().replace('\\', "/")
            ));
        }
    }
    Ok(())
}

/// Read a document inside `<project_dir>/.knowledges/`.
#[cfg(test)]
pub fn read_knowledge_file(project_dir: &Path, raw_path: &str) -> Result<(String, String), String> {
    read_knowledge_file_in(project_dir, KNOWLEDGES_DIR, raw_path)
}

/// Read a document inside `<project_dir>/<knowledge_dir>/`.
pub fn read_knowledge_file_in(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_path: &str,
) -> Result<(String, String), String> {
    let (norm, path) = resolve_knowledge_path_in(project_dir, knowledge_dir, raw_path, true)?;
    let bytes = fs::read(&path).map_err(|e| format!("failed to read {norm}: {e}"))?;
    if bytes.len() > MAX_KNOWLEDGE_READ_BYTES {
        return Err(format!("{norm} exceeds {MAX_KNOWLEDGE_READ_BYTES} bytes"));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{norm} is not valid UTF-8"))?;
    Ok((norm, text))
}

/// Write or append a document strictly inside `<project_dir>/.knowledges/` (T-9.5).
#[cfg(test)]
pub fn write_knowledge_file(
    project_dir: &Path,
    raw_path: &str,
    content: &str,
    append: bool,
) -> Result<Value, String> {
    write_knowledge_file_in(project_dir, KNOWLEDGES_DIR, raw_path, content, append)
}

/// Write or append a document strictly inside `<project_dir>/<knowledge_dir>/`.
/// Detects whether `knl-view` is available in `PATH` and returns sync guidance.
pub fn write_knowledge_file_in(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_path: &str,
    content: &str,
    append: bool,
) -> Result<Value, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    if content.len() > MAX_KNOWLEDGE_WRITE_BYTES {
        return Err(format!("content exceeds {MAX_KNOWLEDGE_WRITE_BYTES} bytes"));
    }
    let (norm, path) = resolve_knowledge_path_in(project_dir, &kdir, raw_path, false)?;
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
        "knowledge_dir": kdir,
        "bytes": final_content.len(),
        "append": append,
        "knl_view_detected": knl_view,
        "sync_hint": if knl_view && kdir == KNOWLEDGES_DIR {
            "knl-view detected in PATH; run `knl-view sources sync` after finishing edits.".to_string()
        } else {
            format!("knowledge file written directly under {kdir}/.")
        }
    }))
}

/// Auto-write ticket completion/deletion status and reason to every referenced
/// knowledge document (`## Ticket Log`) plus `<knowledge_dir>/ticket-history.md` (D27).
#[cfg(test)]
pub fn sync_ticket_delete_to_knowledges(
    project_dir: &Path,
    ticket: &Ticket,
    actor_label: &str,
    final_status: &str,
    reason: &str,
    now_ms: i64,
) -> Result<Vec<String>, String> {
    sync_ticket_delete_to_knowledges_in(
        project_dir,
        KNOWLEDGES_DIR,
        ticket,
        actor_label,
        final_status,
        reason,
        now_ms,
    )
}

pub fn sync_ticket_delete_to_knowledges_in(
    project_dir: &Path,
    knowledge_dir: &str,
    ticket: &Ticket,
    actor_label: &str,
    final_status: &str,
    reason: &str,
    now_ms: i64,
) -> Result<Vec<String>, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let ts = format_utc_iso(now_ms);
    let safe_reason = reason.replace(['\r', '\n'], " ");
    let safe_title = ticket.title.replace(['\r', '\n'], " ");
    let log_line = format!(
        "- `{ts}` | `{}` | **{}** | status: `{final_status}` | by: `{actor_label}` | reason: {safe_reason}\n",
        ticket.id, safe_title
    );

    let refs: Vec<String> = serde_json::from_str(&ticket.knowledge_refs_json).map_err(|e| {
        format!(
            "failed to parse knowledge_refs_json for ticket '{}': {e}",
            ticket.id
        )
    })?;
    let mut updated = Vec::new();

    for r in &refs {
        let (norm, path) = validate_ticket_knowledge_ref_in(project_dir, &kdir, r)?;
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

    // Always append chronological archive entry to `<knowledge_dir>/ticket-history.md`.
    let hist_rel = format!("{kdir}/ticket-history.md");
    let (hist_norm, hist_path) = resolve_knowledge_path_in(project_dir, &kdir, &hist_rel, false)?;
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

fn load_json_object_or_default(
    path: &Path,
    label: &str,
    default_obj: Value,
) -> Result<Value, String> {
    let exists = match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("failed to inspect {label}: {e}")),
    };
    if !exists {
        return Ok(default_obj);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {label}: {e}"))?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|e| format!("failed to parse {label}: {e}"))?;
    if !parsed.is_object() {
        return Err(format!("invalid {label}: expected a JSON object"));
    }
    Ok(parsed)
}

pub(crate) fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), String> {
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
        mcp_studio_core::remove_temp_file(&tmp);
        return Err(format!("failed to write temporary file: {e}"));
    }
    if let Err(e) = fs::rename(&tmp, target) {
        // Best-effort cleanup of temp file; original rename error is propagated.
        mcp_studio_core::remove_temp_file(&tmp);
        return Err(format!("failed to replace target file: {e}"));
    }
    Ok(())
}

/// Summary of `.knowledges/` completeness across Tier 0 (project-profile), Tier 1 (docs), Tier 2 (features), and Tier 3 (roadmap) (D32 / D41).
#[derive(Debug, Clone)]
pub struct KnowledgeTierReport {
    pub project_profile_ready: bool,
    pub tier1_ready: bool,
    pub tier1_present: Vec<String>,
    pub tier1_missing: Vec<String>,
    pub tier2_features: Vec<String>,
    pub tier3_roadmap: Vec<String>,
    pub missing_recommended: Vec<String>,
}

/// AUD-19 `.knowledges/` structure rules:
/// `docs/` (general/technical docs), `features/{feature_name}_prd.md`,
/// `features/{feature_name}_plan.md`, and `.knowledges/roadmap.md`.
const TIER1_REQUIRED_REL: &[&str] = &["docs/architecture.md"];
const TIER1_RECOMMENDED_REL: &[&str] = &["docs/data-model.md", "docs/decisions.md"];
const TIER3_RECOMMENDED_REL: &[&str] = &["roadmap.md"];

/// Inspect `<knowledge_dir>/` directory and classify documents by Tier 0 / Tier 1 / Tier 2 / Tier 3.
pub fn inspect_knowledge_tiers_in(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<KnowledgeTierReport, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let files = list_knowledge_files_in(project_dir, &kdir)?;
    let has = |p: &str| files.iter().any(|f| f == p);
    let docs_prefix = format!("{kdir}/docs/");
    let feat_prefix = format!("{kdir}/features/");
    let road_file = format!("{kdir}/roadmap.md");
    let road_prefix = format!("{kdir}/roadmap/");
    let profile_path = format!("{kdir}/project-profile.md");

    let docs_files: Vec<String> = files
        .iter()
        .filter(|f| f.starts_with(&docs_prefix) && f.ends_with(".md"))
        .cloned()
        .collect();

    let mut tier1_present = docs_files.clone();
    let mut tier1_missing = Vec::new();
    for &rel in TIER1_REQUIRED_REL {
        let full = format!("{kdir}/{rel}");
        if !has(&full) && docs_files.is_empty() {
            tier1_missing.push(full);
        }
    }

    let mut missing_recommended = tier1_missing.clone();
    for &rel in TIER1_RECOMMENDED_REL {
        let full = format!("{kdir}/{rel}");
        if !has(&full) {
            missing_recommended.push(full);
        }
    }
    tier1_present.sort();
    tier1_present.dedup();

    let tier2_features: Vec<String> = files
        .iter()
        .filter(|f| f.starts_with(&feat_prefix) && f.ends_with(".md"))
        .cloned()
        .collect();

    let tier3_roadmap: Vec<String> = files
        .iter()
        .filter(|f| {
            f.as_str() == road_file.as_str() || (f.starts_with(&road_prefix) && f.ends_with(".md"))
        })
        .cloned()
        .collect();
    for &rel in TIER3_RECOMMENDED_REL {
        let full = format!("{kdir}/{rel}");
        if !has(&full) && tier3_roadmap.is_empty() {
            missing_recommended.push(full);
        }
    }

    let project_profile_ready = has(&profile_path);
    if !project_profile_ready {
        missing_recommended.insert(0, profile_path);
    }

    Ok(KnowledgeTierReport {
        project_profile_ready,
        tier1_ready: !docs_files.is_empty() || !tier2_features.is_empty(),
        tier1_present,
        tier1_missing,
        tier2_features,
        tier3_roadmap,
        missing_recommended,
    })
}

/// Detect whether `project_dir` is an existing (brownfield) codebase while ignoring `knowledge_dir`.
pub fn is_brownfield_project_in(project_dir: &Path, knowledge_dir: &str) -> bool {
    const IGNORED_DIRS: &[&str] = &[
        ".git",
        KNOWLEDGES_DIR,
        ".serena",
        ".agents",
        ".vscode",
        ".idea",
        ".github",
        "target",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".venv",
        "venv",
        "__pycache__",
        ".zig-cache",
        ".dev-data",
    ];
    const MANIFESTS: &[&str] = &[
        "Cargo.toml",
        "package.json",
        "go.mod",
        "pyproject.toml",
        "requirements.txt",
        "project.godot",
        "pom.xml",
        "build.gradle",
        "Makefile",
        "CMakeLists.txt",
    ];
    const CODE_EXTS: &[&str] = &[
        "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "gd", "cs", "java", "kt", "c",
        "h", "cc", "cpp", "hpp", "rb", "php", "swift", "zig", "vue", "svelte",
    ];
    let kdir = effective_knowledge_dir(knowledge_dir);
    let knl_abs = project_dir.join(&kdir);
    let is_code = |p: &Path| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| CODE_EXTS.iter().any(|&ce| ce.eq_ignore_ascii_case(ext)))
    };
    let Ok(entries) = fs::read_dir(project_dir) else {
        return false;
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if IGNORED_DIRS.iter().any(|&ig| ig == name_s) || name_s.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path == knl_abs {
            continue;
        }
        if path.is_file() {
            if MANIFESTS.iter().any(|&m| m == name_s) || is_code(&path) {
                return true;
            }
        } else if path.is_dir() {
            subdirs.push(path);
        }
    }
    for dir in subdirs.into_iter().take(16) {
        if let Ok(sub_entries) = fs::read_dir(&dir) {
            for sub in sub_entries.flatten().take(32) {
                let p = sub.path();
                if p == knl_abs {
                    continue;
                }
                if p.is_file() && is_code(&p) {
                    return true;
                }
                if p.is_dir()
                    && let Ok(deep) = fs::read_dir(&p)
                {
                    for d in deep.flatten().take(16) {
                        if d.path().is_file() && is_code(&d.path()) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub(crate) fn read_optional_knowledge_file(
    project_dir: &Path,
    knowledge_dir: &str,
    filename: &str,
) -> Result<Option<String>, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let rel = format!("{kdir}/{filename}");
    let canon_project =
        fs::canonicalize(project_dir).map_err(|e| format!("project_dir is not accessible: {e}"))?;
    let knl_dir = canon_project.join(&kdir);
    match fs::symlink_metadata(&knl_dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed to inspect {kdir}/ directory: {e}")),
    }
    let canon_knl =
        fs::canonicalize(&knl_dir).map_err(|e| format!("failed to canonicalize {kdir}/: {e}"))?;
    if !canon_knl.starts_with(&canon_project) || !canon_knl.is_dir() {
        return Err(format!("{kdir}/ escapes project_dir boundary"));
    }
    let candidate = canon_knl.join(filename);
    match fs::symlink_metadata(&candidate) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed to inspect {rel}: {e}")),
    }
    let (_, abs) = resolve_knowledge_path_in(project_dir, &kdir, &rel, true)?;
    let raw = fs::read_to_string(&abs).map_err(|e| format!("failed to read {filename}: {e}"))?;
    Ok(Some(raw))
}

/// Read and parse `<knowledge_dir>/workspace-gates.json` if present.
///
/// Never creates `<knowledge_dir>/` or `project-profile.md`; missing files return `Ok(None)`.
pub fn read_workspace_gates_in(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<Option<mcp_studio_core::profile::WorkspaceGates>, String> {
    let Some(raw) = read_optional_knowledge_file(
        project_dir,
        knowledge_dir,
        mcp_studio_core::profile::WORKSPACE_GATES_REL_PATH,
    )?
    else {
        return Ok(None);
    };
    let kdir = effective_knowledge_dir(knowledge_dir);
    let rel = format!(
        "{kdir}/{}",
        mcp_studio_core::profile::WORKSPACE_GATES_REL_PATH
    );
    let gates: mcp_studio_core::profile::WorkspaceGates =
        serde_json::from_str(&raw).map_err(|e| format!("invalid {rel}: {e}"))?;
    Ok(Some(gates))
}

/// Resolve the effective [`mcp_studio_core::profile::WorkspaceGates`] for a workspace.
///
/// Prefers `<knowledge_dir>/workspace-gates.json`, falls back read-only to gate fields in an
/// existing `<knowledge_dir>/project-profile.md` for backward compatibility, and otherwise
/// returns [`mcp_studio_core::profile::WorkspaceGates::default()`].
pub fn read_effective_workspace_gates_in(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<mcp_studio_core::profile::WorkspaceGates, String> {
    if let Some(gates) = read_workspace_gates_in(project_dir, knowledge_dir)? {
        return Ok(gates);
    }
    if let Some(profile) = read_project_profile_in(project_dir, knowledge_dir)? {
        return Ok(profile.effective_gates());
    }
    Ok(mcp_studio_core::profile::WorkspaceGates::default())
}

/// Persist operator-managed [`mcp_studio_core::profile::WorkspaceGates`] atomically to
/// `<knowledge_dir>/workspace-gates.json` without creating or modifying `project-profile.md`.
pub fn write_workspace_gates_in(
    project_dir: &Path,
    knowledge_dir: &str,
    gates: &mcp_studio_core::profile::WorkspaceGates,
) -> Result<String, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let rel = format!(
        "{kdir}/{}",
        mcp_studio_core::profile::WORKSPACE_GATES_REL_PATH
    );
    let (norm, abs) = resolve_knowledge_path_in(project_dir, &kdir, &rel, false)?;
    let pretty = serde_json::to_string_pretty(gates)
        .map_err(|e| format!("failed to serialize {rel}: {e}"))?;
    atomic_write(&abs, format!("{pretty}\n").as_bytes())?;
    Ok(norm)
}

/// Read and parse `<knowledge_dir>/project-profile.md` (Tier 0) if present.
pub fn read_project_profile_in(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<Option<mcp_studio_core::profile::ProjectProfile>, String> {
    let Some(raw) = read_optional_knowledge_file(
        project_dir,
        knowledge_dir,
        mcp_studio_core::profile::PROJECT_PROFILE_REL_PATH,
    )?
    else {
        return Ok(None);
    };
    mcp_studio_core::profile::parse_project_profile_markdown(&raw).map(Some)
}

/// Write `.knowledges/project-profile.md` atomically and keep `map.json` and `README.md` synchronized.
#[cfg(test)]
pub fn write_project_profile(
    project_dir: &Path,
    profile: &mcp_studio_core::profile::ProjectProfile,
    now_ms: i64,
) -> Result<(String, Option<String>, Vec<String>), String> {
    write_project_profile_in(project_dir, KNOWLEDGES_DIR, profile, now_ms)
}

/// Write `<knowledge_dir>/project-profile.md` atomically and keep `<knowledge_dir>/map.json`
/// and `<knowledge_dir>/README.md` synchronized (F23 / D41).
/// Returns `(normalized_path, optional_phase_recalibration_hint, sync_warnings)`.
pub fn write_project_profile_in(
    project_dir: &Path,
    knowledge_dir: &str,
    profile: &mcp_studio_core::profile::ProjectProfile,
    now_ms: i64,
) -> Result<(String, Option<String>, Vec<String>), String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    profile.validate()?;
    let previous = read_project_profile_in(project_dir, &kdir)?;
    let recalibration_hint = previous.as_ref().and_then(|old| {
        mcp_studio_core::profile::phase_recalibration_hint(old.phase, profile.phase)
    });

    let mut to_save = profile.clone();
    to_save.updated_at = now_ms;
    let rendered = mcp_studio_core::profile::render_project_profile_markdown(&to_save);

    let profile_rel = format!("{kdir}/project-profile.md");
    let (norm, abs) = resolve_knowledge_path_in(project_dir, &kdir, &profile_rel, false)?;

    let mut warnings: Vec<String> = Vec::new();

    // Load and validate existing `<knowledge_dir>/map.json` before writing `project-profile.md`
    // so corrupt or unreadable metadata fails closed instead of being silently reset.
    let map_rel = format!("{kdir}/map.json");
    let map_sync = match resolve_knowledge_path_in(project_dir, &kdir, &map_rel, false) {
        Ok((_, map_path)) => {
            let mut map_val =
                load_json_object_or_default(&map_path, &map_rel, json!({ "sections": {} }))?;
            if let Some(root_obj) = map_val.as_object_mut() {
                let sections = root_obj.entry("sections").or_insert_with(|| json!({}));
                if !sections.is_object() {
                    return Err(format!(
                        "invalid {map_rel}: 'sections' must be a JSON object"
                    ));
                }
                if let Some(sec_obj) = sections.as_object_mut() {
                    let tier0 = sec_obj.entry("profile").or_insert_with(
                        || json!({ "title": "Project Profile", "order": 0, "docs": {} }),
                    );
                    if let Some(docs_obj) = tier0
                        .as_object_mut()
                        .and_then(|t| t.get_mut("docs"))
                        .and_then(|d| d.as_object_mut())
                    {
                        docs_obj.insert(
                            "project-profile.md".to_string(),
                            json!({ "title": "Project Profile & Constitution", "order": 0 }),
                        );
                    }
                }
            }
            Some((map_path, map_val))
        }
        Err(e) => {
            warnings.push(format!("failed to resolve {map_rel}: {e}"));
            None
        }
    };

    // Load and validate existing `<knowledge_dir>/README.md` before writing `project-profile.md`
    // so an unreadable README fails closed instead of being silently overwritten.
    let readme_rel = format!("{kdir}/README.md");
    let readme_sync = match resolve_knowledge_path_in(project_dir, &kdir, &readme_rel, false) {
        Ok((_, readme_path)) => {
            let entry_line =
                "- `project-profile.md` — Tier 0 Project Profile & Principles Constitution.";
            let readme_exists = match fs::symlink_metadata(&readme_path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(format!("failed to inspect {readme_rel}: {e}")),
            };
            let updated_readme = if readme_exists {
                let existing = fs::read_to_string(&readme_path)
                    .map_err(|e| format!("failed to read {readme_rel}: {e}"))?;
                if existing.contains("project-profile.md") {
                    None
                } else {
                    let mut next = existing;
                    if !next.ends_with('\n') {
                        next.push('\n');
                    }
                    next.push_str(entry_line);
                    next.push('\n');
                    Some(next)
                }
            } else {
                Some(format!(
                    "# Knowledge Base\n\n## Reading Map\n\n{entry_line}\n"
                ))
            };
            updated_readme.map(|body| (readme_path, body))
        }
        Err(e) => {
            warnings.push(format!("failed to resolve {readme_rel}: {e}"));
            None
        }
    };

    atomic_write(&abs, rendered.as_bytes())?;

    // Sync `<knowledge_dir>/map.json`
    if let Some((map_path, map_val)) = map_sync {
        match serde_json::to_string_pretty(&map_val) {
            Ok(pretty) => {
                if let Err(e) = atomic_write(&map_path, format!("{pretty}\n").as_bytes()) {
                    warnings.push(format!("failed to sync {map_rel}: {e}"));
                }
            }
            Err(e) => warnings.push(format!("failed to serialize {map_rel}: {e}")),
        }
    }

    // Sync `<knowledge_dir>/README.md`
    if let Some((readme_path, body)) = readme_sync
        && let Err(e) = atomic_write(&readme_path, body.as_bytes())
    {
        warnings.push(format!("failed to sync {readme_rel}: {e}"));
    }

    Ok((norm, recalibration_hint, warnings))
}

/// Offline-safe audit skill synchronization helper (F23 / D41).
/// Never blocks onboarding on network outages; records selected skills into `skills-lock.json`
/// and reports which skills are already cached locally under `.agents/skills/`.
pub fn sync_audit_skills_offline_safe(
    project_dir: &Path,
    source: &str,
    skills: &[String],
) -> Value {
    if skills.is_empty() {
        return json!({
            "status": "skipped",
            "source": source,
            "skills": [],
            "offline_safe": true
        });
    }

    let trimmed_source = source.trim();
    let source_allowed = trimmed_source.is_empty()
        || trimmed_source == "local"
        || trimmed_source == "none"
        || trimmed_source.starts_with("https://");
    if !source_allowed {
        return json!({
            "status": "rejected_source",
            "reason": "audit_skills_source must be an https:// URL, 'local', or 'none'",
            "offline_safe": true
        });
    }

    let mut local_cached = Vec::new();
    let mut lock_recorded = Vec::new();
    for raw_name in skills {
        let name = raw_name.trim();
        if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
            continue;
        }
        let local_skill_md = project_dir
            .join(".agents")
            .join("skills")
            .join(name)
            .join("SKILL.md");
        if local_skill_md.is_file() {
            local_cached.push(name.to_string());
        }
        lock_recorded.push(name.to_string());
    }

    // Update `skills-lock.json` at project root without clobbering existing entries;
    // fail closed if an existing lock file cannot be read or contains invalid JSON.
    let lock_path = project_dir.join("skills-lock.json");
    let mut lock_json = match load_json_object_or_default(
        &lock_path,
        "skills-lock.json",
        json!({ "version": 1, "skills": {} }),
    ) {
        Ok(v) => v,
        Err(msg) => {
            return json!({
                "status": "error",
                "source": trimmed_source,
                "recorded_in_lock": [],
                "available_locally": local_cached,
                "reason": msg,
                "offline_safe": true
            });
        }
    };
    if let Some(root_obj) = lock_json.as_object_mut() {
        root_obj.entry("version").or_insert_with(|| json!(1));
        let skills_map = root_obj.entry("skills").or_insert_with(|| json!({}));
        if !skills_map.is_object() {
            return json!({
                "status": "error",
                "source": trimmed_source,
                "recorded_in_lock": [],
                "available_locally": local_cached,
                "reason": "invalid skills-lock.json: 'skills' must be a JSON object",
                "offline_safe": true
            });
        }
        if let Some(map_obj) = skills_map.as_object_mut() {
            let src_val = if trimmed_source.is_empty() {
                mcp_studio_core::profile::DEFAULT_AUDIT_SKILLS_REPO
            } else {
                trimmed_source
            };
            for name in &lock_recorded {
                map_obj.entry(name.clone()).or_insert_with(|| {
                    json!({
                        "source": src_val,
                        "sourceType": if src_val == "local" { "local" } else { "github" },
                        "managedBy": "mcp-studio-profile"
                    })
                });
            }
        }
    }
    let mut warnings: Vec<String> = Vec::new();
    match serde_json::to_string_pretty(&lock_json) {
        Ok(pretty) => {
            if let Err(e) = atomic_write(&lock_path, format!("{pretty}\n").as_bytes()) {
                warnings.push(format!("failed to write skills-lock.json: {e}"));
            }
        }
        Err(e) => warnings.push(format!("failed to serialize skills-lock.json: {e}")),
    }

    json!({
        "status": if warnings.is_empty() { "synced_offline_safe" } else { "synced_with_warnings" },
        "source": trimmed_source,
        "recorded_in_lock": lock_recorded,
        "available_locally": local_cached,
        "warnings": warnings,
        "offline_safe": true
    })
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

/// Bootstrap `<knowledge_dir>/` templates by preset (`minimal`, `full`, `feature`) idempotently.
pub fn scaffold_knowledge_in(
    project_dir: &Path,
    knowledge_dir: &str,
    preset: &str,
    feature_slug: Option<&str>,
    project_name: Option<&str>,
    overwrite: bool,
) -> Result<Value, String> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let proj = project_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Project");
    let preset_norm = preset.trim().to_ascii_lowercase();

    let mut templates: Vec<(String, String)> = Vec::new();
    match preset_norm.as_str() {
        "minimal" => {
            templates.push((
                format!("{kdir}/README.md"),
                format!(
                    "# {proj} Knowledge Base\n\nCentral technical, feature, and roadmap documentation for `{proj}`.\n\n## Structure Rules\n\n- `docs/` — General & technical documentation (`docs/architecture.md`, etc.).\n- `features/{{feature_name}}_prd.md` — Product Requirements Document per feature.\n- `features/{{feature_name}}_plan.md` — Implementation plan per feature.\n- `roadmap.md` — Global roadmap referencing `features/`.\n"
                ),
            ));
            templates.push((
                format!("{kdir}/docs/architecture.md"),
                format!(
                    "# Architecture — {proj}\n\n- **Status:** Draft\n\n## 1. Module Structure\n\nList the primary modules/components and their responsibilities.\n\n## 2. Data Flow & Security Boundaries\n\nSummarize primary request flows, data storage, and trust boundaries.\n"
                ),
            ));
            templates.push((
                format!("{kdir}/roadmap.md"),
                format!(
                    "# Global Roadmap — {proj}\n\n- **Status:** Draft\n\n## Active Features\n\n| Feature | PRD | Plan | Status |\n| --- | --- | --- | --- |\n| (feature-name) | `features/<feature_name>_prd.md` | `features/<feature_name>_plan.md` | Planned |\n"
                ),
            ));
        }
        "full" => {
            templates.push((
                format!("{kdir}/README.md"),
                format!(
                    "# {proj} Knowledge Base\n\nCentral technical, feature, and roadmap documentation for `{proj}`.\n\n## Structure Rules\n\n- `docs/` — General & technical documentation (`docs/architecture.md`, `docs/data-model.md`, `docs/decisions.md`).\n- `features/{{feature_name}}_prd.md` — Product Requirements Document per feature.\n- `features/{{feature_name}}_plan.md` — Implementation plan per feature.\n- `roadmap.md` — Global roadmap referencing `features/`.\n"
                ),
            ));
            templates.push((
                format!("{kdir}/docs/architecture.md"),
                format!(
                    "# Architecture — {proj}\n\n- **Status:** Draft\n\n## 1. Module Structure\n\nList primary modules and their responsibility boundaries.\n\n## 2. Data Flow & Security\n\nRequest flow, concurrency model, and security boundaries.\n"
                ),
            ));
            templates.push((
                format!("{kdir}/docs/data-model.md"),
                format!(
                    "# Data Model — {proj}\n\n- **Status:** Draft\n\n## 1. Entities & Schema\n\nList core tables/entities and their relationships.\n\n## 2. Invariants\n\n- (list mandatory data invariants)\n"
                ),
            ));
            templates.push((
                format!("{kdir}/docs/decisions.md"),
                format!(
                    "# Architecture Decision Records — {proj}\n\n- **Status:** Draft\n\n## D1 — Initial Decision\n\n**Context:** ...\n\n**Decision:** ...\n\n**Consequences:** ...\n"
                ),
            ));
            templates.push((
                format!("{kdir}/roadmap.md"),
                format!(
                    "# Global Roadmap — {proj}\n\n- **Status:** Draft\n\n## Active Features\n\n| Feature | PRD | Plan | Status |\n| --- | --- | --- | --- |\n| (feature-name) | `features/<feature_name>_prd.md` | `features/<feature_name>_plan.md` | Planned |\n"
                ),
            ));
            templates.push((
                format!("{kdir}/map.json"),
                serde_json::to_string_pretty(&json!({
                    "title": proj,
                    "sections": {
                        "docs": {
                            "title": "Docs",
                            "order": 1,
                            "docs": {
                                "architecture.md": { "title": "Architecture", "order": 1 },
                                "data-model.md": { "title": "Data Model", "order": 2 },
                                "decisions.md": { "title": "Decisions", "order": 3 }
                            }
                        },
                        "features": {
                            "title": "Features",
                            "order": 2,
                            "docs": {}
                        }
                    },
                    "roadmap": "roadmap.md"
                }))
                .map_err(|e| format!("failed to serialize {kdir}/map.json: {e}"))?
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
                format!("{kdir}/features/{slug}_prd.md"),
                format!(
                    "# {title} — PRD\n\n- **Status:** Draft\n- **Plan:** `features/{slug}_plan.md`\n\n## 1. Problem & Goals\n\nSummary of goals and user outcomes for `{title}`.\n\n## 2. Requirements & Contracts\n\n- (describe inputs, outputs, and primary contracts)\n\n## 3. Edge Cases & Acceptance Criteria\n\n- [ ] (first acceptance criterion)\n"
                ),
            ));
            templates.push((
                format!("{kdir}/features/{slug}_plan.md"),
                format!(
                    "# {title} — Implementation Plan\n\n- **Status:** Draft\n- **PRD:** `features/{slug}_prd.md`\n\n## Milestones & Tasks\n\n| ID | Task | Target Files | Status |\n| --- | --- | --- | --- |\n| T-1 | Initial implementation | `src/...` | Planned |\n\n## Verification\n\n- [ ] Unit & integration tests pass\n"
                ),
            ));
        }
        other => {
            return Err(format!(
                "invalid preset '{other}': must be one of minimal, full, or feature"
            ));
        }
    }

    // For `feature` preset, validate and prepare `<knowledge_dir>/map.json` before writing
    // template files so corrupt or unreadable metadata fails closed without partial writes.
    let map_rel = format!("{kdir}/map.json");
    let feature_map_sync = if preset_norm == "feature" {
        let raw_slug = feature_slug
            .ok_or_else(|| "feature_slug is required when preset is 'feature'".to_string())?;
        let slug = validate_kebab_slug(raw_slug)?;
        let (_, map_path) = resolve_knowledge_path_in(project_dir, &kdir, &map_rel, false)?;
        let map_exists = match fs::symlink_metadata(&map_path) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("failed to inspect {map_rel}: {e}")),
        };
        if map_exists {
            let mut map_val = load_json_object_or_default(&map_path, &map_rel, json!({}))?;
            let root_obj = map_val
                .as_object_mut()
                .ok_or_else(|| format!("invalid {map_rel}: expected a JSON object"))?;
            let sections = root_obj.entry("sections").or_insert_with(|| json!({}));
            let sec_obj = sections
                .as_object_mut()
                .ok_or_else(|| format!("invalid {map_rel}: 'sections' must be a JSON object"))?;
            let features = sec_obj
                .entry("features")
                .or_insert_with(|| json!({ "title": "Features", "order": 3, "docs": {} }));
            let features_obj = features.as_object_mut().ok_or_else(|| {
                format!("invalid {map_rel}: 'sections.features' must be a JSON object")
            })?;
            let features_docs = features_obj
                .entry("docs")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| {
                    format!("invalid {map_rel}: 'sections.features.docs' must be a JSON object")
                })?;
            let mut changed = false;
            for (suffix, label) in [("_prd.md", "PRD"), ("_plan.md", "Plan")] {
                let fname = format!("{slug}{suffix}");
                if !features_docs.contains_key(&fname) {
                    let next_order = features_docs.len() + 1;
                    features_docs.insert(
                        fname,
                        json!({ "title": format!("{} ({label})", title_from_slug(&slug)), "order": next_order }),
                    );
                    changed = true;
                }
            }
            if changed {
                let pretty = serde_json::to_string_pretty(&map_val)
                    .map_err(|e| format!("failed to serialize {map_rel}: {e}"))?;
                Some((map_path, format!("{pretty}\n")))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut created = Vec::new();
    let mut skipped = Vec::new();
    for (rel, body) in templates {
        let (norm, abs) = resolve_knowledge_path_in(project_dir, &kdir, &rel, false)?;
        if abs.exists() && !overwrite {
            skipped.push(norm);
            continue;
        }
        atomic_write(&abs, body.as_bytes())?;
        created.push(norm);
    }

    if let Some((map_path, content)) = feature_map_sync {
        atomic_write(&map_path, content.as_bytes())?;
    }

    let knl_view = is_knl_view_installed();
    Ok(json!({
        "preset": preset_norm,
        "knowledge_dir": kdir,
        "created": created,
        "skipped": skipped,
        "knl_view_detected": knl_view,
        "sync_hint": if knl_view && kdir == KNOWLEDGES_DIR {
            format!("knl-view detected in PATH; run `knl-view sources sync` after editing {KNOWLEDGES_DIR}/.")
        } else {
            format!("knowledge scaffold written directly under {kdir}/.")
        }
    }))
}

/// Detect whether `knl-view` is installed on `PATH`.
///
/// Temporarily returns `false` while `knl-view` integration is disabled pending
/// upstream fixes (anchorwire-ts#1, anchordb#1, knl-view#1).
pub fn is_knl_view_installed() -> bool {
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
            effort_estimate: "xs".into(),
            min_context: 0,
            min_reasoning: "low".into(),
            provider_policy: "any".into(),
            expertise_refs_json: "[]".into(),
            env_requirements_json: "[]".into(),
            completion_proof: String::new(),
            min_track_record: 0.0,
            selected_model_key: None,
            require_probe: false,
            probe_id: None,
            active_dispute_id: None,
            claimed_at: None,
            completed_at: None,
            actual_duration_ms: None,
            title: "Build task board".into(),
            description: String::new(),
            ticket_type: None,
            state: "in_progress".into(),
            pending_reason: String::new(),
            owner_agent: Some("agent-a".into()),
            mcp_session_id: Some("sess-a".into()),
            created_by_session_id: None,
            request_urgency: "normal".into(),
            request_reason: String::new(),
            request_evidence: String::new(),
            blocked_ticket_id: None,
            emergency_at: None,
            escalation_paused_remaining_ms: None,
            files_json: "[]".into(),
            knowledge_refs_json: r#"[".knowledges/docs/plan.md"]"#.into(),
            claim_expires_at: None,
            claim_hold_at: None,
            claim_extended_count: 0,
            claim_paused_at: None,
            priority_session_id: None,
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

    #[test]
    fn aud_a2_01_write_project_profile_propagates_corrupt_existing_profile() {
        let proj = temp_proj("aud-a2-01-profile");
        // Missing profile still succeeds as first-time creation.
        let profile = mcp_studio_core::profile::ProjectProfile::default();
        assert!(write_project_profile(&proj, &profile, 1_764_920_000_000).is_ok());

        // Corrupt existing profile must fail loudly instead of dropping recalibration_hint.
        fs::write(
            proj.join(".knowledges/project-profile.md"),
            "not valid frontmatter",
        )
        .unwrap();
        let err = write_project_profile(&proj, &profile, 1_764_920_000_001).unwrap_err();
        assert!(err.contains("frontmatter"), "unexpected error: {err}");

        fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn write_project_profile_fails_closed_on_corrupt_map_json() {
        let proj = temp_proj("fail-closed-map-json");
        let profile = mcp_studio_core::profile::ProjectProfile::default();
        assert!(write_project_profile(&proj, &profile, 1_764_920_000_000).is_ok());
        let profile_path = proj.join(".knowledges/project-profile.md");
        let original_profile = fs::read_to_string(&profile_path).unwrap();
        let map_path = proj.join(".knowledges/map.json");

        let mut updated = profile.clone();
        updated.vision = "should not be written".to_string();

        // 1. Corrupt JSON in map.json fails before updating project-profile.md or clobbering map.json.
        fs::write(&map_path, "{broken json").unwrap();
        let err = write_project_profile(&proj, &updated, 1_764_920_000_001).unwrap_err();
        assert!(err.contains("failed to parse"), "unexpected error: {err}");
        assert_eq!(fs::read_to_string(&map_path).unwrap(), "{broken json");
        assert_eq!(fs::read_to_string(&profile_path).unwrap(), original_profile);

        // 2. Non-object JSON in map.json fails closed.
        fs::write(&map_path, "[1, 2, 3]").unwrap();
        let err = write_project_profile(&proj, &updated, 1_764_920_000_002).unwrap_err();
        assert!(
            err.contains("expected a JSON object"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read_to_string(&map_path).unwrap(), "[1, 2, 3]");
        assert_eq!(fs::read_to_string(&profile_path).unwrap(), original_profile);

        // 3. Non-object 'sections' in map.json fails closed.
        fs::write(&map_path, r#"{"sections":"bad"}"#).unwrap();
        let err = write_project_profile(&proj, &updated, 1_764_920_000_003).unwrap_err();
        assert!(
            err.contains("'sections' must be a JSON object"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read_to_string(&map_path).unwrap(),
            r#"{"sections":"bad"}"#
        );
        assert_eq!(fs::read_to_string(&profile_path).unwrap(), original_profile);

        // 4. Unreadable map.json (directory at path) fails closed.
        fs::remove_file(&map_path).unwrap();
        fs::create_dir(&map_path).unwrap();
        let err = write_project_profile(&proj, &updated, 1_764_920_000_004).unwrap_err();
        assert!(err.contains("failed to read"), "unexpected error: {err}");
        assert!(map_path.is_dir());
        assert_eq!(fs::read_to_string(&profile_path).unwrap(), original_profile);

        fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn sync_audit_skills_fails_closed_on_corrupt_skills_lock() {
        let proj = temp_proj("fail-closed-skills-lock");
        let lock_path = proj.join("skills-lock.json");
        let skills = vec!["resilience-and-error-handling".to_string()];

        // 1. Missing skills-lock.json initializes cleanly.
        let res = sync_audit_skills_offline_safe(&proj, "local", &skills);
        assert_eq!(res["status"], "synced_offline_safe");
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        assert!(
            parsed["skills"]["resilience-and-error-handling"].is_object(),
            "expected skill entry in {parsed}"
        );

        // 2. Existing entries are preserved when adding a new skill.
        let next = vec!["data-integrity-and-lifecycle".to_string()];
        let res = sync_audit_skills_offline_safe(&proj, "local", &next);
        assert_eq!(res["status"], "synced_offline_safe");
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        assert!(parsed["skills"]["resilience-and-error-handling"].is_object());
        assert!(parsed["skills"]["data-integrity-and-lifecycle"].is_object());

        // 3. Corrupt JSON must fail closed without clobbering existing lock file.
        fs::write(&lock_path, "{corrupt").unwrap();
        let res = sync_audit_skills_offline_safe(&proj, "local", &skills);
        assert_eq!(res["status"], "error");
        assert_eq!(res["recorded_in_lock"], json!([]));
        assert!(
            res["reason"]
                .as_str()
                .unwrap_or("")
                .contains("failed to parse"),
            "unexpected result: {res}"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), "{corrupt");

        // 4. Non-object JSON must fail closed without clobbering.
        fs::write(&lock_path, "[]").unwrap();
        let res = sync_audit_skills_offline_safe(&proj, "local", &skills);
        assert_eq!(res["status"], "error");
        assert!(
            res["reason"]
                .as_str()
                .unwrap_or("")
                .contains("expected a JSON object"),
            "unexpected result: {res}"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), "[]");

        // 5. Non-object 'skills' field must fail closed without clobbering.
        let bad_skills = r#"{"version":1,"skills":[]}"#;
        fs::write(&lock_path, bad_skills).unwrap();
        let res = sync_audit_skills_offline_safe(&proj, "local", &skills);
        assert_eq!(res["status"], "error");
        assert!(
            res["reason"]
                .as_str()
                .unwrap_or("")
                .contains("'skills' must be a JSON object"),
            "unexpected result: {res}"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), bad_skills);

        // 6. Unreadable path (directory at skills-lock.json) must fail closed.
        fs::remove_file(&lock_path).unwrap();
        fs::create_dir(&lock_path).unwrap();
        let res = sync_audit_skills_offline_safe(&proj, "local", &skills);
        assert_eq!(res["status"], "error");
        assert!(
            res["reason"]
                .as_str()
                .unwrap_or("")
                .contains("failed to read"),
            "unexpected result: {res}"
        );
        assert!(lock_path.is_dir());

        fs::remove_dir_all(&proj).ok();
    }

    fn make_test_ticket(id: &str, knowledge_refs_json: &str) -> Ticket {
        Ticket {
            id: id.into(),
            workspace_id: "ws-1".into(),
            plan_id: None,
            milestone: String::new(),
            effort_estimate: "xs".into(),
            min_context: 0,
            min_reasoning: "low".into(),
            provider_policy: "any".into(),
            expertise_refs_json: "[]".into(),
            env_requirements_json: "[]".into(),
            completion_proof: String::new(),
            min_track_record: 0.0,
            selected_model_key: None,
            require_probe: false,
            probe_id: None,
            active_dispute_id: None,
            claimed_at: None,
            completed_at: None,
            actual_duration_ms: None,
            title: "Fail-closed test ticket".into(),
            description: String::new(),
            ticket_type: None,
            state: "in_progress".into(),
            pending_reason: String::new(),
            owner_agent: Some("agent-a".into()),
            mcp_session_id: Some("sess-a".into()),
            created_by_session_id: None,
            request_urgency: "normal".into(),
            request_reason: String::new(),
            request_evidence: String::new(),
            blocked_ticket_id: None,
            emergency_at: None,
            escalation_paused_remaining_ms: None,
            files_json: "[]".into(),
            knowledge_refs_json: knowledge_refs_json.into(),
            claim_expires_at: None,
            claim_hold_at: None,
            claim_extended_count: 0,
            claim_paused_at: None,
            priority_session_id: None,
            expires_at: None,
            plan_version: 1,
            contract_mutations: 0,
            plan_frozen: false,
            plan_frozen_reason: String::new(),
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn sync_ticket_delete_fails_closed_on_corrupt_knowledge_refs_json() {
        let proj = temp_proj("sync-corrupt-refs");
        let hist_path = proj.join(".knowledges/ticket-history.md");

        for bad_refs in ["{broken", "{}", "[123]"] {
            let ticket = make_test_ticket("t_bad", bad_refs);
            let err = sync_ticket_delete_to_knowledges(
                &proj,
                &ticket,
                "AI (agent:agent-a)",
                "deleted",
                "cleanup",
                1_764_920_000_000,
            )
            .unwrap_err();
            assert!(
                err.contains("failed to parse knowledge_refs_json for ticket 't_bad'"),
                "unexpected error for {bad_refs:?}: {err}"
            );
            assert!(
                !hist_path.exists(),
                "ticket-history.md must not be written for corrupt refs {bad_refs:?}"
            );
        }

        fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn inspect_knowledge_tiers_propagates_errors() {
        let proj = temp_proj("inspect-tiers-err");
        fs::write(proj.join(".knowledges/docs/arch.md"), "# Arch\n").unwrap();

        let report = inspect_knowledge_tiers_in(&proj, KNOWLEDGES_DIR).unwrap();
        assert!(report.tier1_ready);
        assert!(
            report
                .tier1_present
                .contains(&".knowledges/docs/arch.md".to_string())
        );

        // Non-existent project_dir must propagate error instead of returning an empty report.
        let missing = proj.join("does-not-exist");
        let err = inspect_knowledge_tiers_in(&missing, KNOWLEDGES_DIR).unwrap_err();
        assert!(
            err.contains("project_dir is not accessible"),
            "unexpected error: {err}"
        );

        // Non-directory knowledge_dir must fail closed.
        let bad_proj = temp_proj("inspect-tiers-file-kdir");
        fs::remove_dir_all(bad_proj.join(".knowledges")).unwrap();
        fs::write(bad_proj.join(".knowledges"), "not a dir").unwrap();
        let err = inspect_knowledge_tiers_in(&bad_proj, KNOWLEDGES_DIR).unwrap_err();
        assert!(
            err.contains("escapes project_dir boundary"),
            "unexpected error: {err}"
        );

        fs::remove_dir_all(&proj).ok();
        fs::remove_dir_all(&bad_proj).ok();
    }

    #[test]
    fn read_project_profile_distinguishes_missing_from_errors() {
        // 1. Missing `.knowledges/` directory returns Ok(None).
        let bare = std::env::temp_dir().join(format!(
            "mcp-studio-knl-bare-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&bare).unwrap();
        assert!(
            read_project_profile_in(&bare, KNOWLEDGES_DIR)
                .unwrap()
                .is_none()
        );

        // 2. Existing `.knowledges/` without `project-profile.md` returns Ok(None).
        let proj = temp_proj("read-profile-err");
        assert!(
            read_project_profile_in(&proj, KNOWLEDGES_DIR)
                .unwrap()
                .is_none()
        );

        // 3. Missing project_dir propagates error.
        let err = read_project_profile_in(&bare.join("missing"), KNOWLEDGES_DIR).unwrap_err();
        assert!(
            err.contains("project_dir is not accessible"),
            "unexpected error: {err}"
        );

        // 4. Regular file at `.knowledges` fails closed.
        fs::write(bare.join(".knowledges"), "not a dir").unwrap();
        let err = read_project_profile_in(&bare, KNOWLEDGES_DIR).unwrap_err();
        assert!(
            err.contains("escapes project_dir boundary"),
            "unexpected error: {err}"
        );

        // 5. Directory at `project-profile.md` fails closed instead of returning Ok(None).
        let profile_path = proj.join(".knowledges/project-profile.md");
        fs::create_dir(&profile_path).unwrap();
        let err = read_project_profile_in(&proj, KNOWLEDGES_DIR).unwrap_err();
        assert!(
            err.contains("not a regular file"),
            "unexpected error: {err}"
        );
        fs::remove_dir(&profile_path).unwrap();

        // 6. Symlink escaping `.knowledges/` or broken symlink fails closed.
        #[cfg(unix)]
        {
            let outside = bare.join("outside.md");
            fs::write(&outside, "secret").unwrap();
            std::os::unix::fs::symlink(&outside, &profile_path).unwrap();
            let err = read_project_profile_in(&proj, KNOWLEDGES_DIR).unwrap_err();
            assert!(
                err.contains("symlink escaping"),
                "unexpected escape symlink error: {err}"
            );
            fs::remove_file(&profile_path).unwrap();

            std::os::unix::fs::symlink(bare.join("dangling.md"), &profile_path).unwrap();
            let err = read_project_profile_in(&proj, KNOWLEDGES_DIR).unwrap_err();
            assert!(
                err.contains("symlink escaping"),
                "unexpected dangling symlink error: {err}"
            );
            fs::remove_file(&profile_path).unwrap();
        }

        fs::remove_dir_all(&bare).ok();
        fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn write_project_profile_fails_closed_on_unreadable_readme() {
        let proj = temp_proj("fail-closed-readme");
        let profile = mcp_studio_core::profile::ProjectProfile::default();
        assert!(write_project_profile(&proj, &profile, 1_764_920_000_000).is_ok());

        let profile_path = proj.join(".knowledges/project-profile.md");
        let original_profile = fs::read_to_string(&profile_path).unwrap();
        let readme_path = proj.join(".knowledges/README.md");

        fs::remove_file(&readme_path).unwrap();
        fs::create_dir(&readme_path).unwrap();

        let mut updated = profile.clone();
        updated.vision = "should not be persisted".to_string();
        let err = write_project_profile(&proj, &updated, 1_764_920_000_001).unwrap_err();
        assert!(
            err.contains("failed to read .knowledges/README.md"),
            "unexpected error: {err}"
        );
        assert!(readme_path.is_dir());
        assert_eq!(fs::read_to_string(&profile_path).unwrap(), original_profile);

        fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn scaffold_knowledge_feature_fails_closed_on_corrupt_map_json() {
        let proj = temp_proj("scaffold-corrupt-map");
        let map_path = proj.join(".knowledges/map.json");

        // 1. Missing map.json succeeds without creating map.json.
        let ok_no_map = scaffold_knowledge_in(
            &proj,
            KNOWLEDGES_DIR,
            "feature",
            Some("no-map"),
            Some("Demo"),
            false,
        )
        .unwrap();
        assert_eq!(ok_no_map["preset"], "feature");
        assert!(proj.join(".knowledges/features/no-map_prd.md").is_file());
        assert!(proj.join(".knowledges/features/no-map_plan.md").is_file());
        assert!(!map_path.exists());

        // 2. Corrupt or structurally invalid map.json fails before writing any feature docs.
        for (raw, expected_err) in [
            ("{broken", "failed to parse"),
            ("[]", "expected a JSON object"),
            (r#"{"sections":"bad"}"#, "'sections' must be a JSON object"),
            (
                r#"{"sections":{"features":[]}}"#,
                "'sections.features' must be a JSON object",
            ),
            (
                r#"{"sections":{"features":{"docs":"bad"}}}"#,
                "'sections.features.docs' must be a JSON object",
            ),
        ] {
            fs::write(&map_path, raw).unwrap();
            let err = scaffold_knowledge_in(
                &proj,
                KNOWLEDGES_DIR,
                "feature",
                Some("bad-feat"),
                Some("Demo"),
                false,
            )
            .unwrap_err();
            assert!(
                err.contains(expected_err),
                "for {raw}: expected {expected_err:?}, got {err:?}"
            );
            assert_eq!(fs::read_to_string(&map_path).unwrap(), raw);
            assert!(!proj.join(".knowledges/features/bad-feat_prd.md").exists());
            assert!(!proj.join(".knowledges/features/bad-feat_plan.md").exists());
        }

        // 3. Directory at map.json fails closed without writing feature docs.
        fs::remove_file(&map_path).unwrap();
        fs::create_dir(&map_path).unwrap();
        let err = scaffold_knowledge_in(
            &proj,
            KNOWLEDGES_DIR,
            "feature",
            Some("bad-dir"),
            Some("Demo"),
            false,
        )
        .unwrap_err();
        assert!(err.contains("failed to read"), "unexpected error: {err}");
        assert!(map_path.is_dir());
        assert!(!proj.join(".knowledges/features/bad-dir_prd.md").exists());
        assert!(!proj.join(".knowledges/features/bad-dir_plan.md").exists());
        fs::remove_dir(&map_path).unwrap();

        // 4. Valid map.json succeeds and registers both PRD and Plan entries.
        fs::write(&map_path, r#"{"sections":{"features":{"docs":{}}}}"#).unwrap();
        scaffold_knowledge_in(
            &proj,
            KNOWLEDGES_DIR,
            "feature",
            Some("good-feat"),
            Some("Demo"),
            false,
        )
        .unwrap();
        assert!(proj.join(".knowledges/features/good-feat_prd.md").is_file());
        assert!(
            proj.join(".knowledges/features/good-feat_plan.md")
                .is_file()
        );
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&map_path).unwrap()).unwrap();
        assert!(parsed["sections"]["features"]["docs"]["good-feat_prd.md"].is_object());
        assert!(parsed["sections"]["features"]["docs"]["good-feat_plan.md"].is_object());

        fs::remove_dir_all(&proj).ok();
    }

    #[test]
    fn knl_view_detection_disabled_returns_neutral_sync_hints() {
        assert!(!is_knl_view_installed());

        let proj = temp_proj("knl-view-disabled");
        let write_res = write_knowledge_file_in(
            &proj,
            KNOWLEDGES_DIR,
            ".knowledges/notes.md",
            "# Notes\n",
            false,
        )
        .unwrap();
        assert_eq!(write_res["knl_view_detected"], false);
        assert!(
            !write_res["sync_hint"]
                .as_str()
                .unwrap_or("")
                .contains("knl-view")
        );

        let scaffold_res =
            scaffold_knowledge_in(&proj, KNOWLEDGES_DIR, "minimal", None, Some("Demo"), false)
                .unwrap();
        assert_eq!(scaffold_res["knl_view_detected"], false);
        assert!(
            !scaffold_res["sync_hint"]
                .as_str()
                .unwrap_or("")
                .contains("knl-view")
        );

        fs::remove_dir_all(&proj).ok();
    }
}
