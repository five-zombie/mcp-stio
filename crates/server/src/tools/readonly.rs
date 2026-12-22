//! Read-only workspace inspection tools (`file.read`, `file.list`, `code.grep`,
//! `symbol.list`, `symbol.find`, `symbol.references`) and non-blocking incremental
//! symbol index synchronization (`T-10.1`, `T-10.4`, `T-15.2`, `AUD-17`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::{ToolRuntime, now_ms, truncate_utf8_chars};

/// Read a symbol snippet from disk using indexed byte offsets; fails explicitly when
/// the file cannot be read or the byte range is stale / not aligned to UTF-8 boundaries.
pub(super) fn load_symbol_snippet(
    proj_dir: &std::path::Path,
    rel_path: &str,
    start_byte: usize,
    end_byte: usize,
) -> Result<String, String> {
    let full = proj_dir.join(rel_path);
    let src =
        std::fs::read_to_string(&full).map_err(|e| format!("failed to read '{rel_path}': {e}"))?;
    src.get(start_byte..end_byte)
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "stale or invalid byte range {start_byte}..{end_byte} for '{rel_path}' (len={})",
                src.len()
            )
        })
}

impl ToolRuntime {
    /// Non-blocking 3-phase workspace symbol index sync governed by `ResourceGovernor` (`AUD-17` + `D48` / `T-29.4`):
    /// - `L0 Normal`: full directory walk + incremental parse outside DB mutex.
    /// - `L1 Tight`: skips full directory walk (`allow_full_scan = false`), refreshes only tracked files + cooperative yields.
    /// - `L2 Contention` / `L3 Critical`: pauses background disk/AST scan and returns current SQLite index stats.
    pub(super) fn sync_workspace_index_nonblocking(
        &self,
        workspace_id: &str,
        proj_dir: &std::path::Path,
        ignored: &[String],
        now: i64,
    ) -> Result<mcp_studio_storage::symbol_index::IndexSyncStats, ToolFailure> {
        if !self.governor.allow_background_work() {
            let conn = mcp_studio_core::lock(&self.db);
            let st = mcp_studio_storage::symbol_index::index_stats(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            return Ok(mcp_studio_storage::symbol_index::IndexSyncStats {
                files_scanned: 0,
                files_reindexed: 0,
                files_removed: 0,
                indexed_files: st.indexed_files,
                total_symbols: st.total_symbols,
                total_references: st.total_references,
            });
        }
        let allow_full_scan = self.governor.allow_full_index_scan();
        let yield_between_files =
            self.governor.level() >= mcp_studio_core::resources::PressureLevel::Tight;
        let existing_mtimes = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::symbol_index::list_indexed_mtimes(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };
        let delta = mcp_studio_storage::symbol_index::prepare_workspace_index_delta_cooperative(
            proj_dir,
            ignored,
            &existing_mtimes,
            allow_full_scan,
            yield_between_files,
        );
        let conn = mcp_studio_core::lock(&self.db);
        mcp_studio_storage::symbol_index::apply_workspace_index_delta(
            conn.conn(),
            workspace_id,
            &delta,
            now,
        )
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))
    }

    /// Async background symbol index sync gated by `MemoryClaimGuard` (`ClaimPriority::Background`).
    /// Sheds cleanly with `memory_pressure` + `retry_after_ms` under `Contention` / `Critical`
    /// or when past the 80% hard ceiling, and yields cooperatively on `Tight` (`D48` / `T-29.4`).
    pub async fn sync_workspace_index_background(
        &self,
        workspace_id: &str,
        proj_dir: &std::path::Path,
        ignored: &[String],
        now: i64,
    ) -> Result<mcp_studio_storage::symbol_index::IndexSyncStats, ToolFailure> {
        const ESTIMATED_INDEX_DELTA_BYTES: u64 = 256 * 1024;
        let _claim = self
            .claim_memory(
                ESTIMATED_INDEX_DELTA_BYTES,
                mcp_studio_core::resources::ClaimPriority::Background,
            )
            .await?;

        let allow_full_scan = self.governor.allow_full_index_scan();
        let yield_between_files =
            self.governor.level() >= mcp_studio_core::resources::PressureLevel::Tight;
        let existing_mtimes = {
            let conn = mcp_studio_core::lock(&self.db);
            mcp_studio_storage::symbol_index::list_indexed_mtimes(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
        };

        let dir_owned = proj_dir.to_path_buf();
        let ignored_owned = ignored.to_vec();
        let delta = tokio::task::spawn_blocking(move || {
            mcp_studio_storage::symbol_index::prepare_workspace_index_delta_cooperative(
                &dir_owned,
                &ignored_owned,
                &existing_mtimes,
                allow_full_scan,
                yield_between_files,
            )
        })
        .await
        .map_err(|e| {
            ToolFailure::new("internal_error", format!("symbol index task failed: {e}"))
        })?;

        if yield_between_files {
            tokio::task::yield_now().await;
        }

        let conn = mcp_studio_core::lock(&self.db);
        mcp_studio_storage::symbol_index::apply_workspace_index_delta(
            conn.conn(),
            workspace_id,
            &delta,
            now,
        )
        .map_err(|e| ToolFailure::new("db_error", e.to_string()))
    }

    pub(super) fn workspace_project_dir_and_exclusions(
        &self,
        workspace_id: &str,
        respect_gitignore: bool,
    ) -> Result<(PathBuf, Vec<String>), ToolFailure> {
        let (proj_dir, ignored) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            (PathBuf::from(&ws.project_dir), ignored)
        };
        let exclusions = mcp_studio_core::policy::effective_read_exclusions(
            &proj_dir,
            &ignored,
            respect_gitignore,
        );
        Ok((proj_dir, exclusions))
    }

    /// Read-only workspace file reader supporting `full`, `range` (1-based lines), and
    /// `chunk` (streamable UTF-8 byte cursor) modes with read exclusions (AUD-17).
    pub(super) fn handle_file_read(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        const DEFAULT_MAX_BYTES: usize = 65_536;
        const HARD_MAX_BYTES: usize = 262_144;
        const DEFAULT_CHUNK_BYTES: usize = 16_384;
        const HARD_MAX_CHUNK_BYTES: usize = 131_072;

        let rel_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
        let respect_gitignore = args
            .get("respect_gitignore")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if args.get("start_line").is_some() || args.get("end_line").is_some() {
                    "range"
                } else if args.get("cursor").is_some() || args.get("chunk_bytes").is_some() {
                    "chunk"
                } else {
                    "full"
                }
            });

        let (proj_dir, exclusions) =
            self.workspace_project_dir_and_exclusions(workspace_id, respect_gitignore)?;
        let abs = mcp_studio_core::policy::resolve_safe_path(
            &proj_dir,
            rel_path,
            &exclusions,
            false,
            &[],
        )
        .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

        if !abs.is_file() {
            return Err(ToolFailure::new(
                "not_found",
                format!("file '{rel_path}' not found"),
            ));
        }
        let bytes = std::fs::read(&abs).map_err(|e| {
            ToolFailure::new("io_error", format!("failed reading '{rel_path}': {e}"))
        })?;
        if bytes.iter().take(8192).any(|&b| b == 0) {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("file '{rel_path}' appears to be binary"),
            ));
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            ToolFailure::new(
                "invalid_params",
                format!("file '{rel_path}' is not valid UTF-8"),
            )
        })?;
        if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
            let ws_kdir = {
                let conn = mcp_studio_core::lock(&self.db);
                super::workspace_knowledge_dir(conn.conn(), workspace_id).inspect_err(|_| {
                    self.metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                })?
            };
            if crate::virtual_editor::is_knowledges_path_in(rel_path, &ws_kdir) {
                let clean_rel = rel_path.trim().trim_start_matches("./");
                let norm = mcp_studio_core::capability::normalize_knowledge_ref_path(clean_rel)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let digest = mcp_studio_storage::capability::sha256_hex(text.as_bytes());
                let conn = mcp_studio_core::lock(&self.db);
                mcp_studio_storage::capability::record_knowledge_read(
                    conn.conn(),
                    workspace_id,
                    sid,
                    &norm,
                    &digest,
                    now,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            }
        }
        let total_bytes = text.len();
        let total_lines = text.lines().count();

        match mode {
            "full" => {
                let max_bytes = args
                    .get("max_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(256, HARD_MAX_BYTES))
                    .unwrap_or(DEFAULT_MAX_BYTES);
                if total_bytes <= max_bytes {
                    Ok(json!({
                        "path": rel_path,
                        "mode": "full",
                        "total_bytes": total_bytes,
                        "total_lines": total_lines,
                        "truncated": false,
                        "content": text,
                    }))
                } else {
                    let mut end = max_bytes.min(total_bytes);
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    Ok(json!({
                        "path": rel_path,
                        "mode": "full",
                        "total_bytes": total_bytes,
                        "total_lines": total_lines,
                        "truncated": true,
                        "next_cursor": end,
                        "content": &text[..end],
                    }))
                }
            }
            "range" => {
                let start_line = args
                    .get("start_line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .max(1) as usize;
                let end_line = args
                    .get("end_line")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).max(start_line))
                    .unwrap_or(start_line.saturating_add(199));
                let lines: Vec<&str> = text.lines().collect();
                let start_idx = start_line.saturating_sub(1).min(lines.len());
                let end_idx = end_line.min(lines.len());
                let slice = if start_idx < end_idx {
                    lines[start_idx..end_idx].join(
                        "
",
                    )
                } else {
                    String::new()
                };
                Ok(json!({
                    "path": rel_path,
                    "mode": "range",
                    "start_line": start_line,
                    "end_line": end_idx,
                    "total_lines": total_lines,
                    "total_bytes": total_bytes,
                    "has_more": end_idx < lines.len(),
                    "content": slice,
                }))
            }
            "chunk" => {
                let raw_cursor = args.get("cursor").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let chunk_bytes = args
                    .get("chunk_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(256, HARD_MAX_CHUNK_BYTES))
                    .unwrap_or(DEFAULT_CHUNK_BYTES);
                let mut start = raw_cursor.min(total_bytes);
                while start < total_bytes && !text.is_char_boundary(start) {
                    start += 1;
                }
                let mut end = start.saturating_add(chunk_bytes).min(total_bytes);
                while end > start && !text.is_char_boundary(end) {
                    end -= 1;
                }
                let has_more = end < total_bytes;
                Ok(json!({
                    "path": rel_path,
                    "mode": "chunk",
                    "cursor": start,
                    "next_cursor": if has_more { json!(end) } else { Value::Null },
                    "chunk_bytes": end.saturating_sub(start),
                    "total_bytes": total_bytes,
                    "total_lines": total_lines,
                    "has_more": has_more,
                    "content": &text[start..end],
                }))
            }
            other => Err(ToolFailure::new(
                "invalid_params",
                format!("unsupported mode '{other}'; expected 'full', 'range', or 'chunk'"),
            )),
        }
    }

    /// Read-only workspace directory lister enforcing read exclusions & `.gitignore` (AUD-17).
    pub(super) fn handle_file_list(
        &self,
        workspace_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let rel_dir_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".");
        let recursive = args
            .get("recursive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let max_depth = args
            .get("max_depth")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 20))
            .unwrap_or(6);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 2_000))
            .unwrap_or(200);
        let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let include_dirs = args
            .get("include_dirs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let glob_filter = args
            .get("glob")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let respect_gitignore = args
            .get("respect_gitignore")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let (proj_dir, exclusions) =
            self.workspace_project_dir_and_exclusions(workspace_id, respect_gitignore)?;
        let start_dir = if let Some(rel) = rel_dir_opt {
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, rel, &exclusions, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?
        } else {
            proj_dir.clone()
        };
        if !start_dir.is_dir() {
            return Err(ToolFailure::new("not_found", "target directory not found"));
        }

        let canon_root = std::fs::canonicalize(&proj_dir).unwrap_or_else(|_| proj_dir.clone());
        let mut collected: Vec<(String, &'static str, u64)> = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir, 0)];
        const HARD_SCAN_CAP: usize = 20_000;

        while let Some((cur, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&cur) else {
                continue;
            };
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                if collected.len() >= HARD_SCAN_CAP {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == ".git" {
                    continue;
                }
                let rel = path
                    .strip_prefix(&canon_root)
                    .or_else(|_| path.strip_prefix(&proj_dir))
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                if rel.is_empty() || mcp_studio_core::policy::is_ignored(&rel, &exclusions) {
                    continue;
                }
                let matches_glob = match glob_filter {
                    Some(g) => {
                        let g_clean = g.trim_start_matches('*');
                        rel.contains(g_clean) || rel.ends_with(g_clean)
                    }
                    None => true,
                };
                if ft.is_dir() {
                    if include_dirs && matches_glob {
                        collected.push((rel, "dir", 0));
                    }
                    if recursive && depth + 1 < max_depth {
                        stack.push((path, depth + 1));
                    }
                } else if ft.is_file() && matches_glob {
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    collected.push((rel, "file", size));
                }
            }
        }
        collected.sort_by(|a, b| a.0.cmp(&b.0));
        let total = collected.len();
        let items: Vec<Value> = collected
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(path, kind, size)| json!({ "path": path, "kind": kind, "size_bytes": size }))
            .collect();
        let has_more = offset.saturating_add(items.len()) < total;

        Ok(json!({
            "root": rel_dir_opt.unwrap_or("."),
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": has_more,
            "exclusions_applied": exclusions,
            "entries": items,
        }))
    }

    /// Read-only workspace text/regex search enforcing read exclusions & `.gitignore` (AUD-17).
    pub(super) fn handle_code_grep(
        &self,
        workspace_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        const MAX_GREP_FILE_BYTES: u64 = 1024 * 1024;
        const HARD_FILES_SCANNED: usize = 5_000;

        let pattern = args
            .get("pattern")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolFailure::new("invalid_params", "pattern is required"))?;
        let rel_scope = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".");
        let is_regex = args.get("regex").and_then(|v| v.as_bool()).unwrap_or(false);
        let case_sensitive = args
            .get("case_sensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).clamp(1, 500))
            .unwrap_or(100);
        let context_lines = args
            .get("context_lines")
            .and_then(|v| v.as_u64())
            .map(|n| (n as usize).min(5))
            .unwrap_or(0);
        let respect_gitignore = args
            .get("respect_gitignore")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let compiled_regex = if is_regex {
            let re = regex::RegexBuilder::new(pattern)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| ToolFailure::new("invalid_params", format!("invalid regex: {e}")))?;
            Some(re)
        } else {
            None
        };
        let needle_lower = if !is_regex && !case_sensitive {
            Some(pattern.to_ascii_lowercase())
        } else {
            None
        };

        let (proj_dir, exclusions) =
            self.workspace_project_dir_and_exclusions(workspace_id, respect_gitignore)?;
        let start_path = if let Some(rel) = rel_scope {
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, rel, &exclusions, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?
        } else {
            proj_dir.clone()
        };

        let canon_root = std::fs::canonicalize(&proj_dir).unwrap_or_else(|_| proj_dir.clone());
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        if start_path.is_file() {
            let rel = start_path
                .strip_prefix(&canon_root)
                .or_else(|_| start_path.strip_prefix(&proj_dir))
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| rel_scope.unwrap_or("").to_string());
            files.push((rel, start_path));
        } else if start_path.is_dir() {
            let mut stack = vec![start_path];
            while let Some(cur) = stack.pop() {
                if files.len() >= HARD_FILES_SCANNED {
                    break;
                }
                let Ok(rd) = std::fs::read_dir(&cur) else {
                    continue;
                };
                let mut entries: Vec<_> = rd.flatten().collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == ".git" {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(&canon_root)
                        .or_else(|_| path.strip_prefix(&proj_dir))
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default();
                    if rel.is_empty() || mcp_studio_core::policy::is_ignored(&rel, &exclusions) {
                        continue;
                    }
                    if ft.is_dir() {
                        stack.push(path);
                    } else if ft.is_file() {
                        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        if size <= MAX_GREP_FILE_BYTES {
                            files.push((rel, path));
                        }
                    }
                }
            }
        } else {
            return Err(ToolFailure::new("not_found", "target path not found"));
        }

        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut matches = Vec::new();
        let mut truncated = false;
        let mut files_scanned = 0usize;

        'outer: for (rel, abs) in &files {
            files_scanned += 1;
            let Ok(bytes) = std::fs::read(abs) else {
                continue;
            };
            if bytes.iter().take(4096).any(|&b| b == 0) {
                continue;
            }
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let matched = if let Some(ref re) = compiled_regex {
                    re.is_match(line)
                } else if let Some(ref lower) = needle_lower {
                    line.to_ascii_lowercase().contains(lower)
                } else {
                    line.contains(pattern)
                };
                if matched {
                    if matches.len() >= limit {
                        truncated = true;
                        break 'outer;
                    }
                    let mut entry = json!({
                        "path": rel,
                        "line": idx + 1,
                        "text": line,
                    });
                    if context_lines > 0
                        && let Some(obj) = entry.as_object_mut()
                    {
                        let before_start = idx.saturating_sub(context_lines);
                        let after_end = (idx + 1 + context_lines).min(lines.len());
                        obj.insert("before".into(), json!(&lines[before_start..idx]));
                        obj.insert("after".into(), json!(&lines[(idx + 1)..after_end]));
                    }
                    matches.push(entry);
                }
            }
        }

        Ok(json!({
            "pattern": pattern,
            "regex": is_regex,
            "case_sensitive": case_sensitive,
            "files_scanned": files_scanned,
            "total_matches": matches.len(),
            "truncated": truncated,
            "matches": matches,
        }))
    }

    /// Read-only symbol queries (`symbol.list`, `symbol.find`, `symbol.references`) using
    /// `knl-view`-first (`CompositeSymbolSource`) and incremental SQLite `symbol_index`
    /// with `symbol_info_budget` truncation (`T-10.1`, `T-10.4`, `T-15.2`).
    pub(super) fn handle_symbol_query(
        &self,
        workspace_id: &str,
        tool: &str,
        session_id: Option<&str>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let rel_path_opt = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scope_workspace = args
            .get("scope")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("workspace"));

        let (proj_dir, ignored, mode_str) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws = mcp_studio_storage::workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| ToolFailure::new("not_found", "workspace not found"))?;
            if ws.project_dir.trim().is_empty() {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "workspace project_dir is not configured",
                ));
            }
            let ignored = self.parse_workspace_ignored_paths(&ws.ignored_paths_json)?;
            (PathBuf::from(&ws.project_dir), ignored, ws.symbol_source)
        };

        let budget = self.symbol_info_budget();
        let now = now_ms();

        if tool == "symbol.workspace_symbols" {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| n.clamp(1, 200) as usize)
                .unwrap_or(50);

            let mode = mcp_studio_ast_engine::SymbolSourceMode::Lsp;
            let lsp_allowed = self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
            if !lsp_allowed {
                return Err(ToolFailure::new(
                    "lsp_not_delegated",
                    "session is not delegated for lsp_exec (D44)",
                ));
            }

            let target_rel = if let Some(p) = rel_path_opt {
                mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                    .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
                p.to_string()
            } else if proj_dir.join("Cargo.toml").exists() {
                "Cargo.toml".to_string()
            } else if proj_dir.join("go.mod").exists() {
                "go.mod".to_string()
            } else if proj_dir.join("package.json").exists() {
                "package.json".to_string()
            } else if proj_dir.join("project.godot").exists() {
                "project.godot".to_string()
            } else {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "path is required when workspace root language cannot be auto-detected",
                ));
            };

            let lang = mcp_studio_ast_engine::AstLanguage::from_path(&target_rel)
                .or_else(|| {
                    if target_rel == "Cargo.toml" {
                        Some(mcp_studio_ast_engine::AstLanguage::Rust)
                    } else if target_rel == "go.mod" {
                        Some(mcp_studio_ast_engine::AstLanguage::Go)
                    } else if target_rel == "package.json" {
                        Some(mcp_studio_ast_engine::AstLanguage::TypeScript)
                    } else if target_rel == "project.godot" {
                        Some(mcp_studio_ast_engine::AstLanguage::GdScript)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("unsupported language for '{target_rel}'"),
                    )
                })?;

            let lsp_bin = mcp_studio_ast_engine::detect_lsp_in_path_for_project(lang, &proj_dir)
                .ok_or_else(|| {
                    ToolFailure::new(
                        "lsp_unavailable",
                        format!("no LSP server found for language {:?}", lang),
                    )
                })?;

            let lsp = mcp_studio_ast_engine::LspSidecarSource::new(&proj_dir)
                .with_language(lang)
                .with_file_path(target_rel.as_str())
                .with_binary(lsp_bin);
            let hits = lsp
                .workspace_symbols(query)
                .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;

            let total = hits.len();
            let mut items = Vec::new();
            let mut used_bytes = 64usize;
            let mut truncated = false;
            for h in hits.into_iter().take(limit) {
                let entry = json!({
                    "name": h.name,
                    "kind": h.kind.as_str(),
                    "container_name": h.container_name,
                    "path": h.location.path,
                    "line": h.location.span.as_ref().map(|s| s.start.row + 1),
                    "column": h.location.span.as_ref().map(|s| s.start.column + 1),
                });
                let item_len = entry.to_string().len() + 1;
                if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                    truncated = true;
                    break;
                }
                used_bytes = used_bytes.saturating_add(item_len);
                items.push(entry);
            }
            let omitted = total.saturating_sub(items.len());
            return Ok(json!({
                "backend": "lsp",
                "query": query,
                "symbols": items,
                "total": total,
                "truncated": truncated,
                "omitted_count": omitted,
                "symbol_info_budget": budget,
            }));
        }

        // Cross-file workspace index path for `symbol.find` / `symbol.references` when `path` is
        // omitted or `scope == "workspace"`.
        if matches!(tool, "symbol.find" | "symbol.references")
            && (rel_path_opt.is_none() || scope_workspace)
        {
            let name = args
                .get("name")
                .or_else(|| args.get("symbol"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;

            if let Some(p) = rel_path_opt {
                mcp_studio_core::policy::resolve_safe_path(&proj_dir, p, &ignored, false, &[])
                    .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;
            }

            let mode =
                mcp_studio_ast_engine::SymbolSourceMode::parse(&mode_str).unwrap_or_default();
            let lsp_allowed = self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
            let is_lsp_strict = matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp);
            if is_lsp_strict && !lsp_allowed {
                return Err(ToolFailure::new(
                    "lsp_not_delegated",
                    "session is not delegated for lsp_exec (D44)",
                ));
            }

            if lsp_allowed && tool == "symbol.find" {
                let target_rel = if let Some(p) = rel_path_opt {
                    Some(p)
                } else if proj_dir.join("Cargo.toml").exists() {
                    Some("Cargo.toml")
                } else if proj_dir.join("go.mod").exists() {
                    Some("go.mod")
                } else if proj_dir.join("package.json").exists() {
                    Some("package.json")
                } else if proj_dir.join("project.godot").exists() {
                    Some("project.godot")
                } else {
                    None
                };
                if let Some(trel) = target_rel
                    && let Some(lang) =
                        mcp_studio_ast_engine::AstLanguage::from_path(trel).or(match trel {
                            "Cargo.toml" => Some(mcp_studio_ast_engine::AstLanguage::Rust),
                            "go.mod" => Some(mcp_studio_ast_engine::AstLanguage::Go),
                            "package.json" => Some(mcp_studio_ast_engine::AstLanguage::TypeScript),
                            "project.godot" => Some(mcp_studio_ast_engine::AstLanguage::GdScript),
                            _ => None,
                        })
                    && let Some(lsp_bin) =
                        mcp_studio_ast_engine::detect_lsp_in_path_for_project(lang, &proj_dir)
                {
                    let lsp = mcp_studio_ast_engine::LspSidecarSource::new(&proj_dir)
                        .with_language(lang)
                        .with_file_path(trel)
                        .with_binary(lsp_bin);
                    if is_lsp_strict || lsp.is_session_warm() {
                        match lsp.workspace_symbols(name) {
                            Ok(hits) => {
                                let suffix = format!("::{name}");
                                let matched: Vec<_> = hits
                                    .into_iter()
                                    .filter(|h| h.name == name || h.name.ends_with(&suffix))
                                    .filter(|h| {
                                        rel_path_opt.is_none_or(|p| {
                                            h.location.path == p.trim_start_matches("./")
                                        })
                                    })
                                    .collect();
                                if !matched.is_empty() || is_lsp_strict {
                                    let total = matched.len();
                                    let mut items = Vec::new();
                                    let mut used_bytes = 128usize;
                                    let mut truncated = false;
                                    for h in matched {
                                        let start_line =
                                            h.location.span.as_ref().map(|s| s.start.row + 1);
                                        let end_line =
                                            h.location.span.as_ref().map(|s| s.end.row + 1);
                                        let entry = json!({
                                            "path": h.location.path,
                                            "language": mcp_studio_ast_engine::AstLanguage::from_path(&h.location.path).map(|l| l.as_str()),
                                            "name": h.name,
                                            "kind": h.kind.as_str(),
                                            "container_name": h.container_name,
                                            "start_line": start_line,
                                            "end_line": end_line,
                                        });
                                        let item_len = entry.to_string().len() + 1;
                                        if !items.is_empty()
                                            && used_bytes.saturating_add(item_len) > budget
                                        {
                                            truncated = true;
                                            break;
                                        }
                                        used_bytes = used_bytes.saturating_add(item_len);
                                        items.push(entry);
                                    }
                                    let omitted = total.saturating_sub(items.len());
                                    return Ok(json!({
                                        "found": total > 0,
                                        "scope": "workspace",
                                        "backend": "lsp",
                                        "name": name,
                                        "definitions": items,
                                        "total": total,
                                        "truncated": truncated,
                                        "omitted_count": omitted,
                                        "symbol_info_budget": budget,
                                    }));
                                }
                            }
                            Err(e) => {
                                if is_lsp_strict {
                                    return Err(ToolFailure::new("ast_error", e.to_string()));
                                }
                                eprintln!(
                                    "mcp-studio: LSP workspace symbol.find failed for '{name}', falling back to symbol_index: {e}"
                                );
                            }
                        }
                    }
                }
            }

            let sync_stats =
                self.sync_workspace_index_nonblocking(workspace_id, &proj_dir, &ignored, now)?;
            let (sync_stats, defs, refs) = {
                let conn = mcp_studio_core::lock(&self.db);
                let defs = mcp_studio_storage::symbol_index::find_definitions(
                    conn.conn(),
                    workspace_id,
                    name,
                    rel_path_opt,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let refs = if tool == "symbol.references" {
                    mcp_studio_storage::symbol_index::find_references(
                        conn.conn(),
                        workspace_id,
                        name,
                        rel_path_opt,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                } else {
                    Vec::new()
                };
                (sync_stats, defs, refs)
            };

            if lsp_allowed && tool == "symbol.references" {
                let anchor_rel = rel_path_opt.or_else(|| defs.first().map(|d| d.path.as_str()));
                if let Some(trel) = anchor_rel
                    && let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(trel)
                    && let Some(lsp_bin) =
                        mcp_studio_ast_engine::detect_lsp_in_path_for_project(lang, &proj_dir)
                {
                    let lsp = mcp_studio_ast_engine::LspSidecarSource::new(&proj_dir)
                        .with_language(lang)
                        .with_file_path(trel)
                        .with_binary(lsp_bin);
                    if (is_lsp_strict || lsp.is_session_warm())
                        && let Ok(abs) = mcp_studio_core::policy::resolve_safe_path(
                            &proj_dir,
                            trel,
                            &ignored,
                            false,
                            &[],
                        )
                        && let Ok(src) = std::fs::read_to_string(&abs)
                    {
                        match lsp.find_references_cross_file(&src, name) {
                            Ok(cross_refs) => {
                                let mut affected_set: std::collections::BTreeSet<String> =
                                    std::collections::BTreeSet::new();
                                let defs_json: Vec<Value> = defs
                                    .iter()
                                    .map(|d| {
                                        affected_set.insert(d.path.clone());
                                        json!({
                                            "path": d.path,
                                            "language": d.language,
                                            "name": d.name,
                                            "kind": d.kind,
                                            "public": d.is_public,
                                            "start_line": d.start_line,
                                            "end_line": d.end_line,
                                        })
                                    })
                                    .collect();
                                let total = cross_refs.len();
                                let mut items = Vec::new();
                                let mut used_bytes = 128usize;
                                let mut truncated = false;
                                for r in &cross_refs {
                                    affected_set.insert(r.path.clone());
                                    let entry = json!({
                                        "path": r.path,
                                        "name": r.name,
                                        "start_byte": r.span.byte_range.map(|(s, _)| s),
                                        "end_byte": r.span.byte_range.map(|(_, end)| end),
                                        "line": r.span.start.row + 1,
                                        "column": r.span.start.column + 1,
                                    });
                                    let item_len = entry.to_string().len() + 1;
                                    if !items.is_empty()
                                        && used_bytes.saturating_add(item_len) > budget
                                    {
                                        truncated = true;
                                        break;
                                    }
                                    used_bytes = used_bytes.saturating_add(item_len);
                                    items.push(entry);
                                }
                                let omitted = total.saturating_sub(items.len());
                                let affected_files: Vec<String> =
                                    affected_set.into_iter().collect();
                                return Ok(json!({
                                    "scope": "workspace",
                                    "backend": "lsp",
                                    "name": name,
                                    "definitions": defs_json,
                                    "references": items,
                                    "affected_files": affected_files,
                                    "total": total,
                                    "truncated": truncated,
                                    "omitted_count": omitted,
                                    "symbol_info_budget": budget,
                                }));
                            }
                            Err(e) => {
                                if is_lsp_strict {
                                    return Err(ToolFailure::new("ast_error", e.to_string()));
                                }
                                eprintln!(
                                    "mcp-studio: LSP cross-file references failed for '{name}', falling back to symbol_index: {e}"
                                );
                            }
                        }
                    }
                }
            }

            let index_stats_json = json!({
                "indexed_files": sync_stats.indexed_files,
                "total_symbols": sync_stats.total_symbols,
                "total_references": sync_stats.total_references,
            });

            if tool == "symbol.find" {
                let total = defs.len();
                let mut items = Vec::new();
                let mut warnings: Vec<String> = Vec::new();
                let mut used_bytes = 128usize;
                let mut truncated = false;
                let snippet_cap = budget.saturating_sub(320).max(96);
                for d in defs {
                    let (source_val, source_error) =
                        match load_symbol_snippet(&proj_dir, &d.path, d.start_byte, d.end_byte) {
                            Ok(snippet) => {
                                let (bounded_snippet, _) =
                                    truncate_utf8_chars(&snippet, snippet_cap);
                                (Value::String(bounded_snippet), None)
                            }
                            Err(err_msg) => {
                                warnings.push(format!("{}: {err_msg}", d.name));
                                (Value::Null, Some(err_msg))
                            }
                        };
                    let mut entry = json!({
                        "path": d.path,
                        "language": d.language,
                        "name": d.name,
                        "kind": d.kind,
                        "public": d.is_public,
                        "start_byte": d.start_byte,
                        "end_byte": d.end_byte,
                        "start_line": d.start_line,
                        "end_line": d.end_line,
                        "contract_hash": d.contract_hash,
                        "source": source_val,
                    });
                    if let (Some(err_msg), Some(obj)) = (source_error, entry.as_object_mut()) {
                        obj.insert("source_error".to_string(), Value::String(err_msg));
                    }
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                let mut resp = json!({
                    "found": total > 0,
                    "scope": "workspace",
                    "backend": "symbol_index",
                    "name": name,
                    "definitions": items,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "index_stats": index_stats_json,
                    "symbol_info_budget": budget,
                });
                if !warnings.is_empty()
                    && let Some(obj) = resp.as_object_mut()
                {
                    obj.insert("warnings".to_string(), json!(warnings));
                }
                return Ok(resp);
            } else {
                let mut affected_set: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                let defs_json: Vec<Value> = defs
                    .iter()
                    .map(|d| {
                        affected_set.insert(d.path.clone());
                        json!({
                            "path": d.path,
                            "language": d.language,
                            "name": d.name,
                            "kind": d.kind,
                            "public": d.is_public,
                            "start_line": d.start_line,
                            "end_line": d.end_line,
                        })
                    })
                    .collect();
                let total = refs.len();
                let mut items = Vec::new();
                let mut used_bytes = 128usize;
                let mut truncated = false;
                for r in &refs {
                    affected_set.insert(r.path.clone());
                    let entry = json!({
                        "path": r.path,
                        "name": r.symbol_name,
                        "start_byte": r.start_byte,
                        "end_byte": r.end_byte,
                        "line": r.line,
                        "column": r.column,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                let affected_files: Vec<String> = affected_set.into_iter().collect();
                return Ok(json!({
                    "scope": "workspace",
                    "backend": "symbol_index",
                    "name": name,
                    "definitions": defs_json,
                    "references": items,
                    "affected_files": affected_files,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "index_stats": index_stats_json,
                    "symbol_info_budget": budget,
                }));
            }
        }

        let rel_path =
            rel_path_opt.ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;

        let target_path =
            mcp_studio_core::policy::resolve_safe_path(&proj_dir, rel_path, &ignored, false, &[])
                .map_err(|e| ToolFailure::new("scope_denied", e.to_string()))?;

        let source_text = std::fs::read_to_string(&target_path).map_err(|e| {
            ToolFailure::new("io_error", format!("failed to read '{rel_path}': {e}"))
        })?;

        // Keep this file's SQLite symbol index fresh on read queries.
        {
            let mtime = mcp_studio_storage::symbol_index::file_mtime_ms(&target_path);
            let conn = mcp_studio_core::lock(&self.db);
            if let Err(e) = mcp_studio_storage::symbol_index::reindex_file(
                conn.conn(),
                workspace_id,
                rel_path,
                &source_text,
                mtime,
                now,
            ) {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to refresh symbol index on read query",
                        "workspace_id": workspace_id,
                        "path": rel_path,
                        "error": e.to_string(),
                    })
                );
            }
        }

        let mode = mcp_studio_ast_engine::SymbolSourceMode::parse(&mode_str).unwrap_or_default();
        let lsp_allowed = self.effective_lsp_allowed(workspace_id, session_id, mode, now)?;
        let resolver = mcp_studio_ast_engine::CompositeSymbolSource::new(mode, &proj_dir)
            .with_lsp_allowed(lsp_allowed)
            .with_file_path(rel_path);

        match tool {
            "symbol.list" => {
                let (backend, symbols) = resolver
                    .list_symbols_with_backend(&source_text)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let total = symbols.len();
                let mut items = Vec::new();
                let mut used_bytes = 64usize;
                let mut truncated = false;
                for sym in symbols {
                    let entry = json!({
                        "name": sym.name,
                        "kind": sym.kind.as_str(),
                        "public": sym.is_public,
                        "start_byte": sym.range.start_byte,
                        "end_byte": sym.range.end_byte,
                        "start_line": sym.range.start.row + 1,
                        "end_line": sym.range.end.row + 1,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                Ok(json!({
                    "path": rel_path,
                    "backend": backend,
                    "symbols": items,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "symbol_info_budget": budget,
                }))
            }
            "symbol.find" => {
                let name = args
                    .get("name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let (backend, sym) = resolver
                    .find_definition_with_backend(&source_text, name)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let graph = resolver
                    .trace_symbol_graph(name)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let graph_json = graph.map(|g| {
                    json!({
                        "center": g.center,
                        "server": g.server,
                        "as_of": g.as_of,
                        "inbound_count": g.inbound.len(),
                        "outbound_count": g.outbound.len(),
                        "inbound": g.inbound.into_iter().take(16).map(|e| json!({
                            "id": e.id, "hop": e.hop, "lineage": e.lineage
                        })).collect::<Vec<_>>(),
                        "outbound": g.outbound.into_iter().take(16).map(|e| json!({
                            "id": e.id, "hop": e.hop, "lineage": e.lineage
                        })).collect::<Vec<_>>(),
                    })
                });
                let mut payload = match sym {
                    Some(s) => {
                        let snippet = source_text
                            .get(s.range.start_byte..s.range.end_byte)
                            .unwrap_or("");
                        let snippet_cap = budget.saturating_sub(256).max(128);
                        let (bounded_snippet, snippet_truncated) =
                            truncate_utf8_chars(snippet, snippet_cap);
                        json!({
                            "found": true,
                            "path": rel_path,
                            "backend": backend,
                            "symbol": {
                                "name": s.name,
                                "kind": s.kind.as_str(),
                                "public": s.is_public,
                                "start_byte": s.range.start_byte,
                                "end_byte": s.range.end_byte,
                                "start_line": s.range.start.row + 1,
                                "end_line": s.range.end.row + 1,
                            },
                            "source": bounded_snippet,
                            "truncated": snippet_truncated,
                            "graph": graph_json,
                        })
                    }
                    None => json!({
                        "found": false,
                        "path": rel_path,
                        "backend": backend,
                        "name": name,
                        "graph": graph_json,
                    }),
                };
                if payload.to_string().len() > budget
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.remove("graph");
                    obj.insert("truncated".to_string(), json!(true));
                }
                Ok(payload)
            }
            "symbol.hover" => {
                let eff_mode = mcp_studio_ast_engine::SymbolSourceMode::Lsp;
                let hover_allowed =
                    self.effective_lsp_allowed(workspace_id, session_id, eff_mode, now)?;
                if !hover_allowed {
                    return Err(ToolFailure::new(
                        "lsp_not_delegated",
                        "session is not delegated for lsp_exec (D44)",
                    ));
                }
                let lang =
                    mcp_studio_ast_engine::AstLanguage::from_path(rel_path).ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("unsupported language for '{rel_path}'"),
                        )
                    })?;
                let lsp_bin =
                    mcp_studio_ast_engine::detect_lsp_in_path_for_project(lang, &proj_dir)
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "lsp_unavailable",
                                format!("no LSP server found for language {:?}", lang),
                            )
                        })?;
                let lsp = mcp_studio_ast_engine::LspSidecarSource::new(&proj_dir)
                    .with_language(lang)
                    .with_file_path(rel_path)
                    .with_binary(lsp_bin);

                let line_opt = args
                    .get("line")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let col_opt = args
                    .get("column")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let hover = if let (Some(line), Some(col)) = (line_opt, col_opt) {
                    lsp.hover_at(&source_text, line, col)
                } else {
                    let name = args
                        .get("name")
                        .or_else(|| args.get("symbol"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                "either 'name' or both 'line' and 'column' are required",
                            )
                        })?;
                    lsp.hover_symbol(&source_text, name)
                }
                .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;

                match hover {
                    Some(info) => {
                        let content_cap = budget.saturating_sub(256).max(128);
                        let (bounded, truncated) = truncate_utf8_chars(&info.contents, content_cap);
                        Ok(json!({
                            "found": true,
                            "path": rel_path,
                            "backend": "lsp",
                            "contents": bounded,
                            "truncated": truncated,
                            "range": info.range.map(|r| json!({
                                "start_line": r.start.row + 1,
                                "start_column": r.start.column + 1,
                                "end_line": r.end.row + 1,
                                "end_column": r.end.column + 1,
                            })),
                        }))
                    }
                    None => Ok(json!({
                        "found": false,
                        "path": rel_path,
                        "backend": "lsp",
                    })),
                }
            }
            "symbol.references" => {
                let name = args
                    .get("name")
                    .or_else(|| args.get("symbol"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ToolFailure::new("invalid_params", "name is required"))?;
                let (backend, refs) = resolver
                    .find_references_with_backend(&source_text, name)
                    .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?;
                let total = refs.len();
                let mut items = Vec::new();
                let mut used_bytes = 64usize;
                let mut truncated = false;
                for r in refs {
                    let entry = json!({
                        "name": r.name,
                        "start_byte": r.range.start_byte,
                        "end_byte": r.range.end_byte,
                        "line": r.range.start.row + 1,
                        "column": r.range.start.column + 1,
                    });
                    let item_len = entry.to_string().len() + 1;
                    if !items.is_empty() && used_bytes.saturating_add(item_len) > budget {
                        truncated = true;
                        break;
                    }
                    used_bytes = used_bytes.saturating_add(item_len);
                    items.push(entry);
                }
                let omitted = total.saturating_sub(items.len());
                Ok(json!({
                    "path": rel_path,
                    "name": name,
                    "backend": backend,
                    "references": items,
                    "total": total,
                    "truncated": truncated,
                    "omitted_count": omitted,
                    "symbol_info_budget": budget,
                }))
            }
            _ => Err(ToolFailure::new(
                "tool_not_found",
                "unknown symbol query tool",
            )),
        }
    }
}
