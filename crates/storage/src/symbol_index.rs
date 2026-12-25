//! Incremental cross-file workspace symbol & reference index (`T-15.2` / `D37`).
//!
//! Stores per-file AST symbol definitions (`workspace_symbols`) and identifier
//! references (`workspace_symbol_refs`) in SQLite, updated incrementally on
//! `buffer.commit` and synchronized lazily on cross-file symbol queries.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use mcp_studio_ast_engine::{
    AstLanguage, Reference, Symbol, extract_file_index, is_test_file_path,
};
use mcp_studio_core::policy::{effective_read_exclusions, is_ignored};
use rusqlite::{Connection, params, params_from_iter};

use crate::db::{DbError, map_sql_err};

fn sql_err(e: rusqlite::Error) -> DbError {
    map_sql_err(e, "symbol_index")
}

const MAX_INDEXABLE_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB cap per source file
const MAX_REUSE_TOKENS: usize = 12;
const MAX_REUSE_LIMIT: usize = 25;
const MIN_REUSE_TOKEN_LEN: usize = 3;
const MAX_REUSE_SQL_EXCLUDES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedSymbol {
    pub path: String,
    pub language: String,
    pub name: String,
    pub kind: String,
    pub is_public: bool,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub contract_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedReference {
    pub path: String,
    pub symbol_name: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexSyncStats {
    pub files_scanned: usize,
    pub files_reindexed: usize,
    pub files_removed: usize,
    pub indexed_files: usize,
    pub total_symbols: usize,
    pub total_references: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexStats {
    pub indexed_files: usize,
    pub total_symbols: usize,
    pub total_references: usize,
}

fn metadata_mtime_ms(meta: &fs::Metadata) -> i64 {
    let modified = match meta.modified() {
        Ok(t) => t,
        Err(_) => return 0,
    };
    match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

/// Extract file modification timestamp in milliseconds since Unix epoch (`0` if unavailable).
pub fn file_mtime_ms(path: &Path) -> i64 {
    match fs::metadata(path) {
        Ok(meta) => metadata_mtime_ms(&meta),
        Err(_) => 0,
    }
}

/// Remove all indexed symbols, references, and metadata for a single relative file path atomically.
pub fn remove_file(conn: &Connection, workspace_id: &str, rel_path: &str) -> Result<(), DbError> {
    conn.execute_batch("SAVEPOINT sp_sym_remove_file;")
        .map_err(sql_err)?;
    let res: Result<(), DbError> = (|| {
        conn.execute(
            "DELETE FROM workspace_symbols WHERE workspace_id = ?1 AND path = ?2",
            params![workspace_id, rel_path],
        )
        .map_err(sql_err)?;
        conn.execute(
            "DELETE FROM workspace_symbol_refs WHERE workspace_id = ?1 AND path = ?2",
            params![workspace_id, rel_path],
        )
        .map_err(sql_err)?;
        conn.execute(
            "DELETE FROM workspace_symbol_index_files WHERE workspace_id = ?1 AND path = ?2",
            params![workspace_id, rel_path],
        )
        .map_err(sql_err)?;
        Ok(())
    })();
    match res {
        Ok(()) => conn
            .execute_batch("RELEASE SAVEPOINT sp_sym_remove_file;")
            .map_err(sql_err),
        Err(e) => {
            if let Err(rb_err) = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT sp_sym_remove_file; RELEASE SAVEPOINT sp_sym_remove_file;",
            ) {
                eprintln!(
                    "mcp-studio-storage: failed to roll back savepoint sp_sym_remove_file: {rb_err}"
                );
            }
            Err(e)
        }
    }
}

/// Incrementally re-index a single source file into `workspace_symbols` and
/// `workspace_symbol_refs`. Unsupported file extensions are removed cleanly.
pub fn reindex_file(
    conn: &Connection,
    workspace_id: &str,
    rel_path: &str,
    source: &str,
    mtime_ms: i64,
    now_ms: i64,
) -> Result<(usize, usize), DbError> {
    let Some(lang) = AstLanguage::from_path(rel_path) else {
        remove_file(conn, workspace_id, rel_path)?;
        return Ok((0, 0));
    };

    let (symbols, refs) = extract_file_index(source, lang)
        .map_err(|e| DbError::Sql(format!("failed to extract AST index for '{rel_path}': {e}")))?;

    let sp = conn.unchecked_transaction().map_err(sql_err)?;
    sp.execute(
        "DELETE FROM workspace_symbols WHERE workspace_id = ?1 AND path = ?2",
        params![workspace_id, rel_path],
    )
    .map_err(sql_err)?;
    sp.execute(
        "DELETE FROM workspace_symbol_refs WHERE workspace_id = ?1 AND path = ?2",
        params![workspace_id, rel_path],
    )
    .map_err(sql_err)?;

    let lang_str = lang.as_str();
    let mut sym_count = 0usize;
    {
        let mut stmt = sp
            .prepare(
                "INSERT OR REPLACE INTO workspace_symbols (
                    workspace_id, path, language, name, kind, is_public,
                    start_byte, end_byte, start_line, end_line, contract_hash,
                    file_mtime_ms, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .map_err(sql_err)?;
        for (sym, contract_hash) in &symbols {
            stmt.execute(params![
                workspace_id,
                rel_path,
                lang_str,
                sym.name,
                sym.kind.as_str(),
                if sym.is_public { 1 } else { 0 },
                sym.range.start_byte as i64,
                sym.range.end_byte as i64,
                (sym.range.start.row + 1) as i64,
                (sym.range.end.row + 1) as i64,
                contract_hash,
                mtime_ms,
                now_ms,
            ])
            .map_err(sql_err)?;
            sym_count += 1;
        }
    }

    let mut ref_count = 0usize;
    {
        let mut stmt = sp
            .prepare(
                "INSERT OR REPLACE INTO workspace_symbol_refs (
                    workspace_id, path, symbol_name, start_byte, end_byte, line, column, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(sql_err)?;
        for r in &refs {
            stmt.execute(params![
                workspace_id,
                rel_path,
                r.name,
                r.range.start_byte as i64,
                r.range.end_byte as i64,
                (r.range.start.row + 1) as i64,
                (r.range.start.column + 1) as i64,
                now_ms,
            ])
            .map_err(sql_err)?;
            ref_count += 1;
        }
    }

    sp.execute(
        "INSERT OR REPLACE INTO workspace_symbol_index_files (
            workspace_id, path, language, file_mtime_ms, indexed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![workspace_id, rel_path, lang_str, mtime_ms, now_ms],
    )
    .map_err(sql_err)?;
    sp.commit().map_err(sql_err)?;

    Ok((sym_count, ref_count))
}

/// Pre-parsed AST symbols and references for a single file (computed outside the DB lock, AUD-17).
#[derive(Debug, Clone)]
pub struct PreparedFileIndex {
    pub rel_path: String,
    pub language: AstLanguage,
    pub mtime_ms: i64,
    pub symbols: Vec<(Symbol, Option<String>)>,
    pub refs: Vec<Reference>,
}

/// Pre-computed index delta ready to be committed atomically into SQLite (AUD-17).
#[derive(Debug, Clone, Default)]
pub struct WorkspaceIndexDelta {
    pub files_scanned: usize,
    pub to_upsert: Vec<PreparedFileIndex>,
    pub to_remove: Vec<String>,
}

fn should_skip_dir(name: &str, rel_dir: &str, exclusions: &[String]) -> bool {
    if matches!(
        name,
        ".git"
            | crate::workspaces::DEFAULT_KNOWLEDGE_DIR
            | ".knl-data"
            | "target"
            | "node_modules"
            | "dist"
            | "build"
            | "out"
            | "coverage"
            | "vendor"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".cache"
            | ".gradle"
            | "Pods"
    ) {
        return true;
    }
    if name.starts_with('.') {
        return true;
    }
    is_ignored(rel_dir, exclusions)
}

fn walk_supported_files(
    root: &Path,
    cur: &Path,
    exclusions: &[String],
    out: &mut Vec<(String, i64)>,
) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if ft.is_dir() {
            if should_skip_dir(&name_str, &rel_str, exclusions) {
                continue;
            }
            walk_supported_files(root, &path, exclusions, out);
        } else if ft.is_file() {
            if is_ignored(&rel_str, exclusions) {
                continue;
            }
            if !AstLanguage::is_supported_path(&rel_str) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > MAX_INDEXABLE_FILE_BYTES {
                continue;
            }
            let mtime = metadata_mtime_ms(&meta);
            out.push((rel_str, mtime));
        }
    }
}

/// Phase 1 (brief DB read): fetch currently indexed relative paths and their recorded mtimes.
pub fn list_indexed_mtimes(
    conn: &Connection,
    workspace_id: &str,
) -> Result<HashMap<String, i64>, DbError> {
    let mut indexed_map: HashMap<String, i64> = HashMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT path, file_mtime_ms FROM workspace_symbol_index_files WHERE workspace_id = ?1",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(sql_err)?;
    for row in rows {
        let (p, m) = row.map_err(sql_err)?;
        indexed_map.insert(p, m);
    }
    Ok(indexed_map)
}

/// Phase 2 (no DB lock): walk `project_dir` honoring `.gitignore` + `ignored_paths`, read changed
/// files, and parse AST symbols/references completely outside any SQLite mutex (AUD-17).
pub fn prepare_workspace_index_delta(
    project_dir: &Path,
    ignored_paths: &[String],
    existing_mtimes: &HashMap<String, i64>,
) -> WorkspaceIndexDelta {
    prepare_workspace_index_delta_cooperative(
        project_dir,
        ignored_paths,
        existing_mtimes,
        true,
        false,
    )
}

/// Resource-governor-aware variant of [`prepare_workspace_index_delta`] (`D48` / `T-29.4`):
/// - When `allow_full_scan == false` (`PressureLevel::Tight`), skips full directory traversal and
///   only checks already-indexed paths in `existing_mtimes` for modifications or deletions.
/// - When `yield_between_files == true`, yields the OS thread between parsed files to avoid CPU starvation.
pub fn prepare_workspace_index_delta_cooperative(
    project_dir: &Path,
    ignored_paths: &[String],
    existing_mtimes: &HashMap<String, i64>,
    allow_full_scan: bool,
    yield_between_files: bool,
) -> WorkspaceIndexDelta {
    let exclusions = effective_read_exclusions(project_dir, ignored_paths, true);
    let mut disk_files = Vec::new();
    if project_dir.is_dir() {
        if allow_full_scan {
            walk_supported_files(project_dir, project_dir, &exclusions, &mut disk_files);
        } else {
            for rel_path in existing_mtimes.keys() {
                if is_ignored(rel_path, &exclusions) || !AstLanguage::is_supported_path(rel_path) {
                    continue;
                }
                let abs = project_dir.join(rel_path);
                let Ok(meta) = fs::metadata(&abs) else {
                    continue;
                };
                if !meta.is_file() || meta.len() > MAX_INDEXABLE_FILE_BYTES {
                    continue;
                }
                let mtime = metadata_mtime_ms(&meta);
                disk_files.push((rel_path.clone(), mtime));
            }
        }
    }
    disk_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seen_paths = HashSet::with_capacity(disk_files.len());
    let mut to_upsert = Vec::new();

    for (rel_path, mtime) in &disk_files {
        seen_paths.insert(rel_path.clone());
        let needs_reindex = match existing_mtimes.get(rel_path) {
            Some(&prev_mtime) => prev_mtime != *mtime || *mtime == 0,
            None => true,
        };
        if needs_reindex {
            let Some(lang) = AstLanguage::from_path(rel_path) else {
                continue;
            };
            let abs = project_dir.join(rel_path);
            if let Ok(content) = fs::read_to_string(&abs)
                && let Ok((symbols, refs)) = extract_file_index(&content, lang)
            {
                to_upsert.push(PreparedFileIndex {
                    rel_path: rel_path.clone(),
                    language: lang,
                    mtime_ms: *mtime,
                    symbols,
                    refs,
                });
            }
            if yield_between_files {
                std::thread::yield_now();
            }
        }
    }

    let mut to_remove: Vec<String> = existing_mtimes
        .keys()
        .filter(|p| !seen_paths.contains(*p))
        .cloned()
        .collect();
    to_remove.sort();

    WorkspaceIndexDelta {
        files_scanned: disk_files.len(),
        to_upsert,
        to_remove,
    }
}

/// Phase 3 (brief DB write): apply a pre-computed `WorkspaceIndexDelta` into SQLite.
pub fn apply_workspace_index_delta(
    conn: &Connection,
    workspace_id: &str,
    delta: &WorkspaceIndexDelta,
    now_ms: i64,
) -> Result<IndexSyncStats, DbError> {
    let mut stats = IndexSyncStats {
        files_scanned: delta.files_scanned,
        ..Default::default()
    };

    if !delta.to_upsert.is_empty() || !delta.to_remove.is_empty() {
        let tx = conn.unchecked_transaction().map_err(sql_err)?;
        for item in &delta.to_upsert {
            tx.execute(
                "DELETE FROM workspace_symbols WHERE workspace_id = ?1 AND path = ?2",
                params![workspace_id, item.rel_path],
            )
            .map_err(sql_err)?;
            tx.execute(
                "DELETE FROM workspace_symbol_refs WHERE workspace_id = ?1 AND path = ?2",
                params![workspace_id, item.rel_path],
            )
            .map_err(sql_err)?;

            let lang_str = item.language.as_str();
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO workspace_symbols (
                            workspace_id, path, language, name, kind, is_public,
                            start_byte, end_byte, start_line, end_line, contract_hash,
                            file_mtime_ms, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    )
                    .map_err(sql_err)?;
                for (sym, contract_hash) in &item.symbols {
                    stmt.execute(params![
                        workspace_id,
                        item.rel_path,
                        lang_str,
                        sym.name,
                        sym.kind.as_str(),
                        if sym.is_public { 1 } else { 0 },
                        sym.range.start_byte as i64,
                        sym.range.end_byte as i64,
                        (sym.range.start.row + 1) as i64,
                        (sym.range.end.row + 1) as i64,
                        contract_hash,
                        item.mtime_ms,
                        now_ms,
                    ])
                    .map_err(sql_err)?;
                }
            }
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO workspace_symbol_refs (
                            workspace_id, path, symbol_name, start_byte, end_byte, line, column, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )
                    .map_err(sql_err)?;
                for r in &item.refs {
                    stmt.execute(params![
                        workspace_id,
                        item.rel_path,
                        r.name,
                        r.range.start_byte as i64,
                        r.range.end_byte as i64,
                        (r.range.start.row + 1) as i64,
                        (r.range.start.column + 1) as i64,
                        now_ms,
                    ])
                    .map_err(sql_err)?;
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO workspace_symbol_index_files (
                    workspace_id, path, language, file_mtime_ms, indexed_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![workspace_id, item.rel_path, lang_str, item.mtime_ms, now_ms],
            )
            .map_err(sql_err)?;
            stats.files_reindexed += 1;
        }

        for stale_path in &delta.to_remove {
            tx.execute(
                "DELETE FROM workspace_symbols WHERE workspace_id = ?1 AND path = ?2",
                params![workspace_id, stale_path],
            )
            .map_err(sql_err)?;
            tx.execute(
                "DELETE FROM workspace_symbol_refs WHERE workspace_id = ?1 AND path = ?2",
                params![workspace_id, stale_path],
            )
            .map_err(sql_err)?;
            tx.execute(
                "DELETE FROM workspace_symbol_index_files WHERE workspace_id = ?1 AND path = ?2",
                params![workspace_id, stale_path],
            )
            .map_err(sql_err)?;
            stats.files_removed += 1;
        }
        tx.commit().map_err(sql_err)?;
    }

    let totals = index_stats(conn, workspace_id)?;
    stats.indexed_files = totals.indexed_files;
    stats.total_symbols = totals.total_symbols;
    stats.total_references = totals.total_references;
    Ok(stats)
}

/// Synchronize the workspace symbol index with files on disk under `project_dir`,
/// re-indexing only new or modified files and removing deleted ones.
pub fn sync_workspace_index(
    conn: &Connection,
    workspace_id: &str,
    project_dir: &Path,
    ignored_paths: &[String],
    now_ms: i64,
) -> Result<IndexSyncStats, DbError> {
    let indexed_map = list_indexed_mtimes(conn, workspace_id)?;
    let delta = prepare_workspace_index_delta(project_dir, ignored_paths, &indexed_map);
    apply_workspace_index_delta(conn, workspace_id, &delta, now_ms)
}

/// Summary counts of indexed files, symbols, and references for a workspace.
pub fn index_stats(conn: &Connection, workspace_id: &str) -> Result<IndexStats, DbError> {
    let indexed_files: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workspace_symbol_index_files WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    let total_symbols: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workspace_symbols WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    let total_references: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workspace_symbol_refs WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    Ok(IndexStats {
        indexed_files: indexed_files.max(0) as usize,
        total_symbols: total_symbols.max(0) as usize,
        total_references: total_references.max(0) as usize,
    })
}

fn map_indexed_symbol_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IndexedSymbol> {
    Ok(IndexedSymbol {
        path: r.get(0)?,
        language: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        is_public: r.get::<_, i64>(4)? != 0,
        start_byte: r.get::<_, i64>(5)?.max(0) as usize,
        end_byte: r.get::<_, i64>(6)?.max(0) as usize,
        start_line: r.get::<_, i64>(7)?.max(1) as usize,
        end_line: r.get::<_, i64>(8)?.max(1) as usize,
        contract_hash: r.get(9)?,
    })
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s.trim_start_matches('/').to_string()
}

/// Query indexed symbol definitions across the workspace (or restricted to `path_filter`).
pub fn find_definitions(
    conn: &Connection,
    workspace_id: &str,
    name: &str,
    path_filter: Option<&str>,
) -> Result<Vec<IndexedSymbol>, DbError> {
    let mut out = Vec::new();
    if let Some(p) = path_filter {
        let mut stmt = conn
            .prepare(
                "SELECT path, language, name, kind, is_public, start_byte, end_byte,
                        start_line, end_line, contract_hash
                 FROM workspace_symbols
                 WHERE workspace_id = ?1 AND name = ?2 AND path = ?3
                 ORDER BY path ASC, start_byte ASC",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![workspace_id, name, p], map_indexed_symbol_row)
            .map_err(sql_err)?;
        for r in rows {
            out.push(r.map_err(sql_err)?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT path, language, name, kind, is_public, start_byte, end_byte,
                        start_line, end_line, contract_hash
                 FROM workspace_symbols
                 WHERE workspace_id = ?1 AND name = ?2
                 ORDER BY path ASC, start_byte ASC",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![workspace_id, name], map_indexed_symbol_row)
            .map_err(sql_err)?;
        for r in rows {
            out.push(r.map_err(sql_err)?);
        }
    }
    Ok(out)
}

/// Query indexed non-test symbol definitions matching any normalized keyword token in
/// `workspace_symbols`, strictly scoped to `workspace_id` (`D21` / `FR-18.2`).
///
/// Prefers public symbols (`is_public = 1`), then stronger name/path token matches,
/// excludes test files and `exclude_paths`, and returns at most `limit` items (max 25).
pub fn find_reuse_candidates(
    conn: &Connection,
    workspace_id: &str,
    tokens: &[String],
    exclude_paths: &[String],
    limit: usize,
) -> Result<Vec<IndexedSymbol>, DbError> {
    let clamped_limit = limit.min(MAX_REUSE_LIMIT);
    if clamped_limit == 0 {
        return Ok(Vec::new());
    }

    let mut seen = HashSet::new();
    let mut norm_tokens = Vec::new();
    for raw in tokens {
        let tok = raw.trim().to_ascii_lowercase();
        if tok.chars().count() < MIN_REUSE_TOKEN_LEN || !seen.insert(tok.clone()) {
            continue;
        }
        norm_tokens.push(tok);
        if norm_tokens.len() >= MAX_REUSE_TOKENS {
            break;
        }
    }
    if norm_tokens.is_empty() {
        return Ok(Vec::new());
    }

    let excluded: HashSet<String> = exclude_paths
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();

    let mut sql_params: Vec<rusqlite::types::Value> = vec![workspace_id.to_string().into()];
    let mut match_clauses = Vec::with_capacity(norm_tokens.len());
    let mut score_clauses = Vec::with_capacity(norm_tokens.len());
    for tok in &norm_tokens {
        let pat = format!("%{}%", escape_like_pattern(tok));
        let pat_idx = sql_params.len() + 1;
        sql_params.push(pat.into());
        let eq_idx = sql_params.len() + 1;
        sql_params.push(tok.clone().into());
        match_clauses.push(format!(
            "(LOWER(name) LIKE ?{pat_idx} ESCAPE '\\' OR LOWER(path) LIKE ?{pat_idx} ESCAPE '\\')"
        ));
        score_clauses.push(format!(
            "(CASE WHEN LOWER(name) = ?{eq_idx} THEN 4 WHEN LOWER(name) LIKE ?{pat_idx} ESCAPE '\\' THEN 2 WHEN LOWER(path) LIKE ?{pat_idx} ESCAPE '\\' THEN 1 ELSE 0 END)"
        ));
    }

    let exclude_clause = if excluded.is_empty() {
        String::new()
    } else {
        let mut ex_sorted: Vec<&String> = excluded.iter().collect();
        ex_sorted.sort();
        let placeholders: Vec<String> = ex_sorted
            .into_iter()
            .take(MAX_REUSE_SQL_EXCLUDES)
            .map(|p| {
                let idx = sql_params.len() + 1;
                sql_params.push(p.clone().into());
                format!("?{idx}")
            })
            .collect();
        format!(" AND path NOT IN ({})", placeholders.join(", "))
    };

    let fetch_limit = clamped_limit.saturating_mul(8).clamp(64, 256) as i64;
    let limit_idx = sql_params.len() + 1;
    sql_params.push(fetch_limit.into());

    let sql = format!(
        "SELECT path, language, name, kind, is_public, start_byte, end_byte,
                start_line, end_line, contract_hash
         FROM workspace_symbols
         WHERE workspace_id = ?1 AND ({}){exclude_clause}
         ORDER BY is_public DESC, ({}) DESC, path ASC, start_line ASC
         LIMIT ?{limit_idx}",
        match_clauses.join(" OR "),
        score_clauses.join(" + "),
    );

    let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
    let rows = stmt
        .query_map(params_from_iter(sql_params), map_indexed_symbol_row)
        .map_err(sql_err)?;

    let mut out = Vec::with_capacity(clamped_limit);
    for row in rows {
        let sym = row.map_err(sql_err)?;
        if is_test_file_path(&sym.path) || excluded.contains(&normalize_rel_path(&sym.path)) {
            continue;
        }
        out.push(sym);
        if out.len() >= clamped_limit {
            break;
        }
    }
    Ok(out)
}

/// Query indexed symbol references across the workspace (or restricted to `path_filter`).
/// Qualified symbol names like `Type::method` automatically query the leaf identifier `method`.
pub fn find_references(
    conn: &Connection,
    workspace_id: &str,
    symbol_name: &str,
    path_filter: Option<&str>,
) -> Result<Vec<IndexedReference>, DbError> {
    let leaf = symbol_name.rsplit("::").next().unwrap_or(symbol_name);
    let mut out = Vec::new();
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<IndexedReference> {
        Ok(IndexedReference {
            path: r.get(0)?,
            symbol_name: r.get(1)?,
            start_byte: r.get::<_, i64>(2)?.max(0) as usize,
            end_byte: r.get::<_, i64>(3)?.max(0) as usize,
            line: r.get::<_, i64>(4)?.max(1) as usize,
            column: r.get::<_, i64>(5)?.max(1) as usize,
        })
    };

    if let Some(p) = path_filter {
        let mut stmt = conn
            .prepare(
                "SELECT path, symbol_name, start_byte, end_byte, line, column
                 FROM workspace_symbol_refs
                 WHERE workspace_id = ?1 AND symbol_name = ?2 AND path = ?3
                 ORDER BY path ASC, start_byte ASC",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![workspace_id, leaf, p], map_row)
            .map_err(sql_err)?;
        for r in rows {
            out.push(r.map_err(sql_err)?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT path, symbol_name, start_byte, end_byte, line, column
                 FROM workspace_symbol_refs
                 WHERE workspace_id = ?1 AND symbol_name = ?2
                 ORDER BY path ASC, start_byte ASC",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![workspace_id, leaf], map_row)
            .map_err(sql_err)?;
        for r in rows {
            out.push(r.map_err(sql_err)?);
        }
    }
    Ok(out)
}

/// List all indexed symbols in a single relative path.
pub fn list_file_symbols(
    conn: &Connection,
    workspace_id: &str,
    rel_path: &str,
) -> Result<Vec<IndexedSymbol>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT path, language, name, kind, is_public, start_byte, end_byte,
                    start_line, end_line, contract_hash
             FROM workspace_symbols
             WHERE workspace_id = ?1 AND path = ?2
             ORDER BY start_byte ASC",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![workspace_id, rel_path], |r| {
            Ok(IndexedSymbol {
                path: r.get(0)?,
                language: r.get(1)?,
                name: r.get(2)?,
                kind: r.get(3)?,
                is_public: r.get::<_, i64>(4)? != 0,
                start_byte: r.get::<_, i64>(5)?.max(0) as usize,
                end_byte: r.get::<_, i64>(6)?.max(0) as usize,
                start_line: r.get::<_, i64>(7)?.max(1) as usize,
                end_line: r.get::<_, i64>(8)?.max(1) as usize,
                contract_hash: r.get(9)?,
            })
        })
        .map_err(sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(sql_err)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::tickets::DEFAULT_WORKSPACE;

    fn setup_db() -> (std::path::PathBuf, Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_symidx_{}_{}",
            std::process::id(),
            crate::tickets::new_id("sym")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("bak"), 100).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db)
    }

    #[test]
    fn incremental_cross_file_index_tracks_multilang_symbols_refs_and_deletes() {
        let (dir, db) = setup_db();
        let proj = dir.join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(proj.join("scripts")).unwrap();

        std::fs::write(
            proj.join("src/math.rs"),
            "pub fn compute_tax(amount: i64) -> i64 { amount / 10 }
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/checkout.rs"),
            "use crate::math::compute_tax;
pub fn total(x: i64) -> i64 { x + compute_tax(x) }
",
        )
        .unwrap();
        std::fs::write(
            proj.join("scripts/player.gd"),
            "class_name Player
func heal(hp: int) -> int:
	return hp + 10
",
        )
        .unwrap();

        let stats1 = sync_workspace_index(db.conn(), DEFAULT_WORKSPACE, &proj, &[], 1_000).unwrap();
        assert_eq!(stats1.files_scanned, 3);
        assert_eq!(stats1.files_reindexed, 3);
        assert_eq!(stats1.indexed_files, 3);

        let defs = find_definitions(db.conn(), DEFAULT_WORKSPACE, "compute_tax", None).unwrap();
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].path, "src/math.rs");
        assert!(defs[0].is_public);
        assert!(defs[0].contract_hash.is_some());

        let gd_defs = find_definitions(db.conn(), DEFAULT_WORKSPACE, "heal", None).unwrap();
        assert_eq!(gd_defs.len(), 1);
        assert_eq!(gd_defs[0].language, "gdscript");

        let refs = find_references(db.conn(), DEFAULT_WORKSPACE, "compute_tax", None).unwrap();
        assert_eq!(refs.len(), 2);
        assert!(refs.iter().all(|r| r.path == "src/checkout.rs"));

        // Incremental reindex on single file update
        let updated_src = "pub fn compute_tax(amount: i64) -> i64 { amount / 5 }
pub fn extra() {}
";
        std::fs::write(proj.join("src/math.rs"), updated_src).unwrap();
        reindex_file(
            db.conn(),
            DEFAULT_WORKSPACE,
            "src/math.rs",
            updated_src,
            2_000,
            2_000,
        )
        .unwrap();
        assert_eq!(
            find_definitions(db.conn(), DEFAULT_WORKSPACE, "extra", None)
                .unwrap()
                .len(),
            1
        );

        // Removing a file removes its symbols & references
        std::fs::remove_file(proj.join("src/checkout.rs")).unwrap();
        let stats2 = sync_workspace_index(db.conn(), DEFAULT_WORKSPACE, &proj, &[], 3_000).unwrap();
        assert_eq!(stats2.files_removed, 1);
        assert!(
            find_references(db.conn(), DEFAULT_WORKSPACE, "compute_tax", None)
                .unwrap()
                .is_empty()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cooperative_delta_skips_full_scan_when_tight_and_refreshes_tracked_files() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-symidx-coop-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj = dir.join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join("src/a.rs"),
            "pub fn alpha() {}
",
        )
        .unwrap();
        std::fs::write(
            proj.join("src/new_untracked.rs"),
            "pub fn brand_new() {}
",
        )
        .unwrap();

        let mut existing = HashMap::new();
        // Record stale mtime for src/a.rs and a deleted file src/gone.rs; omit src/new_untracked.rs.
        existing.insert("src/a.rs".to_string(), 1);
        existing.insert("src/gone.rs".to_string(), 1);

        let delta = prepare_workspace_index_delta_cooperative(&proj, &[], &existing, false, true);
        assert_eq!(delta.files_scanned, 1);
        assert_eq!(delta.to_upsert.len(), 1);
        assert_eq!(delta.to_upsert[0].rel_path, "src/a.rs");
        assert_eq!(delta.to_remove, vec!["src/gone.rs".to_string()]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_and_metadata_mtime_ms_return_timestamp_or_zero_sentinel() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-symidx-mtime-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let present = dir.join("present.rs");
        std::fs::write(&present, "fn ok() {}\n").unwrap();
        let missing = dir.join("missing.rs");

        let meta = std::fs::metadata(&present).unwrap();
        assert!(metadata_mtime_ms(&meta) > 0);
        assert_eq!(file_mtime_ms(&present), metadata_mtime_ms(&meta));
        assert_eq!(file_mtime_ms(&missing), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn find_reuse_candidates_ranks_public_escapes_like_and_isolates_workspace() {
        let (dir, db) = setup_db();
        let ws_other = crate::workspaces::create(
            db.conn(),
            &crate::workspaces::NewWorkspace {
                slug: "ws-other-reuse".to_string(),
                title: "Other Reuse WS".to_string(),
                description: String::new(),
                project_dir: dir.join("other").to_string_lossy().into_owned(),
                host: "127.0.0.1".to_string(),
                preferred_port: None,
                mcp_name: "other".to_string(),
                mcp_version: "0.1.0".to_string(),
                mcp_instructions: String::new(),
                auth_mode: "none".to_string(),
                auto_start: false,
                symbol_source: "treesitter".to_string(),
                ignored_paths_json: "[]".to_string(),
            },
            1_000,
        )
        .unwrap()
        .id;

        reindex_file(
            db.conn(),
            DEFAULT_WORKSPACE,
            "src/auth_private.rs",
            "fn parse_token_raw(s: &str) -> &str { s }
",
            100,
            100,
        )
        .unwrap();
        reindex_file(
            db.conn(),
            DEFAULT_WORKSPACE,
            "src/auth/token_parser.rs",
            "pub fn parse_token(s: &str) -> &str { s }
pub fn verify_signature(s: &str) -> bool { !s.is_empty() }
",
            100,
            100,
        )
        .unwrap();
        reindex_file(
            db.conn(),
            DEFAULT_WORKSPACE,
            "src/auth/token_test.rs",
            "pub fn parse_token_test_helper() {}
",
            100,
            100,
        )
        .unwrap();
        reindex_file(
            db.conn(),
            DEFAULT_WORKSPACE,
            "src/excluded.rs",
            "pub fn parse_token_excluded() {}
",
            100,
            100,
        )
        .unwrap();
        reindex_file(
            db.conn(),
            DEFAULT_WORKSPACE,
            "src/pct_match.rs",
            "pub fn literal_pct_name() {}
",
            100,
            100,
        )
        .unwrap();
        reindex_file(
            db.conn(),
            &ws_other,
            "src/foreign_auth.rs",
            "pub fn parse_token_foreign() {}
",
            100,
            100,
        )
        .unwrap();

        let hits = find_reuse_candidates(
            db.conn(),
            DEFAULT_WORKSPACE,
            &["parse_token".into(), "token".into(), "x".into()],
            &["./src/excluded.rs".into()],
            10,
        )
        .unwrap();

        let names: Vec<&str> = hits.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["parse_token", "verify_signature", "parse_token_raw"],
            "expected public exact match first, test/excluded/foreign skipped: {hits:?}"
        );

        // Limit is enforced and SQL LIKE wildcards are escaped literally.
        let limited =
            find_reuse_candidates(db.conn(), DEFAULT_WORKSPACE, &["token".into()], &[], 1).unwrap();
        assert_eq!(limited.len(), 1);
        assert!(limited[0].is_public);

        let wildcard = find_reuse_candidates(
            db.conn(),
            DEFAULT_WORKSPACE,
            &["%%%".into(), "___".into()],
            &[],
            10,
        )
        .unwrap();
        assert!(
            wildcard.is_empty(),
            "LIKE wildcards must not match all rows: {wildcard:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
