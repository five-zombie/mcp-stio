//! Project & global Markdown memory store (`FR-10`, F20: T-20.2).
//!
//! Backed by `project_memories` and `memory_onboarding` from migration `0010`.
//! Rules:
//! - Memory names are strictly validated (no `..`, no control chars, no leading/trailing `/`).
//! - `read_only` memories reject write/delete/rename unless explicitly overridden by operator.
//! - `ignored` memories are excluded from default agent listings (`include_ignored = false`).
//! - `rename` atomically moves the memory AND rewrites `` `mem:<old_ref>` `` links across
//!   other non-`read_only` memories in the same workspace (+ global).
//! - `mark_onboarding_completed` is idempotent once per workspace.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;

pub const SCOPE_PROJECT: &str = "project";
pub const SCOPE_GLOBAL: &str = "global";
pub const MAX_MEMORY_NAME_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMemory {
    pub id: String,
    pub workspace_id: Option<String>,
    pub scope: String,
    pub name: String,
    pub content: String,
    pub read_only: bool,
    pub ignored: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ProjectMemory {
    /// Reference identifier used inside `` `mem:<ref>` `` links.
    pub fn mem_ref(&self) -> String {
        format_mem_ref(&self.scope, &self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryOnboarding {
    pub workspace_id: String,
    pub completed_at: i64,
    pub summary_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameReport {
    pub memory: ProjectMemory,
    pub updated_references: usize,
    pub skipped_read_only: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MemoryError {
    InvalidName,
    InvalidScope,
    ReadOnly,
    Duplicate,
    NotFound,
    Db(String),
}

impl std::fmt::Display for MemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryError::InvalidName => write!(f, "invalid memory name"),
            MemoryError::InvalidScope => write!(f, "memory scope must be 'project' or 'global'"),
            MemoryError::ReadOnly => write!(f, "memory is marked read_only"),
            MemoryError::Duplicate => write!(f, "memory with that name already exists"),
            MemoryError::NotFound => write!(f, "memory not found"),
            MemoryError::Db(m) => write!(f, "memory database error: {m}"),
        }
    }
}

impl std::error::Error for MemoryError {}

fn map_sql(e: rusqlite::Error) -> MemoryError {
    match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            MemoryError::Duplicate
        }
        other => MemoryError::Db(DbError::Sql(other.to_string()).to_string()),
    }
}

pub fn format_mem_ref(scope: &str, name: &str) -> String {
    if scope == SCOPE_GLOBAL {
        format!("global/{name}")
    } else {
        name.to_string()
    }
}

/// Normalize `(scope_opt, raw_name)` into `(validated_scope, validated_name)`.
/// If `scope_opt` is `None` and `raw_name` starts with `"global/"`, automatically routes
/// to `scope = "global"` with the stripped name.
pub fn normalize_scope_and_name(
    scope_opt: Option<&str>,
    raw_name: &str,
) -> Result<(String, String), MemoryError> {
    let trimmed = raw_name.trim();
    let (scope, name_part) = match scope_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let low = s.to_ascii_lowercase();
            if low != SCOPE_PROJECT && low != SCOPE_GLOBAL {
                return Err(MemoryError::InvalidScope);
            }
            let stripped = if low == SCOPE_GLOBAL {
                trimmed.strip_prefix("global/").unwrap_or(trimmed)
            } else {
                trimmed
            };
            (low, stripped)
        }
        None => {
            if let Some(rest) = trimmed.strip_prefix("global/") {
                (SCOPE_GLOBAL.to_string(), rest)
            } else {
                (SCOPE_PROJECT.to_string(), trimmed)
            }
        }
    };
    validate_memory_name(name_part)?;
    Ok((scope, name_part.to_string()))
}

pub fn validate_memory_name(name: &str) -> Result<(), MemoryError> {
    if name.is_empty() || name.len() > MAX_MEMORY_NAME_LEN {
        return Err(MemoryError::InvalidName);
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains('\\') || name.contains("..") {
        return Err(MemoryError::InvalidName);
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(MemoryError::InvalidName);
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(MemoryError::InvalidName);
        }
    }
    Ok(())
}

fn row_to_memory(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectMemory> {
    Ok(ProjectMemory {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        scope: r.get(2)?,
        name: r.get(3)?,
        content: r.get(4)?,
        read_only: r.get::<_, i64>(5)? != 0,
        ignored: r.get::<_, i64>(6)? != 0,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

const SELECT_COLS: &str =
    "id, workspace_id, scope, name, content, read_only, ignored, created_at, updated_at";

fn make_memory_id(scope: &str, workspace_id: &str, name: &str, now: i64) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(scope.as_bytes());
    h.update(b":");
    h.update(workspace_id.as_bytes());
    h.update(b":");
    h.update(name.as_bytes());
    h.update(b":");
    h.update(now.to_le_bytes());
    let digest = h.finalize();
    let hex: String = digest.iter().take(12).map(|b| format!("{b:02x}")).collect();
    format!("mem_{hex}")
}

/// List project memories for `workspace_id` and/or global memories.
pub fn list(
    conn: &Connection,
    workspace_id: &str,
    scope_filter: Option<&str>,
    topic_prefix: Option<&str>,
    include_ignored: bool,
) -> Result<Vec<ProjectMemory>, MemoryError> {
    if let Some(sf) = scope_filter
        && sf != SCOPE_PROJECT
        && sf != SCOPE_GLOBAL
    {
        return Err(MemoryError::InvalidScope);
    }

    let sql = format!(
        "SELECT {SELECT_COLS}
           FROM project_memories
          WHERE ((scope = 'project' AND workspace_id = ?1) OR scope = 'global')
          ORDER BY scope ASC, name ASC"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_sql)?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_memory)
        .map_err(map_sql)?;

    let topic = topic_prefix.map(str::trim).filter(|s| !s.is_empty());
    let mut out = Vec::new();
    for row in rows {
        let mem = row.map_err(map_sql)?;
        if !include_ignored && mem.ignored {
            continue;
        }
        if let Some(sf) = scope_filter
            && mem.scope != sf
        {
            continue;
        }
        if let Some(tp) = topic {
            let matches_name = mem.name == tp
                || mem.name.starts_with(&format!("{tp}/"))
                || mem.name.starts_with(tp);
            let matches_ref = mem.mem_ref().starts_with(tp);
            if !matches_name && !matches_ref {
                continue;
            }
        }
        out.push(mem);
    }
    Ok(out)
}

pub fn read(
    conn: &Connection,
    workspace_id: &str,
    scope: &str,
    name: &str,
) -> Result<Option<ProjectMemory>, MemoryError> {
    if scope != SCOPE_PROJECT && scope != SCOPE_GLOBAL {
        return Err(MemoryError::InvalidScope);
    }
    validate_memory_name(name)?;
    if scope == SCOPE_GLOBAL {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM project_memories WHERE scope = 'global' AND name = ?1"
        );
        conn.query_row(&sql, params![name], row_to_memory)
            .optional()
            .map_err(map_sql)
    } else {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM project_memories WHERE scope = 'project' AND workspace_id = ?1 AND name = ?2"
        );
        conn.query_row(&sql, params![workspace_id, name], row_to_memory)
            .optional()
            .map_err(map_sql)
    }
}

/// Create or update a memory. Rejects overwriting a `read_only` memory unless
/// `allow_overwrite_read_only` is true.
pub fn write(
    conn: &Connection,
    workspace_id: &str,
    scope: &str,
    name: &str,
    content: &str,
    allow_overwrite_read_only: bool,
    now: i64,
) -> Result<ProjectMemory, MemoryError> {
    if scope != SCOPE_PROJECT && scope != SCOPE_GLOBAL {
        return Err(MemoryError::InvalidScope);
    }
    validate_memory_name(name)?;

    if let Some(existing) = read(conn, workspace_id, scope, name)? {
        if existing.read_only && !allow_overwrite_read_only {
            return Err(MemoryError::ReadOnly);
        }
        conn.execute(
            "UPDATE project_memories SET content = ?2, updated_at = ?3 WHERE id = ?1",
            params![existing.id, content, now],
        )
        .map_err(map_sql)?;
        return Ok(ProjectMemory {
            content: content.to_string(),
            updated_at: now,
            ..existing
        });
    }

    let id = make_memory_id(scope, workspace_id, name, now);
    let ws_col: Option<&str> = if scope == SCOPE_PROJECT {
        Some(workspace_id)
    } else {
        None
    };
    conn.execute(
        "INSERT INTO project_memories (
            id, workspace_id, scope, name, content, read_only, ignored, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6, ?6)",
        params![id, ws_col, scope, name, content, now],
    )
    .map_err(map_sql)?;

    Ok(ProjectMemory {
        id,
        workspace_id: ws_col.map(str::to_string),
        scope: scope.to_string(),
        name: name.to_string(),
        content: content.to_string(),
        read_only: false,
        ignored: false,
        created_at: now,
        updated_at: now,
    })
}

/// Update `read_only` and/or `ignored` flags on an existing memory (operator control).
pub fn set_flags(
    conn: &Connection,
    workspace_id: &str,
    scope: &str,
    name: &str,
    read_only: Option<bool>,
    ignored: Option<bool>,
    now: i64,
) -> Result<ProjectMemory, MemoryError> {
    let existing = read(conn, workspace_id, scope, name)?.ok_or(MemoryError::NotFound)?;
    let next_ro = read_only.unwrap_or(existing.read_only);
    let next_ign = ignored.unwrap_or(existing.ignored);
    conn.execute(
        "UPDATE project_memories SET read_only = ?2, ignored = ?3, updated_at = ?4 WHERE id = ?1",
        params![existing.id, i64::from(next_ro), i64::from(next_ign), now],
    )
    .map_err(map_sql)?;
    Ok(ProjectMemory {
        read_only: next_ro,
        ignored: next_ign,
        updated_at: now,
        ..existing
    })
}

/// Delete a memory. Rejects `read_only` memories unless `allow_delete_read_only` is true.
pub fn delete(
    conn: &Connection,
    workspace_id: &str,
    scope: &str,
    name: &str,
    allow_delete_read_only: bool,
) -> Result<bool, MemoryError> {
    let Some(existing) = read(conn, workspace_id, scope, name)? else {
        return Ok(false);
    };
    if existing.read_only && !allow_delete_read_only {
        return Err(MemoryError::ReadOnly);
    }
    let changed = conn
        .execute(
            "DELETE FROM project_memories WHERE id = ?1",
            params![existing.id],
        )
        .map_err(map_sql)?;
    Ok(changed > 0)
}

/// Atomically rename/move a memory and rewrite all `` `mem:<old_ref>` `` references
/// in other non-`read_only` memories belonging to the workspace (or global).
pub fn rename(
    conn: &Connection,
    workspace_id: &str,
    old_scope: &str,
    old_name: &str,
    new_scope: &str,
    new_name: &str,
    now: i64,
) -> Result<RenameReport, MemoryError> {
    if (old_scope != SCOPE_PROJECT && old_scope != SCOPE_GLOBAL)
        || (new_scope != SCOPE_PROJECT && new_scope != SCOPE_GLOBAL)
    {
        return Err(MemoryError::InvalidScope);
    }
    validate_memory_name(old_name)?;
    validate_memory_name(new_name)?;

    conn.execute_batch("SAVEPOINT sp_memory_rename")
        .map_err(map_sql)?;
    let res = (|| -> Result<RenameReport, MemoryError> {
        let src = read(conn, workspace_id, old_scope, old_name)?.ok_or(MemoryError::NotFound)?;
        if src.read_only {
            return Err(MemoryError::ReadOnly);
        }
        if old_scope == new_scope && old_name == new_name {
            return Ok(RenameReport {
                memory: src,
                updated_references: 0,
                skipped_read_only: 0,
            });
        }
        if read(conn, workspace_id, new_scope, new_name)?.is_some() {
            return Err(MemoryError::Duplicate);
        }

        let new_ws_col: Option<&str> = if new_scope == SCOPE_PROJECT {
            Some(workspace_id)
        } else {
            None
        };
        conn.execute(
            "UPDATE project_memories
                SET scope = ?2, workspace_id = ?3, name = ?4, updated_at = ?5
              WHERE id = ?1",
            params![src.id, new_scope, new_ws_col, new_name, now],
        )
        .map_err(map_sql)?;

        let old_token = format!("`mem:{}`", format_mem_ref(old_scope, old_name));
        let new_token = format!("`mem:{}`", format_mem_ref(new_scope, new_name));

        let candidates = list(conn, workspace_id, None, None, true)?;
        let mut updated_references = 0usize;
        let mut skipped_read_only = 0usize;

        for mem in candidates {
            if mem.id == src.id || !mem.content.contains(&old_token) {
                continue;
            }
            if mem.read_only {
                skipped_read_only += 1;
                continue;
            }
            let replaced = mem.content.replace(&old_token, &new_token);
            conn.execute(
                "UPDATE project_memories SET content = ?2, updated_at = ?3 WHERE id = ?1",
                params![mem.id, replaced, now],
            )
            .map_err(map_sql)?;
            updated_references += 1;
        }

        let updated = ProjectMemory {
            workspace_id: new_ws_col.map(str::to_string),
            scope: new_scope.to_string(),
            name: new_name.to_string(),
            updated_at: now,
            ..src
        };
        Ok(RenameReport {
            memory: updated,
            updated_references,
            skipped_read_only,
        })
    })();

    match res {
        Ok(report) => {
            conn.execute_batch("RELEASE SAVEPOINT sp_memory_rename")
                .map_err(map_sql)?;
            Ok(report)
        }
        Err(e) => {
            if let Err(rb_err) = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT sp_memory_rename; RELEASE SAVEPOINT sp_memory_rename;",
            ) {
                return Err(MemoryError::Db(format!(
                    "{e}; failed to roll back savepoint sp_memory_rename: {rb_err}"
                )));
            }
            Err(e)
        }
    }
}

pub fn get_onboarding(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<MemoryOnboarding>, MemoryError> {
    conn.query_row(
        "SELECT workspace_id, completed_at, summary_json FROM memory_onboarding WHERE workspace_id = ?1",
        params![workspace_id],
        |r| {
            Ok(MemoryOnboarding {
                workspace_id: r.get(0)?,
                completed_at: r.get(1)?,
                summary_json: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(map_sql)
}

/// Idempotently mark onboarding completed once per workspace.
/// Returns `(record, newly_completed)`: if already completed, leaves the original record intact
/// and returns `newly_completed = false`.
pub fn mark_onboarding_completed(
    conn: &Connection,
    workspace_id: &str,
    summary_json: &str,
    now: i64,
) -> Result<(MemoryOnboarding, bool), MemoryError> {
    if let Some(existing) = get_onboarding(conn, workspace_id)? {
        return Ok((existing, false));
    }
    conn.execute(
        "INSERT INTO memory_onboarding (workspace_id, completed_at, summary_json)
         VALUES (?1, ?2, ?3)",
        params![workspace_id, now, summary_json],
    )
    .map_err(map_sql)?;
    Ok((
        MemoryOnboarding {
            workspace_id: workspace_id.to_string(),
            completed_at: now,
            summary_json: summary_json.to_string(),
        },
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    fn test_db() -> db::Db {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-mem-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("m.db");
        let db = db::Db::open(&path).unwrap();
        db::migrate(&db, &path, &dir.join("bak"), 1).unwrap();
        db::seed_dev_workspace(db.conn()).unwrap();
        db
    }

    #[test]
    fn f20_memories_crud_rename_links_readonly_ignored_and_onboarding() {
        let db = test_db();
        let ws = "ws-dev-0001";

        // 1. Name validation rejects traversal / bad characters
        assert_eq!(
            validate_memory_name("../escape"),
            Err(MemoryError::InvalidName)
        );
        assert_eq!(
            validate_memory_name(".hidden"),
            Err(MemoryError::InvalidName)
        );
        assert_eq!(validate_memory_name("a//b"), Err(MemoryError::InvalidName));
        assert!(validate_memory_name("frontend/auth").is_ok());

        // 2. Write project & global memories with cross-references
        write(
            db.conn(),
            ws,
            SCOPE_PROJECT,
            "auth",
            "# Auth notes",
            false,
            100,
        )
        .unwrap();
        write(
            db.conn(),
            ws,
            SCOPE_PROJECT,
            "architecture",
            "See `mem:auth` for details.",
            false,
            101,
        )
        .unwrap();
        write(
            db.conn(),
            ws,
            SCOPE_PROJECT,
            "frozen_doc",
            "Pinned ref to `mem:auth`.",
            false,
            102,
        )
        .unwrap();
        set_flags(
            db.conn(),
            ws,
            SCOPE_PROJECT,
            "frozen_doc",
            Some(true),
            None,
            103,
        )
        .unwrap();

        write(
            db.conn(),
            ws,
            SCOPE_GLOBAL,
            "style_guide",
            "Global style rules.",
            false,
            104,
        )
        .unwrap();
        set_flags(
            db.conn(),
            ws,
            SCOPE_GLOBAL,
            "style_guide",
            None,
            Some(true),
            105,
        )
        .unwrap();

        // 3. Default list excludes ignored memories; include_ignored=true shows all
        let visible = list(db.conn(), ws, None, None, false).unwrap();
        assert_eq!(visible.len(), 3);
        let all = list(db.conn(), ws, None, None, true).unwrap();
        assert_eq!(all.len(), 4);

        // 4. Read-only protection rejects write/delete/rename without operator override
        assert_eq!(
            write(
                db.conn(),
                ws,
                SCOPE_PROJECT,
                "frozen_doc",
                "hack",
                false,
                110
            ),
            Err(MemoryError::ReadOnly)
        );
        assert_eq!(
            delete(db.conn(), ws, SCOPE_PROJECT, "frozen_doc", false),
            Err(MemoryError::ReadOnly)
        );
        assert_eq!(
            rename(
                db.conn(),
                ws,
                SCOPE_PROJECT,
                "frozen_doc",
                SCOPE_PROJECT,
                "moved",
                111
            ),
            Err(MemoryError::ReadOnly)
        );

        // 5. Atomic rename updates `mem:auth` -> `mem:security/auth` in mutable memories,
        //    and skips read_only `frozen_doc`.
        let rep = rename(
            db.conn(),
            ws,
            SCOPE_PROJECT,
            "auth",
            SCOPE_PROJECT,
            "security/auth",
            120,
        )
        .unwrap();
        assert_eq!(rep.memory.name, "security/auth");
        assert_eq!(rep.updated_references, 1);
        assert_eq!(rep.skipped_read_only, 1);

        let arch = read(db.conn(), ws, SCOPE_PROJECT, "architecture")
            .unwrap()
            .unwrap();
        assert!(arch.content.contains("`mem:security/auth`"));
        let frozen = read(db.conn(), ws, SCOPE_PROJECT, "frozen_doc")
            .unwrap()
            .unwrap();
        assert!(frozen.content.contains("`mem:auth`"));

        // 6. Onboarding is idempotent once per workspace
        assert!(get_onboarding(db.conn(), ws).unwrap().is_none());
        let (ob1, newly1) =
            mark_onboarding_completed(db.conn(), ws, r#"{"stack":"rust"}"#, 200).unwrap();
        assert!(newly1);
        assert_eq!(ob1.completed_at, 200);
        let (ob2, newly2) =
            mark_onboarding_completed(db.conn(), ws, r#"{"stack":"other"}"#, 300).unwrap();
        assert!(!newly2);
        assert_eq!(ob2.completed_at, 200);
        assert_eq!(ob2.summary_json, r#"{"stack":"rust"}"#);
    }
}
