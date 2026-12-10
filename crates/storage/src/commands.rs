//! Dashboard-managed per-workspace named command aliases (`workspace_commands`).
//!
//! Security boundary:
//! - Only the authenticated Control Plane (Dashboard) may create, update, or delete
//!   entries in `workspace_commands`.
//! - MCP tools (`cmd.list`, `cmd.status`, `cmd.exec`, `cmd.kill`) can only inspect or
//!   trigger pre-registered aliases; they can never supply raw shell strings.

use std::path::{Component, Path};

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;
use crate::tickets::new_id;

pub const MAX_ALIAS_LEN: usize = 64;
pub const MAX_COMMAND_LEN: usize = 4096;
pub const MAX_DESCRIPTION_LEN: usize = 512;
pub const MAX_CWD_REL_LEN: usize = 512;
pub const MIN_COMMAND_TIMEOUT_MS: i64 = 1_000;
pub const MAX_COMMAND_TIMEOUT_MS: i64 = 3_600_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceCommand {
    pub id: String,
    pub workspace_id: String,
    pub alias: String,
    pub command: String,
    pub cwd_rel: String,
    /// `"service"` (long-running, no default timeout) or `"oneshot"` (finite build/task).
    pub mode: String,
    pub auto_start: bool,
    pub enabled: bool,
    pub timeout_ms: Option<i64>,
    pub description: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewWorkspaceCommand {
    pub alias: String,
    pub command: String,
    pub cwd_rel: String,
    pub mode: String,
    pub auto_start: bool,
    pub enabled: bool,
    pub timeout_ms: Option<i64>,
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceCommandPatch {
    pub alias: Option<String>,
    pub command: Option<String>,
    pub cwd_rel: Option<String>,
    pub mode: Option<String>,
    pub auto_start: Option<bool>,
    pub enabled: Option<bool>,
    /// `Some(Some(ms))` sets timeout, `Some(None)` clears timeout, `None` leaves unchanged.
    pub timeout_ms: Option<Option<i64>>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoStartCommand {
    pub command: WorkspaceCommand,
    pub workspace_slug: String,
    pub project_dir: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommandStoreError {
    InvalidAlias,
    InvalidCommand,
    InvalidCwdRel,
    InvalidMode,
    InvalidTimeout,
    InvalidDescription,
    DuplicateAlias,
    NotFound,
    Db(String),
}

impl std::fmt::Display for CommandStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommandStoreError::InvalidAlias => write!(
                f,
                "alias must be 1..={MAX_ALIAS_LEN} chars, start with alphanumeric, and contain only [a-zA-Z0-9._-]"
            ),
            CommandStoreError::InvalidCommand => write!(
                f,
                "command must be non-empty, <= {MAX_COMMAND_LEN} bytes, and contain no NUL bytes"
            ),
            CommandStoreError::InvalidCwdRel => write!(
                f,
                "cwd_rel must be a safe relative path inside project_dir (no '..', root prefix, or NUL)"
            ),
            CommandStoreError::InvalidMode => {
                write!(f, "mode must be 'service' or 'oneshot'")
            }
            CommandStoreError::InvalidTimeout => write!(
                f,
                "timeout_ms must be between {MIN_COMMAND_TIMEOUT_MS} and {MAX_COMMAND_TIMEOUT_MS}"
            ),
            CommandStoreError::InvalidDescription => {
                write!(f, "description must be <= {MAX_DESCRIPTION_LEN} bytes")
            }
            CommandStoreError::DuplicateAlias => {
                write!(
                    f,
                    "a command with that alias already exists in this workspace"
                )
            }
            CommandStoreError::NotFound => write!(f, "workspace command not found"),
            CommandStoreError::Db(m) => write!(f, "database error: {m}"),
        }
    }
}

impl std::error::Error for CommandStoreError {}

fn map_err(e: rusqlite::Error) -> CommandStoreError {
    if let rusqlite::Error::SqliteFailure(err, _) = &e
        && err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    {
        return CommandStoreError::DuplicateAlias;
    }
    let db_err: DbError = crate::db::map_sql_err(e, "workspace_commands");
    CommandStoreError::Db(db_err.to_string())
}

pub fn normalize_alias(raw: &str) -> Result<String, CommandStoreError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_ALIAS_LEN {
        return Err(CommandStoreError::InvalidAlias);
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return Err(CommandStoreError::InvalidAlias);
    };
    if !first.is_ascii_alphanumeric() {
        return Err(CommandStoreError::InvalidAlias);
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
        return Err(CommandStoreError::InvalidAlias);
    }
    Ok(s.to_string())
}

pub fn normalize_command(raw: &str) -> Result<String, CommandStoreError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_COMMAND_LEN || s.bytes().any(|b| b == 0) {
        return Err(CommandStoreError::InvalidCommand);
    }
    Ok(s.to_string())
}

pub fn normalize_cwd_rel(raw: &str) -> Result<String, CommandStoreError> {
    let s = raw.trim();
    if s.is_empty() || s == "." {
        return Ok(String::new());
    }
    if s.len() > MAX_CWD_REL_LEN || s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(CommandStoreError::InvalidCwdRel);
    }
    let p = Path::new(s);
    if p.is_absolute() {
        return Err(CommandStoreError::InvalidCwdRel);
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CommandStoreError::InvalidCwdRel);
            }
        }
    }
    Ok(parts.join("/"))
}

pub fn normalize_mode(raw: &str) -> Result<String, CommandStoreError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "service" => Ok("service".into()),
        "oneshot" => Ok("oneshot".into()),
        _ => Err(CommandStoreError::InvalidMode),
    }
}

pub fn validate_timeout(timeout_ms: Option<i64>) -> Result<Option<i64>, CommandStoreError> {
    match timeout_ms {
        None => Ok(None),
        Some(ms) if (MIN_COMMAND_TIMEOUT_MS..=MAX_COMMAND_TIMEOUT_MS).contains(&ms) => Ok(Some(ms)),
        Some(_) => Err(CommandStoreError::InvalidTimeout),
    }
}

pub fn normalize_description(raw: &str) -> Result<String, CommandStoreError> {
    let s = raw.trim();
    if s.len() > MAX_DESCRIPTION_LEN || s.bytes().any(|b| b == 0) {
        return Err(CommandStoreError::InvalidDescription);
    }
    Ok(s.to_string())
}

const SELECT_COLS: &str = "id, workspace_id, alias, command, cwd_rel, mode, auto_start, enabled, timeout_ms, description, created_at, updated_at";

fn row_to_command(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceCommand> {
    Ok(WorkspaceCommand {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        alias: r.get(2)?,
        command: r.get(3)?,
        cwd_rel: r.get(4)?,
        mode: r.get(5)?,
        auto_start: r.get::<_, i64>(6)? != 0,
        enabled: r.get::<_, i64>(7)? != 0,
        timeout_ms: r.get(8)?,
        description: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

pub fn create(
    conn: &Connection,
    workspace_id: &str,
    spec: &NewWorkspaceCommand,
    now: i64,
) -> Result<WorkspaceCommand, CommandStoreError> {
    let alias = normalize_alias(&spec.alias)?;
    let command = normalize_command(&spec.command)?;
    let cwd_rel = normalize_cwd_rel(&spec.cwd_rel)?;
    let mode = normalize_mode(&spec.mode)?;
    let timeout_ms = validate_timeout(spec.timeout_ms)?;
    let description = normalize_description(&spec.description)?;
    let id = new_id("cmd");

    conn.execute(
        "INSERT INTO workspace_commands
           (id, workspace_id, alias, command, cwd_rel, mode, auto_start, enabled, timeout_ms, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
        params![
            id,
            workspace_id,
            alias,
            command,
            cwd_rel,
            mode,
            i64::from(spec.auto_start),
            i64::from(spec.enabled),
            timeout_ms,
            description,
            now,
        ],
    )
    .map_err(map_err)?;

    Ok(WorkspaceCommand {
        id,
        workspace_id: workspace_id.to_string(),
        alias,
        command,
        cwd_rel,
        mode,
        auto_start: spec.auto_start,
        enabled: spec.enabled,
        timeout_ms,
        description,
        created_at: now,
        updated_at: now,
    })
}

pub fn list(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<WorkspaceCommand>, CommandStoreError> {
    let sql = format!(
        "SELECT {SELECT_COLS} FROM workspace_commands WHERE workspace_id = ?1 ORDER BY alias ASC"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_err)?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_command)
        .map_err(map_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_err)?);
    }
    Ok(out)
}

pub fn get_by_id(
    conn: &Connection,
    workspace_id: &str,
    id: &str,
) -> Result<Option<WorkspaceCommand>, CommandStoreError> {
    let sql =
        format!("SELECT {SELECT_COLS} FROM workspace_commands WHERE workspace_id = ?1 AND id = ?2");
    conn.query_row(&sql, params![workspace_id, id], row_to_command)
        .optional()
        .map_err(map_err)
}

pub fn get_by_alias(
    conn: &Connection,
    workspace_id: &str,
    alias: &str,
) -> Result<Option<WorkspaceCommand>, CommandStoreError> {
    let sql = format!(
        "SELECT {SELECT_COLS} FROM workspace_commands WHERE workspace_id = ?1 AND alias = ?2"
    );
    conn.query_row(&sql, params![workspace_id, alias.trim()], row_to_command)
        .optional()
        .map_err(map_err)
}

pub fn update(
    conn: &Connection,
    workspace_id: &str,
    id: &str,
    patch: &WorkspaceCommandPatch,
    now: i64,
) -> Result<WorkspaceCommand, CommandStoreError> {
    let mut cur = get_by_id(conn, workspace_id, id)?.ok_or(CommandStoreError::NotFound)?;

    if let Some(ref a) = patch.alias {
        cur.alias = normalize_alias(a)?;
    }
    if let Some(ref c) = patch.command {
        cur.command = normalize_command(c)?;
    }
    if let Some(ref cwd) = patch.cwd_rel {
        cur.cwd_rel = normalize_cwd_rel(cwd)?;
    }
    if let Some(ref m) = patch.mode {
        cur.mode = normalize_mode(m)?;
    }
    if let Some(v) = patch.auto_start {
        cur.auto_start = v;
    }
    if let Some(v) = patch.enabled {
        cur.enabled = v;
    }
    if let Some(t) = patch.timeout_ms {
        cur.timeout_ms = validate_timeout(t)?;
    }
    if let Some(ref d) = patch.description {
        cur.description = normalize_description(d)?;
    }
    cur.updated_at = now;

    conn.execute(
        "UPDATE workspace_commands
         SET alias = ?1, command = ?2, cwd_rel = ?3, mode = ?4,
             auto_start = ?5, enabled = ?6, timeout_ms = ?7, description = ?8, updated_at = ?9
         WHERE workspace_id = ?10 AND id = ?11",
        params![
            cur.alias,
            cur.command,
            cur.cwd_rel,
            cur.mode,
            i64::from(cur.auto_start),
            i64::from(cur.enabled),
            cur.timeout_ms,
            cur.description,
            cur.updated_at,
            workspace_id,
            id,
        ],
    )
    .map_err(map_err)?;

    Ok(cur)
}

pub fn delete(
    conn: &Connection,
    workspace_id: &str,
    id: &str,
) -> Result<WorkspaceCommand, CommandStoreError> {
    let existing = get_by_id(conn, workspace_id, id)?.ok_or(CommandStoreError::NotFound)?;
    conn.execute(
        "DELETE FROM workspace_commands WHERE workspace_id = ?1 AND id = ?2",
        params![workspace_id, id],
    )
    .map_err(map_err)?;
    Ok(existing)
}

/// List all enabled `auto_start = 1` commands across all enabled workspaces for boot startup.
pub fn list_auto_start(conn: &Connection) -> Result<Vec<AutoStartCommand>, CommandStoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT c.id, c.workspace_id, c.alias, c.command, c.cwd_rel, c.mode,
                    c.auto_start, c.enabled, c.timeout_ms, c.description, c.created_at, c.updated_at,
                    w.slug, w.project_dir
             FROM workspace_commands c
             JOIN workspaces w ON w.id = c.workspace_id
             WHERE c.auto_start = 1 AND c.enabled = 1 AND w.enabled = 1
             ORDER BY w.slug ASC, c.alias ASC",
        )
        .map_err(map_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(AutoStartCommand {
                command: row_to_command(r)?,
                workspace_slug: r.get(12)?,
                project_dir: r.get(13)?,
            })
        })
        .map_err(map_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_err)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::workspaces::{self, NewWorkspace};

    fn setup_db() -> (db::Db, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cmds-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let database = db::Db::open(&db_path).unwrap();
        db::migrate(&database, &db_path, &dir.join("b"), 1).unwrap();
        let ws = workspaces::create(
            database.conn(),
            &NewWorkspace {
                slug: "app-one".into(),
                title: "App One".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "app-one".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        (database, ws.id)
    }

    #[test]
    fn crud_validation_and_autostart_query() {
        let (db, ws_id) = setup_db();

        // Validation checks
        assert_eq!(
            normalize_alias("").unwrap_err(),
            CommandStoreError::InvalidAlias
        );
        assert_eq!(
            normalize_alias("-bad").unwrap_err(),
            CommandStoreError::InvalidAlias
        );
        assert_eq!(
            normalize_alias("a b").unwrap_err(),
            CommandStoreError::InvalidAlias
        );
        assert_eq!(normalize_alias("alias_start.1").unwrap(), "alias_start.1");
        assert_eq!(
            normalize_cwd_rel("../escape").unwrap_err(),
            CommandStoreError::InvalidCwdRel
        );
        assert_eq!(
            normalize_cwd_rel("/abs/path").unwrap_err(),
            CommandStoreError::InvalidCwdRel
        );
        assert_eq!(normalize_cwd_rel("./apps/web").unwrap(), "apps/web");

        let c1 = create(
            db.conn(),
            &ws_id,
            &NewWorkspaceCommand {
                alias: "dev".into(),
                command: "npm run dev".into(),
                cwd_rel: "apps/web".into(),
                mode: "service".into(),
                auto_start: true,
                enabled: true,
                timeout_ms: None,
                description: "Frontend dev server".into(),
            },
            1000,
        )
        .unwrap();
        assert_eq!(c1.alias, "dev");
        assert_eq!(c1.cwd_rel, "apps/web");
        assert!(c1.auto_start);

        // Duplicate alias rejected
        assert_eq!(
            create(
                db.conn(),
                &ws_id,
                &NewWorkspaceCommand {
                    alias: "dev".into(),
                    command: "air".into(),
                    cwd_rel: String::new(),
                    mode: "service".into(),
                    auto_start: false,
                    enabled: true,
                    timeout_ms: None,
                    description: String::new(),
                },
                1001,
            )
            .unwrap_err(),
            CommandStoreError::DuplicateAlias
        );

        let c2 = create(
            db.conn(),
            &ws_id,
            &NewWorkspaceCommand {
                alias: "build".into(),
                command: "npm run build".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(120_000),
                description: "Production build".into(),
            },
            1002,
        )
        .unwrap();

        assert_eq!(list(db.conn(), &ws_id).unwrap().len(), 2);
        assert_eq!(
            get_by_alias(db.conn(), &ws_id, "build")
                .unwrap()
                .unwrap()
                .id,
            c2.id
        );

        let auto = list_auto_start(db.conn()).unwrap();
        assert_eq!(auto.len(), 1);
        assert_eq!(auto[0].command.alias, "dev");

        let updated = update(
            db.conn(),
            &ws_id,
            &c1.id,
            &WorkspaceCommandPatch {
                alias: Some("alias_start".into()),
                auto_start: Some(false),
                ..Default::default()
            },
            1003,
        )
        .unwrap();
        assert_eq!(updated.alias, "alias_start");
        assert!(!updated.auto_start);
        assert!(list_auto_start(db.conn()).unwrap().is_empty());

        delete(db.conn(), &ws_id, &c2.id).unwrap();
        assert_eq!(list(db.conn(), &ws_id).unwrap().len(), 1);
    }
}
