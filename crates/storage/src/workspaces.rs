//! Full workspace model, configuration & runtime (F3b: T-3.6, T-3.7;
//! docs/data-model.md §5.3, features/workspaces.md).
//!
//! Rules:
//! - Config ≠ runtime: operator intent lives in `workspaces`, actual state lives in
//!   `workspace_runtime`.
//! - `slug` follows `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$` and is unique.
//! - `preferred_port` is None (auto-assign) or `1024..=65535`.
//! - `auth_mode = 'none'` is only valid for loopback hosts (`127.0.0.1`, `::1`, `localhost`).
//! - Deleting a workspace never deletes `project_dir` on disk and never
//!   deletes `audit_log`.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub project_dir: String,
    pub host: String,
    pub preferred_port: Option<i64>,
    pub mcp_name: String,
    pub mcp_version: String,
    pub mcp_instructions: String,
    pub auth_mode: String,
    pub enabled: bool,
    pub auto_start: bool,
    pub maintenance: bool,
    pub symbol_source: String,
    pub ignored_paths_json: String,
    pub response_headers_json: String,
    pub require_headers_json: String,
    pub cors_json: String,
    pub require_plan_approval: bool,
    pub knowledge_dir: String,
    pub tool_list_mode: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRuntime {
    pub workspace_id: String,
    pub status: String,
    pub actual_port: Option<i64>,
    pub pid: Option<i64>,
    pub started_at: Option<i64>,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewWorkspace {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub project_dir: String,
    pub host: String,
    pub preferred_port: Option<u16>,
    pub mcp_name: String,
    pub mcp_version: String,
    pub mcp_instructions: String,
    pub auth_mode: String,
    pub auto_start: bool,
    pub symbol_source: String,
    pub ignored_paths_json: String,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspacePatch {
    pub title: Option<String>,
    pub description: Option<String>,
    pub project_dir: Option<String>,
    pub host: Option<String>,
    /// `Some(Some(p))` sets the port, `Some(None)` resets to auto-assign, `None` leaves it unchanged.
    pub preferred_port: Option<Option<u16>>,
    pub mcp_name: Option<String>,
    pub mcp_version: Option<String>,
    pub mcp_instructions: Option<String>,
    pub enabled: Option<bool>,
    pub auto_start: Option<bool>,
    pub maintenance: Option<bool>,
    pub symbol_source: Option<String>,
    pub ignored_paths_json: Option<String>,
    pub require_plan_approval: Option<bool>,
    pub knowledge_dir: Option<String>,
    pub tool_list_mode: Option<String>,
}

/// Workspace config export representation — WITHOUT tokens/secrets (workspaces.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceExport {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub project_dir: String,
    pub host: String,
    pub preferred_port: Option<i64>,
    pub mcp_name: String,
    pub mcp_version: String,
    pub mcp_instructions: String,
    pub auth_mode: String,
    pub auto_start: bool,
    pub symbol_source: String,
    pub ignored_paths_json: String,
    pub response_headers_json: String,
    pub require_headers_json: String,
    pub cors_json: String,
    pub knowledge_dir: String,
    pub tool_list_mode: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkspaceError {
    InvalidSlug,
    InvalidTitle,
    ReservedTitle,
    InvalidPort,
    InvalidAuthMode,
    InsecureAuthNone,
    InvalidSymbolSource,
    InvalidKnowledgeDir,
    InvalidToolListMode,
    InvalidJson,
    DuplicateSlug,
    NotFound,
    Db(String),
}

impl std::fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkspaceError::InvalidSlug => write!(f, "workspace slug is not valid"),
            WorkspaceError::InvalidTitle => {
                write!(
                    f,
                    "workspace name must be at least {MIN_WORKSPACE_TITLE_LEN} characters"
                )
            }
            WorkspaceError::ReservedTitle => {
                write!(
                    f,
                    "workspace name is reserved and not allowed (mcp, mpc, pcm, mpc-studio, mcp-studio, mcp studio, studio mcp, stio mcp, mcp stio)"
                )
            }
            WorkspaceError::InvalidPort => write!(f, "workspace port must be 1024..65535"),
            WorkspaceError::InvalidAuthMode => {
                write!(f, "auth_mode must be bearer, oauth, or none")
            }
            WorkspaceError::InsecureAuthNone => {
                write!(f, "auth_mode 'none' is only allowed on a loopback host")
            }
            WorkspaceError::InvalidSymbolSource => {
                write!(
                    f,
                    "symbol_source must be auto, knl-view, lsp, or treesitter"
                )
            }
            WorkspaceError::InvalidKnowledgeDir => {
                write!(
                    f,
                    "knowledge_dir must be a safe relative subfolder (default '.knowledges', dot-prefixed recommended e.g. '.specs') and cannot be root, absolute, or a reserved directory (.git, .github, .vscode, .idea, .venv, node_modules, target, .knl-data)"
                )
            }
            WorkspaceError::InvalidToolListMode => {
                write!(f, "tool_list_mode must be grouped or flat")
            }
            WorkspaceError::InvalidJson => write!(f, "config JSON format is not valid"),
            WorkspaceError::DuplicateSlug => write!(f, "workspace slug is already in use"),
            WorkspaceError::NotFound => write!(f, "workspace not found"),
            WorkspaceError::Db(m) => write!(f, "workspace database failed: {m}"),
        }
    }
}

fn map(e: rusqlite::Error) -> DbError {
    crate::db::map_sql_err(e, "workspaces")
}

fn map_ws_err(e: rusqlite::Error) -> WorkspaceError {
    // Only UNIQUE failures on `workspaces.slug` are DuplicateSlug; CHECK/FK/PK constraints stay Db errors.
    if let rusqlite::Error::SqliteFailure(ref err, ref msg) = e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && err.extended_code == 2067
        && msg
            .as_deref()
            .is_some_and(|m| m.contains("workspaces.slug"))
    {
        return WorkspaceError::DuplicateSlug;
    }
    WorkspaceError::Db(crate::db::map_sql_err(e, "workspaces").to_string())
}

pub const MIN_WORKSPACE_TITLE_LEN: usize = 5;
pub const DEFAULT_KNOWLEDGE_DIR: &str = ".knowledges";
pub const DEFAULT_TOOL_LIST_MODE: &str = "grouped";

const FORBIDDEN_KNOWLEDGE_ROOT_SEGMENTS: &[&str] = &[
    ".git",
    ".github",
    ".vscode",
    ".idea",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    ".knl-data",
    ".next",
    ".zig-cache",
    ".dev-data",
];

/// Validate and normalize a workspace's custom knowledge directory relative to `project_dir`.
/// Empty/whitespace input falls back to `DEFAULT_KNOWLEDGE_DIR` (`.knowledges`).
pub fn normalize_knowledge_dir(raw: &str) -> Result<String, WorkspaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_KNOWLEDGE_DIR.to_string());
    }
    if trimmed.contains('\0') || trimmed.contains('\\') || trimmed.contains(':') {
        return Err(WorkspaceError::InvalidKnowledgeDir);
    }
    let mut s = trimmed;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    while let Some(rest) = s.strip_suffix('/') {
        s = rest;
    }
    if s.is_empty() || s == "." || s.starts_with('/') || s.len() > 128 {
        return Err(WorkspaceError::InvalidKnowledgeDir);
    }
    let mut clean_segments = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > 64 {
            return Err(WorkspaceError::InvalidKnowledgeDir);
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(WorkspaceError::InvalidKnowledgeDir);
        }
        if seg.bytes().all(|b| b == b'.') {
            return Err(WorkspaceError::InvalidKnowledgeDir);
        }
        clean_segments.push(seg);
    }
    if clean_segments.is_empty() {
        return Err(WorkspaceError::InvalidKnowledgeDir);
    }
    let first_lower = clean_segments[0].to_ascii_lowercase();
    if FORBIDDEN_KNOWLEDGE_ROOT_SEGMENTS
        .iter()
        .any(|&f| f == first_lower)
    {
        return Err(WorkspaceError::InvalidKnowledgeDir);
    }
    Ok(clean_segments.join("/"))
}

/// Return an advisory warning when a workspace configures a non-dot `knowledge_dir`.
/// Default is `.knowledges`, and dot-prefixed folders (e.g. `.specs`) are strongly recommended
/// so internal AI knowledge never collides with end-user/API documentation folders like `docs/`.
pub fn knowledge_dir_warning(normalized_dir: &str) -> Option<&'static str> {
    let trimmed = normalized_dir.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "docs" || lower.starts_with("docs/") {
        Some(
            "Using 'docs' as the knowledge directory is not recommended because 'docs/' is commonly used for end-user and API documentation. Consider a dot-prefixed folder like '.knowledges' or '.specs'.",
        )
    } else {
        Some(
            "Using a non-dot knowledge directory is allowed, but a dot-prefixed folder (default '.knowledges', e.g. '.specs') is recommended to avoid colliding with end-user documentation or project files.",
        )
    }
}

const FORBIDDEN_WORKSPACE_NAMES: &[&str] = &[
    "mcp",
    "mpc",
    "pcm",
    "mpc studio",
    "mcp studio",
    "studio mcp",
    "stio mcp",
    "mcp stio",
];

fn normalize_workspace_name(raw: &str) -> (String, String) {
    let mut spaced = String::with_capacity(raw.len());
    let mut compact = String::with_capacity(raw.len());
    let mut prev_sep = true;
    for ch in raw.trim().chars() {
        if ch.is_alphanumeric() {
            let lower = ch.to_ascii_lowercase();
            spaced.push(lower);
            compact.push(lower);
            prev_sep = false;
        } else if !prev_sep {
            spaced.push(' ');
            prev_sep = true;
        }
    }
    if spaced.ends_with(' ') {
        spaced.pop();
    }
    (spaced, compact)
}

pub fn is_forbidden_workspace_title(title: &str) -> bool {
    let (spaced, compact) = normalize_workspace_name(title);
    if spaced.is_empty() {
        return false;
    }
    FORBIDDEN_WORKSPACE_NAMES
        .iter()
        .any(|&banned| spaced == banned || compact == banned.replace(' ', ""))
}

pub fn validate_title(title: &str) -> Result<(), WorkspaceError> {
    let trimmed = title.trim();
    if is_forbidden_workspace_title(trimmed) {
        return Err(WorkspaceError::ReservedTitle);
    }
    if trimmed.chars().count() < MIN_WORKSPACE_TITLE_LEN {
        return Err(WorkspaceError::InvalidTitle);
    }
    Ok(())
}

/// `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$` (data-model.md §2).
pub fn valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

pub fn valid_port(port: u16) -> bool {
    port >= 1024
}

pub fn valid_auth_mode(mode: &str) -> bool {
    matches!(mode, "bearer" | "oauth" | "none")
}

pub fn valid_symbol_source(s: &str) -> bool {
    matches!(s, "auto" | "knl-view" | "lsp" | "treesitter")
}

pub fn valid_tool_list_mode(mode: &str) -> bool {
    matches!(mode, "grouped" | "flat")
}

/// Resolve the effective MCP server display name for a workspace.
/// Uses the full workspace `title` when `mcp_name` is empty or still holds the
/// legacy auto-generated `mcp-studio-{slug}` prefix.
pub fn effective_mcp_name(mcp_name: &str, title: &str, slug: &str) -> String {
    let trimmed = mcp_name.trim();
    let legacy_auto = format!("mcp-studio-{slug}");
    if trimmed.is_empty() || trimmed == legacy_auto {
        title.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

/// Delegates to [`mcp_studio_core::is_loopback_addr_or_localhost`] so workspace/proxy
/// bind exposure checks accept trimmed `localhost` and the full `127.0.0.0/8` / `::1` range
/// (distinct from the strict 3-literal [`mcp_studio_core::is_loopback_host`] helper).
pub fn is_loopback_host(host: &str) -> bool {
    mcp_studio_core::is_loopback_addr_or_localhost(host)
}

const SELECT_JOIN: &str =
    "w.id, w.slug, w.title, w.description, w.project_dir, w.host, w.preferred_port,
    w.mcp_name, w.mcp_version, w.mcp_instructions, w.auth_mode, w.enabled, w.auto_start,
    w.maintenance, w.symbol_source,
    COALESCE(p.ignored_paths_json, '[]'),
    COALESCE(p.response_headers_json, '{}'),
    COALESCE(p.require_headers_json, '[]'),
    COALESCE(p.cors_json, '{\"mode\":\"auto\"}'),
    w.require_plan_approval, NULLIF(w.knowledge_dir, ''),
    COALESCE(NULLIF(w.tool_list_mode, ''), 'grouped'),
    w.created_at, w.updated_at
  FROM workspaces w
  LEFT JOIN workspace_http_policy p ON p.workspace_id = w.id";

fn row_to_workspace(r: &rusqlite::Row<'_>) -> rusqlite::Result<Workspace> {
    Ok(Workspace {
        id: r.get(0)?,
        slug: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        project_dir: r.get(4)?,
        host: r.get(5)?,
        preferred_port: r.get(6)?,
        mcp_name: r.get(7)?,
        mcp_version: r.get(8)?,
        mcp_instructions: r.get(9)?,
        auth_mode: r.get(10)?,
        enabled: r.get::<_, i64>(11)? != 0,
        auto_start: r.get::<_, i64>(12)? != 0,
        maintenance: r.get::<_, i64>(13)? != 0,
        symbol_source: r.get(14)?,
        ignored_paths_json: r.get(15)?,
        response_headers_json: r.get(16)?,
        require_headers_json: r.get(17)?,
        cors_json: r.get(18)?,
        require_plan_approval: r.get::<_, i64>(19)? != 0,
        knowledge_dir: r
            .get::<_, Option<String>>(20)?
            .unwrap_or_else(|| DEFAULT_KNOWLEDGE_DIR.to_string()),
        tool_list_mode: r.get(21)?,
        created_at: r.get(22)?,
        updated_at: r.get(23)?,
    })
}

/// Create a new workspace + initial `workspace_runtime` row (`stopped`) atomically.
pub fn create(
    conn: &Connection,
    spec: &NewWorkspace,
    now: i64,
) -> Result<Workspace, WorkspaceError> {
    let slug = spec.slug.trim();
    if !valid_slug(slug) {
        return Err(WorkspaceError::InvalidSlug);
    }
    let title = spec.title.trim();
    validate_title(title)?;
    if let Some(p) = spec.preferred_port
        && !valid_port(p)
    {
        return Err(WorkspaceError::InvalidPort);
    }
    if !valid_auth_mode(&spec.auth_mode) {
        return Err(WorkspaceError::InvalidAuthMode);
    }
    let host = if spec.host.trim().is_empty() {
        mcp_studio_core::DEFAULT_BIND_HOST
    } else {
        spec.host.trim()
    };
    if spec.auth_mode == "none" && !is_loopback_host(host) {
        return Err(WorkspaceError::InsecureAuthNone);
    }
    let sym_src = if spec.symbol_source.is_empty() {
        "auto"
    } else {
        spec.symbol_source.as_str()
    };
    if !valid_symbol_source(sym_src) {
        return Err(WorkspaceError::InvalidSymbolSource);
    }
    let ignored_json = if spec.ignored_paths_json.trim().is_empty() {
        "[]"
    } else {
        spec.ignored_paths_json.as_str()
    };
    let mcp_name = if spec.mcp_name.trim().is_empty() {
        title.to_string()
    } else {
        spec.mcp_name.trim().to_string()
    };
    let mcp_version = if spec.mcp_version.trim().is_empty() {
        "0.1.0"
    } else {
        spec.mcp_version.trim()
    };

    let id = format!("ws-{}", crate::accounts::new_id());

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_ws_err)?;
    let res = (|| -> Result<(), WorkspaceError> {
        conn.execute(
            "INSERT INTO workspaces (
                id, slug, title, description, project_dir, host, preferred_port,
                mcp_name, mcp_version, mcp_instructions, auth_mode, enabled,
                auto_start, maintenance, symbol_source,
                created_at, updated_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, 1,
                ?12, 0, ?13,
                ?14, ?14
             )",
            params![
                id,
                slug,
                title,
                spec.description.trim(),
                spec.project_dir.trim(),
                host,
                spec.preferred_port.map(i64::from),
                mcp_name,
                mcp_version,
                spec.mcp_instructions.trim(),
                spec.auth_mode,
                i64::from(spec.auto_start),
                sym_src,
                now,
            ],
        )
        .map_err(map_ws_err)?;

        conn.execute(
            "INSERT INTO workspace_http_policy (workspace_id, ignored_paths_json, updated_at)
             VALUES (?1, ?2, ?3)",
            params![id, ignored_json, now],
        )
        .map_err(map_ws_err)?;

        let initial_applies_to = if spec.auth_mode == "none" {
            "local_only"
        } else {
            "all"
        };
        conn.execute(
            "INSERT INTO workspace_auth_methods (workspace_id, method, applies_to, enabled, updated_at)
             VALUES (?1, ?2, ?3, 1, ?4)",
            params![id, spec.auth_mode, initial_applies_to, now],
        )
        .map_err(map_ws_err)?;

        conn.execute(
            "INSERT INTO workspace_runtime (workspace_id, status, actual_port, pid, started_at, last_error, updated_at)
             VALUES (?1, 'stopped', NULL, NULL, NULL, NULL, ?2)",
            params![id, now],
        )
        .map_err(map_ws_err)?;
        Ok(())
    })();

    match res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(map_ws_err)?,
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            crate::db::rollback_tx(conn);
            return Err(e);
        }
    }

    get(conn, &id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_JOIN} WHERE w.id = ?1");
    conn.query_row(&sql, params![id], row_to_workspace)
        .optional()
        .map_err(map)
}

pub fn get_by_slug(conn: &Connection, slug: &str) -> Result<Option<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_JOIN} WHERE w.slug = ?1");
    conn.query_row(&sql, params![slug], row_to_workspace)
        .optional()
        .map_err(map)
}

pub fn list(conn: &Connection) -> Result<Vec<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_JOIN} ORDER BY w.created_at ASC");
    let mut stmt = conn.prepare(&sql).map_err(map)?;
    let rows = stmt.query_map([], row_to_workspace).map_err(map)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceStatusSummary {
    pub id: String,
    pub slug: String,
    pub status: String,
    pub actual_port: Option<i64>,
}

/// Single-query workspace status + runtime summary (avoids N+1 `get_runtime` queries on SSE ticks).
pub fn list_status_summaries(conn: &Connection) -> Result<Vec<WorkspaceStatusSummary>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT w.id, w.slug, COALESCE(r.status, 'stopped'), r.actual_port
               FROM workspaces w
               LEFT JOIN workspace_runtime r ON r.workspace_id = w.id
              ORDER BY w.created_at ASC",
        )
        .map_err(map)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(WorkspaceStatusSummary {
                id: r.get(0)?,
                slug: r.get(1)?,
                status: r.get(2)?,
                actual_port: r.get(3)?,
            })
        })
        .map_err(map)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEntryStatus {
    pub runtime_status: String,
    pub actual_port: Option<i64>,
    pub last_error: Option<String>,
    pub tunnel_provider: String,
    pub tunnel_public_url: Option<String>,
    pub tunnel_runtime_status: String,
}

/// Single-query runtime and tunnel metadata map keyed by `workspace_id`
/// (avoids 3N lookups in `build_workspace_entries`).
pub fn list_entry_statuses(
    conn: &Connection,
) -> Result<std::collections::HashMap<String, WorkspaceEntryStatus>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT w.id,
                    COALESCE(r.status, 'stopped'),
                    r.actual_port,
                    r.last_error,
                    COALESCE(tc.provider, 'none'),
                    tc.public_url,
                    COALESCE(tr.runtime_status, 'stopped')
               FROM workspaces w
               LEFT JOIN workspace_runtime r ON r.workspace_id = w.id
               LEFT JOIN tunnel_config tc ON tc.workspace_id = w.id
               LEFT JOIN tunnel_runtime tr ON tr.workspace_id = w.id",
        )
        .map_err(map)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                WorkspaceEntryStatus {
                    runtime_status: r.get(1)?,
                    actual_port: r.get(2)?,
                    last_error: r.get(3)?,
                    tunnel_provider: r.get(4)?,
                    tunnel_public_url: r.get(5)?,
                    tunnel_runtime_status: r.get(6)?,
                },
            ))
        })
        .map_err(map)?;
    let mut out = std::collections::HashMap::new();
    for row in rows {
        let (id, st) = row.map_err(map)?;
        out.insert(id, st);
    }
    Ok(out)
}

/// Find all workspaces using the same `project_dir` (write-conflict warning).
pub fn find_by_project_dir(
    conn: &Connection,
    project_dir: &str,
) -> Result<Vec<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_JOIN} WHERE w.project_dir = ?1 ORDER BY w.created_at ASC");
    let mut stmt = conn.prepare(&sql).map_err(map)?;
    let rows = stmt
        .query_map(params![project_dir], row_to_workspace)
        .map_err(map)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map)?);
    }
    Ok(out)
}

/// Update selected workspace config fields with security-rule validation.
pub fn update(
    conn: &Connection,
    id: &str,
    patch: &WorkspacePatch,
    now: i64,
) -> Result<Workspace, WorkspaceError> {
    let existing = get(conn, id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)?;

    let title = match &patch.title {
        Some(t) => {
            let t = t.trim();
            validate_title(t)?;
            t.to_string()
        }
        None => existing.title.clone(),
    };
    let description = patch
        .description
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.description);
    let project_dir = patch
        .project_dir
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.project_dir);
    let host = patch
        .host
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.host);
    if existing.auth_mode == "none" && !is_loopback_host(&host) {
        return Err(WorkspaceError::InsecureAuthNone);
    }
    let preferred_port = match patch.preferred_port {
        Some(Some(p)) => {
            if !valid_port(p) {
                return Err(WorkspaceError::InvalidPort);
            }
            Some(i64::from(p))
        }
        Some(None) => None,
        None => existing.preferred_port,
    };
    let mcp_name = match patch.mcp_name.as_deref() {
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                title.clone()
            } else {
                trimmed.to_string()
            }
        }
        None => {
            let legacy_auto = format!("mcp-studio-{}", existing.slug);
            if existing.mcp_name.trim().is_empty()
                || existing.mcp_name == existing.title
                || existing.mcp_name == legacy_auto
            {
                title.clone()
            } else {
                existing.mcp_name
            }
        }
    };
    let mcp_version = patch
        .mcp_version
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.mcp_version);
    let mcp_instructions = patch
        .mcp_instructions
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.mcp_instructions);
    let enabled = patch.enabled.unwrap_or(existing.enabled);
    let auto_start = patch.auto_start.unwrap_or(existing.auto_start);
    let maintenance = patch.maintenance.unwrap_or(existing.maintenance);
    let symbol_source = match &patch.symbol_source {
        Some(s) => {
            if !valid_symbol_source(s) {
                return Err(WorkspaceError::InvalidSymbolSource);
            }
            s.clone()
        }
        None => existing.symbol_source,
    };
    let ignored_paths_json = patch
        .ignored_paths_json
        .clone()
        .unwrap_or(existing.ignored_paths_json);
    let require_plan_approval = patch
        .require_plan_approval
        .unwrap_or(existing.require_plan_approval);
    let knowledge_dir = match &patch.knowledge_dir {
        Some(raw) => normalize_knowledge_dir(raw)?,
        None => existing.knowledge_dir,
    };
    let tool_list_mode = match &patch.tool_list_mode {
        Some(raw) => {
            let trimmed = raw.trim();
            if !valid_tool_list_mode(trimmed) {
                return Err(WorkspaceError::InvalidToolListMode);
            }
            trimmed.to_string()
        }
        None => existing.tool_list_mode,
    };

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_ws_err)?;
    let res = (|| -> Result<(), WorkspaceError> {
        conn.execute(
            "UPDATE workspaces
                SET title = ?2, description = ?3, project_dir = ?4, host = ?5, preferred_port = ?6,
                    mcp_name = ?7, mcp_version = ?8, mcp_instructions = ?9,
                    enabled = ?10, auto_start = ?11, maintenance = ?12,
                    symbol_source = ?13, require_plan_approval = ?14,
                    knowledge_dir = ?15, tool_list_mode = ?16, updated_at = ?17
              WHERE id = ?1",
            params![
                id,
                title,
                description,
                project_dir,
                host,
                preferred_port,
                mcp_name,
                mcp_version,
                mcp_instructions,
                i64::from(enabled),
                i64::from(auto_start),
                i64::from(maintenance),
                symbol_source,
                i64::from(require_plan_approval),
                knowledge_dir,
                tool_list_mode,
                now,
            ],
        )
        .map_err(map_ws_err)?;
        conn.execute(
            "INSERT INTO workspace_http_policy (workspace_id, ignored_paths_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(workspace_id) DO UPDATE SET
               ignored_paths_json = excluded.ignored_paths_json,
               updated_at = excluded.updated_at",
            params![id, ignored_paths_json, now],
        )
        .map_err(map_ws_err)?;
        Ok(())
    })();
    match res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(map_ws_err)?,
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            crate::db::rollback_tx(conn);
            return Err(e);
        }
    }

    get(conn, id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)
}

/// Delete workspace (cascade runtime/tokens/tickets; `audit_log` remains intact;
/// the project directory on disk is never touched).
pub fn delete(conn: &Connection, id: &str) -> Result<bool, DbError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map)?;
    let res = (|| -> Result<bool, DbError> {
        // Clean up all polymorphic secrets & OAuth consent/session grants owned by the workspace,
        // its upstreams, and its webhooks before cascade-deleting the workspace row (AUD-T3-01).
        conn.execute(
            "DELETE FROM secrets
              WHERE (owner_type IN ('tunnel', 'workspace_oauth') AND owner_id = ?1)
                 OR (owner_type = 'upstream_connection'
                     AND owner_id IN (SELECT id FROM upstream_connections WHERE workspace_id = ?1))
                 OR (owner_type = 'webhook'
                     AND owner_id IN (SELECT id FROM webhooks WHERE workspace_id = ?1))",
            params![id],
        )
        .map_err(map)?;
        conn.execute(
            "DELETE FROM oauth_remembered_consents
              WHERE target_kind = 'workspace' AND target_id = ?1",
            params![id],
        )
        .map_err(map)?;
        conn.execute(
            "DELETE FROM oauth_single_session_grants
              WHERE target_kind = 'workspace' AND target_id = ?1",
            params![id],
        )
        .map_err(map)?;
        conn.execute(
            "DELETE FROM cloudflare_remote_tunnel_config
              WHERE owner_type = 'workspace' AND owner_id = ?1",
            params![id],
        )
        .map_err(map)?;
        let n = conn
            .execute("DELETE FROM workspaces WHERE id = ?1", params![id])
            .map_err(map)?;
        Ok(n > 0)
    })();
    match res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT;").map_err(map)?;
            Ok(deleted)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Replace response headers + required inbound headers. `None` leaves columns unchanged.
pub fn set_headers(
    conn: &Connection,
    id: &str,
    response_json: Option<&str>,
    require_json: Option<&str>,
    now: i64,
) -> Result<bool, DbError> {
    let touched = conn
        .execute(
            "UPDATE workspaces SET updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )
        .map_err(map)?;
    if touched == 0 {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO workspace_http_policy (workspace_id, response_headers_json, require_headers_json, updated_at)
         VALUES (?1, COALESCE(?2, '{}'), COALESCE(?3, '[]'), ?4)
         ON CONFLICT(workspace_id) DO UPDATE SET
           response_headers_json = COALESCE(?2, workspace_http_policy.response_headers_json),
           require_headers_json  = COALESCE(?3, workspace_http_policy.require_headers_json),
           updated_at = excluded.updated_at",
        params![id, response_json, require_json, now],
    )
    .map_err(map)?;
    Ok(true)
}

pub fn set_cors(conn: &Connection, id: &str, cors_json: &str, now: i64) -> Result<bool, DbError> {
    let touched = conn
        .execute(
            "UPDATE workspaces SET updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )
        .map_err(map)?;
    if touched == 0 {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO workspace_http_policy (workspace_id, cors_json, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(workspace_id) DO UPDATE SET
           cors_json = excluded.cors_json,
           updated_at = excluded.updated_at",
        params![id, cors_json, now],
    )
    .map_err(map)?;
    Ok(true)
}

pub fn set_auth_mode(conn: &Connection, id: &str, mode: &str, now: i64) -> Result<bool, DbError> {
    let applies_to = if mode == "none" { "local_only" } else { "all" };
    let n = conn
        .execute(
            "UPDATE workspaces SET auth_mode = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, mode, now],
        )
        .map_err(map)?;
    if n > 0 {
        conn.execute(
            "DELETE FROM workspace_auth_methods WHERE workspace_id = ?1",
            params![id],
        )
        .map_err(map)?;
        conn.execute(
            "INSERT INTO workspace_auth_methods (workspace_id, method, applies_to, enabled, updated_at)
             VALUES (?1, ?2, ?3, 1, ?4)",
            params![id, mode, applies_to, now],
        )
        .map_err(map)?;
    }
    Ok(n > 0)
}

pub fn set_ignored_paths(
    conn: &Connection,
    id: &str,
    ignored_json: &str,
    now: i64,
) -> Result<bool, DbError> {
    let touched = conn
        .execute(
            "UPDATE workspaces SET updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )
        .map_err(map)?;
    if touched == 0 {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO workspace_http_policy (workspace_id, ignored_paths_json, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(workspace_id) DO UPDATE SET
           ignored_paths_json = excluded.ignored_paths_json,
           updated_at = excluded.updated_at",
        params![id, ignored_json, now],
    )
    .map_err(map)?;
    Ok(true)
}

pub const DEFAULT_POLICY_DSL_JSON: &str =
    r#"{"mode":"deny_overrides","default_effect":"allow","rules":[]}"#;

pub fn get_policy_dsl(conn: &Connection, workspace_id: &str) -> Result<String, DbError> {
    let found: Option<String> = conn
        .query_row(
            "SELECT policy_dsl_json FROM workspace_http_policy WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map)?;
    Ok(found.unwrap_or_else(|| DEFAULT_POLICY_DSL_JSON.to_string()))
}

pub fn set_policy_dsl(
    conn: &Connection,
    id: &str,
    policy_dsl_json: &str,
    now: i64,
) -> Result<bool, DbError> {
    let touched = conn
        .execute(
            "UPDATE workspaces SET updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )
        .map_err(map)?;
    if touched == 0 {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO workspace_http_policy (workspace_id, policy_dsl_json, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(workspace_id) DO UPDATE SET
           policy_dsl_json = excluded.policy_dsl_json,
           updated_at = excluded.updated_at",
        params![id, policy_dsl_json, now],
    )
    .map_err(map)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Workspace Quotas & Agent Token/Cost Analytics (F18: T-18.2, T-18.3)
// ---------------------------------------------------------------------------

pub fn get_quotas(
    conn: &Connection,
    workspace_id: &str,
) -> Result<mcp_studio_core::policy::WorkspaceQuotaConfig, DbError> {
    let row = conn
        .query_row(
            "SELECT max_tool_calls_per_minute, max_execution_ms_per_hour, max_buffer_bytes,
                    max_index_symbols, max_daily_tokens, cost_per_1k_input_micros,
                    cost_per_1k_output_micros
               FROM workspace_quotas WHERE workspace_id = ?1",
            params![workspace_id],
            |r| {
                Ok(mcp_studio_core::policy::WorkspaceQuotaConfig {
                    max_tool_calls_per_minute: r.get::<_, i64>(0)?.max(0) as u64,
                    max_execution_ms_per_hour: r.get::<_, i64>(1)?.max(0) as u64,
                    max_buffer_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                    max_index_symbols: r.get::<_, i64>(3)?.max(0) as u64,
                    max_daily_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                    cost_per_1k_input_micros: r.get::<_, i64>(5)?.max(0) as u64,
                    cost_per_1k_output_micros: r.get::<_, i64>(6)?.max(0) as u64,
                })
            },
        )
        .optional()
        .map_err(map)?;
    Ok(row.unwrap_or_default())
}

pub fn set_quotas(
    conn: &Connection,
    workspace_id: &str,
    cfg: &mcp_studio_core::policy::WorkspaceQuotaConfig,
    now: i64,
) -> Result<bool, DbError> {
    let touched = conn
        .execute(
            "UPDATE workspaces SET updated_at = ?2 WHERE id = ?1",
            params![workspace_id, now],
        )
        .map_err(map)?;
    if touched == 0 {
        return Ok(false);
    }
    let clamp = |v: u64| v.min(i64::MAX as u64) as i64;
    conn.execute(
        "INSERT INTO workspace_quotas (
            workspace_id, max_tool_calls_per_minute, max_execution_ms_per_hour,
            max_buffer_bytes, max_index_symbols, max_daily_tokens,
            cost_per_1k_input_micros, cost_per_1k_output_micros, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(workspace_id) DO UPDATE SET
            max_tool_calls_per_minute = excluded.max_tool_calls_per_minute,
            max_execution_ms_per_hour = excluded.max_execution_ms_per_hour,
            max_buffer_bytes          = excluded.max_buffer_bytes,
            max_index_symbols         = excluded.max_index_symbols,
            max_daily_tokens          = excluded.max_daily_tokens,
            cost_per_1k_input_micros  = excluded.cost_per_1k_input_micros,
            cost_per_1k_output_micros = excluded.cost_per_1k_output_micros,
            updated_at                = excluded.updated_at",
        params![
            workspace_id,
            clamp(cfg.max_tool_calls_per_minute),
            clamp(cfg.max_execution_ms_per_hour),
            clamp(cfg.max_buffer_bytes),
            clamp(cfg.max_index_symbols),
            clamp(cfg.max_daily_tokens),
            clamp(cfg.cost_per_1k_input_micros),
            clamp(cfg.cost_per_1k_output_micros),
            now,
        ],
    )
    .map_err(map)?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to agent_token_usage SQL columns; struct adds boilerplate
pub fn record_token_usage(
    conn: &Connection,
    workspace_id: &str,
    agent_id: &str,
    session_key: &str,
    bucket_day: &str,
    input_tokens: u64,
    output_tokens: u64,
    delta_saved_tokens: u64,
    estimated_cost_micros: u64,
    now: i64,
) -> Result<(), DbError> {
    let clamp = |v: u64| v.min(i64::MAX as u64) as i64;
    conn.execute(
        "INSERT INTO agent_token_usage (
            workspace_id, agent_id, session_key, bucket_day,
            tool_calls, input_tokens, output_tokens, delta_saved_tokens,
            estimated_cost_micros, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(workspace_id, agent_id, session_key, bucket_day) DO UPDATE SET
            tool_calls            = agent_token_usage.tool_calls + 1,
            input_tokens          = agent_token_usage.input_tokens + excluded.input_tokens,
            output_tokens         = agent_token_usage.output_tokens + excluded.output_tokens,
            delta_saved_tokens    = agent_token_usage.delta_saved_tokens + excluded.delta_saved_tokens,
            estimated_cost_micros = agent_token_usage.estimated_cost_micros + excluded.estimated_cost_micros,
            updated_at            = excluded.updated_at",
        params![
            workspace_id,
            agent_id,
            session_key,
            bucket_day,
            clamp(input_tokens),
            clamp(output_tokens),
            clamp(delta_saved_tokens),
            clamp(estimated_cost_micros),
            now,
        ],
    )
    .map_err(map)?;
    Ok(())
}

pub fn daily_tokens_used(
    conn: &Connection,
    workspace_id: &str,
    bucket_day: &str,
) -> Result<u64, DbError> {
    let total: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(input_tokens + output_tokens), 0)
               FROM agent_token_usage
              WHERE workspace_id = ?1 AND bucket_day = ?2",
            params![workspace_id, bucket_day],
            |r| r.get(0),
        )
        .map_err(map)?;
    Ok(total.max(0) as u64)
}

pub fn workspace_symbol_count(conn: &Connection, workspace_id: &str) -> Result<u64, DbError> {
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM workspace_symbols WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .map_err(map)?;
    Ok(total.max(0) as u64)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct TokenUsageTotals {
    pub tool_calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub delta_saved_tokens: u64,
    pub estimated_cost_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AgentTokenSummary {
    pub agent_id: String,
    pub tool_calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub delta_saved_tokens: u64,
    pub estimated_cost_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionTokenSummary {
    pub session_key: String,
    pub agent_id: String,
    pub tool_calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub delta_saved_tokens: u64,
    pub estimated_cost_micros: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct WorkspaceTokenAnalytics {
    pub totals: TokenUsageTotals,
    pub today_tokens: u64,
    pub by_agent: Vec<AgentTokenSummary>,
    pub by_session: Vec<SessionTokenSummary>,
}

pub fn get_token_analytics(
    conn: &Connection,
    workspace_id: &str,
    today_bucket: &str,
) -> Result<WorkspaceTokenAnalytics, DbError> {
    let totals = conn
        .query_row(
            "SELECT COALESCE(SUM(tool_calls), 0),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(delta_saved_tokens), 0),
                    COALESCE(SUM(estimated_cost_micros), 0)
               FROM agent_token_usage
              WHERE workspace_id = ?1",
            params![workspace_id],
            |r| {
                let calls = r.get::<_, i64>(0)?.max(0) as u64;
                let inp = r.get::<_, i64>(1)?.max(0) as u64;
                let out = r.get::<_, i64>(2)?.max(0) as u64;
                let saved = r.get::<_, i64>(3)?.max(0) as u64;
                let cost = r.get::<_, i64>(4)?.max(0) as u64;
                Ok(TokenUsageTotals {
                    tool_calls: calls,
                    input_tokens: inp,
                    output_tokens: out,
                    total_tokens: inp.saturating_add(out),
                    delta_saved_tokens: saved,
                    estimated_cost_micros: cost,
                })
            },
        )
        .map_err(map)?;

    let today_tokens = daily_tokens_used(conn, workspace_id, today_bucket)?;

    let mut by_agent = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT agent_id,
                        COALESCE(SUM(tool_calls), 0),
                        COALESCE(SUM(input_tokens), 0),
                        COALESCE(SUM(output_tokens), 0),
                        COALESCE(SUM(delta_saved_tokens), 0),
                        COALESCE(SUM(estimated_cost_micros), 0)
                   FROM agent_token_usage
                  WHERE workspace_id = ?1
                  GROUP BY agent_id
                  ORDER BY SUM(input_tokens + output_tokens) DESC, agent_id ASC
                  LIMIT 50",
            )
            .map_err(map)?;
        let rows = stmt
            .query_map(params![workspace_id], |r| {
                let inp = r.get::<_, i64>(2)?.max(0) as u64;
                let out = r.get::<_, i64>(3)?.max(0) as u64;
                Ok(AgentTokenSummary {
                    agent_id: r.get(0)?,
                    tool_calls: r.get::<_, i64>(1)?.max(0) as u64,
                    input_tokens: inp,
                    output_tokens: out,
                    total_tokens: inp.saturating_add(out),
                    delta_saved_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                    estimated_cost_micros: r.get::<_, i64>(5)?.max(0) as u64,
                })
            })
            .map_err(map)?;
        for row in rows {
            by_agent.push(row.map_err(map)?);
        }
    }

    let mut by_session = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT session_key,
                        MAX(agent_id),
                        COALESCE(SUM(tool_calls), 0),
                        COALESCE(SUM(input_tokens), 0),
                        COALESCE(SUM(output_tokens), 0),
                        COALESCE(SUM(delta_saved_tokens), 0),
                        COALESCE(SUM(estimated_cost_micros), 0)
                   FROM agent_token_usage
                  WHERE workspace_id = ?1 AND session_key <> ''
                  GROUP BY session_key
                  ORDER BY SUM(input_tokens + output_tokens) DESC, session_key ASC
                  LIMIT 50",
            )
            .map_err(map)?;
        let rows = stmt
            .query_map(params![workspace_id], |r| {
                let inp = r.get::<_, i64>(3)?.max(0) as u64;
                let out = r.get::<_, i64>(4)?.max(0) as u64;
                Ok(SessionTokenSummary {
                    session_key: r.get(0)?,
                    agent_id: r.get(1)?,
                    tool_calls: r.get::<_, i64>(2)?.max(0) as u64,
                    input_tokens: inp,
                    output_tokens: out,
                    total_tokens: inp.saturating_add(out),
                    delta_saved_tokens: r.get::<_, i64>(5)?.max(0) as u64,
                    estimated_cost_micros: r.get::<_, i64>(6)?.max(0) as u64,
                })
            })
            .map_err(map)?;
        for row in rows {
            by_session.push(row.map_err(map)?);
        }
    }

    Ok(WorkspaceTokenAnalytics {
        totals,
        today_tokens,
        by_agent,
        by_session,
    })
}

pub fn get_runtime(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<WorkspaceRuntime>, DbError> {
    conn.query_row(
        "SELECT workspace_id, status, actual_port, pid, started_at, last_error, updated_at
           FROM workspace_runtime WHERE workspace_id = ?1",
        params![workspace_id],
        |r| {
            Ok(WorkspaceRuntime {
                workspace_id: r.get(0)?,
                status: r.get(1)?,
                actual_port: r.get(2)?,
                pid: r.get(3)?,
                started_at: r.get(4)?,
                last_error: r.get(5)?,
                updated_at: r.get(6)?,
            })
        },
    )
    .optional()
    .map_err(map)
}

pub fn upsert_runtime(conn: &Connection, rt: &WorkspaceRuntime) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO workspace_runtime (workspace_id, status, actual_port, pid, started_at, last_error, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(workspace_id) DO UPDATE SET
           status      = excluded.status,
           actual_port = excluded.actual_port,
           pid         = excluded.pid,
           started_at  = excluded.started_at,
           last_error  = excluded.last_error,
           updated_at  = excluded.updated_at",
        params![
            rt.workspace_id,
            rt.status,
            rt.actual_port,
            rt.pid,
            rt.started_at,
            rt.last_error,
            rt.updated_at,
        ],
    )
    .map_err(map)?;
    Ok(())
}

/// Reconcile runtime on boot (data-model.md §3): listeners left in
/// `running`/`starting`/`stopping`/`degraded` from the previous process are marked
/// `stopped` so the dashboard does not show a false state.
pub fn reconcile_runtime_on_boot(conn: &Connection, now: i64) -> Result<usize, DbError> {
    conn.execute(
        "UPDATE workspace_runtime
            SET status = 'stopped', actual_port = NULL, pid = NULL, updated_at = ?1
          WHERE status <> 'stopped'",
        params![now],
    )
    .map_err(map)
}

// ---------------------------------------------------------------------------
// Workspace Templates & Portable Cross-Machine Clone Bundle (F19: T-19.3)
// ---------------------------------------------------------------------------

pub const PORTABLE_BUNDLE_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, serde::Serialize)]
pub struct WorkspaceTemplateSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub default_auth_mode: &'static str,
    pub default_symbol_source: &'static str,
    pub require_plan_approval: bool,
    pub ignored_paths: &'static [&'static str],
    pub mcp_instructions: &'static str,
    pub default_max_tool_calls_per_minute: u64,
}

pub const WORKSPACE_TEMPLATES: &[WorkspaceTemplateSpec] = &[
    WorkspaceTemplateSpec {
        id: "rust-service",
        title: "Rust Service / Crate",
        description: "Multi-crate Rust backend or CLI using Cargo, clippy, and AST/LSP symbol navigation.",
        default_auth_mode: "bearer",
        default_symbol_source: "auto",
        require_plan_approval: false,
        ignored_paths: &[".git", ".env", "target", "Cargo.lock"],
        mcp_instructions: "Run cargo fmt, cargo clippy -- -D warnings, and cargo test before marking tickets done.",
        default_max_tool_calls_per_minute: 120,
    },
    WorkspaceTemplateSpec {
        id: "web-ts",
        title: "TypeScript / Web App",
        description: "Frontend or full-stack TypeScript/Node workspace ignoring node_modules and build artifacts.",
        default_auth_mode: "bearer",
        default_symbol_source: "auto",
        require_plan_approval: false,
        ignored_paths: &[".git", ".env", "node_modules", "dist", "build", ".next"],
        mcp_instructions: "Verify type safety with tsc --noEmit and unit tests before completing changes.",
        default_max_tool_calls_per_minute: 120,
    },
    WorkspaceTemplateSpec {
        id: "python-uv",
        title: "Python / uv Service",
        description: "Python project using uv/ruff/pytest with virtualenvs and caches excluded.",
        default_auth_mode: "bearer",
        default_symbol_source: "auto",
        require_plan_approval: false,
        ignored_paths: &[
            ".git",
            ".env",
            ".venv",
            "venv",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
        ],
        mcp_instructions: "Run ruff check and pytest before marking tickets done.",
        default_max_tool_calls_per_minute: 120,
    },
    WorkspaceTemplateSpec {
        id: "godot-game",
        title: "Godot / GDScript Game",
        description: "Godot 4 project with GDScript AST indexing and .godot/.import/export exclusions.",
        default_auth_mode: "bearer",
        default_symbol_source: "auto",
        require_plan_approval: false,
        ignored_paths: &[".git", ".env", ".godot", ".import", "export"],
        mcp_instructions: "Keep scene/resource references consistent and validate GDScript syntax before committing.",
        default_max_tool_calls_per_minute: 120,
    },
    WorkspaceTemplateSpec {
        id: "proxy-gateway",
        title: "MCP Proxy Gateway",
        description: "Gateway-focused workspace forwarding upstream MCP servers with strict plan approval and quotas.",
        default_auth_mode: "oauth",
        default_symbol_source: "treesitter",
        require_plan_approval: true,
        ignored_paths: &[".git", ".env"],
        mcp_instructions: "Use read-only upstream tools where possible; write operations require proxy:write scope.",
        default_max_tool_calls_per_minute: 60,
    },
];

pub fn find_template(id: &str) -> Option<&'static WorkspaceTemplateSpec> {
    let needle = id.trim();
    WORKSPACE_TEMPLATES.iter().find(|t| t.id == needle)
}

/// Cross-machine portable workspace clone bundle (strictly free of tokens, secrets, OAuth, or local paths).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PortableWorkspaceBundle {
    #[serde(default = "default_portable_format_version")]
    pub format_version: u32,
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub mcp_name: String,
    #[serde(default = "default_portable_mcp_version")]
    pub mcp_version: String,
    #[serde(default)]
    pub mcp_instructions: String,
    #[serde(default = "default_portable_auth_mode")]
    pub auth_mode: String,
    #[serde(default = "default_portable_symbol_source")]
    pub symbol_source: String,
    #[serde(default)]
    pub require_plan_approval: bool,
    #[serde(default = "default_portable_knowledge_dir")]
    pub knowledge_dir: String,
    #[serde(default = "default_portable_tool_list_mode")]
    pub tool_list_mode: String,
    #[serde(default)]
    pub ignored_paths: Vec<String>,
    #[serde(default = "default_portable_cors")]
    pub cors: serde_json::Value,
    #[serde(default = "default_portable_obj")]
    pub response_headers: serde_json::Value,
    #[serde(default)]
    pub require_headers: Vec<String>,
    #[serde(default)]
    pub policy_dsl: mcp_studio_core::policy::PolicyRuleSet,
    #[serde(default)]
    pub quotas: mcp_studio_core::policy::WorkspaceQuotaConfig,
}

fn default_portable_format_version() -> u32 {
    PORTABLE_BUNDLE_FORMAT_VERSION
}
fn default_portable_mcp_version() -> String {
    "0.1.0".to_string()
}
fn default_portable_auth_mode() -> String {
    "bearer".to_string()
}
fn default_portable_symbol_source() -> String {
    "auto".to_string()
}
fn default_portable_knowledge_dir() -> String {
    DEFAULT_KNOWLEDGE_DIR.to_string()
}
fn default_portable_tool_list_mode() -> String {
    DEFAULT_TOOL_LIST_MODE.to_string()
}
fn default_portable_cors() -> serde_json::Value {
    serde_json::json!({ "mode": "auto" })
}
fn default_portable_obj() -> serde_json::Value {
    serde_json::json!({})
}

/// Export a portable cross-machine clone bundle for `workspace_id` without any secrets, tokens, or local paths.
pub fn export_portable_bundle(
    conn: &Connection,
    workspace_id: &str,
) -> Result<PortableWorkspaceBundle, WorkspaceError> {
    let ws = get(conn, workspace_id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)?;
    let ignored_paths =
        mcp_studio_core::policy::parse_ignored_paths_json(&ws.ignored_paths_json)
            .map_err(|e| WorkspaceError::Db(format!("corrupt ignored_paths_json: {e}")))?;
    let cors: serde_json::Value = serde_json::from_str(&ws.cors_json)
        .map_err(|e| WorkspaceError::Db(format!("corrupt cors_json: {e}")))?;
    let response_headers: serde_json::Value = serde_json::from_str(&ws.response_headers_json)
        .map_err(|e| WorkspaceError::Db(format!("corrupt response_headers_json: {e}")))?;
    let require_headers: Vec<String> = serde_json::from_str(&ws.require_headers_json)
        .map_err(|e| WorkspaceError::Db(format!("corrupt require_headers_json: {e}")))?;
    let policy_raw = get_policy_dsl(conn, &ws.id).map_err(|e| WorkspaceError::Db(e.to_string()))?;
    let policy_dsl = mcp_studio_core::policy::parse_policy_dsl(&policy_raw)
        .map_err(|e| WorkspaceError::Db(format!("corrupt policy_dsl: {e}")))?;
    let quotas = get_quotas(conn, &ws.id).map_err(|e| WorkspaceError::Db(e.to_string()))?;

    Ok(PortableWorkspaceBundle {
        format_version: PORTABLE_BUNDLE_FORMAT_VERSION,
        slug: ws.slug,
        title: ws.title,
        description: ws.description,
        mcp_name: ws.mcp_name,
        mcp_version: ws.mcp_version,
        mcp_instructions: ws.mcp_instructions,
        auth_mode: ws.auth_mode,
        symbol_source: ws.symbol_source,
        require_plan_approval: ws.require_plan_approval,
        knowledge_dir: ws.knowledge_dir,
        tool_list_mode: ws.tool_list_mode,
        ignored_paths,
        cors,
        response_headers,
        require_headers,
        policy_dsl,
        quotas,
    })
}

/// Apply non-secret policy fields (require_plan_approval, headers, cors, policy_dsl, quotas)
/// onto a newly created workspace.
pub fn apply_portable_bundle_policies(
    conn: &Connection,
    workspace_id: &str,
    bundle: &PortableWorkspaceBundle,
    now: i64,
) -> Result<(), WorkspaceError> {
    let resp_json = serde_json::to_string(&bundle.response_headers).unwrap_or_else(|_| "{}".into());
    let req_json = serde_json::to_string(&bundle.require_headers).unwrap_or_else(|_| "[]".into());
    let cors_json =
        serde_json::to_string(&bundle.cors).unwrap_or_else(|_| r#"{"mode":"auto"}"#.into());
    let policy_json = serde_json::to_string(&bundle.policy_dsl)
        .unwrap_or_else(|_| DEFAULT_POLICY_DSL_JSON.into());

    let kdir = normalize_knowledge_dir(&bundle.knowledge_dir)?;
    let tlm = bundle.tool_list_mode.trim();
    let tlm = if tlm.is_empty() {
        DEFAULT_TOOL_LIST_MODE
    } else if valid_tool_list_mode(tlm) {
        tlm
    } else {
        return Err(WorkspaceError::InvalidToolListMode);
    };
    conn.execute(
        "UPDATE workspaces SET require_plan_approval = ?2, knowledge_dir = ?3, tool_list_mode = ?4, updated_at = ?5 WHERE id = ?1",
        params![workspace_id, i64::from(bundle.require_plan_approval), kdir, tlm, now],
    )
    .map_err(|e| WorkspaceError::Db(map(e).to_string()))?;

    set_headers(conn, workspace_id, Some(&resp_json), Some(&req_json), now)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?;
    set_cors(conn, workspace_id, &cors_json, now).map_err(|e| WorkspaceError::Db(e.to_string()))?;
    set_policy_dsl(conn, workspace_id, &policy_json, now)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?;
    set_quotas(conn, workspace_id, &bundle.quotas, now)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?;
    Ok(())
}

/// Clone workspace (T-4.14): duplicates safe config with a new slug/port,
/// initial status `stopped`, `auto_start = false`, and WITHOUT tokens/secrets/OAuth.
pub fn clone_workspace(
    conn: &Connection,
    source_id: &str,
    new_slug: Option<&str>,
    new_port: Option<u16>,
    now: i64,
) -> Result<Workspace, WorkspaceError> {
    let src = get(conn, source_id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)?;

    if let Some(p) = new_port
        && !valid_port(p)
    {
        return Err(WorkspaceError::InvalidPort);
    }

    let slug = match new_slug.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            if !valid_slug(s) {
                return Err(WorkspaceError::InvalidSlug);
            }
            s.to_string()
        }
        None => {
            let mut candidate = format!("{}-copy", src.slug);
            let mut idx = 2u32;
            while get_by_slug(conn, &candidate)
                .map_err(|e| WorkspaceError::Db(e.to_string()))?
                .is_some()
            {
                candidate = format!("{}-copy-{idx}", src.slug);
                idx = idx.saturating_add(1);
            }
            candidate
        }
    };

    let clone_title = format!("{} (Copy)", src.title);
    let legacy_auto = format!("mcp-studio-{}", src.slug);
    let clone_mcp_name = if src.mcp_name.trim().is_empty()
        || src.mcp_name == src.title
        || src.mcp_name == legacy_auto
    {
        clone_title.clone()
    } else {
        src.mcp_name.clone()
    };
    let spec = NewWorkspace {
        slug,
        title: clone_title,
        description: src.description.clone(),
        project_dir: src.project_dir.clone(),
        host: src.host.clone(),
        preferred_port: new_port,
        mcp_name: clone_mcp_name,
        mcp_version: src.mcp_version.clone(),
        mcp_instructions: src.mcp_instructions.clone(),
        auth_mode: src.auth_mode.clone(),
        auto_start: false,
        symbol_source: src.symbol_source.clone(),
        ignored_paths_json: src.ignored_paths_json.clone(),
    };

    let created = create(conn, &spec, now)?;
    if src.knowledge_dir != DEFAULT_KNOWLEDGE_DIR || src.tool_list_mode != DEFAULT_TOOL_LIST_MODE {
        let _updated_ws = update(
            conn,
            &created.id,
            &WorkspacePatch {
                knowledge_dir: (src.knowledge_dir != DEFAULT_KNOWLEDGE_DIR)
                    .then(|| src.knowledge_dir.clone()),
                tool_list_mode: (src.tool_list_mode != DEFAULT_TOOL_LIST_MODE)
                    .then(|| src.tool_list_mode.clone()),
                ..Default::default()
            },
            now,
        )?;
    }
    // Copy non-secret headers & CORS (tokens & secrets are NOT copied); returned booleans unused, errors propagate via `?`.
    set_headers(
        conn,
        &created.id,
        Some(&src.response_headers_json),
        Some(&src.require_headers_json),
        now,
    )
    .map_err(|e| WorkspaceError::Db(e.to_string()))?;
    // Returned boolean unused; DB errors propagate via `?`.
    set_cors(conn, &created.id, &src.cors_json, now)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?;

    get(conn, &created.id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)
}

/// Export workspace config without secrets/tokens (safe for version control).
pub fn export_config(ws: &Workspace) -> WorkspaceExport {
    WorkspaceExport {
        slug: ws.slug.clone(),
        title: ws.title.clone(),
        description: ws.description.clone(),
        project_dir: ws.project_dir.clone(),
        host: ws.host.clone(),
        preferred_port: ws.preferred_port,
        mcp_name: ws.mcp_name.clone(),
        mcp_version: ws.mcp_version.clone(),
        mcp_instructions: ws.mcp_instructions.clone(),
        auth_mode: ws.auth_mode.clone(),
        auto_start: ws.auto_start,
        symbol_source: ws.symbol_source.clone(),
        ignored_paths_json: ws.ignored_paths_json.clone(),
        response_headers_json: ws.response_headers_json.clone(),
        require_headers_json: ws.require_headers_json.clone(),
        cors_json: ws.cors_json.clone(),
        knowledge_dir: ws.knowledge_dir.clone(),
        tool_list_mode: ws.tool_list_mode.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> (std::path::PathBuf, Connection) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-ws-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = crate::db::Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();
        (dir, rusqlite::Connection::open(&db_path).unwrap())
    }

    fn sample_spec(slug: &str, dir: &str) -> NewWorkspace {
        NewWorkspace {
            slug: slug.into(),
            title: format!("Project {slug}"),
            description: "desc".into(),
            project_dir: dir.into(),
            host: "127.0.0.1".into(),
            preferred_port: Some(9850),
            mcp_name: format!("mcp-{slug}"),
            mcp_version: "0.1.0".into(),
            mcp_instructions: "follow contracts".into(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "treesitter".into(),
            ignored_paths_json: r#"[".git",".env"]"#.into(),
        }
    }

    #[test]
    fn get_and_update_safe_field() {
        let (dir, c) = conn();
        let ws = get(&c, crate::tickets::DEFAULT_WORKSPACE).unwrap().unwrap();
        assert_eq!(ws.auth_mode, "none");
        assert_eq!(ws.cors_json, r#"{"mode":"auto"}"#);

        assert!(set_headers(&c, &ws.id, Some(r#"{"X-A":"1"}"#), Some(r#"["X-Req"]"#), 5).unwrap());
        assert!(set_cors(&c, &ws.id, r#"{"mode":"off"}"#, 6).unwrap());
        assert!(set_auth_mode(&c, &ws.id, "bearer", 7).unwrap());
        assert!(set_ignored_paths(&c, &ws.id, r#"[".env"]"#, 8).unwrap());

        let ws2 = get(&c, &ws.id).unwrap().unwrap();
        assert_eq!(ws2.response_headers_json, r#"{"X-A":"1"}"#);
        assert_eq!(ws2.require_headers_json, r#"["X-Req"]"#);
        assert_eq!(ws2.cors_json, r#"{"mode":"off"}"#);
        assert_eq!(ws2.auth_mode, "bearer");
        assert_eq!(ws2.ignored_paths_json, r#"[".env"]"#);

        assert!(!set_cors(&c, "does-not-exist", "{}", 8).unwrap());
        assert!(get(&c, "does-not-exist").unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn create_validate_update_runtime_and_delete() {
        let (dir, c) = conn();

        // validate slug/port/auth_none
        assert!(valid_slug("a"));
        assert!(valid_slug("kobar-app-1"));
        assert!(!valid_slug("-bad"));
        assert!(!valid_slug("bad-"));
        assert!(!valid_slug("BadUpper"));

        let mut bad_port = sample_spec("bad-port", "/tmp/p");
        bad_port.preferred_port = Some(80);
        assert_eq!(
            create(&c, &bad_port, 10).unwrap_err(),
            WorkspaceError::InvalidPort
        );

        let mut insecure = sample_spec("insecure", "/tmp/p");
        insecure.host = "0.0.0.0".into();
        insecure.auth_mode = "none".into();
        assert_eq!(
            create(&c, &insecure, 10).unwrap_err(),
            WorkspaceError::InsecureAuthNone
        );

        // create allowed + initial runtime stopped
        let ws = create(&c, &sample_spec("alpha", "/tmp/proj-a"), 100).unwrap();
        assert_eq!(ws.slug, "alpha");
        assert_eq!(ws.preferred_port, Some(9850));
        assert_eq!(get_by_slug(&c, "alpha").unwrap().unwrap().id, ws.id);

        let rt = get_runtime(&c, &ws.id).unwrap().unwrap();
        assert_eq!(rt.status, "stopped");
        assert_eq!(rt.actual_port, None);

        // duplicate slug rejected
        assert_eq!(
            create(&c, &sample_spec("alpha", "/tmp/proj-a2"), 101).unwrap_err(),
            WorkspaceError::DuplicateSlug
        );

        // two workspaces on the same project_dir detected
        let ws2 = create(&c, &sample_spec("beta", "/tmp/proj-a"), 102).unwrap();
        assert_eq!(find_by_project_dir(&c, "/tmp/proj-a").unwrap().len(), 2);

        // update patch
        let updated = update(
            &c,
            &ws.id,
            &WorkspacePatch {
                title: Some("Alpha V2".into()),
                preferred_port: Some(Some(9900)),
                maintenance: Some(true),
                ..Default::default()
            },
            200,
        )
        .unwrap();
        assert_eq!(updated.title, "Alpha V2");
        // Explicit custom mcp_name is preserved across title rename
        assert_eq!(updated.mcp_name, "mcp-alpha");

        // Workspace created with empty mcp_name defaults to full workspace title and follows renames
        let mut auto_spec = sample_spec("my-app", "/tmp/proj-auto");
        auto_spec.title = "My Full Workspace Name".into();
        auto_spec.mcp_name = String::new();
        let ws_auto = create(&c, &auto_spec, 210).unwrap();
        assert_eq!(ws_auto.mcp_name, "My Full Workspace Name");
        let ws_auto_renamed = update(
            &c,
            &ws_auto.id,
            &WorkspacePatch {
                title: Some("Renamed Workspace Full".into()),
                ..Default::default()
            },
            220,
        )
        .unwrap();
        assert_eq!(ws_auto_renamed.mcp_name, "Renamed Workspace Full");
        assert_eq!(
            effective_mcp_name("mcp-studio-mcp", "Woo Commerce MCP", "mcp"),
            "Woo Commerce MCP"
        );

        // Forbidden names & minimum length (5 chars)
        for banned in [
            "mcp",
            "MCP",
            "mpc",
            "pcm",
            "mpc-studio",
            "mcp-studio",
            "MCP Studio",
            "mcp studio",
            "studio mcp",
            "studio-mcp",
            "stio mcp",
            "stio-mcp",
            "mcp stio",
            "mcp-stio",
        ] {
            let mut bad = sample_spec("valid-slug", "/tmp/proj-banned");
            bad.title = banned.into();
            assert_eq!(
                create(&c, &bad, 230).unwrap_err(),
                WorkspaceError::ReservedTitle,
                "expected ReservedTitle for '{banned}'"
            );
        }
        for short in ["", "   ", "ab", "app1"] {
            let mut bad = sample_spec("valid-slug-short", "/tmp/proj-short");
            bad.title = short.into();
            assert_eq!(
                create(&c, &bad, 231).unwrap_err(),
                WorkspaceError::InvalidTitle,
                "expected InvalidTitle for '{short}'"
            );
        }
        assert_eq!(updated.preferred_port, Some(9900));
        assert!(updated.maintenance);

        // runtime update & reconcile at boot
        upsert_runtime(
            &c,
            &WorkspaceRuntime {
                workspace_id: ws.id.clone(),
                status: "running".into(),
                actual_port: Some(9901),
                pid: Some(12345),
                started_at: Some(201),
                last_error: None,
                updated_at: 201,
            },
        )
        .unwrap();
        assert_eq!(reconcile_runtime_on_boot(&c, 300).unwrap(), 1);
        let rt2 = get_runtime(&c, &ws.id).unwrap().unwrap();
        assert_eq!(rt2.status, "stopped");
        assert_eq!(rt2.actual_port, None);

        // export without secret
        let exp = export_config(&updated);
        assert_eq!(exp.slug, "alpha");
        assert_eq!(exp.preferred_port, Some(9900));

        // delete removes workspace + runtime, does not touch other workspaces
        assert!(delete(&c, &ws.id).unwrap());
        assert!(get(&c, &ws.id).unwrap().is_none());
        assert!(get_runtime(&c, &ws.id).unwrap().is_none());
        assert!(get(&c, &ws2.id).unwrap().is_some());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn knowledge_dir_normalization_and_persistence() {
        assert_eq!(normalize_knowledge_dir("").unwrap(), ".knowledges");
        assert_eq!(normalize_knowledge_dir("   ").unwrap(), ".knowledges");
        assert_eq!(normalize_knowledge_dir(".specs/").unwrap(), ".specs");
        assert_eq!(
            normalize_knowledge_dir("./.ai-context/notes/").unwrap(),
            ".ai-context/notes"
        );
        assert_eq!(normalize_knowledge_dir("docs/").unwrap(), "docs");
        assert_eq!(normalize_knowledge_dir("specs/ai").unwrap(), "specs/ai");
        assert!(knowledge_dir_warning(".knowledges").is_none());
        assert!(knowledge_dir_warning(".specs").is_none());
        assert!(
            knowledge_dir_warning("docs")
                .unwrap()
                .contains("end-user and API documentation")
        );
        assert!(knowledge_dir_warning("specs/ai").is_some());
        for bad in [
            ".",
            "..",
            "/",
            "/etc",
            "../escape",
            "docs/../x",
            ".git",
            ".git/hooks",
            ".github",
            ".vscode",
            ".knl-data",
            "node_modules",
            "target",
            "venv",
            "a\\b",
            "a:b",
            ".a//b",
            ".a b",
        ] {
            assert_eq!(
                normalize_knowledge_dir(bad).unwrap_err(),
                WorkspaceError::InvalidKnowledgeDir,
                "expected invalid for {bad:?}"
            );
        }

        let (dir, c) = conn();
        let ws = create(
            &c,
            &NewWorkspace {
                slug: "kdir-test".into(),
                title: "Knowledge Dir Test".into(),
                description: String::new(),
                project_dir: "/tmp/kdir".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "kdir".into(),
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
        assert_eq!(ws.knowledge_dir, ".knowledges");

        let updated = update(
            &c,
            &ws.id,
            &WorkspacePatch {
                knowledge_dir: Some("./.specs/".into()),
                ..Default::default()
            },
            101,
        )
        .unwrap();
        assert_eq!(updated.knowledge_dir, ".specs");

        let cloned = clone_workspace(&c, &ws.id, Some("kdir-clone"), None, 102).unwrap();
        assert_eq!(cloned.knowledge_dir, ".specs");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_status_summaries_joins_runtime_in_single_query() {
        let (dir, c) = conn();
        let w1 = create(&c, &sample_spec("alpha", "/tmp/alpha"), 100).unwrap();
        let w2 = create(&c, &sample_spec("beta", "/tmp/beta"), 200).unwrap();
        upsert_runtime(
            &c,
            &WorkspaceRuntime {
                workspace_id: w1.id.clone(),
                status: "running".into(),
                actual_port: Some(19101),
                pid: Some(42),
                started_at: Some(150),
                last_error: None,
                updated_at: 150,
            },
        )
        .unwrap();

        let summaries = list_status_summaries(&c).unwrap();
        let s1 = summaries.iter().find(|s| s.id == w1.id).unwrap();
        assert_eq!(s1.slug, "alpha");
        assert_eq!(s1.status, "running");
        assert_eq!(s1.actual_port, Some(19101));

        let s2 = summaries.iter().find(|s| s.id == w2.id).unwrap();
        assert_eq!(s2.slug, "beta");
        assert_eq!(s2.status, "stopped");
        assert_eq!(s2.actual_port, None);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn aud_perf_01_list_entry_statuses_joins_runtime_and_tunnel() {
        let (dir, c) = conn();
        let w1 = create(&c, &sample_spec("alpha", "/tmp/alpha"), 100).unwrap();
        let w2 = create(&c, &sample_spec("beta", "/tmp/beta"), 200).unwrap();
        upsert_runtime(
            &c,
            &WorkspaceRuntime {
                workspace_id: w1.id.clone(),
                status: "running".into(),
                actual_port: Some(19101),
                pid: Some(42),
                started_at: Some(150),
                last_error: Some("transient".into()),
                updated_at: 150,
            },
        )
        .unwrap();
        c.execute(
            "INSERT INTO tunnel_config (workspace_id, provider, hostname, public_url, updated_at)
             VALUES (?1, 'cloudflare', 'alpha.example.com', 'https://alpha.example.com', 160)",
            params![w1.id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO tunnel_runtime (workspace_id, runtime_status, dns_status, updated_at)
             VALUES (?1, 'running', 'active', 161)",
            params![w1.id],
        )
        .unwrap();

        let map = list_entry_statuses(&c).unwrap();
        let e1 = map.get(&w1.id).unwrap();
        assert_eq!(e1.runtime_status, "running");
        assert_eq!(e1.actual_port, Some(19101));
        assert_eq!(e1.last_error.as_deref(), Some("transient"));
        assert_eq!(e1.tunnel_provider, "cloudflare");
        assert_eq!(
            e1.tunnel_public_url.as_deref(),
            Some("https://alpha.example.com")
        );
        assert_eq!(e1.tunnel_runtime_status, "running");

        let e2 = map.get(&w2.id).unwrap();
        assert_eq!(e2.runtime_status, "stopped");
        assert_eq!(e2.actual_port, None);
        assert_eq!(e2.last_error, None);
        assert_eq!(e2.tunnel_provider, "none");
        assert_eq!(e2.tunnel_public_url, None);
        assert_eq!(e2.tunnel_runtime_status, "stopped");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn aud_t3_01_delete_workspace_cleans_webhook_secrets_and_polymorphic_oauth_rows() {
        let (dir, c) = conn();
        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
             VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();
        let ws = create(&c, &sample_spec("cleanup-ws", "/tmp/cleanup-ws"), 100).unwrap();
        let key = [0x42u8; crate::secrets::KEY_LEN];

        let wh = crate::webhooks::create(
            &c,
            Some(&ws.id),
            "https://hooks.example.test/ev",
            &["ticket.emergency".to_string()],
            true,
            101,
        )
        .unwrap();
        crate::secrets::put_secret(
            &c,
            &key,
            1,
            crate::secrets::SecretOwnerType::Webhook,
            &wh.id,
            "signing_secret",
            b"super-secret-wh",
            101,
        )
        .unwrap();

        c.execute(
            "INSERT INTO oauth_remembered_consents
               (target_kind, target_id, user_id, client_id, redirect_uri, resource, scopes_json, single_session, created_at, updated_at)
             VALUES ('workspace', ?1, 1, 'cli-1', 'https://client.example/cb', '', '[]', 1, 101, 101)",
            params![&ws.id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO oauth_single_session_grants
               (target_kind, target_id, grant_subject, client_id, session_key, created_at, last_refreshed_at, last_seen, expires_at)
             VALUES ('workspace', ?1, 'sub-1', 'cli-1', 'sess-1', 101, 101, 101, 999999)",
            params![&ws.id],
        )
        .unwrap();

        assert!(delete(&c, &ws.id).unwrap());

        let wh_sec: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM secrets WHERE owner_type = 'webhook' AND owner_id = ?1",
                params![&wh.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(wh_sec, 0, "webhook secret must be deleted with workspace");

        let rc_cnt: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_remembered_consents WHERE target_kind = 'workspace' AND target_id = ?1",
                params![&ws.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            rc_cnt, 0,
            "remembered consents must be deleted with workspace"
        );

        let ssg_cnt: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_single_session_grants WHERE target_kind = 'workspace' AND target_id = ?1",
                params![&ws.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            ssg_cnt, 0,
            "single session grants must be deleted with workspace"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tool_list_mode_defaults_validates_clones_and_exports() {
        let (dir, c) = conn();
        let ws = create(&c, &sample_spec("tlm-ws", "/tmp/tlm"), 100).unwrap();
        assert_eq!(ws.tool_list_mode, DEFAULT_TOOL_LIST_MODE);

        let err = update(
            &c,
            &ws.id,
            &WorkspacePatch {
                tool_list_mode: Some("invalid".into()),
                ..Default::default()
            },
            101,
        )
        .unwrap_err();
        assert_eq!(err, WorkspaceError::InvalidToolListMode);

        let ws_flat = update(
            &c,
            &ws.id,
            &WorkspacePatch {
                tool_list_mode: Some("flat".into()),
                ..Default::default()
            },
            102,
        )
        .unwrap();
        assert_eq!(ws_flat.tool_list_mode, "flat");
        assert_eq!(export_config(&ws_flat).tool_list_mode, "flat");

        let cloned = clone_workspace(&c, &ws.id, Some("tlm-ws-copy"), None, 103).unwrap();
        assert_eq!(cloned.tool_list_mode, "flat");

        let bundle = export_portable_bundle(&c, &ws.id).unwrap();
        assert_eq!(bundle.tool_list_mode, "flat");
        let target = create(&c, &sample_spec("tlm-target", "/tmp/tlm2"), 104).unwrap();
        assert_eq!(target.tool_list_mode, "grouped");
        apply_portable_bundle_policies(&c, &target.id, &bundle, 105).unwrap();
        assert_eq!(get(&c, &target.id).unwrap().unwrap().tool_list_mode, "flat");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn map_ws_err_distinguishes_duplicate_slug_from_other_constraints() {
        let (dir, c) = conn();
        let ws = create(&c, &sample_spec("dup-ws", "/tmp/dup-ws-1"), 100).unwrap();

        let dup_err = create(&c, &sample_spec("dup-ws", "/tmp/dup-ws-2"), 101).unwrap_err();
        assert_eq!(dup_err, WorkspaceError::DuplicateSlug);

        let pk_err = c
            .execute(
                "INSERT INTO workspaces (
                    id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at
                 ) VALUES (?1, 'unique-ws-slug', 'PK Clash', '/tmp/pk', 'pk', '0.1.0', 'bearer', 102, 102)",
                params![ws.id],
            )
            .map_err(map_ws_err)
            .unwrap_err();
        assert_eq!(pk_err, WorkspaceError::Db("constraint violation".into()));

        let check_err = c
            .execute(
                "INSERT INTO workspaces (
                    id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at
                 ) VALUES ('ws-bad-check', 'bad-auth-ws', 'Bad Check', '/tmp/chk', 'chk', '0.1.0', 'invalid', 103, 103)",
                [],
            )
            .map_err(map_ws_err)
            .unwrap_err();
        assert_eq!(check_err, WorkspaceError::Db("constraint violation".into()));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_debt_2_export_portable_bundle_rejects_corrupt_ignored_paths_json() {
        let (dir, c) = conn();
        let ws = create(&c, &sample_spec("corrupt-exp", "/tmp/corrupt-exp"), 100).unwrap();
        c.execute(
            "UPDATE workspace_http_policy SET ignored_paths_json = '{not-valid-json' WHERE workspace_id = ?1",
            params![ws.id],
        )
        .unwrap();

        let err = export_portable_bundle(&c, &ws.id).unwrap_err();
        assert!(
            matches!(err, WorkspaceError::Db(ref msg) if msg.contains("ignored_paths_json")),
            "unexpected error: {err:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_debt_5_is_loopback_host_accepts_rfc1122_range_and_localhost_case() {
        for ok in [
            "127.0.0.1",
            "127.0.0.2",
            " 127.0.0.2 ",
            "localhost",
            "LOCALHOST",
            "::1",
            " ::1 ",
        ] {
            assert!(is_loopback_host(ok), "expected loopback: {ok:?}");
        }
        for bad in ["[::1]", "0.0.0.0", "192.168.1.1", "example.com", ""] {
            assert!(!is_loopback_host(bad), "expected non-loopback: {bad:?}");
        }
    }

    #[test]
    fn t_sh_12b_export_portable_bundle_rejects_corrupt_json_fields() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-ws-tsh12b-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = crate::db::Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let ws = create(
            db.conn(),
            &NewWorkspace {
                slug: "tsh12b-export".into(),
                title: "TSH12B Export".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-tsh12b".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            1,
        )
        .unwrap();
        db.conn()
            .execute(
                "UPDATE workspace_http_policy SET cors_json = '{bad' WHERE workspace_id = ?1",
                params![ws.id],
            )
            .unwrap();
        let err = export_portable_bundle(db.conn(), &ws.id).unwrap_err();
        assert!(
            matches!(err, WorkspaceError::Db(ref m) if m.contains("cors_json")),
            "{err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
