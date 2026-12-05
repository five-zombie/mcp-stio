//! Model workspace penuh, konfigurasi & runtime (F3b: T-3.6, T-3.7;
//! docs/data-model.md §5.3, features/workspaces.md).
//!
//! Aturan:
//! - Config ≠ runtime: keinginan operator di `workspaces`, kondisi aktual di
//!   `workspace_runtime`.
//! - `slug` mengikuti `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$` dan unik.
//! - `preferred_port` None (auto-assign) atau `1024..=65535`.
//! - `auth_mode = 'none'` hanya sah untuk host loopback (`127.0.0.1`, `::1`, `localhost`).
//! - Menghapus workspace tidak pernah menghapus `project_dir` di disk dan tidak
//!   menghapus `audit_log`.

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
    pub host: Option<String>,
    /// `Some(Some(p))` set port, `Some(None)` reset ke auto-assign, `None` tidak ubah.
    pub preferred_port: Option<Option<u16>>,
    pub mcp_name: Option<String>,
    pub mcp_version: Option<String>,
    pub mcp_instructions: Option<String>,
    pub enabled: Option<bool>,
    pub auto_start: Option<bool>,
    pub maintenance: Option<bool>,
    pub symbol_source: Option<String>,
    pub ignored_paths_json: Option<String>,
}

/// Representasi ekspor config workspace — TANPA token/secret (workspaces.md).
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
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkspaceError {
    InvalidSlug,
    InvalidTitle,
    InvalidPort,
    InvalidAuthMode,
    InsecureAuthNone,
    InvalidSymbolSource,
    InvalidJson,
    DuplicateSlug,
    NotFound,
    Db(String),
}

impl std::fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkspaceError::InvalidSlug => write!(f, "slug workspace tidak valid"),
            WorkspaceError::InvalidTitle => write!(f, "title workspace tidak boleh kosong"),
            WorkspaceError::InvalidPort => write!(f, "port workspace harus 1024..65535"),
            WorkspaceError::InvalidAuthMode => {
                write!(f, "auth_mode harus bearer, oauth, atau none")
            }
            WorkspaceError::InsecureAuthNone => {
                write!(f, "auth_mode 'none' hanya diizinkan pada host loopback")
            }
            WorkspaceError::InvalidSymbolSource => {
                write!(f, "symbol_source harus auto, treesitter, atau external")
            }
            WorkspaceError::InvalidJson => write!(f, "format JSON config tidak valid"),
            WorkspaceError::DuplicateSlug => write!(f, "slug workspace sudah dipakai"),
            WorkspaceError::NotFound => write!(f, "workspace tidak ditemukan"),
            WorkspaceError::Db(m) => write!(f, "database workspace gagal: {m}"),
        }
    }
}

fn map(e: rusqlite::Error) -> DbError {
    crate::db::map_sql_err(e, "workspaces")
}

fn map_ws_err(e: rusqlite::Error) -> WorkspaceError {
    match crate::db::map_sql_err(e, "workspaces") {
        DbError::Constraint => WorkspaceError::DuplicateSlug,
        other => WorkspaceError::Db(other.to_string()),
    }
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
    matches!(s, "auto" | "treesitter" | "external")
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

const SELECT_COLS: &str = "id, slug, title, description, project_dir, host, preferred_port,
    mcp_name, mcp_version, mcp_instructions, auth_mode, enabled, auto_start,
    maintenance, symbol_source, ignored_paths_json, response_headers_json,
    require_headers_json, cors_json, created_at, updated_at";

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
        created_at: r.get(19)?,
        updated_at: r.get(20)?,
    })
}

/// Buat workspace baru + baris `workspace_runtime` awal (`stopped`) secara atomik.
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
    if title.is_empty() {
        return Err(WorkspaceError::InvalidTitle);
    }
    if let Some(p) = spec.preferred_port
        && !valid_port(p)
    {
        return Err(WorkspaceError::InvalidPort);
    }
    if !valid_auth_mode(&spec.auth_mode) {
        return Err(WorkspaceError::InvalidAuthMode);
    }
    let host = if spec.host.trim().is_empty() {
        "127.0.0.1"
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
        format!("mcp-studio-{slug}")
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
                auto_start, maintenance, symbol_source, ignored_paths_json,
                created_at, updated_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, 1,
                ?12, 0, ?13, ?14,
                ?15, ?15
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
                ignored_json,
                now,
            ],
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
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }

    get(conn, &id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_COLS} FROM workspaces WHERE id = ?1");
    conn.query_row(&sql, params![id], row_to_workspace)
        .optional()
        .map_err(map)
}

pub fn get_by_slug(conn: &Connection, slug: &str) -> Result<Option<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_COLS} FROM workspaces WHERE slug = ?1");
    conn.query_row(&sql, params![slug], row_to_workspace)
        .optional()
        .map_err(map)
}

pub fn list(conn: &Connection) -> Result<Vec<Workspace>, DbError> {
    let sql = format!("SELECT {SELECT_COLS} FROM workspaces ORDER BY created_at ASC");
    let mut stmt = conn.prepare(&sql).map_err(map)?;
    let rows = stmt.query_map([], row_to_workspace).map_err(map)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map)?);
    }
    Ok(out)
}

/// Temukan semua workspace yang memakai `project_dir` yang sama (peringatan konflik tulis).
pub fn find_by_project_dir(
    conn: &Connection,
    project_dir: &str,
) -> Result<Vec<Workspace>, DbError> {
    let sql = format!(
        "SELECT {SELECT_COLS} FROM workspaces WHERE project_dir = ?1 ORDER BY created_at ASC"
    );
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

/// Perbarui sebagian field konfigurasi workspace dengan validasi aturan keamanan.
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
            if t.is_empty() {
                return Err(WorkspaceError::InvalidTitle);
            }
            t.to_string()
        }
        None => existing.title,
    };
    let description = patch
        .description
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.description);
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
    let mcp_name = patch
        .mcp_name
        .as_deref()
        .map(|s| s.trim().to_string())
        .unwrap_or(existing.mcp_name);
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

    conn.execute(
        "UPDATE workspaces
            SET title = ?2, description = ?3, host = ?4, preferred_port = ?5,
                mcp_name = ?6, mcp_version = ?7, mcp_instructions = ?8,
                enabled = ?9, auto_start = ?10, maintenance = ?11,
                symbol_source = ?12, ignored_paths_json = ?13, updated_at = ?14
          WHERE id = ?1",
        params![
            id,
            title,
            description,
            host,
            preferred_port,
            mcp_name,
            mcp_version,
            mcp_instructions,
            i64::from(enabled),
            i64::from(auto_start),
            i64::from(maintenance),
            symbol_source,
            ignored_paths_json,
            now,
        ],
    )
    .map_err(map_ws_err)?;

    get(conn, id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)
}

/// Hapus workspace (cascade runtime/tokens/tickets; `audit_log` tetap utuh;
/// direktori proyek di disk tidak pernah disentuh).
pub fn delete(conn: &Connection, id: &str) -> Result<bool, DbError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map)?;
    let res = (|| -> Result<bool, DbError> {
        // Bersihkan seluruh secret polimorfik milik workspace & upstream-nya (data-model.md §5.5).
        conn.execute(
            "DELETE FROM secrets
              WHERE (owner_type IN ('tunnel', 'workspace_oauth') AND owner_id = ?1)
                 OR (owner_type = 'upstream_connection'
                     AND owner_id IN (SELECT id FROM upstream_connections WHERE workspace_id = ?1))",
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
            // Rollback best-effort pada transaksi yang sudah gagal.
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Ganti header response + header wajib masuk. `None` tidak mengubah kolom.
pub fn set_headers(
    conn: &Connection,
    id: &str,
    response_json: Option<&str>,
    require_json: Option<&str>,
    now: i64,
) -> Result<bool, DbError> {
    let n = conn
        .execute(
            "UPDATE workspaces
                SET response_headers_json = COALESCE(?2, response_headers_json),
                    require_headers_json  = COALESCE(?3, require_headers_json),
                    updated_at = ?4
              WHERE id = ?1",
            params![id, response_json, require_json, now],
        )
        .map_err(map)?;
    Ok(n > 0)
}

pub fn set_cors(conn: &Connection, id: &str, cors_json: &str, now: i64) -> Result<bool, DbError> {
    let n = conn
        .execute(
            "UPDATE workspaces SET cors_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, cors_json, now],
        )
        .map_err(map)?;
    Ok(n > 0)
}

pub fn set_auth_mode(conn: &Connection, id: &str, mode: &str, now: i64) -> Result<bool, DbError> {
    let n = conn
        .execute(
            "UPDATE workspaces SET auth_mode = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, mode, now],
        )
        .map_err(map)?;
    Ok(n > 0)
}

pub fn set_ignored_paths(
    conn: &Connection,
    id: &str,
    ignored_json: &str,
    now: i64,
) -> Result<bool, DbError> {
    let n = conn
        .execute(
            "UPDATE workspaces SET ignored_paths_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, ignored_json, now],
        )
        .map_err(map)?;
    Ok(n > 0)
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

/// Rekonsiliasi runtime saat boot (data-model.md §3): listener yang tersisa
/// `running`/`starting`/`stopping`/`degraded` dari proses sebelumnya ditandai
/// `stopped` agar dashboard tidak menampilkan state palsu.
pub fn reconcile_runtime_on_boot(conn: &Connection, now: i64) -> Result<usize, DbError> {
    conn.execute(
        "UPDATE workspace_runtime
            SET status = 'stopped', actual_port = NULL, pid = NULL, updated_at = ?1
          WHERE status <> 'stopped'",
        params![now],
    )
    .map_err(map)
}

/// Clone workspace (T-4.14): menduplikasi config aman dengan slug/port baru,
/// status awal `stopped`, `auto_start = false`, dan TANPA token/secret/OAuth.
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

    let spec = NewWorkspace {
        slug,
        title: format!("{} (Copy)", src.title),
        description: src.description.clone(),
        project_dir: src.project_dir.clone(),
        host: src.host.clone(),
        preferred_port: new_port,
        mcp_name: src.mcp_name.clone(),
        mcp_version: src.mcp_version.clone(),
        mcp_instructions: src.mcp_instructions.clone(),
        auth_mode: src.auth_mode.clone(),
        auto_start: false,
        symbol_source: src.symbol_source.clone(),
        ignored_paths_json: src.ignored_paths_json.clone(),
    };

    let created = create(conn, &spec, now)?;
    // Salin header & CORS non-secret (token & secret TIDAK disalin).
    let _ = set_headers(
        conn,
        &created.id,
        Some(&src.response_headers_json),
        Some(&src.require_headers_json),
        now,
    )
    .map_err(|e| WorkspaceError::Db(e.to_string()))?;
    let _ = set_cors(conn, &created.id, &src.cors_json, now)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?;

    get(conn, &created.id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)
}

/// Ekspor config workspace tanpa secret/token (aman untuk version control).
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
            mcp_instructions: "ikuti kontrak".into(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "treesitter".into(),
            ignored_paths_json: r#"[".git",".env"]"#.into(),
        }
    }

    #[test]
    fn get_dan_update_field_aman() {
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

        assert!(!set_cors(&c, "tidak-ada", "{}", 8).unwrap());
        assert!(get(&c, "tidak-ada").unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn create_validasi_update_runtime_dan_delete() {
        let (dir, c) = conn();

        // validasi slug/port/auth_none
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

        // create sah + runtime awal stopped
        let ws = create(&c, &sample_spec("alpha", "/tmp/proj-a"), 100).unwrap();
        assert_eq!(ws.slug, "alpha");
        assert_eq!(ws.preferred_port, Some(9850));
        assert_eq!(get_by_slug(&c, "alpha").unwrap().unwrap().id, ws.id);

        let rt = get_runtime(&c, &ws.id).unwrap().unwrap();
        assert_eq!(rt.status, "stopped");
        assert_eq!(rt.actual_port, None);

        // slug duplikat ditolak
        assert_eq!(
            create(&c, &sample_spec("alpha", "/tmp/proj-a2"), 101).unwrap_err(),
            WorkspaceError::DuplicateSlug
        );

        // dua workspace di project_dir sama terdeteksi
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
        assert_eq!(updated.preferred_port, Some(9900));
        assert!(updated.maintenance);

        // runtime update & reconcile saat boot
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

        // export tanpa secret
        let exp = export_config(&updated);
        assert_eq!(exp.slug, "alpha");
        assert_eq!(exp.preferred_port, Some(9900));

        // delete menghapus workspace + runtime, tidak menyentuh workspace lain
        assert!(delete(&c, &ws.id).unwrap());
        assert!(get(&c, &ws.id).unwrap().is_none());
        assert!(get_runtime(&c, &ws.id).unwrap().is_none());
        assert!(get(&c, &ws2.id).unwrap().is_some());

        std::fs::remove_dir_all(&dir).ok();
    }
}
