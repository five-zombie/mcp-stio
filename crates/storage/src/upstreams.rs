//! Storage for Upstream Connections & Runtime (F6: T-6.1, T-6.8;
//! data-model.md 5.5). Secret headers are stored separately in the `secrets`
//! table with `owner_type = 'upstream_connection'`.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{DbError, map_sql_err};
use crate::secrets::SecretOwnerType;
use mcp_studio_core::proxy::{
    SsrfPolicy, has_crlf, is_forbidden_upstream_header, validate_upstream_name,
    validate_upstream_url,
};

pub const VALID_TRANSPORTS: &[&str] = &["streamable", "sse"];
pub const VALID_AUTH_MODES: &[&str] = &["none", "bearer", "header"];
pub const VALID_STATUSES: &[&str] = &["unknown", "healthy", "degraded", "down"];

#[derive(Debug, Clone)]
pub struct UpstreamConnection {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub url: String,
    pub transport: String,
    pub auth_mode: String,
    /// Only non-secret headers; sensitive headers live in the `secrets` table.
    pub headers: BTreeMap<String, String>,
    pub timeout_ms: i64,
    pub health_path: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct UpstreamRuntime {
    pub connection_id: String,
    pub status: String,
    pub latency_ms: Option<i64>,
    pub last_checked_at: Option<i64>,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

pub struct NewUpstream<'a> {
    pub id: &'a str,
    pub workspace_id: &'a str,
    pub name: &'a str,
    pub url: &'a str,
    pub transport: &'a str,
    pub auth_mode: &'a str,
    pub headers: &'a BTreeMap<String, String>,
    pub timeout_ms: i64,
    pub health_path: &'a str,
    pub enabled: bool,
    pub now: i64,
}

#[derive(Debug)]
pub enum UpstreamError {
    InvalidName,
    UnsafeUrl(String),
    InvalidTransport,
    InvalidAuthMode,
    InvalidTimeout,
    InvalidHeader(String),
    DuplicateName,
    NotFound,
    Db(DbError),
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamError::InvalidName => write!(f, "upstream name is not valid or is reserved"),
            UpstreamError::UnsafeUrl(m) => write!(f, "{m}"),
            UpstreamError::InvalidTransport => write!(f, "transport must be streamable or sse"),
            UpstreamError::InvalidAuthMode => {
                write!(f, "auth_mode must be none, bearer, or header")
            }
            UpstreamError::InvalidTimeout => {
                write!(f, "timeout_ms must be between 1000 and 600000")
            }
            UpstreamError::InvalidHeader(h) => write!(f, "upstream header is not valid: {h}"),
            UpstreamError::DuplicateName => {
                write!(f, "upstream name already exists in this workspace")
            }
            UpstreamError::NotFound => write!(f, "upstream connection not found"),
            UpstreamError::Db(e) => write!(f, "db error: {e}"),
        }
    }
}

impl std::error::Error for UpstreamError {}

fn map_upstream_write_err(e: rusqlite::Error) -> UpstreamError {
    // Only UNIQUE failures on `(workspace_id, name)` are DuplicateName; PK/FK/CHECK stay Db errors.
    if let rusqlite::Error::SqliteFailure(ref err, ref msg) = e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && err.extended_code == 2067
        && msg.as_deref().is_some_and(|m| {
            m.contains("upstream_connections.workspace_id, upstream_connections.name")
        })
    {
        return UpstreamError::DuplicateName;
    }
    UpstreamError::Db(map_sql_err(e, ""))
}

fn validate_fields(
    name: &str,
    url: &str,
    transport: &str,
    auth_mode: &str,
    headers: &BTreeMap<String, String>,
    timeout_ms: i64,
    policy: SsrfPolicy,
) -> Result<(), UpstreamError> {
    if !validate_upstream_name(name) {
        return Err(UpstreamError::InvalidName);
    }
    validate_upstream_url(url, policy).map_err(|e| UpstreamError::UnsafeUrl(e.to_string()))?;
    if !VALID_TRANSPORTS.contains(&transport) {
        return Err(UpstreamError::InvalidTransport);
    }
    if !VALID_AUTH_MODES.contains(&auth_mode) {
        return Err(UpstreamError::InvalidAuthMode);
    }
    if !(1_000..=600_000).contains(&timeout_ms) {
        return Err(UpstreamError::InvalidTimeout);
    }
    for (k, v) in headers {
        if is_forbidden_upstream_header(k) || has_crlf(k) || has_crlf(v) {
            return Err(UpstreamError::InvalidHeader(k.clone()));
        }
    }
    Ok(())
}

fn row_to_conn(row: &rusqlite::Row<'_>) -> rusqlite::Result<UpstreamConnection> {
    let headers_raw: String = row.get(6)?;
    let headers: BTreeMap<String, String> = serde_json::from_str(&headers_raw).unwrap_or_default();
    let enabled_i: i64 = row.get(9)?;
    Ok(UpstreamConnection {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        name: row.get(2)?,
        url: row.get(3)?,
        transport: row.get(4)?,
        auth_mode: row.get(5)?,
        headers,
        timeout_ms: row.get(7)?,
        health_path: row.get(8)?,
        enabled: enabled_i != 0,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

pub fn create(
    conn: &Connection,
    input: &NewUpstream<'_>,
    policy: SsrfPolicy,
) -> Result<UpstreamConnection, UpstreamError> {
    validate_fields(
        input.name,
        input.url,
        input.transport,
        input.auth_mode,
        input.headers,
        input.timeout_ms,
        policy,
    )?;
    let headers_json = serde_json::to_string(input.headers).unwrap_or_else(|_| "{}".to_string());
    let res = conn.execute(
        "INSERT INTO upstream_connections
           (id, workspace_id, name, url, transport, auth_mode, headers_json, timeout_ms, health_path, enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
        params![
            input.id,
            input.workspace_id,
            input.name,
            input.url,
            input.transport,
            input.auth_mode,
            headers_json,
            input.timeout_ms,
            input.health_path,
            if input.enabled { 1 } else { 0 },
            input.now,
        ],
    );
    if let Err(e) = res {
        return Err(map_upstream_write_err(e));
    }
    conn.execute(
        "INSERT OR IGNORE INTO upstream_runtime (connection_id, status, updated_at) VALUES (?1, 'unknown', ?2)",
        params![input.id, input.now],
    )
    .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;

    get(conn, input.id)?.ok_or(UpstreamError::NotFound)
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<UpstreamConnection>, UpstreamError> {
    conn.query_row(
        "SELECT id, workspace_id, name, url, transport, auth_mode, headers_json, timeout_ms, health_path, enabled, created_at, updated_at
         FROM upstream_connections WHERE id = ?1",
        params![id],
        row_to_conn,
    )
    .optional()
    .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))
}

pub fn get_by_name(
    conn: &Connection,
    workspace_id: &str,
    name: &str,
) -> Result<Option<UpstreamConnection>, UpstreamError> {
    conn.query_row(
        "SELECT id, workspace_id, name, url, transport, auth_mode, headers_json, timeout_ms, health_path, enabled, created_at, updated_at
         FROM upstream_connections WHERE workspace_id = ?1 AND name = ?2",
        params![workspace_id, name],
        row_to_conn,
    )
    .optional()
    .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))
}

pub fn list_by_workspace(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<UpstreamConnection>, UpstreamError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, name, url, transport, auth_mode, headers_json, timeout_ms, health_path, enabled, created_at, updated_at
             FROM upstream_connections WHERE workspace_id = ?1 ORDER BY name ASC",
        )
        .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_conn)
        .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?);
    }
    Ok(out)
}

pub fn update(
    conn: &Connection,
    updated: &UpstreamConnection,
    policy: SsrfPolicy,
) -> Result<UpstreamConnection, UpstreamError> {
    validate_fields(
        &updated.name,
        &updated.url,
        &updated.transport,
        &updated.auth_mode,
        &updated.headers,
        updated.timeout_ms,
        policy,
    )?;
    let headers_json = serde_json::to_string(&updated.headers).unwrap_or_else(|_| "{}".to_string());
    let n = conn
        .execute(
            "UPDATE upstream_connections
             SET name = ?1, url = ?2, transport = ?3, auth_mode = ?4, headers_json = ?5,
                 timeout_ms = ?6, health_path = ?7, enabled = ?8, updated_at = ?9
             WHERE id = ?10",
            params![
                updated.name,
                updated.url,
                updated.transport,
                updated.auth_mode,
                headers_json,
                updated.timeout_ms,
                updated.health_path,
                if updated.enabled { 1 } else { 0 },
                updated.updated_at,
                updated.id,
            ],
        )
        .map_err(map_upstream_write_err)?;
    if n == 0 {
        return Err(UpstreamError::NotFound);
    }
    get(conn, &updated.id)?.ok_or(UpstreamError::NotFound)
}

/// Delete connection + clean up its secret atomically.
pub fn delete(conn: &Connection, id: &str) -> Result<bool, UpstreamError> {
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
    let res = (|| -> Result<bool, UpstreamError> {
        conn.execute(
            "DELETE FROM secrets WHERE owner_type = ?1 AND owner_id = ?2",
            params![SecretOwnerType::UpstreamConnection.as_str(), id],
        )
        .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
        let n = conn
            .execute(
                "DELETE FROM upstream_connections WHERE id = ?1",
                params![id],
            )
            .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
        Ok(n > 0)
    })();
    match res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT")
                .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
            Ok(deleted)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn upsert_runtime(conn: &Connection, rt: &UpstreamRuntime) -> Result<(), UpstreamError> {
    let status = if VALID_STATUSES.contains(&rt.status.as_str()) {
        rt.status.as_str()
    } else {
        "unknown"
    };
    conn.execute(
        "INSERT INTO upstream_runtime (connection_id, status, latency_ms, last_checked_at, last_error, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(connection_id) DO UPDATE SET
           status = excluded.status,
           latency_ms = excluded.latency_ms,
           last_checked_at = excluded.last_checked_at,
           last_error = excluded.last_error,
           updated_at = excluded.updated_at",
        params![
            rt.connection_id,
            status,
            rt.latency_ms,
            rt.last_checked_at,
            rt.last_error,
            rt.updated_at,
        ],
    )
    .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))?;
    Ok(())
}

pub fn get_runtime(
    conn: &Connection,
    connection_id: &str,
) -> Result<Option<UpstreamRuntime>, UpstreamError> {
    conn.query_row(
        "SELECT connection_id, status, latency_ms, last_checked_at, last_error, updated_at
         FROM upstream_runtime WHERE connection_id = ?1",
        params![connection_id],
        |r| {
            Ok(UpstreamRuntime {
                connection_id: r.get(0)?,
                status: r.get(1)?,
                latency_ms: r.get(2)?,
                last_checked_at: r.get(3)?,
                last_error: r.get(4)?,
                updated_at: r.get(5)?,
            })
        },
    )
    .optional()
    .map_err(|e| UpstreamError::Db(map_sql_err(e, "")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::secrets;
    use crate::tickets::DEFAULT_WORKSPACE;

    fn test_db() -> Db {
        let dir = std::env::temp_dir().join(format!("mcs_up_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("s.db");
        let db = Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("bak"), 1000).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();
        db
    }

    #[test]
    fn upstream_crud_ssrf_and_delete_secret_atomic() {
        let db = test_db();
        let prod = SsrfPolicy::default();
        let mut headers = BTreeMap::new();
        headers.insert("X-Tenant".into(), "demo".into());
        let meta_url = format!("{}://{}/latest", "http", "169.254.169.254");
        let ok_url = format!("{}://{}/mcp", "https", "mcp.example.com");

        let bad = create(
            db.conn(),
            &NewUpstream {
                id: "up-bad",
                workspace_id: DEFAULT_WORKSPACE,
                name: "bad",
                url: &meta_url,
                transport: "streamable",
                auth_mode: "none",
                headers: &headers,
                timeout_ms: 10_000,
                health_path: "/health",
                enabled: true,
                now: 1000,
            },
            prod,
        );
        assert!(matches!(bad, Err(UpstreamError::UnsafeUrl(_))));

        let created = create(
            db.conn(),
            &NewUpstream {
                id: "up-1",
                workspace_id: DEFAULT_WORKSPACE,
                name: "github",
                url: &ok_url,
                transport: "streamable",
                auth_mode: "bearer",
                headers: &headers,
                timeout_ms: 15_000,
                health_path: "/health",
                enabled: true,
                now: 1000,
            },
            prod,
        )
        .unwrap();
        assert_eq!(created.name, "github");
        assert_eq!(
            list_by_workspace(db.conn(), DEFAULT_WORKSPACE)
                .unwrap()
                .len(),
            1
        );

        let key = [7u8; 32];
        secrets::put_secret(
            db.conn(),
            &key,
            1,
            SecretOwnerType::UpstreamConnection,
            "up-1",
            "header:authorization",
            b"Bearer secret",
            1001,
        )
        .unwrap();
        upsert_runtime(
            db.conn(),
            &UpstreamRuntime {
                connection_id: "up-1".into(),
                status: "healthy".into(),
                latency_ms: Some(42),
                last_checked_at: Some(1002),
                last_error: None,
                updated_at: 1002,
            },
        )
        .unwrap();
        assert_eq!(
            get_runtime(db.conn(), "up-1").unwrap().unwrap().status,
            "healthy"
        );

        assert!(delete(db.conn(), "up-1").unwrap());
        assert!(
            secrets::get_secret(
                db.conn(),
                &key,
                SecretOwnerType::UpstreamConnection,
                "up-1",
                "header:authorization"
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn map_upstream_write_err_distinguishes_duplicate_name_from_other_constraints() {
        let db = test_db();
        let prod = SsrfPolicy::default();
        let headers = BTreeMap::new();
        let ok_url = format!("{}://{}/mcp", "https", "mcp.example.com");

        let first = create(
            db.conn(),
            &NewUpstream {
                id: "up-a",
                workspace_id: DEFAULT_WORKSPACE,
                name: "shared-name",
                url: &ok_url,
                transport: "streamable",
                auth_mode: "none",
                headers: &headers,
                timeout_ms: 10_000,
                health_path: "/health",
                enabled: true,
                now: 1000,
            },
            prod,
        )
        .unwrap();
        let mut second = create(
            db.conn(),
            &NewUpstream {
                id: "up-b",
                workspace_id: DEFAULT_WORKSPACE,
                name: "other-name",
                url: &ok_url,
                transport: "streamable",
                auth_mode: "none",
                headers: &headers,
                timeout_ms: 10_000,
                health_path: "/health",
                enabled: true,
                now: 1001,
            },
            prod,
        )
        .unwrap();

        let dup_create = create(
            db.conn(),
            &NewUpstream {
                id: "up-c",
                workspace_id: DEFAULT_WORKSPACE,
                name: "shared-name",
                url: &ok_url,
                transport: "streamable",
                auth_mode: "none",
                headers: &headers,
                timeout_ms: 10_000,
                health_path: "/health",
                enabled: true,
                now: 1002,
            },
            prod,
        )
        .unwrap_err();
        assert!(
            matches!(dup_create, UpstreamError::DuplicateName),
            "{dup_create:?}"
        );

        second.name = first.name.clone();
        let dup_update = update(db.conn(), &second, prod).unwrap_err();
        assert!(
            matches!(dup_update, UpstreamError::DuplicateName),
            "{dup_update:?}"
        );

        let pk_err = create(
            db.conn(),
            &NewUpstream {
                id: "up-a",
                workspace_id: DEFAULT_WORKSPACE,
                name: "unique-name",
                url: &ok_url,
                transport: "streamable",
                auth_mode: "none",
                headers: &headers,
                timeout_ms: 10_000,
                health_path: "/health",
                enabled: true,
                now: 1003,
            },
            prod,
        )
        .unwrap_err();
        assert!(
            matches!(pk_err, UpstreamError::Db(DbError::Constraint)),
            "expected Db(Constraint) for PK clash, got {pk_err:?}"
        );

        let fk_err = create(
            db.conn(),
            &NewUpstream {
                id: "up-fk",
                workspace_id: "ws-missing",
                name: "fk-name",
                url: &ok_url,
                transport: "streamable",
                auth_mode: "none",
                headers: &headers,
                timeout_ms: 10_000,
                health_path: "/health",
                enabled: true,
                now: 1004,
            },
            prod,
        )
        .unwrap_err();
        assert!(
            matches!(fk_err, UpstreamError::Db(DbError::Constraint)),
            "expected Db(Constraint) for FK violation, got {fk_err:?}"
        );
    }
}
