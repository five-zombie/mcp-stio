//! Akses workspace (F4c): pembacaan config + pembaruan field aman yang dipakai
//! editor header/auth/diagnostik. Model workspace penuh (create/delete/isolasi)
//! adalah F3b; modul ini sengaja minimal dan akan diperluas di F3b tanpa
//! mengubah pemanggil.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;

#[derive(Debug, Clone)]
pub struct Workspace {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub project_dir: String,
    pub host: String,
    pub preferred_port: Option<i64>,
    pub mcp_name: String,
    pub mcp_version: String,
    pub mcp_instructions: String,
    pub auth_mode: String,
    pub response_headers_json: String,
    pub require_headers_json: String,
    pub cors_json: String,
}

fn map(e: rusqlite::Error) -> DbError {
    crate::db::map_sql_err(e, "workspaces")
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Workspace>, DbError> {
    conn.query_row(
        "SELECT id, slug, title, project_dir, host, preferred_port, mcp_name,
                mcp_version, mcp_instructions, auth_mode, response_headers_json,
                require_headers_json, cors_json
           FROM workspaces WHERE id = ?1",
        params![id],
        row_to_workspace,
    )
    .optional()
    .map_err(map)
}

pub fn list(conn: &Connection) -> Result<Vec<Workspace>, DbError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, slug, title, project_dir, host, preferred_port, mcp_name,
                    mcp_version, mcp_instructions, auth_mode, response_headers_json,
                    require_headers_json, cors_json
               FROM workspaces ORDER BY created_at ASC",
        )
        .map_err(map)?;
    let rows = stmt.query_map([], row_to_workspace).map_err(map)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map)?);
    }
    Ok(out)
}

fn row_to_workspace(r: &rusqlite::Row<'_>) -> rusqlite::Result<Workspace> {
    Ok(Workspace {
        id: r.get(0)?,
        slug: r.get(1)?,
        title: r.get(2)?,
        project_dir: r.get(3)?,
        host: r.get(4)?,
        preferred_port: r.get(5)?,
        mcp_name: r.get(6)?,
        mcp_version: r.get(7)?,
        mcp_instructions: r.get(8)?,
        auth_mode: r.get(9)?,
        response_headers_json: r.get(10)?,
        require_headers_json: r.get(11)?,
        cors_json: r.get(12)?,
    })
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

    #[test]
    fn get_dan_update_field_aman() {
        let (dir, c) = conn();
        let ws = get(&c, crate::tickets::DEFAULT_WORKSPACE).unwrap().unwrap();
        assert_eq!(ws.auth_mode, "none");
        assert_eq!(ws.cors_json, r#"{"mode":"auto"}"#);

        assert!(set_headers(&c, &ws.id, Some(r#"{"X-A":"1"}"#), Some(r#"["X-Req"]"#), 5).unwrap());
        assert!(set_cors(&c, &ws.id, r#"{"mode":"off"}"#, 6).unwrap());
        assert!(set_auth_mode(&c, &ws.id, "bearer", 7).unwrap());

        let ws2 = get(&c, &ws.id).unwrap().unwrap();
        assert_eq!(ws2.response_headers_json, r#"{"X-A":"1"}"#);
        assert_eq!(ws2.require_headers_json, r#"["X-Req"]"#);
        assert_eq!(ws2.cors_json, r#"{"mode":"off"}"#);
        assert_eq!(ws2.auth_mode, "bearer");

        // workspace tidak ada → false, bukan panic
        assert!(!set_cors(&c, "tidak-ada", "{}", 8).unwrap());
        assert!(get(&c, "tidak-ada").unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
