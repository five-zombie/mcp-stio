//! Short-lived asynchronous operations (F4b: T-4.4; docs/data-model.md §5.3).
//!
//! Aturan:
//! - At most one active operation (`queued` or `running`) per workspace;
//!   a second operation returns `OperationError::Busy(active_op_id)`.
//! - All operations end in `succeeded`, `failed`, or `cancelled`.

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub id: String,
    pub workspace_id: Option<String>,
    pub kind: String,
    pub state: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OperationError {
    /// The workspace is running another active operation (carries the active operation ID).
    Busy(String),
    InvalidState,
    NotFound,
    Db(String),
}

impl std::fmt::Display for OperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OperationError::Busy(id) => {
                write!(f, "workspace is running another operation ({id})")
            }
            OperationError::InvalidState => {
                write!(f, "operation is not in a cancellable state")
            }
            OperationError::NotFound => write!(f, "operation not found"),
            OperationError::Db(m) => write!(f, "operation database failed: {m}"),
        }
    }
}

fn map_err(e: rusqlite::Error) -> OperationError {
    OperationError::Db(crate::db::map_sql_err(e, "operations").to_string())
}

fn row_to_op(r: &rusqlite::Row<'_>) -> rusqlite::Result<Operation> {
    Ok(Operation {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        kind: r.get(2)?,
        state: r.get(3)?,
        error_code: r.get(4)?,
        error_message: r.get(5)?,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
        finished_at: r.get(8)?,
    })
}

/// Create a new operation (`queued`) atomically. Rejects with `Busy` if the workspace
/// still has a `queued`/`running` operation.
pub fn enqueue(
    conn: &Connection,
    workspace_id: Option<&str>,
    kind: &str,
    now: i64,
) -> Result<Operation, OperationError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_err)?;
    let res = (|| -> Result<Operation, OperationError> {
        if let Some(ws_id) = workspace_id {
            let active: Option<String> = conn
                .query_row(
                    "SELECT id FROM operations
                      WHERE workspace_id = ?1 AND state IN ('queued','running')
                      LIMIT 1",
                    params![ws_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_err)?;
            if let Some(active_id) = active {
                return Err(OperationError::Busy(active_id));
            }
        }
        let id = format!("op-{}", crate::accounts::new_id());
        conn.execute(
            "INSERT INTO operations (id, workspace_id, kind, state, error_code, error_message, created_at, updated_at, finished_at)
             VALUES (?1, ?2, ?3, 'queued', NULL, NULL, ?4, ?4, NULL)",
            params![id, workspace_id, kind, now],
        )
        .map_err(map_err)?;
        Ok(Operation {
            id,
            workspace_id: workspace_id.map(str::to_string),
            kind: kind.to_string(),
            state: "queued".to_string(),
            error_code: None,
            error_message: None,
            created_at: now,
            updated_at: now,
            finished_at: None,
        })
    })();

    match res {
        Ok(op) => {
            conn.execute_batch("COMMIT;").map_err(map_err)?;
            Ok(op)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn mark_running(conn: &Connection, id: &str, now: i64) -> Result<(), OperationError> {
    let n = conn
        .execute(
            "UPDATE operations SET state = 'running', updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )
        .map_err(map_err)?;
    if n == 0 {
        return Err(OperationError::NotFound);
    }
    Ok(())
}

pub fn mark_finished(
    conn: &Connection,
    id: &str,
    state: &str,
    error_code: Option<&str>,
    error_message: Option<&str>,
    now: i64,
) -> Result<(), OperationError> {
    let n = conn
        .execute(
            "UPDATE operations
                SET state = ?2, error_code = ?3, error_message = ?4,
                    updated_at = ?5, finished_at = ?5
              WHERE id = ?1",
            params![id, state, error_code, error_message, now],
        )
        .map_err(map_err)?;
    if n == 0 {
        return Err(OperationError::NotFound);
    }
    Ok(())
}

/// Cancel an operation only while it is still `queued` (docs/control-plane-api.md §5.8/§6).
pub fn cancel(conn: &Connection, id: &str, now: i64) -> Result<(), OperationError> {
    let existing = get(conn, id)?.ok_or(OperationError::NotFound)?;
    if existing.state != "queued" {
        return Err(OperationError::InvalidState);
    }
    conn.execute(
        "UPDATE operations
            SET state = 'cancelled', updated_at = ?2, finished_at = ?2
          WHERE id = ?1 AND state = 'queued'",
        params![id, now],
    )
    .map_err(map_err)?;
    Ok(())
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Operation>, OperationError> {
    conn.query_row(
        "SELECT id, workspace_id, kind, state, error_code, error_message, created_at, updated_at, finished_at
           FROM operations WHERE id = ?1",
        params![id],
        row_to_op,
    )
    .optional()
    .map_err(map_err)
}

pub fn list(
    conn: &Connection,
    workspace_id: Option<&str>,
    limit: usize,
) -> Result<Vec<Operation>, OperationError> {
    let limit = limit.clamp(1, 200) as i64;
    let mut out = Vec::new();
    match workspace_id {
        Some(ws_id) => {
            let mut stmt = conn
                .prepare(
                    "SELECT id, workspace_id, kind, state, error_code, error_message, created_at, updated_at, finished_at
                       FROM operations WHERE workspace_id = ?1
                       ORDER BY created_at DESC LIMIT ?2",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![ws_id, limit], row_to_op)
                .map_err(map_err)?;
            for r in rows {
                out.push(r.map_err(map_err)?);
            }
        }
        None => {
            let mut stmt = conn
                .prepare(
                    "SELECT id, workspace_id, kind, state, error_code, error_message, created_at, updated_at, finished_at
                       FROM operations ORDER BY created_at DESC LIMIT ?1",
                )
                .map_err(map_err)?;
            let rows = stmt.query_map(params![limit], row_to_op).map_err(map_err)?;
            for r in rows {
                out.push(r.map_err(map_err)?);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (std::path::PathBuf, crate::db::Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-ops-{}-{}",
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
        (dir, db)
    }

    #[test]
    fn one_active_operation_per_workspace_and_transitions() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let ws = crate::tickets::DEFAULT_WORKSPACE;

        let op1 = enqueue(c, Some(ws), "workspace.start", 100).unwrap();
        assert_eq!(op1.state, "queued");

        // Second operation while op1 is still active → Busy(op1.id)
        assert_eq!(
            enqueue(c, Some(ws), "workspace.stop", 101).unwrap_err(),
            OperationError::Busy(op1.id.clone())
        );

        mark_running(c, &op1.id, 102).unwrap();
        assert_eq!(
            enqueue(c, Some(ws), "workspace.restart", 103).unwrap_err(),
            OperationError::Busy(op1.id.clone())
        );

        mark_finished(c, &op1.id, "succeeded", None, None, 105).unwrap();
        let loaded = get(c, &op1.id).unwrap().unwrap();
        assert_eq!(loaded.state, "succeeded");
        assert_eq!(loaded.finished_at, Some(105));

        // After finishing, new operations may enter
        let op2 = enqueue(c, Some(ws), "workspace.stop", 110).unwrap();
        mark_finished(c, &op2.id, "failed", Some("err_x"), Some("failed"), 115).unwrap();
        let items = list(c, Some(ws), 10).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, op2.id);

        std::fs::remove_dir_all(&dir).ok();
    }
}
