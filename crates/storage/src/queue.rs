//! Durable queue checkpoints & controlled boot replay (F20: T-20.1).
//!
//! Every tool call can be checkpointed in `durable_queue_jobs` before execution.
//! On server restart:
//! - `ReplayPolicy::None`: all unfinished (`queued` / `running`) jobs are marked
//!   `abandoned_on_restart`.
//! - `ReplayPolicy::IdempotentOnly`: non-idempotent jobs are always marked
//!   `abandoned_on_restart`; idempotent jobs that have reached `max_attempts` are
//!   marked `failed`; remaining idempotent jobs are reset to `queued` and returned
//!   for controlled replay.

use mcp_studio_core::queue::ReplayPolicy;
use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;

pub const DEFAULT_MAX_REPLAY_ATTEMPTS: i64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableQueueJob {
    pub id: String,
    pub workspace_id: String,
    pub idempotency_key: Option<String>,
    pub tool_name: String,
    pub agent_id: String,
    pub session_id: Option<String>,
    pub ticket_id: Option<String>,
    pub is_idempotent: bool,
    pub payload_json: String,
    pub state: String,
    pub attempt_count: i64,
    pub max_attempts: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub completed_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct NewDurableJob<'a> {
    pub id: &'a str,
    pub workspace_id: &'a str,
    pub idempotency_key: Option<&'a str>,
    pub tool_name: &'a str,
    pub agent_id: &'a str,
    pub session_id: Option<&'a str>,
    pub ticket_id: Option<&'a str>,
    pub is_idempotent: bool,
    pub payload_json: &'a str,
    pub max_attempts: i64,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootReplayReport {
    pub policy: ReplayPolicy,
    pub requeued_jobs: Vec<DurableQueueJob>,
    pub abandoned_count: usize,
    pub exhausted_count: usize,
}

fn map_err(e: rusqlite::Error) -> DbError {
    match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            DbError::Constraint
        }
        rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::DatabaseBusy => {
            DbError::Busy
        }
        other => DbError::Sql(other.to_string()),
    }
}

fn row_to_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<DurableQueueJob> {
    Ok(DurableQueueJob {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        idempotency_key: r.get(2)?,
        tool_name: r.get(3)?,
        agent_id: r.get(4)?,
        session_id: r.get(5)?,
        ticket_id: r.get(6)?,
        is_idempotent: r.get::<_, i64>(7)? != 0,
        payload_json: r.get(8)?,
        state: r.get(9)?,
        attempt_count: r.get(10)?,
        max_attempts: r.get(11)?,
        last_error: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
        completed_at: r.get(15)?,
    })
}

const SELECT_COLS: &str = "id, workspace_id, idempotency_key, tool_name, agent_id, session_id,
    ticket_id, is_idempotent, payload_json, state, attempt_count, max_attempts,
    last_error, created_at, updated_at, completed_at";

pub fn enqueue_checkpoint(
    conn: &Connection,
    job: &NewDurableJob<'_>,
) -> Result<DurableQueueJob, DbError> {
    let max_attempts = job.max_attempts.max(1);
    conn.execute(
        "INSERT INTO durable_queue_jobs (
            id, workspace_id, idempotency_key, tool_name, agent_id, session_id,
            ticket_id, is_idempotent, payload_json, state, attempt_count, max_attempts,
            last_error, created_at, updated_at, completed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'queued', 0, ?10, NULL, ?11, ?11, NULL)",
        params![
            job.id,
            job.workspace_id,
            job.idempotency_key,
            job.tool_name,
            job.agent_id,
            job.session_id,
            job.ticket_id,
            i64::from(job.is_idempotent),
            job.payload_json,
            max_attempts,
            job.now,
        ],
    )
    .map_err(map_err)?;

    Ok(DurableQueueJob {
        id: job.id.to_string(),
        workspace_id: job.workspace_id.to_string(),
        idempotency_key: job.idempotency_key.map(str::to_string),
        tool_name: job.tool_name.to_string(),
        agent_id: job.agent_id.to_string(),
        session_id: job.session_id.map(str::to_string),
        ticket_id: job.ticket_id.map(str::to_string),
        is_idempotent: job.is_idempotent,
        payload_json: job.payload_json.to_string(),
        state: "queued".into(),
        attempt_count: 0,
        max_attempts,
        last_error: None,
        created_at: job.now,
        updated_at: job.now,
        completed_at: None,
    })
}

pub fn get_job(conn: &Connection, id: &str) -> Result<Option<DurableQueueJob>, DbError> {
    let sql = format!("SELECT {SELECT_COLS} FROM durable_queue_jobs WHERE id = ?1");
    conn.query_row(&sql, params![id], row_to_job)
        .optional()
        .map_err(map_err)
}

pub fn mark_running(conn: &Connection, id: &str, now: i64) -> Result<bool, DbError> {
    let changed = conn
        .execute(
            "UPDATE durable_queue_jobs
                SET state = 'running',
                    attempt_count = attempt_count + 1,
                    updated_at = ?2
              WHERE id = ?1 AND state IN ('queued', 'running')",
            params![id, now],
        )
        .map_err(map_err)?;
    Ok(changed > 0)
}

pub fn mark_completed(conn: &Connection, id: &str, now: i64) -> Result<bool, DbError> {
    let changed = conn
        .execute(
            "UPDATE durable_queue_jobs
                SET state = 'completed',
                    last_error = NULL,
                    updated_at = ?2,
                    completed_at = ?2
              WHERE id = ?1",
            params![id, now],
        )
        .map_err(map_err)?;
    Ok(changed > 0)
}

pub fn mark_failed(conn: &Connection, id: &str, error: &str, now: i64) -> Result<bool, DbError> {
    let changed = conn
        .execute(
            "UPDATE durable_queue_jobs
                SET state = 'failed',
                    last_error = ?2,
                    updated_at = ?3,
                    completed_at = ?3
              WHERE id = ?1",
            params![id, error, now],
        )
        .map_err(map_err)?;
    Ok(changed > 0)
}

pub fn list_pending_replay(
    conn: &Connection,
    workspace_id: Option<&str>,
) -> Result<Vec<DurableQueueJob>, DbError> {
    let mut out = Vec::new();
    match workspace_id {
        Some(ws_id) => {
            let sql = format!(
                "SELECT {SELECT_COLS}
                   FROM durable_queue_jobs
                  WHERE workspace_id = ?1
                    AND is_idempotent = 1
                    AND state = 'queued'
                    AND attempt_count < max_attempts
                  ORDER BY created_at ASC"
            );
            let mut stmt = conn.prepare(&sql).map_err(map_err)?;
            let rows = stmt
                .query_map(params![ws_id], row_to_job)
                .map_err(map_err)?;
            for row in rows {
                out.push(row.map_err(map_err)?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {SELECT_COLS}
                   FROM durable_queue_jobs
                  WHERE is_idempotent = 1
                    AND state = 'queued'
                    AND attempt_count < max_attempts
                  ORDER BY created_at ASC"
            );
            let mut stmt = conn.prepare(&sql).map_err(map_err)?;
            let rows = stmt.query_map([], row_to_job).map_err(map_err)?;
            for row in rows {
                out.push(row.map_err(map_err)?);
            }
        }
    }
    Ok(out)
}

pub fn list_recent(
    conn: &Connection,
    workspace_id: &str,
    limit: usize,
) -> Result<Vec<DurableQueueJob>, DbError> {
    let sql = format!(
        "SELECT {SELECT_COLS}
           FROM durable_queue_jobs
          WHERE workspace_id = ?1
          ORDER BY created_at DESC
          LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_err)?;
    let rows = stmt
        .query_map(
            params![workspace_id, limit.clamp(1, 200) as i64],
            row_to_job,
        )
        .map_err(map_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_err)?);
    }
    Ok(out)
}

/// Abandon all unfinished non-idempotent jobs (or all unfinished jobs when `abandon_all = true`).
pub fn abandon_non_idempotent_on_boot(
    conn: &Connection,
    abandon_all: bool,
    now: i64,
) -> Result<usize, DbError> {
    let changed = if abandon_all {
        conn.execute(
            "UPDATE durable_queue_jobs
                SET state = 'abandoned_on_restart',
                    last_error = 'abandoned_on_restart: replay_policy=none',
                    updated_at = ?1,
                    completed_at = ?1
              WHERE state IN ('queued', 'running')",
            params![now],
        )
        .map_err(map_err)?
    } else {
        conn.execute(
            "UPDATE durable_queue_jobs
                SET state = 'abandoned_on_restart',
                    last_error = 'abandoned_on_restart: non_idempotent',
                    updated_at = ?1,
                    completed_at = ?1
              WHERE state IN ('queued', 'running')
                AND is_idempotent = 0",
            params![now],
        )
        .map_err(map_err)?
    };
    Ok(changed)
}

/// Apply boot-time recovery according to `policy`:
/// - `ReplayPolicy::None` → mark every unfinished job `abandoned_on_restart`.
/// - `ReplayPolicy::IdempotentOnly` → abandon non-idempotent jobs, fail idempotent jobs
///   whose `attempt_count >= max_attempts`, reset remaining `running` idempotent jobs to
///   `queued`, and return them in FIFO order for controlled replay.
pub fn recover_on_boot(
    conn: &Connection,
    policy: ReplayPolicy,
    now: i64,
) -> Result<BootReplayReport, DbError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_err)?;
    let res: Result<BootReplayReport, DbError> = (|| {
        if policy == ReplayPolicy::None {
            let abandoned_count = abandon_non_idempotent_on_boot(conn, true, now)?;
            return Ok(BootReplayReport {
                policy,
                requeued_jobs: Vec::new(),
                abandoned_count,
                exhausted_count: 0,
            });
        }

        let abandoned_count = abandon_non_idempotent_on_boot(conn, false, now)?;

        let exhausted_count = conn
            .execute(
                "UPDATE durable_queue_jobs
                    SET state = 'failed',
                        last_error = 'max_replay_attempts_exceeded',
                        updated_at = ?1,
                        completed_at = ?1
                  WHERE state IN ('queued', 'running')
                    AND is_idempotent = 1
                    AND attempt_count >= max_attempts",
                params![now],
            )
            .map_err(map_err)?;

        conn.execute(
            "UPDATE durable_queue_jobs
                SET state = 'queued',
                    updated_at = ?1
              WHERE state = 'running'
                AND is_idempotent = 1
                AND attempt_count < max_attempts",
            params![now],
        )
        .map_err(map_err)?;

        let requeued_jobs = list_pending_replay(conn, None)?;
        Ok(BootReplayReport {
            policy,
            requeued_jobs,
            abandoned_count,
            exhausted_count,
        })
    })();
    match res {
        Ok(report) => {
            conn.execute_batch("COMMIT;").map_err(map_err)?;
            Ok(report)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    fn test_db() -> db::Db {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-durable-q-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("q.db");
        let db = db::Db::open(&path).unwrap();
        db::migrate(&db, &path, &dir.join("bak"), 1).unwrap();
        db::seed_dev_workspace(db.conn()).unwrap();
        db
    }

    #[test]
    fn f20_durable_queue_checkpoint_and_boot_recovery_policies() {
        let db = test_db();
        let ws = "ws-dev-0001";

        // 1. Enqueue 3 jobs: idempotent in-flight, non-idempotent in-flight, exhausted idempotent
        enqueue_checkpoint(
            db.conn(),
            &NewDurableJob {
                id: "dq-idem-1",
                workspace_id: ws,
                idempotency_key: Some("k-idem-1"),
                tool_name: "workflow.status",
                agent_id: "agent-a",
                session_id: None,
                ticket_id: None,
                is_idempotent: true,
                payload_json: "{}",
                max_attempts: 3,
                now: 100,
            },
        )
        .unwrap();
        mark_running(db.conn(), "dq-idem-1", 101).unwrap();

        enqueue_checkpoint(
            db.conn(),
            &NewDurableJob {
                id: "dq-mut-1",
                workspace_id: ws,
                idempotency_key: Some("k-mut-1"),
                tool_name: "ticket.create",
                agent_id: "agent-a",
                session_id: None,
                ticket_id: None,
                is_idempotent: false,
                payload_json: r#"{"title":"x"}"#,
                max_attempts: 3,
                now: 102,
            },
        )
        .unwrap();
        mark_running(db.conn(), "dq-mut-1", 103).unwrap();

        enqueue_checkpoint(
            db.conn(),
            &NewDurableJob {
                id: "dq-exhausted",
                workspace_id: ws,
                idempotency_key: None,
                tool_name: "ticket.list",
                agent_id: "agent-a",
                session_id: None,
                ticket_id: None,
                is_idempotent: true,
                payload_json: "{}",
                max_attempts: 1,
                now: 104,
            },
        )
        .unwrap();
        mark_running(db.conn(), "dq-exhausted", 105).unwrap();

        // 2. Boot recovery with IdempotentOnly:
        //    - dq-mut-1 -> abandoned_on_restart
        //    - dq-exhausted -> failed (attempt_count 1 >= max_attempts 1)
        //    - dq-idem-1 -> reset to queued & returned for replay
        let rep = recover_on_boot(db.conn(), ReplayPolicy::IdempotentOnly, 200).unwrap();
        assert_eq!(rep.abandoned_count, 1);
        assert_eq!(rep.exhausted_count, 1);
        assert_eq!(rep.requeued_jobs.len(), 1);
        assert_eq!(rep.requeued_jobs[0].id, "dq-idem-1");
        assert_eq!(rep.requeued_jobs[0].state, "queued");
        assert_eq!(rep.requeued_jobs[0].attempt_count, 1);

        assert_eq!(
            get_job(db.conn(), "dq-mut-1").unwrap().unwrap().state,
            "abandoned_on_restart"
        );
        assert_eq!(
            get_job(db.conn(), "dq-exhausted").unwrap().unwrap().state,
            "failed"
        );

        // 3. Boot recovery with ReplayPolicy::None abandons even the queued idempotent job
        let rep2 = recover_on_boot(db.conn(), ReplayPolicy::None, 300).unwrap();
        assert_eq!(rep2.abandoned_count, 1);
        assert!(rep2.requeued_jobs.is_empty());
        assert_eq!(
            get_job(db.conn(), "dq-idem-1").unwrap().unwrap().state,
            "abandoned_on_restart"
        );
    }
}
