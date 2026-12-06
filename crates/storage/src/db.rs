//! SQLite foundation: open + pragma, schema_migrations, migration runner
//! with pre-migration backup (SQLite backup API — not a file copy, WAL stays active).
//!
//! Forward-only migration; rollback = restore backup. Operational tables
//! (workspaces, tickets, tool_calls, etc.) are added per phase per
//! `.knowledges/docs/data-model.md`.

use std::path::Path;

use rusqlite::Connection;

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "baseline",
        sql: include_str!("migrations/0001_baseline.sql"),
    },
    Migration {
        version: 2,
        name: "phase1",
        sql: include_str!("migrations/0002_phase1.sql"),
    },
    Migration {
        version: 3,
        name: "phase2a",
        sql: include_str!("migrations/0003_phase2a.sql"),
    },
    Migration {
        version: 4,
        name: "phase4a",
        sql: include_str!("migrations/0004_phase4a.sql"),
    },
    Migration {
        version: 5,
        name: "phase3c",
        sql: include_str!("migrations/0005_phase3c.sql"),
    },
    Migration {
        version: 6,
        name: "phase3a",
        sql: include_str!("migrations/0006_phase3a.sql"),
    },
    Migration {
        version: 7,
        name: "phase4b",
        sql: include_str!("migrations/0007_phase4b.sql"),
    },
    Migration {
        version: 8,
        name: "phase5",
        sql: include_str!("migrations/0008_phase5.sql"),
    },
    Migration {
        version: 9,
        name: "phase6",
        sql: include_str!("migrations/0009_phase6.sql"),
    },
    Migration {
        version: 10,
        name: "no_default_workspace",
        sql: include_str!("migrations/0010_no_default_workspace.sql"),
    },
    Migration {
        version: 11,
        name: "ticket_knowledges_notes",
        sql: include_str!("migrations/0011_ticket_knowledges_notes.sql"),
    },
    Migration {
        version: 12,
        name: "ticket_mcp_session_id",
        sql: include_str!("migrations/0012_ticket_mcp_session_id.sql"),
    },
    Migration {
        version: 13,
        name: "oauth_dcr_provider",
        sql: include_str!("migrations/0013_oauth_dcr_provider.sql"),
    },
    Migration {
        version: 14,
        name: "session_knowledge_write_delegate",
        sql: include_str!("migrations/0014_session_knowledge_write_delegate.sql"),
    },
    Migration {
        version: 15,
        name: "intent_driven_ticket_manifest",
        sql: include_str!("migrations/0015_intent_driven_ticket_manifest.sql"),
    },
    Migration {
        version: 16,
        name: "workflow_plans",
        sql: include_str!("migrations/0016_workflow_plans.sql"),
    },
    Migration {
        version: 17,
        name: "session_ticket_create_delegate",
        sql: include_str!("migrations/0017_session_ticket_create_delegate.sql"),
    },
    Migration {
        version: 18,
        name: "symbol_index",
        sql: include_str!("migrations/0018_symbol_index.sql"),
    },
    Migration {
        version: 19,
        name: "workspace_symbol_source_lsp",
        sql: include_str!("migrations/0019_workspace_symbol_source_lsp.sql"),
    },
];

pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub applied: u32,
    pub from_version: u32,
    pub to_version: u32,
    pub backup_path: Option<String>,
}

#[derive(Debug)]
pub struct Db {
    conn: Connection,
}

impl Db {
    /// Open database + pragmas; errors are mapped to DbError.
    pub fn open(path: &Path) -> Result<Db, DbError> {
        let conn = Connection::open(path).map_err(|_| DbError::OpenFailed)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             PRAGMA synchronous=NORMAL;",
        )
        .map_err(|e| DbError::Sql(e.to_string()))?;
        Ok(Db { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Execute multi-statement SQL.
    pub fn exec(&self, sql: &str) -> Result<(), DbError> {
        self.conn
            .execute_batch(sql)
            .map_err(|e| map_sql_err(e, sql))
    }

    /// Query a single string value (first row, column 0); None when there are no rows.
    pub fn query_str(&self, sql: &str) -> Result<Option<String>, DbError> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| map_sql_err(e, sql))?;
        let mut rows = stmt.query([]).map_err(|e| map_sql_err(e, sql))?;
        match rows.next().map_err(|e| map_sql_err(e, sql))? {
            None => Ok(None),
            Some(row) => row
                .get(0)
                .map(Some)
                .map_err(|_| DbError::Sql("column is not a string".into())),
        }
    }

    /// Query a single integer value (first row, column 0); None when there are no rows.
    pub fn query_int(&self, sql: &str) -> Result<Option<i64>, DbError> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| map_sql_err(e, sql))?;
        let mut rows = stmt.query([]).map_err(|e| map_sql_err(e, sql))?;
        match rows.next().map_err(|e| map_sql_err(e, sql))? {
            None => Ok(None),
            Some(row) => row
                .get(0)
                .map(Some)
                .map_err(|_| DbError::Sql("column is not an integer".into())),
        }
    }
}

#[derive(Debug)]
pub enum DbError {
    OpenFailed,
    Sql(String),
    Constraint,
    Busy,
    MigrationFailed,
    BackupFailed,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::OpenFailed => write!(f, "SQLite could not be opened"),
            DbError::Sql(m) => write!(f, "SQL failed: {m}"),
            DbError::Constraint => write!(f, "constraint violation"),
            DbError::Busy => write!(f, "database busy (busy timeout expired)"),
            DbError::MigrationFailed => write!(f, "schema migration failed"),
            DbError::BackupFailed => write!(f, "pre-migration backup failed"),
        }
    }
}

/// Seed the `ws-dev-0001` workspace for test fixtures that use
/// `DEFAULT_WORKSPACE`. Production starts the DB without a built-in workspace.
pub fn seed_dev_workspace(conn: &Connection) -> Result<(), DbError> {
    conn.execute(
        "INSERT OR IGNORE INTO workspaces (id, slug, title, description, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
         VALUES ('ws-dev-0001', 'dev', 'Dev workspace', 'Phase 1 default workspace', '', 'mcp-studio-dev', '0.1.0', 'none', 1, 1)",
        [],
    )
    .map_err(|e| map_sql_err(e, "seed_dev_workspace"))?;
    Ok(())
}

pub(crate) fn map_sql_err(e: rusqlite::Error, _sql: &str) -> DbError {
    match e {
        rusqlite::Error::SqliteFailure(ef, msg) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => DbError::Constraint,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                DbError::Busy
            }
            _ => DbError::Sql(msg.unwrap_or_else(|| ef.to_string())),
        },
        other => DbError::Sql(other.to_string()),
    }
}

/// Migration runner: idempotent, with pre-migration backup when the DB already contains data.
pub fn migrate(
    db: &Db,
    db_path: &Path,
    backup_dir: &Path,
    now_ms: i64,
) -> Result<MigrationReport, DbError> {
    let mut report = MigrationReport::default();

    db.exec(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version     INTEGER PRIMARY KEY,
             name        TEXT NOT NULL,
             applied_at  INTEGER NOT NULL
         );",
    )?;

    report.from_version = db
        .query_int("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")?
        .unwrap_or(0) as u32;

    let pending: Vec<&Migration> = MIGRATIONS
        .iter()
        .filter(|m| m.version > report.from_version)
        .collect();

    if pending.is_empty() {
        report.to_version = report.from_version;
        return Ok(report);
    }

    // Back up only if the DB has been used before (there are prior migrations).
    if report.from_version > 0
        && !db_path.as_os_str().is_empty()
        && !backup_dir.as_os_str().is_empty()
    {
        let path = backup_database(db, db_path, backup_dir, now_ms)?;
        report.backup_path = Some(path);
    }

    // Temporarily disable foreign_keys outside the transaction to support
    // SQLite table rebuilds (e.g. migration 0011), then verify PRAGMA foreign_key_check
    // before COMMIT and re-enable PRAGMA foreign_keys=ON.
    db.exec("PRAGMA foreign_keys=OFF;")?;

    for m in pending {
        let step = (|| -> Result<(), DbError> {
            // m.name is an internal constant (identifier [-a-z0-9]) — safe as an SQL literal.
            db.exec(&format!(
                "BEGIN IMMEDIATE;
                 {}; -- {} (migration)
                 INSERT INTO schema_migrations (version, name, applied_at)
                   VALUES ({}, '{}', {});",
                m.sql.trim_end_matches(';'),
                m.name,
                m.version,
                m.name,
                now_ms
            ))?;
            if db.query_str("PRAGMA foreign_key_check;")?.is_some() {
                return Err(DbError::Constraint);
            }
            db.exec("COMMIT;")?;
            Ok(())
        })();

        if let Err(err) = step {
            // Best-effort rollback: the connection may already be in an error state.
            let _ = db.exec("ROLLBACK;");
            // Best-effort restore of foreign_keys pragma after failed migration rollback.
            let _ = db.exec("PRAGMA foreign_keys=ON;");
            return Err(err);
        }

        report.applied += 1;
        report.to_version = m.version;
    }

    db.exec("PRAGMA foreign_keys=ON;")?;

    Ok(report)
}

/// Backup using the SQLite backup API (not a file copy — WAL is active).
fn backup_database(
    db: &Db,
    db_path: &Path,
    backup_dir: &Path,
    now_ms: i64,
) -> Result<String, DbError> {
    std::fs::create_dir_all(backup_dir).map_err(|_| DbError::BackupFailed)?;
    let out_path = backup_dir.join(format!("pre-migrate-{now_ms}.db"));

    let mut dst = Connection::open(&out_path).map_err(|_| DbError::BackupFailed)?;
    {
        let backup = rusqlite::backup::Backup::new(db.conn(), &mut dst)
            .map_err(|_| DbError::BackupFailed)?;
        backup
            .run_to_completion(64, std::time::Duration::from_millis(5), None)
            .map_err(|_| DbError::BackupFailed)?;
    }
    drop(dst);

    let _ = db_path; // kept for caller clarity; backup uses the active handle
    Ok(out_path.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn open_migrate_idempotent_meta() {
        let dir = temp_dir("mig");
        let db_path = dir.join("test.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();

        let expected_latest = MIGRATIONS.len() as u32;
        let r1 = migrate(&db, &db_path, &backup_dir, 1_796_342_400_000).unwrap();
        assert_eq!(r1.applied, expected_latest);
        assert_eq!(r1.from_version, 0);
        assert_eq!(r1.to_version, expected_latest);
        assert_eq!(r1.backup_path, None);

        // idempotent: second run does nothing
        let r2 = migrate(&db, &db_path, &backup_dir, 1_796_342_400_001).unwrap();
        assert_eq!(r2.applied, 0);
        assert_eq!(r2.from_version, expected_latest);
        assert_eq!(r2.to_version, expected_latest);

        // fresh DB has no default workspace
        let ws_count = db
            .query_int("SELECT COUNT(*) FROM workspaces;")
            .unwrap()
            .unwrap();
        assert_eq!(ws_count, 0);

        // app_meta is populated by baseline + phase3a (key_version)
        let v = db
            .query_int("SELECT COUNT(*) FROM app_meta;")
            .unwrap()
            .unwrap();
        assert_eq!(v, 3);

        // foreign_keys is actually on
        let fk = db.query_int("PRAGMA foreign_keys;").unwrap().unwrap();
        assert_eq!(fk, 1);

        // WAL is active (PRAGMA journal_mode returns text, not an integer)
        let jm = db.query_str("PRAGMA journal_mode;").unwrap().unwrap();
        assert!(jm.eq_ignore_ascii_case("wal"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn backup_produces_valid_db() {
        let dir = temp_dir("backup");
        let db_path = dir.join("test3.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &backup_dir, 1_796_342_400_000).unwrap();
        db.exec("INSERT INTO app_meta (key, value) VALUES ('x', 'y');")
            .unwrap();

        let backup_path = backup_database(&db, &db_path, &backup_dir, 1_796_342_400_002).unwrap();

        // Open the backup and verify the contents were copied.
        let bdb = Db::open(Path::new(&backup_path)).unwrap();
        let n = bdb
            .query_int("SELECT COUNT(*) FROM app_meta;")
            .unwrap()
            .unwrap();
        assert_eq!(n, 4);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exec_constraint_error_mapped() {
        let dir = temp_dir("constraint");
        let db_path = dir.join("test2.db");

        let db = Db::open(&db_path).unwrap();
        db.exec("CREATE TABLE t (a TEXT PRIMARY KEY);").unwrap();
        db.exec("INSERT INTO t VALUES ('x');").unwrap();
        let err = db.exec("INSERT INTO t VALUES ('x');").unwrap_err();
        assert!(matches!(err, DbError::Constraint));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn migration_0010_to_0011_preserves_data_and_migrates_scope() {
        let dir = temp_dir("mig11");
        let db_path = dir.join("test11.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();
        db.exec(
            "CREATE TABLE schema_migrations (
                 version     INTEGER PRIMARY KEY,
                 name        TEXT NOT NULL,
                 applied_at  INTEGER NOT NULL
             );",
        )
        .unwrap();
        for m in MIGRATIONS.iter().filter(|m| m.version <= 10) {
            db.exec(&format!(
                "BEGIN IMMEDIATE;
                 {};
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES ({}, '{}', 1);
                 COMMIT;",
                m.sql.trim_end_matches(';'),
                m.version,
                m.name
            ))
            .unwrap();
        }

        seed_dev_workspace(db.conn()).unwrap();
        db.exec(
            "INSERT INTO tickets (id, workspace_id, title, state, created_at, updated_at)
             VALUES ('t_old_1', 'ws-dev-0001', 'Old Ticket', 'in_progress', 10, 10);",
        )
        .unwrap();
        db.exec(
            "INSERT INTO api_tokens (id, workspace_id, token_hash, prefix, scopes_json, created_at)
             VALUES ('tok_old', 'ws-dev-0001', X'010203', 'mcs_old1', '[\"tools:write\",\"tickets:read\"]', 10);",
        )
        .unwrap();

        let rep = migrate(&db, &db_path, &backup_dir, 20).unwrap();
        let expected_latest = MIGRATIONS.len() as u32;
        assert_eq!(rep.from_version, 10);
        assert_eq!(rep.to_version, expected_latest);
        assert_eq!(rep.applied, expected_latest - 10);

        let scopes = db
            .query_str("SELECT scopes_json FROM api_tokens WHERE id = 'tok_old';")
            .unwrap()
            .unwrap();
        assert!(scopes.contains("virtual:write"));
        assert!(!scopes.contains("tools:write"));
        assert!(scopes.contains("tickets:read"));

        let krefs = db
            .query_str("SELECT knowledge_refs_json FROM tickets WHERE id = 't_old_1';")
            .unwrap()
            .unwrap();
        assert_eq!(krefs, "[]");

        // Pending state and operator notes are accepted after migration 0011.
        db.exec(
            "UPDATE tickets SET state = 'pending', pending_reason = 'expired' WHERE id = 't_old_1';",
        )
        .unwrap();
        db.exec(
            "INSERT INTO ticket_notes (id, workspace_id, ticket_id, category, note, created_at)
             VALUES ('note_1', 'ws-dev-0001', 't_old_1', 'early_action', 'Check module', 25);",
        )
        .unwrap();

        std::fs::remove_dir_all(&dir).ok();
    }
}
