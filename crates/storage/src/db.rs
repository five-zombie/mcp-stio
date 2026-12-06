//! SQLite foundation: open + pragma, schema_migrations, migration runner
//! with pre-migration backup (SQLite backup API — not a file copy, WAL stays active).
//!
//! Forward-only migration; rollback = restore backup. Operational tables
//! (workspaces, tickets, tool_calls, etc.) are added per phase per
//! `.knowledges/docs/data-model.md`.

use std::path::Path;

use rusqlite::Connection;

pub const SCHEMA_EPOCH: &str = "v1-clean";

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "accounts_and_secrets",
        sql: include_str!("migrations/0001_accounts_and_secrets.sql"),
    },
    Migration {
        version: 2,
        name: "workspaces_and_ingress",
        sql: include_str!("migrations/0002_workspaces_and_ingress.sql"),
    },
    Migration {
        version: 3,
        name: "tasks_plans_and_editor",
        sql: include_str!("migrations/0003_tasks_plans_and_editor.sql"),
    },
    Migration {
        version: 4,
        name: "symbol_index",
        sql: include_str!("migrations/0004_symbol_index.sql"),
    },
    Migration {
        version: 5,
        name: "totp_mfa",
        sql: include_str!("migrations/0005_totp_mfa.sql"),
    },
    Migration {
        version: 6,
        name: "policy_dsl_and_ingress",
        sql: include_str!("migrations/0006_policy_dsl_and_ingress.sql"),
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
    LegacySchemaEpoch(String),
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
            DbError::LegacySchemaEpoch(msg) => write!(f, "{msg}"),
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
    conn.execute(
        "INSERT OR IGNORE INTO workspace_http_policy (workspace_id, updated_at)
         VALUES ('ws-dev-0001', 1)",
        [],
    )
    .map_err(|e| map_sql_err(e, "seed_dev_workspace_policy"))?;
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

    if report.from_version > 0 {
        let epoch = db
            .query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
            .ok()
            .flatten();
        if epoch.as_deref() != Some(SCHEMA_EPOCH) {
            return Err(DbError::LegacySchemaEpoch(format!(
                "database uses legacy pre-squash schema (version {}, epoch {:?}; expected '{SCHEMA_EPOCH}'): run `mcp-studio --reset-dev-db` or remove the old SQLite file to initialize a clean v1 schema",
                report.from_version, epoch
            )));
        }
        let max_supported = MIGRATIONS.last().map(|m| m.version).unwrap_or(0);
        if report.from_version > max_supported {
            return Err(DbError::MigrationFailed);
        }
    }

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
            return Err(err);
        }

        report.applied += 1;
        report.to_version = m.version;
    }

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

        // app_meta is populated by 0001_accounts_and_secrets
        let v = db
            .query_int("SELECT COUNT(*) FROM app_meta;")
            .unwrap()
            .unwrap();
        assert_eq!(v, 4);
        let epoch = db
            .query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
            .unwrap()
            .unwrap();
        assert_eq!(epoch, SCHEMA_EPOCH);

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
        assert_eq!(n, 5);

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
    fn rejects_legacy_pre_squash_schema_epoch() {
        let dir = temp_dir("legacy_epoch");
        let db_path = dir.join("legacy.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();
        db.exec(
            "CREATE TABLE schema_migrations (
                 version     INTEGER PRIMARY KEY,
                 name        TEXT NOT NULL,
                 applied_at  INTEGER NOT NULL
             );
             CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO app_meta (key, value) VALUES ('schema_baseline', '0001');
             INSERT INTO schema_migrations (version, name, applied_at) VALUES (14, 'session_knowledge_write_delegate', 1);",
        )
        .unwrap();

        let err = migrate(&db, &db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        assert!(err.to_string().contains("--reset-dev-db"));

        std::fs::remove_dir_all(&dir).ok();
    }
}
