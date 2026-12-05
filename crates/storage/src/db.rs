//! SQLite foundation: open + pragma, schema_migrations, migration runner
//! dengan backup pra-migrasi (SQLite backup API — bukan copy file, WAL aktif).
//!
//! Forward-only migration; rollback = restore backup. Tabel operasional
//! (workspaces, tickets, tool_calls, dst.) ditambahkan per fase sesuai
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
        name: "fase4a",
        sql: include_str!("migrations/0004_fase4a.sql"),
    },
    Migration {
        version: 5,
        name: "fase3c",
        sql: include_str!("migrations/0005_fase3c.sql"),
    },
    Migration {
        version: 6,
        name: "fase3a",
        sql: include_str!("migrations/0006_fase3a.sql"),
    },
    Migration {
        version: 7,
        name: "fase4b",
        sql: include_str!("migrations/0007_fase4b.sql"),
    },
    Migration {
        version: 8,
        name: "fase5",
        sql: include_str!("migrations/0008_fase5.sql"),
    },
    Migration {
        version: 9,
        name: "fase6",
        sql: include_str!("migrations/0009_fase6.sql"),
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
    /// Buka database + pragma; error dipetakan ke DbError.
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

    /// Jalankan SQL multi-statement.
    pub fn exec(&self, sql: &str) -> Result<(), DbError> {
        self.conn
            .execute_batch(sql)
            .map_err(|e| map_sql_err(e, sql))
    }

    /// Query satu nilai string (baris pertama kolom 0); None bila tanpa baris.
    pub fn query_str(&self, sql: &str) -> Result<Option<String>, DbError> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| map_sql_err(e, sql))?;
        let mut rows = stmt.query([]).map_err(|e| map_sql_err(e, sql))?;
        match rows.next().map_err(|e| map_sql_err(e, sql))? {
            None => Ok(None),
            Some(row) => row
                .get(0)
                .map(Some)
                .map_err(|_| DbError::Sql("kolom bukan string".into())),
        }
    }

    /// Query satu nilai integer (baris pertama kolom 0); None bila tanpa baris.
    pub fn query_int(&self, sql: &str) -> Result<Option<i64>, DbError> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| map_sql_err(e, sql))?;
        let mut rows = stmt.query([]).map_err(|e| map_sql_err(e, sql))?;
        match rows.next().map_err(|e| map_sql_err(e, sql))? {
            None => Ok(None),
            Some(row) => row
                .get(0)
                .map(Some)
                .map_err(|_| DbError::Sql("kolom bukan integer".into())),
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
            DbError::OpenFailed => write!(f, "SQLite tidak dapat dibuka"),
            DbError::Sql(m) => write!(f, "SQL gagal: {m}"),
            DbError::Constraint => write!(f, "pelanggaran constraint"),
            DbError::Busy => write!(f, "database sibuk (busy timeout habis)"),
            DbError::MigrationFailed => write!(f, "migrasi skema gagal"),
            DbError::BackupFailed => write!(f, "backup pra-migrasi gagal"),
        }
    }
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

/// Migration runner: idempoten, backup pra-migrasi bila DB sudah berisi data.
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

    // Backup hanya bila DB sudah pernah dipakai (ada migrasi sebelumnya).
    if report.from_version > 0
        && !db_path.as_os_str().is_empty()
        && !backup_dir.as_os_str().is_empty()
    {
        let path = backup_database(db, db_path, backup_dir, now_ms)?;
        report.backup_path = Some(path);
    }

    for m in pending {
        // m.name adalah konstanta internal (identifier [-a-z0-9]) — aman untuk SQL literal.
        db.exec(&format!(
            "BEGIN IMMEDIATE;
             {}; -- {} (migrasi)
             INSERT INTO schema_migrations (version, name, applied_at)
               VALUES ({}, '{}', {});
             COMMIT;",
            m.sql.trim_end_matches(';'),
            m.name,
            m.version,
            m.name,
            now_ms
        ))
        .inspect_err(|_| {
            // Rollback best-effort: koneksi sudah dalam state error; kegagalan
            // rollback kedua tidak menambah informasi (transaksi auto-abort).
            let _ = db.exec("ROLLBACK;");
        })?;

        report.applied += 1;
        report.to_version = m.version;
    }

    Ok(report)
}

/// Backup pakai SQLite backup API (bukan copy file — WAL aktif).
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

    let _ = db_path; // dipertahankan untuk kejelasan pemanggil; backup pakai handle aktif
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

        // migrasi pertama: applied 9, tanpa backup (DB baru)
        let r1 = migrate(&db, &db_path, &backup_dir, 1_796_342_400_000).unwrap();
        assert_eq!(r1.applied, 9);
        assert_eq!(r1.from_version, 0);
        assert_eq!(r1.to_version, 9);
        assert_eq!(r1.backup_path, None);

        // idempoten: kedua kali tidak melakukan apa-apa
        let r2 = migrate(&db, &db_path, &backup_dir, 1_796_342_400_001).unwrap();
        assert_eq!(r2.applied, 0);
        assert_eq!(r2.from_version, 9);
        assert_eq!(r2.to_version, 9);

        // app_meta terisi oleh baseline + fase3a (key_version)
        let v = db
            .query_int("SELECT COUNT(*) FROM app_meta;")
            .unwrap()
            .unwrap();
        assert_eq!(v, 3);

        // foreign_keys memang aktif
        let fk = db.query_int("PRAGMA foreign_keys;").unwrap().unwrap();
        assert_eq!(fk, 1);

        // WAL aktif (PRAGMA journal_mode mengembalikan teks, bukan integer)
        let jm = db.query_str("PRAGMA journal_mode;").unwrap().unwrap();
        assert!(jm.eq_ignore_ascii_case("wal"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn backup_menghasilkan_db_valid() {
        let dir = temp_dir("backup");
        let db_path = dir.join("test3.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &backup_dir, 1_796_342_400_000).unwrap();
        db.exec("INSERT INTO app_meta (key, value) VALUES ('x', 'y');")
            .unwrap();

        let backup_path = backup_database(&db, &db_path, &backup_dir, 1_796_342_400_002).unwrap();

        // Buka backup dan cek isi tersalin.
        let bdb = Db::open(Path::new(&backup_path)).unwrap();
        let n = bdb
            .query_int("SELECT COUNT(*) FROM app_meta;")
            .unwrap()
            .unwrap();
        assert_eq!(n, 4);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exec_constraint_error_dipetakan() {
        let dir = temp_dir("constraint");
        let db_path = dir.join("test2.db");

        let db = Db::open(&db_path).unwrap();
        db.exec("CREATE TABLE t (a TEXT PRIMARY KEY);").unwrap();
        db.exec("INSERT INTO t VALUES ('x');").unwrap();
        let err = db.exec("INSERT INTO t VALUES ('x');").unwrap_err();
        assert!(matches!(err, DbError::Constraint));

        std::fs::remove_dir_all(&dir).ok();
    }
}
