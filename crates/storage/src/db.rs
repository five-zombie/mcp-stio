//! SQLite foundation: open + pragma, schema_migrations, migration runner
//! with pre-migration backup (SQLite backup API — not a file copy, WAL stays active).
//!
//! Forward-only migration; rollback = restore backup. Operational tables
//! (workspaces, tickets, tool_calls, etc.) are added per phase per
//! `.knowledges/docs/data-model.md`.

use std::path::Path;

use rusqlite::Connection;

pub const SCHEMA_EPOCH: &str = "v1-clean-2";

/// Default SQLite page cache budget in KiB (`8 MiB`, negative PRAGMA value).
pub const DEFAULT_SQLITE_CACHE_KB: i64 = 8_192;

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
    Migration {
        version: 7,
        name: "quotas_and_token_analytics",
        sql: include_str!("migrations/0007_quotas_and_token_analytics.sql"),
    },
    Migration {
        version: 8,
        name: "webhooks",
        sql: include_str!("migrations/0008_webhooks.sql"),
    },
    Migration {
        version: 9,
        name: "workspace_domains",
        sql: include_str!("migrations/0009_workspace_domains.sql"),
    },
    Migration {
        version: 10,
        name: "durable_queue_and_memory",
        sql: include_str!("migrations/0010_durable_queue_and_memory.sql"),
    },
    Migration {
        version: 11,
        name: "user_profile",
        sql: include_str!("migrations/0011_user_profile.sql"),
    },
    Migration {
        version: 12,
        name: "workspace_auth_methods",
        sql: include_str!("migrations/0012_workspace_auth_methods.sql"),
    },
    Migration {
        version: 13,
        name: "standalone_proxy_hub",
        sql: include_str!("migrations/0013_standalone_proxy_hub.sql"),
    },
    Migration {
        version: 14,
        name: "proxy_oauth_provider",
        sql: include_str!("migrations/0014_proxy_oauth_provider.sql"),
    },
    Migration {
        version: 15,
        name: "edit_provenance",
        sql: include_str!("migrations/0015_edit_provenance.sql"),
    },
    Migration {
        version: 16,
        name: "oauth_expiry_and_rt_grace",
        sql: include_str!("migrations/0016_oauth_expiry_and_rt_grace.sql"),
    },
    Migration {
        version: 17,
        name: "workspace_profiling_skip",
        sql: include_str!("migrations/0017_workspace_profiling_skip.sql"),
    },
    Migration {
        version: 18,
        name: "user_profile_skip",
        sql: include_str!("migrations/0018_user_profile_skip.sql"),
    },
    Migration {
        version: 19,
        name: "workspace_knowledge_dir",
        sql: include_str!("migrations/0019_workspace_knowledge_dir.sql"),
    },
    Migration {
        version: 20,
        name: "workspace_commands",
        sql: include_str!("migrations/0020_workspace_commands.sql"),
    },
    Migration {
        version: 21,
        name: "oauth_single_session_and_remember",
        sql: include_str!("migrations/0021_oauth_single_session_and_remember.sql"),
    },
    Migration {
        version: 22,
        name: "oauth_single_session_grants",
        sql: include_str!("migrations/0022_oauth_single_session_grants.sql"),
    },
    Migration {
        version: 23,
        name: "cloudflare_remote_tunnel",
        sql: include_str!("migrations/0023_cloudflare_remote_tunnel.sql"),
    },
    Migration {
        version: 24,
        name: "cloudflare_global_settings",
        sql: include_str!("migrations/0024_cloudflare_global_settings.sql"),
    },
    Migration {
        version: 25,
        name: "ticket_verification_gates",
        sql: include_str!("migrations/0025_ticket_verification_gates.sql"),
    },
    Migration {
        version: 26,
        name: "audit_deferral",
        sql: include_str!("migrations/0026_audit_deferral.sql"),
    },
    Migration {
        version: 27,
        name: "ticket_under_review_and_claim_hold",
        sql: include_str!("migrations/0027_ticket_under_review_and_claim_hold.sql"),
    },
    Migration {
        version: 28,
        name: "agent_support_config",
        sql: include_str!("migrations/0028_agent_support_config.sql"),
    },
    Migration {
        version: 29,
        name: "proxy_hub_mcp_mode",
        sql: include_str!("migrations/0029_proxy_hub_mcp_mode.sql"),
    },
    Migration {
        version: 30,
        name: "workspace_tool_list_mode",
        sql: include_str!("migrations/0030_workspace_tool_list_mode.sql"),
    },
    Migration {
        version: 31,
        name: "workspace_contract_subscriptions",
        sql: include_str!("migrations/0031_workspace_contract_subscriptions.sql"),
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
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=-8192;",
        )
        .map_err(|e| DbError::Sql(e.to_string()))?;
        Ok(Db { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Cooperatively reduce SQLite page cache toward `target_cache_kb` and release
    /// unused pages via `PRAGMA shrink_memory;`, while strictly preserving the
    /// minimum working cache floor (`MIN_SQLITE_CACHE_KB` = 2 MiB, never 0; `D48`).
    pub fn shrink_memory(&self, target_cache_kb: i64) -> Result<i64, DbError> {
        let floor_kb = mcp_studio_core::resources::MIN_SQLITE_CACHE_KB;
        let effective_kb = target_cache_kb.clamp(floor_kb, DEFAULT_SQLITE_CACHE_KB);
        let sql = format!("PRAGMA cache_size=-{effective_kb}; PRAGMA shrink_memory;");
        self.conn
            .execute_batch(&sql)
            .map_err(|e| map_sql_err(e, "PRAGMA shrink_memory"))?;
        Ok(effective_kb)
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

/// Roll back an active SQLite transaction if one is open, reporting unexpected failures.
pub fn rollback_tx(conn: &Connection) {
    if !conn.is_autocommit()
        && let Err(e) = conn.execute_batch("ROLLBACK;")
    {
        eprintln!("mcp-studio-storage: failed to roll back SQLite transaction: {e}");
    }
}

/// Roll back an active SQLite transaction on a [`Db`] handle.
pub fn rollback_db(db: &Db) {
    rollback_tx(db.conn());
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
        let needs_fk_off = m.sql.contains("-- pragma:rebuild_with_fk_off");
        if needs_fk_off {
            db.exec("PRAGMA foreign_keys=OFF;")?;
        }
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
            rollback_db(db);
            if needs_fk_off && let Err(fk_err) = db.exec("PRAGMA foreign_keys=ON;") {
                eprintln!("mcp-studio-storage: failed to restore foreign_keys=ON: {fk_err}");
            }
            return Err(err);
        }
        if needs_fk_off {
            db.exec("PRAGMA foreign_keys=ON;")?;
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

    let _db_path = db_path; // kept for caller clarity; backup uses the active handle
    Ok(out_path.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// Operational Backup & Restore Bundle (F18: T-18.1)
// ---------------------------------------------------------------------------

pub const BACKUP_FORMAT_VERSION: u32 = 1;
pub const BACKUP_MANIFEST_FILE: &str = "manifest.json";
pub const BACKUP_SNAPSHOT_FILE: &str = "snapshot.db";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub schema_epoch: String,
    pub schema_version: u32,
    pub key_version: u32,
    pub created_at: i64,
    pub snapshot_file: String,
    pub snapshot_bytes: u64,
    pub snapshot_sha256: String,
    /// Non-secret instance/operational configuration snapshot (never contains master.key or secret values).
    #[serde(default)]
    pub config: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupBundleReport {
    pub bundle_dir: std::path::PathBuf,
    pub manifest: BackupManifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub manifest: BackupManifest,
    pub verified_secrets: usize,
    pub pre_restore_backup: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    InvalidPath(String),
    TargetExists(String),
    MissingFile(String),
    InvalidManifest(String),
    UnsupportedFormatVersion(u32),
    SchemaEpochMismatch { expected: String, actual: String },
    SchemaVersionUnsupported { max_supported: u32, actual: u32 },
    ChecksumMismatch { expected: String, actual: String },
    KeyVersionMismatch { expected: u32, actual: u32 },
    MasterKeyMismatch,
    CorruptSnapshot(String),
    Io(String),
    Sqlite(String),
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackupError::InvalidPath(m) => write!(f, "invalid backup path: {m}"),
            BackupError::TargetExists(p) => {
                write!(
                    f,
                    "backup target directory already exists and is non-empty: {p}"
                )
            }
            BackupError::MissingFile(p) => write!(f, "backup bundle missing required file: {p}"),
            BackupError::InvalidManifest(m) => write!(f, "invalid backup manifest: {m}"),
            BackupError::UnsupportedFormatVersion(v) => {
                write!(f, "unsupported backup format_version: {v}")
            }
            BackupError::SchemaEpochMismatch { expected, actual } => write!(
                f,
                "backup schema_epoch mismatch (expected '{expected}', got '{actual}')"
            ),
            BackupError::SchemaVersionUnsupported {
                max_supported,
                actual,
            } => write!(
                f,
                "backup schema_version {actual} is newer than supported version {max_supported}"
            ),
            BackupError::ChecksumMismatch { expected, actual } => write!(
                f,
                "backup snapshot SHA-256 mismatch (expected {expected}, got {actual})"
            ),
            BackupError::KeyVersionMismatch { expected, actual } => write!(
                f,
                "backup key_version mismatch (expected {expected}, got {actual})"
            ),
            BackupError::MasterKeyMismatch => write!(
                f,
                "master key does not match the encrypted secrets in the backup snapshot"
            ),
            BackupError::CorruptSnapshot(m) => write!(f, "backup snapshot is corrupt: {m}"),
            BackupError::Io(m) => write!(f, "backup I/O failed: {m}"),
            BackupError::Sqlite(m) => write!(f, "backup SQLite operation failed: {m}"),
        }
    }
}

fn sha256_file_hex(path: &Path) -> Result<(u64, String), BackupError> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = std::fs::File::open(path)
        .map_err(|e| BackupError::Io(format!("{}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16_384];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| BackupError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Create a consistent SQLite snapshot + non-secret `manifest.json` bundle at `bundle_dir`.
/// Never writes `master.key` or plaintext secrets into the bundle.
pub fn create_backup_bundle(
    db: &Db,
    bundle_dir: &Path,
    non_secret_config: serde_json::Value,
    now_ms: i64,
) -> Result<BackupBundleReport, BackupError> {
    if bundle_dir.as_os_str().is_empty() {
        return Err(BackupError::InvalidPath(
            "bundle_dir must not be empty".into(),
        ));
    }
    if bundle_dir.exists() {
        if !bundle_dir.is_dir() {
            return Err(BackupError::TargetExists(
                bundle_dir.to_string_lossy().into_owned(),
            ));
        }
        let mut entries =
            std::fs::read_dir(bundle_dir).map_err(|e| BackupError::Io(e.to_string()))?;
        if entries.next().is_some() {
            return Err(BackupError::TargetExists(
                bundle_dir.to_string_lossy().into_owned(),
            ));
        }
    }

    let parent = bundle_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| BackupError::Io(e.to_string()))?;

    let tmp_dir = parent.join(format!(
        ".mcp-studio-backup-tmp-{}-{now_ms}",
        std::process::id()
    ));
    if tmp_dir.exists() {
        mcp_studio_core::remove_temp_dir(&tmp_dir);
    }
    std::fs::create_dir_all(&tmp_dir).map_err(|e| BackupError::Io(e.to_string()))?;

    let result = (|| -> Result<BackupManifest, BackupError> {
        let snapshot_path = tmp_dir.join(BACKUP_SNAPSHOT_FILE);
        {
            let mut dst =
                Connection::open(&snapshot_path).map_err(|e| BackupError::Sqlite(e.to_string()))?;
            let backup = rusqlite::backup::Backup::new(db.conn(), &mut dst)
                .map_err(|e| BackupError::Sqlite(e.to_string()))?;
            backup
                .run_to_completion(64, std::time::Duration::from_millis(5), None)
                .map_err(|e| BackupError::Sqlite(e.to_string()))?;
        }

        let schema_version = db
            .query_int("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")
            .map_err(|e| BackupError::Sqlite(e.to_string()))?
            .unwrap_or(0) as u32;
        let schema_epoch = db
            .query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
            .map_err(|e| BackupError::Sqlite(e.to_string()))?
            .unwrap_or_else(|| SCHEMA_EPOCH.to_string());
        let key_version = crate::secrets::current_key_version(db.conn())
            .map_err(|e| BackupError::Sqlite(e.to_string()))?;

        let (snapshot_bytes, snapshot_sha256) = sha256_file_hex(&snapshot_path)?;
        let manifest = BackupManifest {
            format_version: BACKUP_FORMAT_VERSION,
            schema_epoch,
            schema_version,
            key_version,
            created_at: now_ms,
            snapshot_file: BACKUP_SNAPSHOT_FILE.to_string(),
            snapshot_bytes,
            snapshot_sha256,
            config: non_secret_config,
        };
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| BackupError::InvalidManifest(e.to_string()))?;
        std::fs::write(tmp_dir.join(BACKUP_MANIFEST_FILE), manifest_json)
            .map_err(|e| BackupError::Io(e.to_string()))?;
        Ok(manifest)
    })();

    let manifest = match result {
        Ok(m) => m,
        Err(e) => {
            // Best-effort cleanup of staging directory on failed backup.
            mcp_studio_core::remove_temp_dir(&tmp_dir);
            return Err(e);
        }
    };

    if bundle_dir.exists() {
        // Empty target directory existed; remove so atomic rename succeeds cleanly.
        if let Err(e) = std::fs::remove_dir(bundle_dir)
            && e.kind() != std::io::ErrorKind::NotFound
            && e.kind() != std::io::ErrorKind::DirectoryNotEmpty
        {
            eprintln!(
                "mcp-studio-storage: failed to remove empty bundle dir {}: {e}",
                bundle_dir.display()
            );
        }
    }
    if let Err(e) = std::fs::rename(&tmp_dir, bundle_dir) {
        // Best-effort cleanup of staging directory on rename failure.
        mcp_studio_core::remove_temp_dir(&tmp_dir);
        return Err(BackupError::Io(e.to_string()));
    }

    Ok(BackupBundleReport {
        bundle_dir: bundle_dir.to_path_buf(),
        manifest,
    })
}

/// Verify a backup bundle without mutating the active database.
/// Checks manifest schema, SHA-256 checksum, SQLite integrity, `schema_epoch`, `schema_version`,
/// `key_version`, and (when `master_key` is provided) AEAD decryption of all stored secrets.
pub fn verify_backup_bundle(
    bundle_dir: &Path,
    expected_key_version: Option<u32>,
    master_key: Option<&[u8; crate::secrets::KEY_LEN]>,
) -> Result<(BackupManifest, usize), BackupError> {
    if bundle_dir.as_os_str().is_empty() || !bundle_dir.is_dir() {
        return Err(BackupError::MissingFile(
            bundle_dir.to_string_lossy().into_owned(),
        ));
    }
    let manifest_path = bundle_dir.join(BACKUP_MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Err(BackupError::MissingFile(
            manifest_path.to_string_lossy().into_owned(),
        ));
    }
    let manifest_raw =
        std::fs::read_to_string(&manifest_path).map_err(|e| BackupError::Io(e.to_string()))?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| BackupError::InvalidManifest(e.to_string()))?;

    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::UnsupportedFormatVersion(
            manifest.format_version,
        ));
    }
    if manifest.snapshot_file != BACKUP_SNAPSHOT_FILE {
        return Err(BackupError::InvalidManifest(
            "snapshot_file must be 'snapshot.db'".into(),
        ));
    }
    if manifest.schema_epoch != SCHEMA_EPOCH {
        return Err(BackupError::SchemaEpochMismatch {
            expected: SCHEMA_EPOCH.to_string(),
            actual: manifest.schema_epoch,
        });
    }
    let max_supported = MIGRATIONS.last().map(|m| m.version).unwrap_or(0);
    if manifest.schema_version == 0 || manifest.schema_version > max_supported {
        return Err(BackupError::SchemaVersionUnsupported {
            max_supported,
            actual: manifest.schema_version,
        });
    }
    if let Some(exp_kv) = expected_key_version
        && manifest.key_version != exp_kv
    {
        return Err(BackupError::KeyVersionMismatch {
            expected: exp_kv,
            actual: manifest.key_version,
        });
    }

    let snapshot_path = bundle_dir.join(BACKUP_SNAPSHOT_FILE);
    if !snapshot_path.is_file() {
        return Err(BackupError::MissingFile(
            snapshot_path.to_string_lossy().into_owned(),
        ));
    }
    let (actual_bytes, actual_sha) = sha256_file_hex(&snapshot_path)?;
    if actual_bytes != manifest.snapshot_bytes || actual_sha != manifest.snapshot_sha256 {
        return Err(BackupError::ChecksumMismatch {
            expected: manifest.snapshot_sha256,
            actual: actual_sha,
        });
    }

    let src =
        Connection::open_with_flags(&snapshot_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| BackupError::CorruptSnapshot(e.to_string()))?;

    let integrity: String = src
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .map_err(|e| BackupError::CorruptSnapshot(e.to_string()))?;
    if !integrity.eq_ignore_ascii_case("ok") {
        return Err(BackupError::CorruptSnapshot(integrity));
    }

    let db_epoch: Option<String> = src
        .query_row(
            "SELECT value FROM app_meta WHERE key = 'schema_epoch'",
            [],
            |r| r.get(0),
        )
        .ok();
    if db_epoch.as_deref() != Some(SCHEMA_EPOCH) {
        return Err(BackupError::SchemaEpochMismatch {
            expected: SCHEMA_EPOCH.to_string(),
            actual: db_epoch.unwrap_or_else(|| "<missing>".to_string()),
        });
    }

    let db_ver: u32 = src
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| BackupError::CorruptSnapshot(e.to_string()))? as u32;
    if db_ver != manifest.schema_version {
        return Err(BackupError::InvalidManifest(format!(
            "manifest schema_version ({}) does not match snapshot ({db_ver})",
            manifest.schema_version
        )));
    }

    let db_kv = crate::secrets::current_key_version(&src)
        .map_err(|e| BackupError::CorruptSnapshot(e.to_string()))?;
    if db_kv != manifest.key_version {
        return Err(BackupError::KeyVersionMismatch {
            expected: manifest.key_version,
            actual: db_kv,
        });
    }

    let verified_secrets = if let Some(key) = master_key {
        crate::secrets::verify_master_key_against_secrets(&src, key)
            .map_err(|_| BackupError::MasterKeyMismatch)?
    } else {
        0
    };

    Ok((manifest, verified_secrets))
}

/// Validate a backup bundle and atomically restore it into `target_db` via the SQLite Backup API.
/// If `safety_backup_dir` is provided and `target_db` already has migrations, takes a pre-restore
/// safety snapshot before overwriting.
pub fn restore_backup_bundle(
    target_db: &mut Db,
    bundle_dir: &Path,
    expected_key_version: Option<u32>,
    master_key: Option<&[u8; crate::secrets::KEY_LEN]>,
    safety_backup_dir: Option<&Path>,
    now_ms: i64,
) -> Result<RestoreReport, BackupError> {
    let (manifest, verified_secrets) =
        verify_backup_bundle(bundle_dir, expected_key_version, master_key)?;

    let pre_restore_backup = if let Some(bdir) = safety_backup_dir {
        let has_data = target_db
            .query_int("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")
            .ok()
            .flatten()
            .unwrap_or(0)
            > 0;
        if has_data {
            std::fs::create_dir_all(bdir).map_err(|e| BackupError::Io(e.to_string()))?;
            let safety_path = bdir.join(format!("pre-restore-{now_ms}.db"));
            let mut dst =
                Connection::open(&safety_path).map_err(|e| BackupError::Sqlite(e.to_string()))?;
            let backup = rusqlite::backup::Backup::new(target_db.conn(), &mut dst)
                .map_err(|e| BackupError::Sqlite(e.to_string()))?;
            backup
                .run_to_completion(64, std::time::Duration::from_millis(5), None)
                .map_err(|e| BackupError::Sqlite(e.to_string()))?;
            Some(safety_path.to_string_lossy().into_owned())
        } else {
            None
        }
    } else {
        None
    };

    let snapshot_path = bundle_dir.join(BACKUP_SNAPSHOT_FILE);
    let src =
        Connection::open_with_flags(&snapshot_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| BackupError::CorruptSnapshot(e.to_string()))?;

    {
        let backup = rusqlite::backup::Backup::new(&src, target_db.conn_mut())
            .map_err(|e| BackupError::Sqlite(e.to_string()))?;
        backup
            .run_to_completion(64, std::time::Duration::from_millis(5), None)
            .map_err(|e| BackupError::Sqlite(e.to_string()))?;
    }

    // Re-apply pragmas on the restored connection.
    target_db
        .exec("PRAGMA foreign_keys=ON; PRAGMA cache_size=-8192;")
        .map_err(|e| BackupError::Sqlite(e.to_string()))?;

    Ok(RestoreReport {
        manifest,
        verified_secrets,
        pre_restore_backup,
    })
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

    #[test]
    fn f22_rejects_v1_clean_epoch_with_reset_instruction() {
        let dir = temp_dir("v1_clean_epoch");
        let db_path = dir.join("old_v1_clean.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();
        db.exec(
            "CREATE TABLE schema_migrations (
                 version     INTEGER PRIMARY KEY,
                 name        TEXT NOT NULL,
                 applied_at  INTEGER NOT NULL
             );
             CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean');
             INSERT INTO schema_migrations (version, name, applied_at) VALUES (10, 'durable_queue_and_memory', 1);",
        )
        .unwrap();

        let err = migrate(&db, &db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        let msg = err.to_string();
        assert!(msg.contains("v1-clean-2"), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f18_backup_bundle_roundtrip_and_rejection_guards() {
        let dir = temp_dir("f18-bundle");
        let src_db_path = dir.join("src.db");
        let src_db = Db::open(&src_db_path).unwrap();
        migrate(&src_db, &src_db_path, &dir.join("b"), 100).unwrap();
        seed_dev_workspace(src_db.conn()).unwrap();

        let key_good = [0x42u8; crate::secrets::KEY_LEN];
        let key_wrong = [0x99u8; crate::secrets::KEY_LEN];
        let secret_plaintext = b"super-secret-tunnel-token-999";
        crate::secrets::put_secret(
            src_db.conn(),
            &key_good,
            1,
            crate::secrets::SecretOwnerType::Tunnel,
            crate::tickets::DEFAULT_WORKSPACE,
            "token",
            secret_plaintext,
            101,
        )
        .unwrap();

        // Create backup bundle with non-secret config summary
        let bundle_dir = dir.join("bundle-1");
        let rep = create_backup_bundle(
            &src_db,
            &bundle_dir,
            serde_json::json!({ "control_plane_port": 8787, "tls_mode": "off" }),
            200,
        )
        .unwrap();
        assert_eq!(rep.manifest.schema_epoch, SCHEMA_EPOCH);
        assert_eq!(rep.manifest.schema_version, MIGRATIONS.len() as u32);
        assert_eq!(rep.manifest.key_version, 1);

        // Verify zero master.key or plaintext secret leakage in bundle
        assert!(!bundle_dir.join("master.key").exists());
        let manifest_text = std::fs::read_to_string(bundle_dir.join(BACKUP_MANIFEST_FILE)).unwrap();
        assert!(!manifest_text.contains("super-secret-tunnel-token-999"));
        let snap_bytes = std::fs::read(bundle_dir.join(BACKUP_SNAPSHOT_FILE)).unwrap();
        assert!(
            !snap_bytes
                .windows(secret_plaintext.len())
                .any(|w| w == secret_plaintext),
            "plaintext secret must never appear in snapshot"
        );

        // Reject target exists when creating over non-empty bundle dir
        assert!(matches!(
            create_backup_bundle(&src_db, &bundle_dir, serde_json::json!({}), 201),
            Err(BackupError::TargetExists(_))
        ));

        // 1. Restore to a fresh DB with matching master key succeeds and decrypts secret
        let dst_db_path = dir.join("dst.db");
        let mut dst_db = Db::open(&dst_db_path).unwrap();
        let rest = restore_backup_bundle(
            &mut dst_db,
            &bundle_dir,
            Some(1),
            Some(&key_good),
            Some(&dir.join("safety")),
            300,
        )
        .unwrap();
        assert_eq!(rest.verified_secrets, 1);
        let recovered = crate::secrets::get_secret(
            dst_db.conn(),
            &key_good,
            crate::secrets::SecretOwnerType::Tunnel,
            crate::tickets::DEFAULT_WORKSPACE,
            "token",
        )
        .unwrap()
        .unwrap();
        assert_eq!(recovered.as_slice(), secret_plaintext);

        // 2. Mismatched master key rejected without touching active DB
        assert!(matches!(
            restore_backup_bundle(
                &mut dst_db,
                &bundle_dir,
                Some(1),
                Some(&key_wrong),
                None,
                301,
            ),
            Err(BackupError::MasterKeyMismatch)
        ));

        // 3. Mismatched key_version rejected
        assert!(matches!(
            verify_backup_bundle(&bundle_dir, Some(2), Some(&key_good)),
            Err(BackupError::KeyVersionMismatch {
                expected: 2,
                actual: 1
            })
        ));

        // 4. Schema epoch mismatch rejected
        let bad_epoch_dir = dir.join("bundle-bad-epoch");
        std::fs::create_dir_all(&bad_epoch_dir).unwrap();
        std::fs::copy(
            bundle_dir.join(BACKUP_SNAPSHOT_FILE),
            bad_epoch_dir.join(BACKUP_SNAPSHOT_FILE),
        )
        .unwrap();
        let mut bad_m = rep.manifest.clone();
        bad_m.schema_epoch = "legacy-pre-squash".to_string();
        std::fs::write(
            bad_epoch_dir.join(BACKUP_MANIFEST_FILE),
            serde_json::to_string(&bad_m).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verify_backup_bundle(&bad_epoch_dir, Some(1), Some(&key_good)),
            Err(BackupError::SchemaEpochMismatch { .. })
        ));

        // 5. Corrupted snapshot checksum rejected
        let bad_sha_dir = dir.join("bundle-bad-sha");
        std::fs::create_dir_all(&bad_sha_dir).unwrap();
        std::fs::copy(
            bundle_dir.join(BACKUP_MANIFEST_FILE),
            bad_sha_dir.join(BACKUP_MANIFEST_FILE),
        )
        .unwrap();
        let mut tampered = snap_bytes;
        tampered[0] ^= 0xFF;
        std::fs::write(bad_sha_dir.join(BACKUP_SNAPSHOT_FILE), tampered).unwrap();
        assert!(matches!(
            verify_backup_bundle(&bad_sha_dir, Some(1), Some(&key_good)),
            Err(BackupError::ChecksumMismatch { .. })
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sqlite_cache_size_and_shrink_memory_respect_2mib_floor() {
        let dir = temp_dir("shrink-mem");
        let db = Db::open(&dir.join("s.db")).unwrap();

        let initial = db.query_int("PRAGMA cache_size;").unwrap().unwrap();
        assert_eq!(initial, -DEFAULT_SQLITE_CACHE_KB);

        // Requesting 0 or sub-floor KiB must clamp to MIN_SQLITE_CACHE_KB (2048 KiB = 2 MiB).
        let clamped_zero = db.shrink_memory(0).unwrap();
        assert_eq!(
            clamped_zero,
            mcp_studio_core::resources::MIN_SQLITE_CACHE_KB
        );
        assert_eq!(
            db.query_int("PRAGMA cache_size;").unwrap().unwrap(),
            -mcp_studio_core::resources::MIN_SQLITE_CACHE_KB
        );

        let clamped_neg = db.shrink_memory(-512).unwrap();
        assert_eq!(clamped_neg, mcp_studio_core::resources::MIN_SQLITE_CACHE_KB);

        // Mid-range target applies cleanly and ceiling clamps to DEFAULT_SQLITE_CACHE_KB.
        assert_eq!(db.shrink_memory(4_096).unwrap(), 4_096);
        assert_eq!(db.query_int("PRAGMA cache_size;").unwrap().unwrap(), -4_096);

        assert_eq!(db.shrink_memory(65_536).unwrap(), DEFAULT_SQLITE_CACHE_KB);
        assert_eq!(
            db.query_int("PRAGMA cache_size;").unwrap().unwrap(),
            -DEFAULT_SQLITE_CACHE_KB
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
