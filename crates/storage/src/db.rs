//! SQLite foundation: open + pragma, schema_migrations, migration runner
//! with pre-migration backup (SQLite backup API — not a file copy, WAL stays active).
//!
//! Forward-only migration; rollback = restore backup. Operational tables
//! (workspaces, tickets, tool_calls, etc.) are added per phase per
//! `.knowledges/docs/data-model.md`.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension};

pub const SCHEMA_EPOCH: &str = "v1-clean-8";

/// Default SQLite page cache budget in KiB (`8 MiB`, negative PRAGMA value).
pub const DEFAULT_SQLITE_CACHE_KB: i64 = 8_192;

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "app_meta",
        sql: include_str!("migrations/0001_app_meta.sql"),
    },
    Migration {
        version: 2,
        name: "users",
        sql: include_str!("migrations/0002_users.sql"),
    },
    Migration {
        version: 3,
        name: "sessions",
        sql: include_str!("migrations/0003_sessions.sql"),
    },
    Migration {
        version: 4,
        name: "mfa_recovery_codes",
        sql: include_str!("migrations/0004_mfa_recovery_codes.sql"),
    },
    Migration {
        version: 5,
        name: "dashboard_oauth_config",
        sql: include_str!("migrations/0005_dashboard_oauth_config.sql"),
    },
    Migration {
        version: 6,
        name: "oauth_identities",
        sql: include_str!("migrations/0006_oauth_identities.sql"),
    },
    Migration {
        version: 7,
        name: "oauth_remembered_consents",
        sql: include_str!("migrations/0007_oauth_remembered_consents.sql"),
    },
    Migration {
        version: 8,
        name: "oauth_single_session_grants",
        sql: include_str!("migrations/0008_oauth_single_session_grants.sql"),
    },
    Migration {
        version: 9,
        name: "user_profile",
        sql: include_str!("migrations/0009_user_profile.sql"),
    },
    Migration {
        version: 10,
        name: "user_profile_state",
        sql: include_str!("migrations/0010_user_profile_state.sql"),
    },
    Migration {
        version: 11,
        name: "secrets",
        sql: include_str!("migrations/0011_secrets.sql"),
    },
    Migration {
        version: 12,
        name: "audit_log",
        sql: include_str!("migrations/0012_audit_log.sql"),
    },
    Migration {
        version: 13,
        name: "agent_support_config",
        sql: include_str!("migrations/0013_agent_support_config.sql"),
    },
    Migration {
        version: 14,
        name: "cloudflare_global_settings",
        sql: include_str!("migrations/0014_cloudflare_global_settings.sql"),
    },
    Migration {
        version: 15,
        name: "cloudflare_remote_tunnel_config",
        sql: include_str!("migrations/0015_cloudflare_remote_tunnel_config.sql"),
    },
    Migration {
        version: 16,
        name: "workspaces",
        sql: include_str!("migrations/0016_workspaces.sql"),
    },
    Migration {
        version: 17,
        name: "workspace_http_policy",
        sql: include_str!("migrations/0017_workspace_http_policy.sql"),
    },
    Migration {
        version: 18,
        name: "workspace_runtime",
        sql: include_str!("migrations/0018_workspace_runtime.sql"),
    },
    Migration {
        version: 19,
        name: "workspace_auth_methods",
        sql: include_str!("migrations/0019_workspace_auth_methods.sql"),
    },
    Migration {
        version: 20,
        name: "workspace_audit_state",
        sql: include_str!("migrations/0020_workspace_audit_state.sql"),
    },
    Migration {
        version: 21,
        name: "workspace_quotas",
        sql: include_str!("migrations/0021_workspace_quotas.sql"),
    },
    Migration {
        version: 22,
        name: "workspace_capability_policy",
        sql: include_str!("migrations/0022_workspace_capability_policy.sql"),
    },
    Migration {
        version: 23,
        name: "operations",
        sql: include_str!("migrations/0023_operations.sql"),
    },
    Migration {
        version: 24,
        name: "tunnel_config",
        sql: include_str!("migrations/0024_tunnel_config.sql"),
    },
    Migration {
        version: 25,
        name: "tunnel_runtime",
        sql: include_str!("migrations/0025_tunnel_runtime.sql"),
    },
    Migration {
        version: 26,
        name: "workspace_domains",
        sql: include_str!("migrations/0026_workspace_domains.sql"),
    },
    Migration {
        version: 27,
        name: "domain_history",
        sql: include_str!("migrations/0027_domain_history.sql"),
    },
    Migration {
        version: 28,
        name: "upstream_connections",
        sql: include_str!("migrations/0028_upstream_connections.sql"),
    },
    Migration {
        version: 29,
        name: "upstream_runtime",
        sql: include_str!("migrations/0029_upstream_runtime.sql"),
    },
    Migration {
        version: 30,
        name: "api_tokens",
        sql: include_str!("migrations/0030_api_tokens.sql"),
    },
    Migration {
        version: 31,
        name: "workspace_oauth_config",
        sql: include_str!("migrations/0031_workspace_oauth_config.sql"),
    },
    Migration {
        version: 32,
        name: "oauth_dynamic_clients",
        sql: include_str!("migrations/0032_oauth_dynamic_clients.sql"),
    },
    Migration {
        version: 33,
        name: "oauth_auth_codes",
        sql: include_str!("migrations/0033_oauth_auth_codes.sql"),
    },
    Migration {
        version: 34,
        name: "oauth_refresh_tokens",
        sql: include_str!("migrations/0034_oauth_refresh_tokens.sql"),
    },
    Migration {
        version: 35,
        name: "mcp_sessions",
        sql: include_str!("migrations/0035_mcp_sessions.sql"),
    },
    Migration {
        version: 36,
        name: "mcp_session_delegations",
        sql: include_str!("migrations/0036_mcp_session_delegations.sql"),
    },
    Migration {
        version: 37,
        name: "session_model_manifests",
        sql: include_str!("migrations/0037_session_model_manifests.sql"),
    },
    Migration {
        version: 38,
        name: "session_capability_profiles",
        sql: include_str!("migrations/0038_session_capability_profiles.sql"),
    },
    Migration {
        version: 39,
        name: "session_knowledge_reads",
        sql: include_str!("migrations/0039_session_knowledge_reads.sql"),
    },
    Migration {
        version: 40,
        name: "workspace_commands",
        sql: include_str!("migrations/0040_workspace_commands.sql"),
    },
    Migration {
        version: 41,
        name: "plans",
        sql: include_str!("migrations/0041_plans.sql"),
    },
    Migration {
        version: 42,
        name: "tickets",
        sql: include_str!("migrations/0042_tickets.sql"),
    },
    Migration {
        version: 43,
        name: "ticket_dependencies",
        sql: include_str!("migrations/0043_ticket_dependencies.sql"),
    },
    Migration {
        version: 44,
        name: "ticket_locks",
        sql: include_str!("migrations/0044_ticket_locks.sql"),
    },
    Migration {
        version: 45,
        name: "ticket_contracts",
        sql: include_str!("migrations/0045_ticket_contracts.sql"),
    },
    Migration {
        version: 46,
        name: "ticket_refs",
        sql: include_str!("migrations/0046_ticket_refs.sql"),
    },
    Migration {
        version: 47,
        name: "ticket_reads",
        sql: include_str!("migrations/0047_ticket_reads.sql"),
    },
    Migration {
        version: 48,
        name: "ticket_notices",
        sql: include_str!("migrations/0048_ticket_notices.sql"),
    },
    Migration {
        version: 49,
        name: "ticket_notes",
        sql: include_str!("migrations/0049_ticket_notes.sql"),
    },
    Migration {
        version: 50,
        name: "ticket_command_verifications",
        sql: include_str!("migrations/0050_ticket_command_verifications.sql"),
    },
    Migration {
        version: 51,
        name: "tool_calls",
        sql: include_str!("migrations/0051_tool_calls.sql"),
    },
    Migration {
        version: 52,
        name: "metrics_rollup",
        sql: include_str!("migrations/0052_metrics_rollup.sql"),
    },
    Migration {
        version: 53,
        name: "agent_token_usage",
        sql: include_str!("migrations/0053_agent_token_usage.sql"),
    },
    Migration {
        version: 54,
        name: "edit_provenance",
        sql: include_str!("migrations/0054_edit_provenance.sql"),
    },
    Migration {
        version: 55,
        name: "workspace_symbols",
        sql: include_str!("migrations/0055_workspace_symbols.sql"),
    },
    Migration {
        version: 56,
        name: "workspace_symbol_refs",
        sql: include_str!("migrations/0056_workspace_symbol_refs.sql"),
    },
    Migration {
        version: 57,
        name: "workspace_symbol_index_files",
        sql: include_str!("migrations/0057_workspace_symbol_index_files.sql"),
    },
    Migration {
        version: 58,
        name: "durable_queue_jobs",
        sql: include_str!("migrations/0058_durable_queue_jobs.sql"),
    },
    Migration {
        version: 59,
        name: "project_memories",
        sql: include_str!("migrations/0059_project_memories.sql"),
    },
    Migration {
        version: 60,
        name: "memory_onboarding",
        sql: include_str!("migrations/0060_memory_onboarding.sql"),
    },
    Migration {
        version: 61,
        name: "webhooks",
        sql: include_str!("migrations/0061_webhooks.sql"),
    },
    Migration {
        version: 62,
        name: "workspace_contract_subscriptions",
        sql: include_str!("migrations/0062_workspace_contract_subscriptions.sql"),
    },
    Migration {
        version: 63,
        name: "workspace_contract_events",
        sql: include_str!("migrations/0063_workspace_contract_events.sql"),
    },
    Migration {
        version: 64,
        name: "proxy_instances",
        sql: include_str!("migrations/0064_proxy_instances.sql"),
    },
    Migration {
        version: 65,
        name: "proxy_auth_methods",
        sql: include_str!("migrations/0065_proxy_auth_methods.sql"),
    },
    Migration {
        version: 66,
        name: "proxy_api_tokens",
        sql: include_str!("migrations/0066_proxy_api_tokens.sql"),
    },
    Migration {
        version: 67,
        name: "proxy_oauth_config",
        sql: include_str!("migrations/0067_proxy_oauth_config.sql"),
    },
    Migration {
        version: 68,
        name: "proxy_oauth_dynamic_clients",
        sql: include_str!("migrations/0068_proxy_oauth_dynamic_clients.sql"),
    },
    Migration {
        version: 69,
        name: "proxy_oauth_auth_codes",
        sql: include_str!("migrations/0069_proxy_oauth_auth_codes.sql"),
    },
    Migration {
        version: 70,
        name: "proxy_oauth_refresh_tokens",
        sql: include_str!("migrations/0070_proxy_oauth_refresh_tokens.sql"),
    },
    Migration {
        version: 71,
        name: "proxy_tunnels",
        sql: include_str!("migrations/0071_proxy_tunnels.sql"),
    },
    Migration {
        version: 72,
        name: "proxy_runtime",
        sql: include_str!("migrations/0072_proxy_runtime.sql"),
    },
    Migration {
        version: 73,
        name: "model_reputation",
        sql: include_str!("migrations/0073_model_reputation.sql"),
    },
    Migration {
        version: 74,
        name: "model_effort_catalog",
        sql: include_str!("migrations/0074_model_effort_catalog.sql"),
    },
    Migration {
        version: 75,
        name: "disputes",
        sql: include_str!("migrations/0075_disputes.sql"),
    },
    Migration {
        version: 76,
        name: "dispute_votes",
        sql: include_str!("migrations/0076_dispute_votes.sql"),
    },
    Migration {
        version: 77,
        name: "capability_probes",
        sql: include_str!("migrations/0077_capability_probes.sql"),
    },
    Migration {
        version: 78,
        name: "session_probe_results",
        sql: include_str!("migrations/0078_session_probe_results.sql"),
    },
    Migration {
        version: 79,
        name: "tunnel_hosts",
        sql: include_str!("migrations/0079_tunnel_hosts.sql"),
    },
    Migration {
        version: 80,
        name: "webauthn_credentials",
        sql: include_str!("migrations/0080_webauthn_credentials.sql"),
    },
    Migration {
        version: 81,
        name: "cf_origin_request_nullable",
        sql: include_str!("migrations/0081_cf_origin_request_nullable.sql"),
    },
    Migration {
        version: 82,
        name: "mfa_trusted_devices",
        sql: include_str!("migrations/0082_mfa_trusted_devices.sql"),
    },
    Migration {
        version: 83,
        name: "hot_path_indexes",
        sql: include_str!("migrations/0083_hot_path_indexes.sql"),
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

    /// Open a strictly read-only WAL connection with `PRAGMA query_only=ON;` (`T-PERF.3.1`).
    /// Does not run `PRAGMA journal_mode=WAL` so SQLite never acquires a header write lock.
    pub fn open_read_only(path: &Path, cache_kb: i64) -> Result<Db, DbError> {
        let floor_kb = mcp_studio_core::resources::MIN_SQLITE_CACHE_KB;
        let effective_kb = cache_kb.clamp(floor_kb, DEFAULT_SQLITE_CACHE_KB);
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| DbError::OpenFailed)?;
        let pragmas = format!(
            "PRAGMA query_only=ON;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             PRAGMA cache_size=-{effective_kb};"
        );
        conn.execute_batch(&pragmas)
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
    UnsupportedNewerSchema(String),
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
            DbError::UnsupportedNewerSchema(msg) => write!(f, "{msg}"),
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
        let epoch = db.query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")?;
        if epoch.as_deref() != Some(SCHEMA_EPOCH) {
            return Err(DbError::LegacySchemaEpoch(format!(
                "database uses legacy pre-squash schema (version {}, epoch {:?}; expected '{SCHEMA_EPOCH}'): run `mcp-studio --reset-dev-db` or remove the old SQLite file to initialize a clean v1 schema",
                report.from_version, epoch
            )));
        }
        let max_supported = MIGRATIONS.last().map(|m| m.version).unwrap_or(0);
        if report.from_version > max_supported {
            return Err(DbError::UnsupportedNewerSchema(format!(
                "database schema_version {} is newer than supported version {max_supported} (epoch '{SCHEMA_EPOCH}'): upgrade to a newer mcp-studio binary or restore a pre-update backup from {}/pre-update-*.db",
                report.from_version,
                backup_dir.display()
            )));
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

/// Create a WAL-safe SQLite snapshot at `out_path` via a same-directory temp file
/// and atomic rename so callers never observe a half-written backup database.
pub fn backup_database_to_path(db: &Db, out_path: &Path) -> Result<String, DbError> {
    let parent = out_path.parent().ok_or(DbError::BackupFailed)?;
    std::fs::create_dir_all(parent).map_err(|_| DbError::BackupFailed)?;
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(DbError::BackupFailed)?;
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    mcp_studio_core::remove_temp_file(&tmp_path);

    let run = (|| -> Result<(), DbError> {
        let mut dst = Connection::open(&tmp_path).map_err(|_| DbError::BackupFailed)?;
        {
            let backup = rusqlite::backup::Backup::new(db.conn(), &mut dst)
                .map_err(|_| DbError::BackupFailed)?;
            backup
                .run_to_completion(64, std::time::Duration::from_millis(5), None)
                .map_err(|_| DbError::BackupFailed)?;
        }
        drop(dst);
        std::fs::rename(&tmp_path, out_path).map_err(|_| DbError::BackupFailed)?;
        Ok(())
    })();

    if let Err(err) = run {
        mcp_studio_core::remove_temp_file(&tmp_path);
        return Err(err);
    }

    Ok(out_path.to_string_lossy().into_owned())
}

/// Backup using the SQLite backup API (not a file copy — WAL is active).
fn backup_database(
    db: &Db,
    db_path: &Path,
    backup_dir: &Path,
    now_ms: i64,
) -> Result<String, DbError> {
    let out_path = backup_dir.join(format!("pre-migrate-{now_ms}.db"));
    let _db_path = db_path; // kept for caller clarity; backup uses the active handle
    backup_database_to_path(db, &out_path)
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
        .optional()
        .map_err(|e| BackupError::CorruptSnapshot(e.to_string()))?;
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
        let has_migrations_table = target_db
            .query_int(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations';",
            )
            .map_err(|e| BackupError::Sqlite(e.to_string()))?
            .is_some();
        let has_data = if has_migrations_table {
            target_db
                .query_int("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")
                .map_err(|e| BackupError::Sqlite(e.to_string()))?
                .unwrap_or(0)
                > 0
        } else {
            let has_other_tables = target_db
                .query_int(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' LIMIT 1;",
                )
                .map_err(|e| BackupError::Sqlite(e.to_string()))?
                .is_some();
            if has_other_tables {
                return Err(BackupError::Sqlite(
                    "target database contains tables but is missing schema_migrations".into(),
                ));
            }
            false
        };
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
        assert!(msg.contains(SCHEMA_EPOCH), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f37_rejects_v1_clean_2_epoch_and_verifies_capability_schema() {
        let dir = temp_dir("f37_schema");
        let old_db_path = dir.join("old_v1_clean_2.db");
        let backup_dir = dir.join("backups");

        // Reject previous v1-clean-2 epoch cleanly with reset guidance.
        let old_db = Db::open(&old_db_path).unwrap();
        old_db
            .exec(
                "CREATE TABLE schema_migrations (
                     version     INTEGER PRIMARY KEY,
                     name        TEXT NOT NULL,
                     applied_at  INTEGER NOT NULL
                 );
                 CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-2');
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES (31, 'workspace_contract_subscriptions', 1);",
            )
            .unwrap();
        let err = migrate(&old_db, &old_db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        let msg = err.to_string();
        assert!(msg.contains(SCHEMA_EPOCH), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        // Fresh DB applies all single-table migrations cleanly.
        let db_path = dir.join("fresh.db");
        let db = Db::open(&db_path).unwrap();
        let expected_tables = MIGRATIONS.len() as u32;
        let rep = migrate(&db, &db_path, &backup_dir, 100).unwrap();
        assert_eq!(rep.applied, expected_tables);
        assert_eq!(rep.to_version, expected_tables);
        assert_eq!(
            db.query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
                .unwrap()
                .as_deref(),
            Some(SCHEMA_EPOCH)
        );

        let table_count = db
            .query_int(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations';",
            )
            .unwrap()
            .unwrap();
        assert_eq!(table_count, 81);

        // Insert workspace + legacy-shaped ticket (omitting all 7 F37 columns) to verify defaults.
        db.exec(
            "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
             VALUES ('ws-1', 'ws-1', 'WS 1', '/tmp/ws1', 'ws-1', '0.1.0', 'bearer', 1, 1);
             INSERT INTO tickets (id, workspace_id, title, state, created_at, updated_at)
             VALUES ('t-1', 'ws-1', 'Legacy ticket', 'open', 1, 1);",
        )
        .unwrap();

        let defaults = db
            .conn
            .query_row(
                "SELECT effort_estimate, min_context, min_reasoning, provider_policy,
                        expertise_refs_json, env_requirements_json, completion_proof
                 FROM tickets WHERE workspace_id = 'ws-1' AND id = 't-1';",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            defaults,
            (
                "xs".to_string(),
                0,
                "low".to_string(),
                "any".to_string(),
                "[]".to_string(),
                "[]".to_string(),
                "".to_string(),
            )
        );

        // CHECK constraints reject invalid enums / negative values.
        assert!(
            db.exec(
                "INSERT INTO tickets (id, workspace_id, title, state, effort_estimate, created_at, updated_at)
                 VALUES ('t-bad', 'ws-1', 'Bad', 'open', 'xl', 1, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO tickets (id, workspace_id, title, state, min_context, created_at, updated_at)
                 VALUES ('t-bad2', 'ws-1', 'Bad', 'open', -1, 1, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO session_model_manifests (workspace_id, session_key, model_entry_key, model_name, provider, family, effort, updated_at)
                 VALUES ('ws-1', 's-1', 'k-1', 'm', 'p', 'f', 'turbo', 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO workspace_capability_policy (workspace_id, xs_claim_window_ms, updated_at)
                 VALUES ('ws-1', 0, 1);",
            )
            .is_err()
        );

        // Populate all 4 new F37 tables and verify ON DELETE CASCADE when workspace is removed.
        db.exec(
            "INSERT INTO workspace_capability_policy (workspace_id, updated_at) VALUES ('ws-1', 1);
             INSERT INTO session_model_manifests (workspace_id, session_key, model_entry_key, model_name, provider, family, effort, updated_at)
               VALUES ('ws-1', 's-1', 'google/gemini@medium', 'neon', 'google', 'gemini', 'medium', 1);
             INSERT INTO session_capability_profiles (workspace_id, session_key, updated_at)
               VALUES ('ws-1', 's-1', 1);
             INSERT INTO session_knowledge_reads (workspace_id, session_key, path, read_at)
               VALUES ('ws-1', 's-1', 'docs/architecture.md', 1);
             DELETE FROM workspaces WHERE id = 'ws-1';",
        )
        .unwrap();

        for tbl in [
            "workspace_capability_policy",
            "session_model_manifests",
            "session_capability_profiles",
            "session_knowledge_reads",
            "tickets",
        ] {
            let cnt = db
                .query_int(&format!("SELECT COUNT(*) FROM {tbl};"))
                .unwrap()
                .unwrap();
            assert_eq!(cnt, 0, "expected {tbl} to cascade delete");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f38_t38_1_rejects_v1_clean_3_and_verifies_reputation_and_provenance_schema() {
        let dir = temp_dir("f38_t38_1_schema");
        let old_db_path = dir.join("old_v1_clean_3.db");
        let backup_dir = dir.join("backups");

        // Reject previous v1-clean-3 epoch with reset guidance.
        let old_db = Db::open(&old_db_path).unwrap();
        old_db
            .exec(
                "CREATE TABLE schema_migrations (
                     version     INTEGER PRIMARY KEY,
                     name        TEXT NOT NULL,
                     applied_at  INTEGER NOT NULL
                 );
                 CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-3');
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES (72, 'proxy_runtime', 1);",
            )
            .unwrap();
        let err = migrate(&old_db, &old_db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        let msg = err.to_string();
        assert!(msg.contains(SCHEMA_EPOCH), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        // Reject previous v1-clean-4 epoch with reset guidance.
        let old4_path = dir.join("old_v1_clean_4.db");
        let old4_db = Db::open(&old4_path).unwrap();
        old4_db
            .exec(
                "CREATE TABLE schema_migrations (
                     version     INTEGER PRIMARY KEY,
                     name        TEXT NOT NULL,
                     applied_at  INTEGER NOT NULL
                 );
                 CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-4');
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES (74, 'model_effort_catalog', 1);",
            )
            .unwrap();
        let err4 = migrate(&old4_db, &old4_path, &backup_dir, 21).unwrap_err();
        assert!(matches!(err4, DbError::LegacySchemaEpoch(_)));
        let msg4 = err4.to_string();
        assert!(msg4.contains(SCHEMA_EPOCH), "{msg4}");
        assert!(msg4.contains("--reset-dev-db"), "{msg4}");

        // Fresh DB creates all single-table migrations cleanly.
        let db_path = dir.join("fresh.db");
        let db = Db::open(&db_path).unwrap();
        let expected_tables = MIGRATIONS.len() as u32;
        let rep = migrate(&db, &db_path, &backup_dir, 100).unwrap();
        assert_eq!(rep.applied, expected_tables);
        assert_eq!(rep.to_version, expected_tables);
        assert_eq!(
            db.query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
                .unwrap()
                .as_deref(),
            Some(SCHEMA_EPOCH)
        );

        let table_count = db
            .query_int(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations';",
            )
            .unwrap()
            .unwrap();
        assert_eq!(table_count, 81);

        // Seeded cross-provider catalog rows exist and reject invalid effort / inverted budget ranges.
        let cat_count = db
            .query_int("SELECT COUNT(*) FROM model_effort_catalog;")
            .unwrap()
            .unwrap();
        assert!(
            cat_count >= 35,
            "expected seeded catalog rows, got {cat_count}"
        );
        assert!(
            db.exec(
                "INSERT INTO model_effort_catalog (provider, raw_label, normalized_effort)
                 VALUES ('openai', 'turbo', 'ultra');",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO model_effort_catalog (provider, raw_label, normalized_effort, budget_min, budget_max)
                 VALUES ('google', 'bad_range', 'high', 5000, 1000);",
            )
            .is_err()
        );

        // model_reputation, tickets.min_track_record, and workspace_capability_policy reputation cols enforce CHECKs.
        db.exec(
            "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
             VALUES ('ws-rep', 'ws-rep', 'WS Rep', '/tmp/wsrep', 'ws-rep', '0.1.0', 'bearer', 1, 1);",
        )
        .unwrap();
        assert!(
            db.exec(
                "INSERT INTO tickets (id, workspace_id, title, state, min_track_record, created_at, updated_at)
                 VALUES ('t-bad-rep', 'ws-rep', 'Bad', 'open', 1.2, 1, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO workspace_capability_policy (workspace_id, reputation_decay_days, updated_at)
                 VALUES ('ws-rep', 0, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO workspace_capability_policy (workspace_id, reputation_cold_start_rate, updated_at)
                 VALUES ('ws-rep', 1.5, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO model_reputation (workspace_id, provider, family, version, effort, acceptance_rate, measured_at)
                 VALUES ('ws-rep', 'google', 'gemini', '4', 'medium', 1.5, 100);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO model_reputation (workspace_id, provider, family, version, effort, tickets_completed, measured_at)
                 VALUES ('ws-rep', 'google', 'gemini', '4', 'turbo', 1, 100);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO model_reputation (workspace_id, provider, family, version, effort, disputes_lost, measured_at)
                 VALUES ('ws-rep', 'google', 'gemini', '4', 'high', -1, 100);",
            )
            .is_err()
        );
        db.exec(
            "INSERT INTO model_reputation (workspace_id, provider, family, version, effort, tickets_completed, tickets_rejected, disputes_lost, acceptance_rate, measured_at)
             VALUES ('ws-rep', 'google', 'gemini', '4', 'medium', 4, 1, 0, 0.8, 100);
             INSERT INTO edit_provenance (workspace_id, ticket_id, agent_id, mcp_session_id, model_entry_key, path, op, before_hash, after_hash, created_at)
             VALUES ('ws-rep', 't-1', 'agent-a', 'sess-a', 'google/gemini:4@medium', 'src/lib.rs', 'published', 'h0', 'h1', 100);
             DELETE FROM workspaces WHERE id = 'ws-rep';",
        )
        .unwrap();
        assert_eq!(
            db.query_int("SELECT COUNT(*) FROM model_reputation;")
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            db.query_int("SELECT COUNT(*) FROM edit_provenance;")
                .unwrap()
                .unwrap(),
            0
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f39_t39_1_rejects_v1_clean_5_and_verifies_disputes_schema() {
        let dir = temp_dir("f39_t39_1_schema");
        let old_db_path = dir.join("old_v1_clean_5.db");
        let backup_dir = dir.join("backups");

        // Reject previous v1-clean-5 epoch cleanly with reset guidance.
        let old_db = Db::open(&old_db_path).unwrap();
        old_db
            .exec(
                "CREATE TABLE schema_migrations (
                     version     INTEGER PRIMARY KEY,
                     name        TEXT NOT NULL,
                     applied_at  INTEGER NOT NULL
                 );
                 CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-5');
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES (74, 'model_effort_catalog', 1);",
            )
            .unwrap();
        let err = migrate(&old_db, &old_db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        let msg = err.to_string();
        assert!(msg.contains(SCHEMA_EPOCH), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        // Fresh DB creates all single-table migrations cleanly.
        let db_path = dir.join("fresh.db");
        let db = Db::open(&db_path).unwrap();
        let expected_tables = MIGRATIONS.len() as u32;
        let rep = migrate(&db, &db_path, &backup_dir, 100).unwrap();
        assert_eq!(rep.applied, expected_tables);
        assert_eq!(rep.to_version, expected_tables);
        assert_eq!(
            db.query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
                .unwrap()
                .as_deref(),
            Some(SCHEMA_EPOCH)
        );
        let table_count = db
            .query_int(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations';",
            )
            .unwrap()
            .unwrap();
        assert_eq!(table_count, 81);

        // Seed workspace, ticket (verifying active_dispute_id defaults to NULL), and policy defaults.
        db.exec(
            "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
             VALUES ('ws-d', 'ws-d', 'WS D', '/tmp/wsd', 'ws-d', '0.1.0', 'bearer', 1, 1);
             INSERT INTO tickets (id, workspace_id, title, state, created_at, updated_at)
             VALUES ('t-d1', 'ws-d', 'Disputed ticket', 'open', 1, 1);
             INSERT INTO workspace_capability_policy (workspace_id, updated_at)
             VALUES ('ws-d', 1);",
        )
        .unwrap();
        let active_dispute: Option<String> = db
            .conn
            .query_row(
                "SELECT active_dispute_id FROM tickets WHERE id = 't-d1';",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(active_dispute, None);
        let pol_defaults = db
            .conn
            .query_row(
                "SELECT dispute_voting_window_ms, dispute_quorum_min_voters, disputes_per_wave_cap
                 FROM workspace_capability_policy WHERE workspace_id = 'ws-d';",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(pol_defaults, (86_400_000, 3, 5));

        // CHECK constraints on workspace_capability_policy dispute columns.
        assert!(
            db.exec(
                "UPDATE workspace_capability_policy SET dispute_voting_window_ms = 0 WHERE workspace_id = 'ws-d';",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "UPDATE workspace_capability_policy SET dispute_quorum_min_voters = 0 WHERE workspace_id = 'ws-d';",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "UPDATE workspace_capability_policy SET disputes_per_wave_cap = 0 WHERE workspace_id = 'ws-d';",
            )
            .is_err()
        );

        // CHECK constraints on disputes table.
        assert!(
            db.exec(
                "INSERT INTO disputes (id, workspace_id, subject_ticket_id, opened_by_session_id, scope_kind, created_at)
                 VALUES ('d-bad-scope', 'ws-d', 't-d1', 's-1', 'architecture_taste', 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO disputes (id, workspace_id, subject_ticket_id, opened_by_session_id, scope_kind, state, final, created_at)
                 VALUES ('d-bad-final', 'ws-d', 't-d1', 's-1', 'test_result', 'voting', 1, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO disputes (id, workspace_id, subject_ticket_id, opened_by_session_id, scope_kind, state, created_at)
                 VALUES ('d-bad-res', 'ws-d', 't-d1', 's-1', 'test_result', 'resolved', 1);",
            )
            .is_err()
        );

        // disagree_and_commit with final=0 may be reopened; finalized same issue_fingerprint is rejected by partial UNIQUE index.
        db.exec(
            "INSERT INTO disputes (id, workspace_id, subject_ticket_id, opened_by_session_id, scope_kind, wave_key, issue_fingerprint, state, resolution, final, created_at, resolved_at)
             VALUES ('d-dac', 'ws-d', 't-d1', 's-lead', 'spec_compliance', 'wave-1', 'fp-abc', 'resolved', 'disagree_and_commit', 0, 1, 2);
             INSERT INTO disputes (id, workspace_id, subject_ticket_id, opened_by_session_id, scope_kind, wave_key, issue_fingerprint, state, resolution, final, created_at, resolved_at)
             VALUES ('d-final-1', 'ws-d', 't-d1', 's-lead', 'spec_compliance', 'wave-1', 'fp-abc', 'resolved', 'reject', 1, 3, 4);",
        )
        .unwrap();
        assert!(
            db.exec(
                "INSERT INTO disputes (id, workspace_id, subject_ticket_id, opened_by_session_id, scope_kind, wave_key, issue_fingerprint, state, resolution, final, created_at, resolved_at)
                 VALUES ('d-final-dup', 'ws-d', 't-d1', 's-lead2', 'spec_compliance', 'wave-1', 'fp-abc', 'resolved', 'approve', 1, 5, 6);",
            )
            .is_err()
        );

        // dispute_votes enforces CHECKs and UNIQUE (dispute_id, session_key).
        assert!(
            db.exec(
                "INSERT INTO dispute_votes (id, workspace_id, dispute_id, session_key, voter_role, vote, created_at)
                 VALUES ('v-bad-role', 'ws-d', 'd-dac', 's-w1', 'admin', 'up', 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO dispute_votes (id, workspace_id, dispute_id, session_key, voter_role, vote, computed_weight, created_at)
                 VALUES ('v-bad-wt', 'ws-d', 'd-dac', 's-w1', 'worker', 'up', -0.5, 1);",
            )
            .is_err()
        );
        db.exec(
            "INSERT INTO dispute_votes (id, workspace_id, dispute_id, session_key, voter_role, vote, rationale, verified_evidence_count, computed_weight, created_at)
             VALUES ('v-1', 'ws-d', 'd-dac', 's-w1', 'worker', 'up', 'test log line 42', 1, 0.8, 10);",
        )
        .unwrap();
        assert!(
            db.exec(
                "INSERT INTO dispute_votes (id, workspace_id, dispute_id, session_key, voter_role, vote, created_at)
                 VALUES ('v-dup', 'ws-d', 'd-dac', 's-w1', 'lead', 'down', 11);",
            )
            .is_err()
        );

        // Deleting workspace cascades through tickets -> disputes -> dispute_votes.
        db.exec("DELETE FROM workspaces WHERE id = 'ws-d';")
            .unwrap();
        for tbl in [
            "dispute_votes",
            "disputes",
            "tickets",
            "workspace_capability_policy",
        ] {
            let cnt = db
                .query_int(&format!("SELECT COUNT(*) FROM {tbl};"))
                .unwrap()
                .unwrap();
            assert_eq!(cnt, 0, "expected {tbl} to cascade delete");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f40_t40_1_rejects_v1_clean_6_and_verifies_probes_schema() {
        let dir = temp_dir("f40_t40_1_schema");
        let old_db_path = dir.join("old_v1_clean_6.db");
        let backup_dir = dir.join("backups");

        let old_db = Db::open(&old_db_path).unwrap();
        old_db
            .exec(
                "CREATE TABLE schema_migrations (
                     version     INTEGER PRIMARY KEY,
                     name        TEXT NOT NULL,
                     applied_at  INTEGER NOT NULL
                 );
                 CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-6');
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES (76, 'dispute_votes', 1);",
            )
            .unwrap();
        let err = migrate(&old_db, &old_db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        let msg = err.to_string();
        assert!(msg.contains(SCHEMA_EPOCH), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        let db_path = dir.join("fresh.db");
        let db = Db::open(&db_path).unwrap();
        let expected_tables = MIGRATIONS.len() as u32;
        let rep = migrate(&db, &db_path, &backup_dir, 100).unwrap();
        assert_eq!(rep.applied, expected_tables);
        assert_eq!(rep.to_version, expected_tables);
        assert_eq!(
            db.query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
                .unwrap()
                .as_deref(),
            Some(SCHEMA_EPOCH)
        );
        let table_count = db
            .query_int(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations';",
            )
            .unwrap()
            .unwrap();
        assert_eq!(table_count, 81);

        // Seed workspace, command, ticket, probe, and probe result; enforce CHECKs & UNIQUE.
        db.exec(
            "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
             VALUES ('ws-p', 'ws-p', 'WS Probe', '/tmp/wsp', 'ws-p', '0.1.0', 'bearer', 1, 1);
             INSERT INTO workspace_commands (id, workspace_id, alias, command, mode, created_at, updated_at)
             VALUES ('cmd-p', 'ws-p', 'probe-test', 'echo ok', 'oneshot', 1, 1);
             INSERT INTO tickets (id, workspace_id, title, state, created_at, updated_at)
             VALUES ('t-p1', 'ws-p', 'Probe ticket', 'open', 1, 1);",
        )
        .unwrap();

        let defaults = db
            .conn
            .query_row(
                "SELECT require_probe, probe_id, claimed_at, completed_at, actual_duration_ms
                 FROM tickets WHERE id = 't-p1';",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(defaults, (0, None, None, None, None));

        // CHECK constraints reject negative duration and invalid probe params.
        assert!(
            db.exec("UPDATE tickets SET actual_duration_ms = -1 WHERE id = 't-p1';",)
                .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO capability_probes (id, workspace_id, probe_key, command_id, ttl_ms, created_at, updated_at)
                 VALUES ('p-bad-ttl', 'ws-p', 'bad-ttl', 'cmd-p', 0, 1, 1);",
            )
            .is_err()
        );
        assert!(
            db.exec(
                "INSERT INTO capability_probes (id, workspace_id, probe_key, command_id, reputation_bypass_rate, created_at, updated_at)
                 VALUES ('p-bad-rate', 'ws-p', 'bad-rate', 'cmd-p', 1.2, 1, 1);",
            )
            .is_err()
        );

        db.exec(
            "INSERT INTO capability_probes (id, workspace_id, probe_key, command_id, created_at, updated_at)
             VALUES ('p-1', 'ws-p', 'rust-puzzle', 'cmd-p', 1, 1);
             INSERT INTO session_probe_results (id, workspace_id, probe_id, session_key, exit_code, passed, elapsed_ms, ran_at, expires_at)
             VALUES ('pr-1', 'ws-p', 'p-1', 'sess-1', 0, 1, 120, 10, 1000);",
        )
        .unwrap();
        // UNIQUE (workspace_id, probe_key)
        assert!(
            db.exec(
                "INSERT INTO capability_probes (id, workspace_id, probe_key, command_id, created_at, updated_at)
                 VALUES ('p-dup', 'ws-p', 'rust-puzzle', 'cmd-p', 2, 2);",
            )
            .is_err()
        );
        // Cascade delete from workspace removes probes & results.
        db.exec("DELETE FROM workspaces WHERE id = 'ws-p';")
            .unwrap();
        for tbl in [
            "session_probe_results",
            "capability_probes",
            "workspace_commands",
            "tickets",
        ] {
            let cnt = db
                .query_int(&format!("SELECT COUNT(*) FROM {tbl};"))
                .unwrap()
                .unwrap();
            assert_eq!(cnt, 0, "expected {tbl} to cascade delete");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f41_t41_1_rejects_v1_clean_7_and_verifies_tunnel_hosts_schema() {
        let dir = temp_dir("f41_t41_1_schema");
        let old_db_path = dir.join("old_v1_clean_7.db");
        let backup_dir = dir.join("backups");

        let old_db = Db::open(&old_db_path).unwrap();
        old_db
            .exec(
                "CREATE TABLE schema_migrations (
                     version     INTEGER PRIMARY KEY,
                     name        TEXT NOT NULL,
                     applied_at  INTEGER NOT NULL
                 );
                 CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-7');
                 INSERT INTO schema_migrations (version, name, applied_at) VALUES (78, 'session_probe_results', 1);",
            )
            .unwrap();
        let err = migrate(&old_db, &old_db_path, &backup_dir, 20).unwrap_err();
        assert!(matches!(err, DbError::LegacySchemaEpoch(_)));
        let msg = err.to_string();
        assert!(msg.contains("v1-clean-8"), "{msg}");
        assert!(msg.contains("--reset-dev-db"), "{msg}");

        let db_path = dir.join("fresh.db");
        let db = Db::open(&db_path).unwrap();
        let rep = migrate(&db, &db_path, &backup_dir, 100).unwrap();
        assert_eq!(rep.applied, 83);
        assert_eq!(rep.to_version, 83);
        assert_eq!(
            db.query_str("SELECT value FROM app_meta WHERE key = 'schema_epoch';")
                .unwrap()
                .as_deref(),
            Some("v1-clean-8")
        );
        let table_count = db
            .query_int(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations';",
            )
            .unwrap()
            .unwrap();
        assert_eq!(table_count, 81);

        // Verify tunnel_hosts row + cloudflare_remote_tunnel_config accepts 'tunnel_host'
        // and still rejects non-loopback origin_host values.
        db.exec(
            "INSERT INTO tunnel_hosts (id, slug, label, description, enabled, created_at, updated_at)
             VALUES ('th-1', 'grafana', 'Grafana', 'Local metrics', 1, 10, 10);
             INSERT INTO cloudflare_remote_tunnel_config (owner_type, owner_id, origin_host, origin_port_override, auto_sync_port, updated_at)
             VALUES ('tunnel_host', 'th-1', '127.0.0.1', 3000, 0, 10);",
        )
        .unwrap();
        assert_eq!(
            db.query_int(
                "SELECT COUNT(*) FROM cloudflare_remote_tunnel_config WHERE owner_type = 'tunnel_host' AND owner_id = 'th-1' AND connect_timeout_secs IS NULL;"
            )
            .unwrap(),
            Some(1)
        );
        assert!(
            db.exec(
                "INSERT INTO cloudflare_remote_tunnel_config (owner_type, owner_id, origin_host, origin_port_override, auto_sync_port, updated_at)
                 VALUES ('tunnel_host', 'th-2', '192.168.1.50', 3000, 0, 10);"
            )
            .is_err(),
            "non-loopback origin_host must be rejected by CHECK constraint"
        );
        assert!(
            db.exec(
                "INSERT INTO cloudflare_remote_tunnel_config (owner_type, owner_id, origin_host, origin_port_override, auto_sync_port, updated_at)
                 VALUES ('invalid_owner', 'x', '127.0.0.1', 3000, 0, 10);"
            )
            .is_err(),
            "unknown owner_type must be rejected by CHECK constraint"
        );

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

    #[test]
    fn verify_backup_bundle_distinguishes_missing_epoch_row_from_corrupt_app_meta_table() {
        let dir = temp_dir("verify-epoch-err");

        let write_bundle = |name: &str, sql_patch: &str| {
            let bdir = dir.join(name);
            std::fs::create_dir_all(&bdir).unwrap();
            let snap = bdir.join(BACKUP_SNAPSHOT_FILE);
            let db = Db::open(&snap).unwrap();
            migrate(&db, &snap, &dir.join("backups"), 1).unwrap();
            db.conn().execute_batch(sql_patch).unwrap();
            drop(db);
            let (snapshot_bytes, snapshot_sha256) = sha256_file_hex(&snap).unwrap();
            let manifest = BackupManifest {
                format_version: BACKUP_FORMAT_VERSION,
                schema_epoch: SCHEMA_EPOCH.to_string(),
                schema_version: MIGRATIONS.len() as u32,
                key_version: 1,
                created_at: 100,
                snapshot_file: BACKUP_SNAPSHOT_FILE.to_string(),
                snapshot_bytes,
                snapshot_sha256,
                config: serde_json::json!({}),
            };
            std::fs::write(
                bdir.join(BACKUP_MANIFEST_FILE),
                serde_json::to_string(&manifest).unwrap(),
            )
            .unwrap();
            bdir
        };

        // Missing row in intact app_meta reports SchemaEpochMismatch with "<missing>".
        let missing_row = write_bundle(
            "missing-row",
            "DELETE FROM app_meta WHERE key = 'schema_epoch';",
        );
        assert_eq!(
            verify_backup_bundle(&missing_row, None, None),
            Err(BackupError::SchemaEpochMismatch {
                expected: SCHEMA_EPOCH.to_string(),
                actual: "<missing>".to_string(),
            })
        );

        // Missing app_meta table reports CorruptSnapshot, not SchemaEpochMismatch.
        let missing_table = write_bundle("missing-table", "DROP TABLE app_meta;");
        assert!(matches!(
            verify_backup_bundle(&missing_table, None, None),
            Err(BackupError::CorruptSnapshot(_))
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_sh_5_migrate_and_restore_propagate_app_meta_and_schema_migrations_errors() {
        let dir = temp_dir("t-sh-5-db");
        let backup_dir = dir.join("backups");

        // 1. migrate: missing schema_epoch row in intact app_meta -> LegacySchemaEpoch.
        let missing_row_path = dir.join("missing_row.db");
        let missing_row_db = Db::open(&missing_row_path).unwrap();
        migrate(&missing_row_db, &missing_row_path, &backup_dir, 1).unwrap();
        missing_row_db
            .exec("DELETE FROM app_meta WHERE key = 'schema_epoch';")
            .unwrap();
        assert!(matches!(
            migrate(&missing_row_db, &missing_row_path, &backup_dir, 2),
            Err(DbError::LegacySchemaEpoch(_))
        ));

        // 2. migrate: missing/corrupt app_meta table -> original DbError::Sql, not LegacySchemaEpoch.
        let missing_meta_path = dir.join("missing_meta.db");
        let missing_meta_db = Db::open(&missing_meta_path).unwrap();
        migrate(&missing_meta_db, &missing_meta_path, &backup_dir, 1).unwrap();
        missing_meta_db.exec("DROP TABLE app_meta;").unwrap();
        let meta_err = migrate(&missing_meta_db, &missing_meta_path, &backup_dir, 2).unwrap_err();
        assert!(
            matches!(&meta_err, DbError::Sql(m) if m.contains("app_meta")),
            "expected DbError::Sql mentioning app_meta, got {meta_err:?}"
        );

        // 3. restore_backup_bundle: failing schema_migrations check never silently skips safety backup.
        let src_path = dir.join("src.db");
        let src_db = Db::open(&src_path).unwrap();
        migrate(&src_db, &src_path, &backup_dir, 1).unwrap();
        let bundle_dir = dir.join("bundle");
        create_backup_bundle(&src_db, &bundle_dir, serde_json::json!({}), 10).unwrap();

        let safety_dir = dir.join("safety");
        let dst_populated_path = dir.join("dst_populated.db");
        let mut dst_populated = Db::open(&dst_populated_path).unwrap();
        migrate(&dst_populated, &dst_populated_path, &backup_dir, 1).unwrap();
        let ok_rep = restore_backup_bundle(
            &mut dst_populated,
            &bundle_dir,
            Some(1),
            None,
            Some(&safety_dir),
            20,
        )
        .unwrap();
        assert!(ok_rep.pre_restore_backup.is_some());

        // 3a. Populated DB with schema_migrations dropped -> BackupError::Sqlite.
        let dropped_mig_path = dir.join("dropped_mig.db");
        let mut dropped_mig = Db::open(&dropped_mig_path).unwrap();
        migrate(&dropped_mig, &dropped_mig_path, &backup_dir, 1).unwrap();
        dropped_mig.exec("DROP TABLE schema_migrations;").unwrap();
        let dropped_err = restore_backup_bundle(
            &mut dropped_mig,
            &bundle_dir,
            Some(1),
            None,
            Some(&safety_dir),
            21,
        )
        .unwrap_err();
        assert!(
            matches!(&dropped_err, BackupError::Sqlite(m) if m.contains("schema_migrations")),
            "expected BackupError::Sqlite mentioning schema_migrations, got {dropped_err:?}"
        );

        // 3b. Corrupted schema_migrations table missing `version` column -> BackupError::Sqlite.
        let corrupt_mig_path = dir.join("corrupt_mig.db");
        let mut corrupt_mig = Db::open(&corrupt_mig_path).unwrap();
        corrupt_mig
            .exec("CREATE TABLE schema_migrations (broken TEXT);")
            .unwrap();
        let corrupt_err = restore_backup_bundle(
            &mut corrupt_mig,
            &bundle_dir,
            Some(1),
            None,
            Some(&safety_dir),
            22,
        )
        .unwrap_err();
        assert!(
            matches!(&corrupt_err, BackupError::Sqlite(m) if m.contains("version")),
            "expected BackupError::Sqlite mentioning version, got {corrupt_err:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t45_4_migrate_rejects_newer_schema_with_backup_hint_and_backup_to_path_is_atomic() {
        let dir = temp_dir("t45-4-newer-schema");
        let db_path = dir.join("mcp-studio.db");
        let backup_dir = dir.join("backups");

        let db = Db::open(&db_path).unwrap();
        let rep = migrate(&db, &db_path, &backup_dir, 1_000).unwrap();
        let future_ver = rep.to_version + 1;

        // Write a pre-update snapshot via the reusable WAL-safe helper.
        let snap_path = backup_dir.join("pre-update-v0.3.0-to-v0.4.0.db");
        let written = backup_database_to_path(&db, &snap_path).unwrap();
        assert_eq!(std::path::PathBuf::from(written), snap_path);
        assert!(snap_path.exists());
        let snap_db = Db::open(&snap_path).unwrap();
        assert_eq!(
            snap_db
                .query_int("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")
                .unwrap(),
            Some(i64::from(rep.to_version))
        );

        // Simulate a database migrated by a newer binary.
        db.exec(&format!(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES ({future_ver}, 'future_table', 2000);"
        ))
        .unwrap();
        let err = migrate(&db, &db_path, &backup_dir, 3_000).unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, DbError::UnsupportedNewerSchema(_)),
            "expected UnsupportedNewerSchema, got {err:?}"
        );
        assert!(msg.contains(&future_ver.to_string()), "{msg}");
        assert!(msg.contains(&rep.to_version.to_string()), "{msg}");
        assert!(msg.contains("pre-update-*.db"), "{msg}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_perf_1_2_hot_path_indexes_exist_and_are_used_by_planner() {
        let dir = temp_dir("perf12");
        let db_path = dir.join("perf12.db");
        let backup_dir = dir.join("backups");
        let db = Db::open(&db_path).unwrap();
        let rep = migrate(&db, &db_path, &backup_dir, 1_796_342_400_000).unwrap();
        assert_eq!(rep.to_version, MIGRATIONS.len() as u32);
        assert!(rep.to_version >= 83);
        seed_dev_workspace(db.conn()).unwrap();

        let explain = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            let mut stmt = db.conn().prepare(sql).unwrap();
            let rows = stmt.query_map(params, |r| r.get::<_, String>(3)).unwrap();
            rows.collect::<Result<Vec<_>, _>>().unwrap()
        };

        let session_count_plan = explain(
            "EXPLAIN QUERY PLAN
             SELECT COUNT(*) FROM tickets t
              WHERE t.workspace_id = ?1
                AND t.mcp_session_id = ?2
                AND t.state IN ('claimed','in_progress','pending','unfinished')",
            &[&"ws-dev-0001", &"550e8400-e29b-41d4-a716-446655440000"],
        );
        assert!(
            session_count_plan
                .iter()
                .any(|line| line.contains("idx_tickets_ws_session_state")),
            "expected idx_tickets_ws_session_state in query plan: {session_count_plan:?}"
        );

        let pending_scan_plan = explain(
            "EXPLAIN QUERY PLAN SELECT workspace_id, id FROM tickets WHERE state = 'pending'",
            &[],
        );
        assert!(
            pending_scan_plan
                .iter()
                .any(|line| line.contains("idx_tickets_pending_ws")),
            "expected idx_tickets_pending_ws in query plan: {pending_scan_plan:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
