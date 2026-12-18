//! Storage layer for Cross-Workspace Contract Change Watchers (Phase 35 / Gate G35).
//!
//! Security & Isolation (D21):
//! - Subscriptions are configured strictly by an authenticated Control Plane operator.
//! - Consumer and provider workspaces must be distinct (`consumer_workspace_id <> provider_workspace_id`).
//! - Never grants cross-workspace write access; changes on the provider only record
//!   read-only hash metadata and consumer-side piggyback events / optional `requested` tickets.

use rusqlite::{Connection, OptionalExtension, params};

pub const WATCH_KIND_SYMBOL: &str = "symbol";
pub const WATCH_KIND_FILE: &str = "file";

pub const MAX_TARGET_PATH_LEN: usize = 512;
pub const MAX_TARGET_SYMBOL_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ContractSubscription {
    pub id: String,
    pub consumer_workspace_id: String,
    pub provider_workspace_id: String,
    pub watch_kind: String,
    pub target_path: String,
    pub target_symbol: String,
    pub last_known_hash: String,
    pub auto_request_ticket: bool,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_changed_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ContractChangeEvent {
    pub id: String,
    pub subscription_id: String,
    pub consumer_workspace_id: String,
    pub provider_workspace_id: String,
    pub watch_kind: String,
    pub target_path: String,
    pub target_symbol: String,
    pub previous_hash: String,
    pub new_hash: String,
    pub created_ticket_id: Option<String>,
    pub state: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewContractSubscription<'a> {
    pub consumer_workspace_id: &'a str,
    pub provider_workspace_id: &'a str,
    pub watch_kind: &'a str,
    pub target_path: &'a str,
    pub target_symbol: &'a str,
    pub last_known_hash: &'a str,
    pub auto_request_ticket: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ContractSubscriptionPatch {
    pub auto_request_ticket: Option<bool>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct NewContractChangeEvent<'a> {
    pub subscription_id: &'a str,
    pub consumer_workspace_id: &'a str,
    pub provider_workspace_id: &'a str,
    pub watch_kind: &'a str,
    pub target_path: &'a str,
    pub target_symbol: &'a str,
    pub previous_hash: &'a str,
    pub new_hash: &'a str,
    pub created_ticket_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractWatcherError {
    SameWorkspace,
    InvalidWatchKind(String),
    InvalidTargetPath(String),
    InvalidTargetSymbol(String),
    Duplicate,
    NotFound,
    Db(String),
}

impl std::fmt::Display for ContractWatcherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractWatcherError::SameWorkspace => {
                write!(f, "consumer and provider workspaces must be different")
            }
            ContractWatcherError::InvalidWatchKind(k) => {
                write!(f, "invalid watch_kind '{k}' (expected 'symbol' or 'file')")
            }
            ContractWatcherError::InvalidTargetPath(m) => {
                write!(f, "invalid target_path: {m}")
            }
            ContractWatcherError::InvalidTargetSymbol(m) => {
                write!(f, "invalid target_symbol: {m}")
            }
            ContractWatcherError::Duplicate => {
                write!(f, "identical contract watcher subscription already exists")
            }
            ContractWatcherError::NotFound => write!(f, "contract watcher subscription not found"),
            ContractWatcherError::Db(m) => write!(f, "contract watcher database error: {m}"),
        }
    }
}

fn map_sql_err(e: rusqlite::Error) -> ContractWatcherError {
    if let rusqlite::Error::SqliteFailure(err, _) = &e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && matches!(err.extended_code, 2067 | 1555)
    {
        return ContractWatcherError::Duplicate;
    }
    ContractWatcherError::Db(crate::db::map_sql_err(e, "contract_watchers").to_string())
}

fn new_id(prefix: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub fn normalize_target_path(raw: &str) -> Result<String, ContractWatcherError> {
    let trimmed = raw.trim().replace('\\', "/");
    let cleaned = trimmed.trim_start_matches("./");
    if cleaned.is_empty() {
        return Err(ContractWatcherError::InvalidTargetPath(
            "path must not be empty".into(),
        ));
    }
    if cleaned.len() > MAX_TARGET_PATH_LEN {
        return Err(ContractWatcherError::InvalidTargetPath(format!(
            "path exceeds {MAX_TARGET_PATH_LEN} bytes"
        )));
    }
    if cleaned.starts_with('/')
        || cleaned.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        || cleaned.split('/').any(|seg| seg == "..")
    {
        return Err(ContractWatcherError::InvalidTargetPath(
            "path must be relative without '..' or control characters".into(),
        ));
    }
    Ok(cleaned.to_string())
}

pub fn normalize_watch_target(
    watch_kind: &str,
    target_path: &str,
    target_symbol: &str,
) -> Result<(String, String, String), ContractWatcherError> {
    let kind = watch_kind.trim();
    if kind != WATCH_KIND_SYMBOL && kind != WATCH_KIND_FILE {
        return Err(ContractWatcherError::InvalidWatchKind(kind.to_string()));
    }
    let path = normalize_target_path(target_path)?;
    let sym = target_symbol.trim();
    if sym.len() > MAX_TARGET_SYMBOL_LEN || sym.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(ContractWatcherError::InvalidTargetSymbol(
            "symbol exceeds max length or contains control characters".into(),
        ));
    }
    if kind == WATCH_KIND_SYMBOL {
        if sym.is_empty() {
            return Err(ContractWatcherError::InvalidTargetSymbol(
                "target_symbol is required when watch_kind is 'symbol'".into(),
            ));
        }
        Ok((kind.to_string(), path, sym.to_string()))
    } else {
        Ok((kind.to_string(), path, String::new()))
    }
}

fn row_to_subscription(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContractSubscription> {
    Ok(ContractSubscription {
        id: r.get(0)?,
        consumer_workspace_id: r.get(1)?,
        provider_workspace_id: r.get(2)?,
        watch_kind: r.get(3)?,
        target_path: r.get(4)?,
        target_symbol: r.get(5)?,
        last_known_hash: r.get(6)?,
        auto_request_ticket: r.get::<_, i64>(7)? != 0,
        enabled: r.get::<_, i64>(8)? != 0,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
        last_changed_at: r.get(11)?,
    })
}

fn row_to_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContractChangeEvent> {
    Ok(ContractChangeEvent {
        id: r.get(0)?,
        subscription_id: r.get(1)?,
        consumer_workspace_id: r.get(2)?,
        provider_workspace_id: r.get(3)?,
        watch_kind: r.get(4)?,
        target_path: r.get(5)?,
        target_symbol: r.get(6)?,
        previous_hash: r.get(7)?,
        new_hash: r.get(8)?,
        created_ticket_id: r.get(9)?,
        state: r.get(10)?,
        created_at: r.get(11)?,
    })
}

pub fn create_subscription(
    conn: &Connection,
    input: &NewContractSubscription<'_>,
    now: i64,
) -> Result<ContractSubscription, ContractWatcherError> {
    if input.consumer_workspace_id == input.provider_workspace_id {
        return Err(ContractWatcherError::SameWorkspace);
    }
    let (kind, path, symbol) =
        normalize_watch_target(input.watch_kind, input.target_path, input.target_symbol)?;
    let id = new_id("cw");
    conn.execute(
        "INSERT INTO workspace_contract_subscriptions
           (id, consumer_workspace_id, provider_workspace_id, watch_kind, target_path,
            target_symbol, last_known_hash, auto_request_ticket, enabled, created_at, updated_at, last_changed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, NULL)",
        params![
            id,
            input.consumer_workspace_id,
            input.provider_workspace_id,
            kind,
            path,
            symbol,
            input.last_known_hash,
            i64::from(input.auto_request_ticket),
            i64::from(input.enabled),
            now,
        ],
    )
    .map_err(map_sql_err)?;

    get_subscription(conn, input.consumer_workspace_id, &id)?.ok_or(ContractWatcherError::NotFound)
}

pub fn get_subscription(
    conn: &Connection,
    consumer_workspace_id: &str,
    sub_id: &str,
) -> Result<Option<ContractSubscription>, ContractWatcherError> {
    conn.query_row(
        "SELECT id, consumer_workspace_id, provider_workspace_id, watch_kind, target_path,
                target_symbol, last_known_hash, auto_request_ticket, enabled, created_at,
                updated_at, last_changed_at
         FROM workspace_contract_subscriptions
         WHERE consumer_workspace_id = ?1 AND id = ?2",
        params![consumer_workspace_id, sub_id],
        row_to_subscription,
    )
    .optional()
    .map_err(map_sql_err)
}

pub fn list_for_consumer(
    conn: &Connection,
    consumer_workspace_id: &str,
) -> Result<Vec<ContractSubscription>, ContractWatcherError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, consumer_workspace_id, provider_workspace_id, watch_kind, target_path,
                    target_symbol, last_known_hash, auto_request_ticket, enabled, created_at,
                    updated_at, last_changed_at
             FROM workspace_contract_subscriptions
             WHERE consumer_workspace_id = ?1
             ORDER BY created_at DESC",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![consumer_workspace_id], row_to_subscription)
        .map_err(map_sql_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sql_err)
}

pub fn list_enabled_for_provider_path(
    conn: &Connection,
    provider_workspace_id: &str,
    target_path: &str,
) -> Result<Vec<ContractSubscription>, ContractWatcherError> {
    let norm = target_path.trim().replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    let mut stmt = conn
        .prepare(
            "SELECT id, consumer_workspace_id, provider_workspace_id, watch_kind, target_path,
                    target_symbol, last_known_hash, auto_request_ticket, enabled, created_at,
                    updated_at, last_changed_at
             FROM workspace_contract_subscriptions
             WHERE provider_workspace_id = ?1 AND target_path = ?2 AND enabled = 1
             ORDER BY created_at ASC",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![provider_workspace_id, norm], row_to_subscription)
        .map_err(map_sql_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sql_err)
}

pub fn update_subscription(
    conn: &Connection,
    consumer_workspace_id: &str,
    sub_id: &str,
    patch: &ContractSubscriptionPatch,
    now: i64,
) -> Result<ContractSubscription, ContractWatcherError> {
    let existing = get_subscription(conn, consumer_workspace_id, sub_id)?
        .ok_or(ContractWatcherError::NotFound)?;
    let auto_request_ticket = patch
        .auto_request_ticket
        .unwrap_or(existing.auto_request_ticket);
    let enabled = patch.enabled.unwrap_or(existing.enabled);
    conn.execute(
        "UPDATE workspace_contract_subscriptions
         SET auto_request_ticket = ?1, enabled = ?2, updated_at = ?3
         WHERE consumer_workspace_id = ?4 AND id = ?5",
        params![
            i64::from(auto_request_ticket),
            i64::from(enabled),
            now,
            consumer_workspace_id,
            sub_id,
        ],
    )
    .map_err(map_sql_err)?;
    get_subscription(conn, consumer_workspace_id, sub_id)?.ok_or(ContractWatcherError::NotFound)
}

pub fn update_last_known_hash(
    conn: &Connection,
    sub_id: &str,
    new_hash: &str,
    now: i64,
) -> Result<(), ContractWatcherError> {
    conn.execute(
        "UPDATE workspace_contract_subscriptions
         SET last_known_hash = ?1, last_changed_at = ?2, updated_at = ?2
         WHERE id = ?3",
        params![new_hash, now, sub_id],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

pub fn delete_subscription(
    conn: &Connection,
    consumer_workspace_id: &str,
    sub_id: &str,
) -> Result<bool, ContractWatcherError> {
    let changed = conn
        .execute(
            "DELETE FROM workspace_contract_subscriptions
             WHERE consumer_workspace_id = ?1 AND id = ?2",
            params![consumer_workspace_id, sub_id],
        )
        .map_err(map_sql_err)?;
    Ok(changed > 0)
}

pub fn record_change_event(
    conn: &Connection,
    ev: &NewContractChangeEvent<'_>,
    now: i64,
) -> Result<ContractChangeEvent, ContractWatcherError> {
    let id = new_id("cwe");
    conn.execute(
        "INSERT INTO workspace_contract_events
           (id, subscription_id, consumer_workspace_id, provider_workspace_id, watch_kind,
            target_path, target_symbol, previous_hash, new_hash, created_ticket_id, state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'pending', ?11)",
        params![
            id,
            ev.subscription_id,
            ev.consumer_workspace_id,
            ev.provider_workspace_id,
            ev.watch_kind,
            ev.target_path,
            ev.target_symbol,
            ev.previous_hash,
            ev.new_hash,
            ev.created_ticket_id,
            now,
        ],
    )
    .map_err(map_sql_err)?;
    conn.query_row(
        "SELECT id, subscription_id, consumer_workspace_id, provider_workspace_id, watch_kind,
                target_path, target_symbol, previous_hash, new_hash, created_ticket_id, state, created_at
         FROM workspace_contract_events WHERE id = ?1",
        params![id],
        row_to_event,
    )
    .map_err(map_sql_err)
}

pub fn list_recent_events_for_consumer(
    conn: &Connection,
    consumer_workspace_id: &str,
    limit: usize,
) -> Result<Vec<ContractChangeEvent>, ContractWatcherError> {
    let cap = limit.clamp(1, 200) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT id, subscription_id, consumer_workspace_id, provider_workspace_id, watch_kind,
                    target_path, target_symbol, previous_hash, new_hash, created_ticket_id, state, created_at
             FROM workspace_contract_events
             WHERE consumer_workspace_id = ?1
             ORDER BY created_at DESC
             LIMIT ?2",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![consumer_workspace_id, cap], row_to_event)
        .map_err(map_sql_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sql_err)
}

pub fn list_pending_events_for_consumer(
    conn: &Connection,
    consumer_workspace_id: &str,
    limit: usize,
) -> Result<Vec<ContractChangeEvent>, ContractWatcherError> {
    let cap = limit.clamp(1, 50) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT id, subscription_id, consumer_workspace_id, provider_workspace_id, watch_kind,
                    target_path, target_symbol, previous_hash, new_hash, created_ticket_id, state, created_at
             FROM workspace_contract_events
             WHERE consumer_workspace_id = ?1 AND state = 'pending'
             ORDER BY created_at ASC
             LIMIT ?2",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![consumer_workspace_id, cap], row_to_event)
        .map_err(map_sql_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sql_err)
}

pub fn ack_events(
    conn: &Connection,
    consumer_workspace_id: &str,
    event_ids: &[String],
) -> Result<usize, ContractWatcherError> {
    if event_ids.is_empty() {
        return Ok(0);
    }
    let mut updated = 0usize;
    for eid in event_ids {
        updated += conn
            .execute(
                "UPDATE workspace_contract_events
                 SET state = 'acked'
                 WHERE consumer_workspace_id = ?1 AND id = ?2 AND state = 'pending'",
                params![consumer_workspace_id, eid],
            )
            .map_err(map_sql_err)?;
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::workspaces::{NewWorkspace, create as create_workspace};

    fn setup_two_workspaces() -> (std::path::PathBuf, Db, String, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        let provider_id = crate::tickets::DEFAULT_WORKSPACE.to_string();
        let consumer = create_workspace(
            db.conn(),
            &NewWorkspace {
                slug: "consumer-svc".to_string(),
                title: "Consumer Service".to_string(),
                description: String::new(),
                project_dir: "/tmp/consumer".to_string(),
                host: mcp_studio_core::DEFAULT_BIND_HOST.to_string(),
                preferred_port: Some(9901),
                mcp_name: "consumer-svc".to_string(),
                mcp_version: "0.1.0".to_string(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".to_string(),
                auto_start: false,
                symbol_source: "auto".to_string(),
                ignored_paths_json: "[]".to_string(),
            },
            1_000,
        )
        .unwrap();
        (dir, db, provider_id, consumer.id)
    }

    #[test]
    fn contract_watchers_crud_validation_events_and_cascade() {
        let (dir, db, provider_id, consumer_id) = setup_two_workspaces();

        // 1. Self-subscription rejected
        assert_eq!(
            create_subscription(
                db.conn(),
                &NewContractSubscription {
                    consumer_workspace_id: &consumer_id,
                    provider_workspace_id: &consumer_id,
                    watch_kind: WATCH_KIND_FILE,
                    target_path: "api/openapi.yaml",
                    target_symbol: "",
                    last_known_hash: "h0",
                    auto_request_ticket: false,
                    enabled: true,
                },
                2_000,
            )
            .unwrap_err(),
            ContractWatcherError::SameWorkspace
        );

        // 2. Symbol watch without target_symbol rejected; traversal path rejected
        assert!(matches!(
            create_subscription(
                db.conn(),
                &NewContractSubscription {
                    consumer_workspace_id: &consumer_id,
                    provider_workspace_id: &provider_id,
                    watch_kind: WATCH_KIND_SYMBOL,
                    target_path: "src/lib.rs",
                    target_symbol: "  ",
                    last_known_hash: "",
                    auto_request_ticket: false,
                    enabled: true,
                },
                2_000,
            ),
            Err(ContractWatcherError::InvalidTargetSymbol(_))
        ));
        assert!(matches!(
            create_subscription(
                db.conn(),
                &NewContractSubscription {
                    consumer_workspace_id: &consumer_id,
                    provider_workspace_id: &provider_id,
                    watch_kind: WATCH_KIND_FILE,
                    target_path: "../secret.yaml",
                    target_symbol: "",
                    last_known_hash: "",
                    auto_request_ticket: false,
                    enabled: true,
                },
                2_000,
            ),
            Err(ContractWatcherError::InvalidTargetPath(_))
        ));

        // 3. Create symbol subscription & duplicate rejection
        let sub = create_subscription(
            db.conn(),
            &NewContractSubscription {
                consumer_workspace_id: &consumer_id,
                provider_workspace_id: &provider_id,
                watch_kind: WATCH_KIND_SYMBOL,
                target_path: "./src/api.rs",
                target_symbol: "create_order",
                last_known_hash: "hash-v1",
                auto_request_ticket: true,
                enabled: true,
            },
            3_000,
        )
        .unwrap();
        assert_eq!(sub.target_path, "src/api.rs");
        assert_eq!(sub.target_symbol, "create_order");
        assert!(sub.auto_request_ticket);
        assert!(sub.enabled);

        assert_eq!(
            create_subscription(
                db.conn(),
                &NewContractSubscription {
                    consumer_workspace_id: &consumer_id,
                    provider_workspace_id: &provider_id,
                    watch_kind: WATCH_KIND_SYMBOL,
                    target_path: "src/api.rs",
                    target_symbol: "create_order",
                    last_known_hash: "hash-v1",
                    auto_request_ticket: false,
                    enabled: true,
                },
                3_100,
            )
            .unwrap_err(),
            ContractWatcherError::Duplicate
        );

        // 4. Lookup by provider+path, patch enabled=false excludes it
        let active = list_enabled_for_provider_path(db.conn(), &provider_id, "src/api.rs").unwrap();
        assert_eq!(active.len(), 1);
        let updated = update_subscription(
            db.conn(),
            &consumer_id,
            &sub.id,
            &ContractSubscriptionPatch {
                auto_request_ticket: Some(false),
                enabled: Some(false),
            },
            4_000,
        )
        .unwrap();
        assert!(!updated.enabled);
        assert!(!updated.auto_request_ticket);
        assert!(
            list_enabled_for_provider_path(db.conn(), &provider_id, "src/api.rs")
                .unwrap()
                .is_empty()
        );

        // 5. Record change event, list pending, ack, and verify delete cascades events
        update_last_known_hash(db.conn(), &sub.id, "hash-v2", 5_000).unwrap();
        let ev = record_change_event(
            db.conn(),
            &NewContractChangeEvent {
                subscription_id: &sub.id,
                consumer_workspace_id: &consumer_id,
                provider_workspace_id: &provider_id,
                watch_kind: WATCH_KIND_SYMBOL,
                target_path: "src/api.rs",
                target_symbol: "create_order",
                previous_hash: "hash-v1",
                new_hash: "hash-v2",
                created_ticket_id: Some("t_req_1"),
            },
            5_000,
        )
        .unwrap();
        assert_eq!(ev.state, "pending");
        assert_eq!(
            list_pending_events_for_consumer(db.conn(), &consumer_id, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ack_events(db.conn(), &consumer_id, std::slice::from_ref(&ev.id)).unwrap(),
            1
        );
        assert!(
            list_pending_events_for_consumer(db.conn(), &consumer_id, 10)
                .unwrap()
                .is_empty()
        );

        assert!(delete_subscription(db.conn(), &consumer_id, &sub.id).unwrap());
        assert!(
            list_recent_events_for_consumer(db.conn(), &consumer_id, 10)
                .unwrap()
                .is_empty()
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
