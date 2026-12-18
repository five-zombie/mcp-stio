//! Notification webhook configuration storage (F18: T-18.4).
//!
//! Signing secrets are stored exclusively in the AEAD-encrypted `secrets` table
//! (`owner_type = 'webhook'`, `name = 'signing_secret'`), never in the `webhooks` table.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;
use crate::secrets::{self, SecretOwnerType};

pub const WEBHOOK_SECRET_NAME: &str = "signing_secret";

pub const SUPPORTED_WEBHOOK_EVENTS: &[&str] = &[
    "workspace.error",
    "ticket.frozen",
    "ticket.emergency",
    "plan.promoted",
    "quota.exceeded",
    "session.circuit_tripped",
    "contract.upstream_changed",
    "*",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WebhookRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookError {
    InvalidEvents(String),
    NotFound,
    Db(String),
}

impl std::fmt::Display for WebhookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebhookError::InvalidEvents(m) => write!(f, "invalid webhook events: {m}"),
            WebhookError::NotFound => write!(f, "webhook not found"),
            WebhookError::Db(m) => write!(f, "webhook database failed: {m}"),
        }
    }
}

fn map_err(e: rusqlite::Error) -> WebhookError {
    WebhookError::Db(crate::db::map_sql_err(e, "webhooks").to_string())
}

pub fn normalize_events(events: &[String]) -> Result<Vec<String>, WebhookError> {
    if events.is_empty() {
        return Err(WebhookError::InvalidEvents(
            "at least one event is required".into(),
        ));
    }
    let mut out = Vec::with_capacity(events.len());
    for raw in events {
        let ev = raw.trim();
        if !SUPPORTED_WEBHOOK_EVENTS.contains(&ev) {
            return Err(WebhookError::InvalidEvents(format!(
                "unsupported event '{ev}'"
            )));
        }
        if !out.iter().any(|x| x == ev) {
            out.push(ev.to_string());
        }
    }
    Ok(out)
}

fn new_webhook_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    format!("wh-{}", hex::encode(bytes))
}

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<WebhookRecord> {
    let events_json: String = r.get(3)?;
    let events: Vec<String> = serde_json::from_str(&events_json).unwrap_or_default();
    Ok(WebhookRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        url: r.get(2)?,
        events,
        enabled: r.get::<_, i64>(4)? != 0,
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

pub fn create(
    conn: &Connection,
    workspace_id: Option<&str>,
    url: &str,
    events: &[String],
    enabled: bool,
    now: i64,
) -> Result<WebhookRecord, WebhookError> {
    let norm = normalize_events(events)?;
    let events_json = serde_json::to_string(&norm).map_err(|e| WebhookError::Db(e.to_string()))?;
    let id = new_webhook_id();
    conn.execute(
        "INSERT INTO webhooks (id, workspace_id, url, events_json, enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            workspace_id,
            url.trim(),
            events_json,
            i64::from(enabled),
            now,
            now
        ],
    )
    .map_err(map_err)?;
    Ok(WebhookRecord {
        id,
        workspace_id: workspace_id.map(str::to_string),
        url: url.trim().to_string(),
        events: norm,
        enabled,
        created_at: now,
        updated_at: now,
    })
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<WebhookRecord>, WebhookError> {
    conn.query_row(
        "SELECT id, workspace_id, url, events_json, enabled, created_at, updated_at
           FROM webhooks WHERE id = ?1",
        params![id],
        row_to_record,
    )
    .optional()
    .map_err(map_err)
}

pub fn list(
    conn: &Connection,
    workspace_id: Option<&str>,
) -> Result<Vec<WebhookRecord>, WebhookError> {
    let mut out = Vec::new();
    if let Some(ws) = workspace_id {
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, url, events_json, enabled, created_at, updated_at
                   FROM webhooks
                  WHERE workspace_id = ?1
                  ORDER BY created_at DESC, id ASC",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![ws], row_to_record)
            .map_err(map_err)?;
        for r in rows {
            out.push(r.map_err(map_err)?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, url, events_json, enabled, created_at, updated_at
                   FROM webhooks
                  ORDER BY created_at DESC, id ASC",
            )
            .map_err(map_err)?;
        let rows = stmt.query_map([], row_to_record).map_err(map_err)?;
        for r in rows {
            out.push(r.map_err(map_err)?);
        }
    }
    Ok(out)
}

pub fn update(
    conn: &Connection,
    id: &str,
    url: Option<&str>,
    events: Option<&[String]>,
    enabled: Option<bool>,
    now: i64,
) -> Result<WebhookRecord, WebhookError> {
    let mut rec = get(conn, id)?.ok_or(WebhookError::NotFound)?;
    if let Some(u) = url {
        rec.url = u.trim().to_string();
    }
    if let Some(evs) = events {
        rec.events = normalize_events(evs)?;
    }
    if let Some(en) = enabled {
        rec.enabled = en;
    }
    rec.updated_at = now;
    let events_json =
        serde_json::to_string(&rec.events).map_err(|e| WebhookError::Db(e.to_string()))?;
    conn.execute(
        "UPDATE webhooks
            SET url = ?2, events_json = ?3, enabled = ?4, updated_at = ?5
          WHERE id = ?1",
        params![
            rec.id,
            rec.url,
            events_json,
            i64::from(rec.enabled),
            rec.updated_at
        ],
    )
    .map_err(map_err)?;
    Ok(rec)
}

/// Delete a webhook and its encrypted signing secret atomically.
pub fn delete_with_secret(conn: &Connection, id: &str) -> Result<bool, WebhookError> {
    let tx_err = |e: DbError| WebhookError::Db(e.to_string());
    conn.execute("BEGIN IMMEDIATE;", [])
        .map_err(|e| tx_err(crate::db::map_sql_err(e, "webhooks")))?;
    let step = (|| -> Result<bool, WebhookError> {
        let _deleted_secret =
            secrets::delete_secret(conn, SecretOwnerType::Webhook, id, WEBHOOK_SECRET_NAME)
                .map_err(|e| WebhookError::Db(e.to_string()))?;
        let n = conn
            .execute("DELETE FROM webhooks WHERE id = ?1", params![id])
            .map_err(map_err)?;
        Ok(n > 0)
    })();
    match step {
        Ok(deleted) => {
            conn.execute("COMMIT;", []).map_err(map_err)?;
            Ok(deleted)
        }
        Err(e) => {
            // Best-effort rollback on already-failed transaction.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Return all enabled webhooks matching `event` (workspace-specific for `workspace_id` or system-wide).
pub fn list_matching_event(
    conn: &Connection,
    workspace_id: Option<&str>,
    event: &str,
) -> Result<Vec<WebhookRecord>, WebhookError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, url, events_json, enabled, created_at, updated_at
               FROM webhooks
              WHERE enabled = 1
                AND (workspace_id IS NULL OR workspace_id = ?1)
              ORDER BY created_at ASC, id ASC",
        )
        .map_err(map_err)?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_record)
        .map_err(map_err)?;
    let mut out = Vec::new();
    for r in rows {
        let rec = r.map_err(map_err)?;
        if rec.events.iter().any(|e| e == "*" || e == event) {
            out.push(rec);
        }
    }
    Ok(out)
}
