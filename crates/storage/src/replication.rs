//! Cross-machine encrypted state replication & delta sync (F21: T-21.2).
//!
//! Exports and applies AEAD-encrypted (`XChaCha20-Poly1305` + `Argon2id` KDF)
//! delta bundles containing:
//! - Non-secret workspace configurations (never `master.key`, tokens, OAuth secrets,
//!   tunnel secrets, or local `project_dir` paths)
//! - Built-in workspace template preset metadata
//! - Project & global Markdown memories (`FR-10`)
//!
//! Conflict detection is deterministic (`unchanged`, `fast_forward`, `conflict`) with
//! explicit resolution strategies (`preview`, `prefer_local`, `prefer_remote`,
//! `abort_on_conflict`). All mutations execute inside a single `BEGIN IMMEDIATE`
//! SQLite transaction.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::db::SCHEMA_EPOCH;
use crate::memories::{self, SCOPE_GLOBAL, SCOPE_PROJECT};
use crate::workspaces::{self, WORKSPACE_TEMPLATES, Workspace};

pub const REPLICATION_FORMAT_VERSION: u32 = 1;
pub const REPLICATION_CIPHER: &str = "xchacha20poly1305";
pub const REPLICATION_KDF: &str = "argon2id-v1";
const KDF_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const MIN_SYNC_KEY_LEN: usize = 8;

/// Explicit conflict resolution strategy for cross-machine replication apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictStrategy {
    Preview,
    PreferLocal,
    PreferRemote,
    AbortOnConflict,
}

impl ConflictStrategy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "preview" => Some(Self::Preview),
            "prefer_local" | "local" => Some(Self::PreferLocal),
            "prefer_remote" | "remote" => Some(Self::PreferRemote),
            "abort_on_conflict" | "abort" => Some(Self::AbortOnConflict),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::PreferLocal => "prefer_local",
            Self::PreferRemote => "prefer_remote",
            Self::AbortOnConflict => "abort_on_conflict",
        }
    }
}

/// Deterministic per-entity sync status comparing local DB against remote delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitySyncStatus {
    Unchanged,
    FastForward,
    Conflict,
}

/// Action taken (or planned in preview) for a single replicated entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityAction {
    Skip,
    Create,
    Update,
    KeepLocal,
    OverwriteRemote,
    Aborted,
}

/// AEAD-encrypted replication envelope safe for cross-machine transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationEnvelope {
    pub format_version: u32,
    pub schema_epoch: String,
    pub source_machine_id: String,
    pub created_at: i64,
    pub since_ts: i64,
    pub cipher: String,
    pub kdf: String,
    pub kdf_salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Non-secret workspace configuration delta entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDelta {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub host: String,
    pub preferred_port: Option<i64>,
    pub mcp_name: String,
    pub mcp_version: String,
    pub mcp_instructions: String,
    pub auth_mode: String,
    pub enabled: bool,
    pub auto_start: bool,
    pub maintenance: bool,
    pub symbol_source: String,
    pub ignored_paths_json: String,
    pub response_headers_json: String,
    pub require_headers_json: String,
    pub cors_json: String,
    pub require_plan_approval: bool,
    #[serde(default = "default_knowledge_dir")]
    pub knowledge_dir: String,
    pub updated_at: i64,
    pub content_hash: String,
}

fn default_knowledge_dir() -> String {
    crate::workspaces::DEFAULT_KNOWLEDGE_DIR.to_string()
}

/// Template preset metadata snapshot (non-secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePresetMeta {
    pub id: String,
    pub title: String,
    pub description: String,
    pub default_auth_mode: String,
    pub default_symbol_source: String,
    pub require_plan_approval: bool,
    pub ignored_paths: Vec<String>,
    pub mcp_instructions: String,
    pub default_max_tool_calls_per_minute: u64,
    pub content_hash: String,
}

/// Project or global Markdown memory delta entry (`FR-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryDelta {
    pub scope: String,
    pub workspace_slug: Option<String>,
    pub name: String,
    pub content: String,
    pub read_only: bool,
    pub ignored: bool,
    pub updated_at: i64,
    pub content_hash: String,
}

/// Decrypted replication delta payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationPayload {
    pub workspaces: Vec<WorkspaceDelta>,
    pub templates: Vec<TemplatePresetMeta>,
    pub memories: Vec<MemoryDelta>,
}

/// Summary returned alongside an exported envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSummary {
    pub source_machine_id: String,
    pub created_at: i64,
    pub since_ts: i64,
    pub workspaces_exported: usize,
    pub templates_exported: usize,
    pub memories_exported: usize,
}

/// Single entity comparison / apply entry in a replication report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitySyncItem {
    pub entity_type: String,
    pub key: String,
    pub status: EntitySyncStatus,
    pub action: EntityAction,
    pub local_hash: Option<String>,
    pub remote_hash: String,
    pub local_updated_at: Option<i64>,
    pub remote_updated_at: i64,
}

/// Report returned by `preview_replication` and `apply_replication`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationReport {
    pub strategy: ConflictStrategy,
    pub applied: bool,
    pub source_machine_id: String,
    pub created_at: i64,
    pub since_ts: i64,
    pub unchanged: usize,
    pub fast_forward: usize,
    pub conflicts: usize,
    pub templates_in_bundle: usize,
    pub items: Vec<EntitySyncItem>,
}

/// Typed replication error (never leaks passphrase or key material).
#[derive(Debug)]
pub enum ReplicationError {
    InvalidSyncKey(String),
    InvalidEnvelope(String),
    UnsupportedFormat { found: u32, expected: u32 },
    SchemaEpochMismatch { found: String, expected: String },
    AuthFailed,
    ConflictAborted(Box<ReplicationReport>),
    Db(String),
}

impl fmt::Display for ReplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyncKey(msg) => write!(f, "invalid replication sync key: {msg}"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid replication envelope: {msg}"),
            Self::UnsupportedFormat { found, expected } => {
                write!(
                    f,
                    "unsupported replication format_version {found} (expected {expected})"
                )
            }
            Self::SchemaEpochMismatch { found, expected } => {
                write!(
                    f,
                    "replication schema_epoch mismatch: bundle has '{found}', local expects '{expected}'"
                )
            }
            Self::AuthFailed => {
                write!(
                    f,
                    "replication decryption failed: wrong sync key or tampered envelope"
                )
            }
            Self::ConflictAborted(rep) => {
                write!(
                    f,
                    "replication aborted due to {} conflict(s) under abort_on_conflict strategy",
                    rep.conflicts
                )
            }
            Self::Db(msg) => write!(f, "replication database error: {msg}"),
        }
    }
}

impl std::error::Error for ReplicationError {}

// ---------------------------------------------------------------- crypto

fn derive_sync_key(
    sync_key: &str,
    salt: &[u8; KDF_SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ReplicationError> {
    if sync_key.len() < MIN_SYNC_KEY_LEN {
        return Err(ReplicationError::InvalidSyncKey(format!(
            "sync key must be at least {MIN_SYNC_KEY_LEN} characters"
        )));
    }
    // Lightweight, deterministic Argon2id KDF (16 MiB, 2 iterations, 1 lane) —
    // strong against offline brute-force while keeping CLI/API latency low.
    let params = Params::new(16 * 1024, 2, 1, Some(KEY_LEN))
        .map_err(|e| ReplicationError::InvalidSyncKey(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(sync_key.as_bytes(), salt, &mut out[..])
        .map_err(|e| ReplicationError::InvalidSyncKey(e.to_string()))?;
    Ok(out)
}

fn envelope_aad(
    format_version: u32,
    schema_epoch: &str,
    source_machine_id: &str,
    created_at: i64,
    since_ts: i64,
    kdf_salt: &str,
) -> Vec<u8> {
    format!(
        "mcp-studio-repl:v{format_version}:{schema_epoch}:{source_machine_id}:{created_at}:{since_ts}:{kdf_salt}"
    )
    .into_bytes()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------- hashing

pub fn workspace_content_hash(w: &Workspace) -> String {
    let canonical = serde_json::json!({
        "slug": w.slug,
        "title": w.title,
        "description": w.description,
        "host": w.host,
        "preferred_port": w.preferred_port,
        "mcp_name": w.mcp_name,
        "mcp_version": w.mcp_version,
        "mcp_instructions": w.mcp_instructions,
        "auth_mode": w.auth_mode,
        "enabled": w.enabled,
        "auto_start": w.auto_start,
        "maintenance": w.maintenance,
        "symbol_source": w.symbol_source,
        "ignored_paths_json": w.ignored_paths_json,
        "response_headers_json": w.response_headers_json,
        "require_headers_json": w.require_headers_json,
        "cors_json": w.cors_json,
        "require_plan_approval": w.require_plan_approval,
        "knowledge_dir": w.knowledge_dir,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

fn workspace_delta_from(w: &Workspace) -> WorkspaceDelta {
    WorkspaceDelta {
        slug: w.slug.clone(),
        title: w.title.clone(),
        description: w.description.clone(),
        host: w.host.clone(),
        preferred_port: w.preferred_port,
        mcp_name: w.mcp_name.clone(),
        mcp_version: w.mcp_version.clone(),
        mcp_instructions: w.mcp_instructions.clone(),
        auth_mode: w.auth_mode.clone(),
        enabled: w.enabled,
        auto_start: w.auto_start,
        maintenance: w.maintenance,
        symbol_source: w.symbol_source.clone(),
        ignored_paths_json: w.ignored_paths_json.clone(),
        response_headers_json: w.response_headers_json.clone(),
        require_headers_json: w.require_headers_json.clone(),
        cors_json: w.cors_json.clone(),
        require_plan_approval: w.require_plan_approval,
        knowledge_dir: w.knowledge_dir.clone(),
        updated_at: w.updated_at,
        content_hash: workspace_content_hash(w),
    }
}

pub fn memory_content_hash(
    scope: &str,
    workspace_slug: Option<&str>,
    name: &str,
    content: &str,
    read_only: bool,
    ignored: bool,
) -> String {
    let canonical = serde_json::json!({
        "scope": scope,
        "workspace_slug": workspace_slug,
        "name": name,
        "content": content,
        "read_only": read_only,
        "ignored": ignored,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

fn collect_template_presets() -> Vec<TemplatePresetMeta> {
    WORKSPACE_TEMPLATES
        .iter()
        .map(|t| {
            let ignored: Vec<String> = t.ignored_paths.iter().map(|s| (*s).to_string()).collect();
            let canonical = serde_json::json!({
                "id": t.id,
                "title": t.title,
                "description": t.description,
                "default_auth_mode": t.default_auth_mode,
                "default_symbol_source": t.default_symbol_source,
                "require_plan_approval": t.require_plan_approval,
                "ignored_paths": ignored,
                "mcp_instructions": t.mcp_instructions,
                "default_max_tool_calls_per_minute": t.default_max_tool_calls_per_minute,
            });
            TemplatePresetMeta {
                id: t.id.to_string(),
                title: t.title.to_string(),
                description: t.description.to_string(),
                default_auth_mode: t.default_auth_mode.to_string(),
                default_symbol_source: t.default_symbol_source.to_string(),
                require_plan_approval: t.require_plan_approval,
                ignored_paths: ignored,
                mcp_instructions: t.mcp_instructions.to_string(),
                default_max_tool_calls_per_minute: t.default_max_tool_calls_per_minute,
                content_hash: sha256_hex(canonical.to_string().as_bytes()),
            }
        })
        .collect()
}

// ---------------------------------------------------------------- export / decrypt

/// Export an AEAD-encrypted replication delta bundle containing non-secret
/// workspace configs, template preset metadata, and project/global memories (`FR-10`)
/// updated at or after `since_ts` (`0` exports all entities).
pub fn export_replication(
    conn: &Connection,
    sync_key: &str,
    source_machine_id: &str,
    since_ts: i64,
    now_ms: i64,
) -> Result<(ReplicationEnvelope, ExportSummary), ReplicationError> {
    let machine_id = source_machine_id.trim();
    if machine_id.is_empty() || machine_id.len() > 128 {
        return Err(ReplicationError::InvalidEnvelope(
            "source_machine_id must be 1..=128 characters".into(),
        ));
    }

    let all_workspaces = workspaces::list(conn).map_err(|e| ReplicationError::Db(e.to_string()))?;
    let mut slug_by_id = std::collections::HashMap::with_capacity(all_workspaces.len());
    let mut ws_deltas = Vec::new();
    for ws in &all_workspaces {
        slug_by_id.insert(ws.id.clone(), ws.slug.clone());
        if since_ts <= 0 || ws.updated_at >= since_ts {
            ws_deltas.push(workspace_delta_from(ws));
        }
    }
    ws_deltas.sort_by(|a, b| a.slug.cmp(&b.slug));

    let mut mem_deltas = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT workspace_id, scope, name, content, read_only, ignored, updated_at
                   FROM project_memories
                  WHERE (?1 <= 0 OR updated_at >= ?1)
                  ORDER BY scope ASC, workspace_id ASC, name ASC",
            )
            .map_err(|e| ReplicationError::Db(e.to_string()))?;
        let rows = stmt
            .query_map(params![since_ts], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| ReplicationError::Db(e.to_string()))?;
        for row in rows {
            let (ws_id, scope, name, content, read_only, ignored, updated_at) =
                row.map_err(|e| ReplicationError::Db(e.to_string()))?;
            let ws_slug = match (scope.as_str(), ws_id.as_deref()) {
                (SCOPE_PROJECT, Some(wid)) => {
                    let Some(slug) = slug_by_id.get(wid) else {
                        continue;
                    };
                    Some(slug.clone())
                }
                (SCOPE_GLOBAL, _) => None,
                _ => continue,
            };
            let content_hash = memory_content_hash(
                &scope,
                ws_slug.as_deref(),
                &name,
                &content,
                read_only,
                ignored,
            );
            mem_deltas.push(MemoryDelta {
                scope,
                workspace_slug: ws_slug,
                name,
                content,
                read_only,
                ignored,
                updated_at,
                content_hash,
            });
        }
    }

    let templates = collect_template_presets();
    let summary = ExportSummary {
        source_machine_id: machine_id.to_string(),
        created_at: now_ms,
        since_ts,
        workspaces_exported: ws_deltas.len(),
        templates_exported: templates.len(),
        memories_exported: mem_deltas.len(),
    };

    let payload = ReplicationPayload {
        workspaces: ws_deltas,
        templates,
        memories: mem_deltas,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| ReplicationError::InvalidEnvelope(e.to_string()))?,
    );

    let mut salt = [0u8; KDF_SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce_bytes);

    let key = derive_sync_key(sync_key, &salt)?;
    let kdf_salt_hex = hex::encode(salt);
    let aad = envelope_aad(
        REPLICATION_FORMAT_VERSION,
        SCHEMA_EPOCH,
        machine_id,
        now_ms,
        since_ts,
        &kdf_salt_hex,
    );

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ReplicationError::AuthFailed)?;

    let envelope = ReplicationEnvelope {
        format_version: REPLICATION_FORMAT_VERSION,
        schema_epoch: SCHEMA_EPOCH.to_string(),
        source_machine_id: machine_id.to_string(),
        created_at: now_ms,
        since_ts,
        cipher: REPLICATION_CIPHER.to_string(),
        kdf: REPLICATION_KDF.to_string(),
        kdf_salt: kdf_salt_hex,
        nonce: hex::encode(nonce_bytes),
        ciphertext: hex::encode(ciphertext),
    };

    Ok((envelope, summary))
}

/// Decrypt and authenticate a [`ReplicationEnvelope`] using `sync_key`.
pub fn decrypt_envelope(
    envelope: &ReplicationEnvelope,
    sync_key: &str,
) -> Result<ReplicationPayload, ReplicationError> {
    if envelope.format_version != REPLICATION_FORMAT_VERSION {
        return Err(ReplicationError::UnsupportedFormat {
            found: envelope.format_version,
            expected: REPLICATION_FORMAT_VERSION,
        });
    }
    if envelope.schema_epoch != SCHEMA_EPOCH {
        return Err(ReplicationError::SchemaEpochMismatch {
            found: envelope.schema_epoch.clone(),
            expected: SCHEMA_EPOCH.to_string(),
        });
    }
    if envelope.cipher != REPLICATION_CIPHER || envelope.kdf != REPLICATION_KDF {
        return Err(ReplicationError::InvalidEnvelope(format!(
            "unsupported cipher/kdf '{}/{}'",
            envelope.cipher, envelope.kdf
        )));
    }

    let salt_vec = hex::decode(&envelope.kdf_salt)
        .map_err(|_| ReplicationError::InvalidEnvelope("invalid hex kdf_salt".into()))?;
    let salt: [u8; KDF_SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| ReplicationError::InvalidEnvelope("invalid kdf_salt length".into()))?;

    let nonce_vec = hex::decode(&envelope.nonce)
        .map_err(|_| ReplicationError::InvalidEnvelope("invalid hex nonce".into()))?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| ReplicationError::InvalidEnvelope("invalid nonce length".into()))?;

    let ct = hex::decode(&envelope.ciphertext)
        .map_err(|_| ReplicationError::InvalidEnvelope("invalid hex ciphertext".into()))?;

    let key = derive_sync_key(sync_key, &salt)?;
    let aad = envelope_aad(
        envelope.format_version,
        &envelope.schema_epoch,
        &envelope.source_machine_id,
        envelope.created_at,
        envelope.since_ts,
        &envelope.kdf_salt,
    );

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| ReplicationError::AuthFailed)?,
    );

    let payload: ReplicationPayload = serde_json::from_slice(&pt)
        .map_err(|e| ReplicationError::InvalidEnvelope(format!("corrupt payload json: {e}")))?;
    Ok(payload)
}

// ---------------------------------------------------------------- conflict classification

fn classify_entity(
    local_hash: Option<&str>,
    local_updated_at: Option<i64>,
    remote_hash: &str,
    remote_updated_at: i64,
    since_ts: i64,
) -> EntitySyncStatus {
    let Some(lh) = local_hash else {
        return EntitySyncStatus::FastForward;
    };
    if lh == remote_hash {
        return EntitySyncStatus::Unchanged;
    }
    let lts = local_updated_at.unwrap_or(0);
    if since_ts > 0 && lts <= since_ts && remote_updated_at > since_ts {
        EntitySyncStatus::FastForward
    } else {
        EntitySyncStatus::Conflict
    }
}

fn decide_action(
    existed_locally: bool,
    status: EntitySyncStatus,
    strategy: ConflictStrategy,
) -> EntityAction {
    match status {
        EntitySyncStatus::Unchanged => EntityAction::Skip,
        EntitySyncStatus::FastForward => match strategy {
            ConflictStrategy::Preview => {
                if existed_locally {
                    EntityAction::Update
                } else {
                    EntityAction::Create
                }
            }
            _ => {
                if existed_locally {
                    EntityAction::Update
                } else {
                    EntityAction::Create
                }
            }
        },
        EntitySyncStatus::Conflict => match strategy {
            ConflictStrategy::Preview => EntityAction::Skip,
            ConflictStrategy::PreferLocal => EntityAction::KeepLocal,
            ConflictStrategy::PreferRemote => EntityAction::OverwriteRemote,
            ConflictStrategy::AbortOnConflict => EntityAction::Aborted,
        },
    }
}

/// Preview the exact diff and conflicts of applying `envelope` without mutating SQLite.
pub fn preview_replication(
    conn: &Connection,
    envelope: &ReplicationEnvelope,
    sync_key: &str,
) -> Result<ReplicationReport, ReplicationError> {
    apply_replication(conn, envelope, sync_key, ConflictStrategy::Preview, 0)
}

/// Apply an encrypted replication delta bundle to the local SQLite database using
/// the specified [`ConflictStrategy`].
///
/// - `Preview`: decrypts and computes full diff/conflict report with zero writes.
/// - `AbortOnConflict`: returns `Err(ReplicationError::ConflictAborted(report))` with
///   zero writes if any entity has status `Conflict`.
/// - `PreferLocal` / `PreferRemote`: applies all non-conflicting and resolved entries
///   atomically in a single `BEGIN IMMEDIATE` transaction.
pub fn apply_replication(
    conn: &Connection,
    envelope: &ReplicationEnvelope,
    sync_key: &str,
    strategy: ConflictStrategy,
    now_ms: i64,
) -> Result<ReplicationReport, ReplicationError> {
    let payload = decrypt_envelope(envelope, sync_key)?;

    // Plan phase (read-only) — classify every workspace and memory entry.
    let mut items = Vec::with_capacity(payload.workspaces.len() + payload.memories.len());
    let mut unchanged = 0usize;
    let mut fast_forward = 0usize;
    let mut conflicts = 0usize;

    let mut ws_plans: Vec<(
        &WorkspaceDelta,
        Option<Workspace>,
        EntitySyncStatus,
        EntityAction,
    )> = Vec::with_capacity(payload.workspaces.len());
    for ws_delta in &payload.workspaces {
        let local = workspaces::get_by_slug(conn, &ws_delta.slug)
            .map_err(|e| ReplicationError::Db(e.to_string()))?;
        let local_hash = local.as_ref().map(workspace_content_hash);
        let local_ts = local.as_ref().map(|w| w.updated_at);
        let status = classify_entity(
            local_hash.as_deref(),
            local_ts,
            &ws_delta.content_hash,
            ws_delta.updated_at,
            envelope.since_ts,
        );
        let action = decide_action(local.is_some(), status, strategy);
        match status {
            EntitySyncStatus::Unchanged => unchanged += 1,
            EntitySyncStatus::FastForward => fast_forward += 1,
            EntitySyncStatus::Conflict => conflicts += 1,
        }
        items.push(EntitySyncItem {
            entity_type: "workspace".to_string(),
            key: ws_delta.slug.clone(),
            status,
            action,
            local_hash,
            remote_hash: ws_delta.content_hash.clone(),
            local_updated_at: local_ts,
            remote_updated_at: ws_delta.updated_at,
        });
        ws_plans.push((ws_delta, local, status, action));
    }

    let mut mem_plans: Vec<(&MemoryDelta, Option<String>, EntitySyncStatus, EntityAction)> =
        Vec::with_capacity(payload.memories.len());
    for mem_delta in &payload.memories {
        let (local_mem, local_ws_id) = if mem_delta.scope == SCOPE_GLOBAL {
            let m = memories::read(conn, "", SCOPE_GLOBAL, &mem_delta.name)
                .map_err(|e| ReplicationError::Db(e.to_string()))?;
            (m, None)
        } else if mem_delta.scope == SCOPE_PROJECT {
            let Some(ref slug) = mem_delta.workspace_slug else {
                return Err(ReplicationError::InvalidEnvelope(format!(
                    "project memory '{}' missing workspace_slug",
                    mem_delta.name
                )));
            };
            let ws_opt = workspaces::get_by_slug(conn, slug)
                .map_err(|e| ReplicationError::Db(e.to_string()))?;
            if let Some(ws) = ws_opt {
                let m = memories::read(conn, &ws.id, SCOPE_PROJECT, &mem_delta.name)
                    .map_err(|e| ReplicationError::Db(e.to_string()))?;
                (m, Some(ws.id))
            } else {
                (None, None)
            }
        } else {
            return Err(ReplicationError::InvalidEnvelope(format!(
                "invalid memory scope '{}'",
                mem_delta.scope
            )));
        };

        let local_hash = local_mem.as_ref().map(|m| {
            memory_content_hash(
                &m.scope,
                mem_delta.workspace_slug.as_deref(),
                &m.name,
                &m.content,
                m.read_only,
                m.ignored,
            )
        });
        let local_ts = local_mem.as_ref().map(|m| m.updated_at);
        let status = classify_entity(
            local_hash.as_deref(),
            local_ts,
            &mem_delta.content_hash,
            mem_delta.updated_at,
            envelope.since_ts,
        );
        let action = decide_action(local_mem.is_some(), status, strategy);
        match status {
            EntitySyncStatus::Unchanged => unchanged += 1,
            EntitySyncStatus::FastForward => fast_forward += 1,
            EntitySyncStatus::Conflict => conflicts += 1,
        }
        let key = match &mem_delta.workspace_slug {
            Some(slug) => format!("{slug}:{}", mem_delta.name),
            None => format!("global/{}", mem_delta.name),
        };
        items.push(EntitySyncItem {
            entity_type: "memory".to_string(),
            key,
            status,
            action,
            local_hash,
            remote_hash: mem_delta.content_hash.clone(),
            local_updated_at: local_ts,
            remote_updated_at: mem_delta.updated_at,
        });
        mem_plans.push((mem_delta, local_ws_id, status, action));
    }

    let report = ReplicationReport {
        strategy,
        applied: strategy != ConflictStrategy::Preview,
        source_machine_id: envelope.source_machine_id.clone(),
        created_at: envelope.created_at,
        since_ts: envelope.since_ts,
        unchanged,
        fast_forward,
        conflicts,
        templates_in_bundle: payload.templates.len(),
        items,
    };

    if strategy == ConflictStrategy::Preview {
        return Ok(report);
    }
    if strategy == ConflictStrategy::AbortOnConflict && conflicts > 0 {
        let mut aborted_report = report;
        aborted_report.applied = false;
        return Err(ReplicationError::ConflictAborted(Box::new(aborted_report)));
    }

    // Apply phase inside a single atomic transaction.
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| ReplicationError::Db(e.to_string()))?;

    let apply_res: Result<(), ReplicationError> = (|| {
        let effective_now = if now_ms > 0 {
            now_ms
        } else {
            envelope.created_at
        };

        // 1. Apply workspace deltas first so project memories can resolve newly created workspaces.
        for (ws_delta, local_opt, _status, action) in &ws_plans {
            match action {
                EntityAction::Create => {
                    let ws_id = format!("ws-{}", crate::accounts::new_id());
                    let host = if ws_delta.host.trim().is_empty() {
                        mcp_studio_core::DEFAULT_BIND_HOST
                    } else {
                        ws_delta.host.trim()
                    };
                    let sym_src = if ws_delta.symbol_source.trim().is_empty() {
                        "auto"
                    } else {
                        ws_delta.symbol_source.trim()
                    };
                    let mcp_name = if ws_delta.mcp_name.trim().is_empty() {
                        ws_delta.title.trim()
                    } else {
                        ws_delta.mcp_name.trim()
                    };
                    let mcp_version = if ws_delta.mcp_version.trim().is_empty() {
                        "0.1.0"
                    } else {
                        ws_delta.mcp_version.trim()
                    };
                    let ignored_json = if ws_delta.ignored_paths_json.trim().is_empty() {
                        "[]"
                    } else {
                        ws_delta.ignored_paths_json.as_str()
                    };
                    let resp_headers = if ws_delta.response_headers_json.trim().is_empty() {
                        "{}"
                    } else {
                        ws_delta.response_headers_json.as_str()
                    };
                    let req_headers = if ws_delta.require_headers_json.trim().is_empty() {
                        "[]"
                    } else {
                        ws_delta.require_headers_json.as_str()
                    };
                    let cors_json = if ws_delta.cors_json.trim().is_empty() {
                        "{}"
                    } else {
                        ws_delta.cors_json.as_str()
                    };

                    let kdir = crate::workspaces::normalize_knowledge_dir(&ws_delta.knowledge_dir)
                        .unwrap_or_else(|_| crate::workspaces::DEFAULT_KNOWLEDGE_DIR.to_string());
                    conn.execute(
                        "INSERT INTO workspaces (
                            id, slug, title, description, project_dir, host, preferred_port,
                            mcp_name, mcp_version, mcp_instructions, auth_mode, enabled,
                            auto_start, maintenance, symbol_source, require_plan_approval,
                            knowledge_dir, created_at, updated_at
                         ) VALUES (
                            ?1, ?2, ?3, ?4, '', ?5, ?6,
                            ?7, ?8, ?9, ?10, ?11,
                            ?12, ?13, ?14, ?15,
                            ?16, ?17, ?18
                         )",
                        params![
                            ws_id,
                            ws_delta.slug.trim(),
                            ws_delta.title.trim(),
                            ws_delta.description.trim(),
                            host,
                            ws_delta.preferred_port,
                            mcp_name,
                            mcp_version,
                            ws_delta.mcp_instructions.trim(),
                            ws_delta.auth_mode,
                            i64::from(ws_delta.enabled),
                            i64::from(ws_delta.auto_start),
                            i64::from(ws_delta.maintenance),
                            sym_src,
                            i64::from(ws_delta.require_plan_approval),
                            kdir,
                            effective_now,
                            ws_delta.updated_at,
                        ],
                    )
                    .map_err(|e| ReplicationError::Db(e.to_string()))?;

                    conn.execute(
                        "INSERT INTO workspace_http_policy (
                            workspace_id, ignored_paths_json, response_headers_json,
                            require_headers_json, cors_json, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            ws_id,
                            ignored_json,
                            resp_headers,
                            req_headers,
                            cors_json,
                            ws_delta.updated_at,
                        ],
                    )
                    .map_err(|e| ReplicationError::Db(e.to_string()))?;

                    conn.execute(
                        "INSERT INTO workspace_runtime (
                            workspace_id, status, actual_port, pid, started_at, last_error, updated_at
                         ) VALUES (?1, 'stopped', NULL, NULL, NULL, NULL, ?2)",
                        params![ws_id, effective_now],
                    )
                    .map_err(|e| ReplicationError::Db(e.to_string()))?;
                }
                EntityAction::Update | EntityAction::OverwriteRemote => {
                    if let Some(local) = local_opt {
                        let kdir =
                            crate::workspaces::normalize_knowledge_dir(&ws_delta.knowledge_dir)
                                .unwrap_or_else(|_| {
                                    crate::workspaces::DEFAULT_KNOWLEDGE_DIR.to_string()
                                });
                        // Preserve local `project_dir` (machine-local filesystem path).
                        conn.execute(
                            "UPDATE workspaces
                                SET title = ?2,
                                    description = ?3,
                                    host = ?4,
                                    preferred_port = ?5,
                                    mcp_name = ?6,
                                    mcp_version = ?7,
                                    mcp_instructions = ?8,
                                    auth_mode = ?9,
                                    enabled = ?10,
                                    auto_start = ?11,
                                    maintenance = ?12,
                                    symbol_source = ?13,
                                    require_plan_approval = ?14,
                                    knowledge_dir = ?15,
                                    updated_at = ?16
                              WHERE id = ?1",
                            params![
                                local.id,
                                ws_delta.title,
                                ws_delta.description,
                                ws_delta.host,
                                ws_delta.preferred_port,
                                ws_delta.mcp_name,
                                ws_delta.mcp_version,
                                ws_delta.mcp_instructions,
                                ws_delta.auth_mode,
                                i64::from(ws_delta.enabled),
                                i64::from(ws_delta.auto_start),
                                i64::from(ws_delta.maintenance),
                                ws_delta.symbol_source,
                                i64::from(ws_delta.require_plan_approval),
                                kdir,
                                ws_delta.updated_at,
                            ],
                        )
                        .map_err(|e| ReplicationError::Db(e.to_string()))?;

                        conn.execute(
                            "INSERT INTO workspace_http_policy (
                                workspace_id, ignored_paths_json, response_headers_json,
                                require_headers_json, cors_json, updated_at
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                             ON CONFLICT(workspace_id) DO UPDATE SET
                                ignored_paths_json = excluded.ignored_paths_json,
                                response_headers_json = excluded.response_headers_json,
                                require_headers_json = excluded.require_headers_json,
                                cors_json = excluded.cors_json,
                                updated_at = excluded.updated_at",
                            params![
                                local.id,
                                ws_delta.ignored_paths_json,
                                ws_delta.response_headers_json,
                                ws_delta.require_headers_json,
                                ws_delta.cors_json,
                                ws_delta.updated_at,
                            ],
                        )
                        .map_err(|e| ReplicationError::Db(e.to_string()))?;
                    }
                }
                EntityAction::Skip | EntityAction::KeepLocal | EntityAction::Aborted => {}
            }
        }

        // 2. Apply memory deltas.
        for (mem_delta, pre_ws_id, _status, action) in &mem_plans {
            match action {
                EntityAction::Create | EntityAction::Update | EntityAction::OverwriteRemote => {
                    let ws_id = if mem_delta.scope == SCOPE_GLOBAL {
                        String::new()
                    } else if let Some(existing_id) = pre_ws_id {
                        existing_id.clone()
                    } else {
                        let slug = mem_delta.workspace_slug.as_deref().unwrap_or("");
                        let ws = workspaces::get_by_slug(conn, slug)
                            .map_err(|e| ReplicationError::Db(e.to_string()))?
                            .ok_or_else(|| {
                                ReplicationError::InvalidEnvelope(format!(
                                    "memory '{}' references missing workspace slug '{slug}'",
                                    mem_delta.name
                                ))
                            })?;
                        ws.id
                    };

                    let written = memories::write(
                        conn,
                        &ws_id,
                        &mem_delta.scope,
                        &mem_delta.name,
                        &mem_delta.content,
                        true,
                        mem_delta.updated_at,
                    )
                    .map_err(|e| ReplicationError::Db(e.to_string()))?;

                    conn.execute(
                        "UPDATE project_memories
                            SET read_only = ?2,
                                ignored = ?3,
                                updated_at = ?4
                          WHERE id = ?1",
                        params![
                            written.id,
                            i64::from(mem_delta.read_only),
                            i64::from(mem_delta.ignored),
                            mem_delta.updated_at,
                        ],
                    )
                    .map_err(|e| ReplicationError::Db(e.to_string()))?;
                }
                EntityAction::Skip | EntityAction::KeepLocal | EntityAction::Aborted => {}
            }
        }

        Ok(())
    })();

    match apply_res {
        Ok(()) => {
            conn.execute_batch("COMMIT")
                .map_err(|e| ReplicationError::Db(e.to_string()))?;
            Ok(report)
        }
        Err(e) => {
            // Best-effort rollback after transaction error.
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Optional helper: look up a memory's `updated_at` by scope/key (used in tests/diagnostics).
pub fn latest_replication_watermark(conn: &Connection) -> Result<i64, ReplicationError> {
    let ws_max: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(updated_at), 0) FROM workspaces",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ReplicationError::Db(e.to_string()))?
        .unwrap_or(0);
    let mem_max: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(updated_at), 0) FROM project_memories",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ReplicationError::Db(e.to_string()))?
        .unwrap_or(0);
    Ok(ws_max.max(mem_max))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};
    use crate::workspaces::NewWorkspace;

    fn fresh_db(tag: &str) -> (Db, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-repl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let backups = dir.join("backups");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &backups, 1_000).unwrap();
        (db, dir)
    }

    fn seed_ws(conn: &Connection, slug: &str, title: &str, now: i64) -> Workspace {
        workspaces::create(
            conn,
            &NewWorkspace {
                slug: slug.into(),
                title: title.into(),
                description: "desc".into(),
                project_dir: "/local/machine-a/proj".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: format!("mcp-{slug}"),
                mcp_version: "0.1.0".into(),
                mcp_instructions: "Follow rules".into(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap()
    }

    #[test]
    fn f21_t2_export_preview_apply_idempotent_and_tamper_rejected() {
        let (db_a, dir_a) = fresh_db("machine-a");
        let (db_b, dir_b) = fresh_db("machine-b");

        let ws_a = seed_ws(db_a.conn(), "alpha-svc", "Alpha Service", 2_000);
        memories::write(
            db_a.conn(),
            &ws_a.id,
            SCOPE_PROJECT,
            "architecture/overview",
            "# Alpha Overview
Stateless core.",
            false,
            2_100,
        )
        .unwrap();
        memories::write(
            db_a.conn(),
            "",
            SCOPE_GLOBAL,
            "conventions",
            "# Global Conventions",
            false,
            2_200,
        )
        .unwrap();

        let sync_key = "shared-sync-passphrase-2026!";
        let (envelope, summary) =
            export_replication(db_a.conn(), sync_key, "machine-a", 0, 2_500).unwrap();
        assert_eq!(summary.workspaces_exported, 1);
        assert_eq!(summary.memories_exported, 2);
        assert_eq!(summary.templates_exported, WORKSPACE_TEMPLATES.len());

        // Ciphertext must not contain plaintext secrets or local paths.
        assert!(!envelope.ciphertext.contains("Alpha Service"));
        assert!(!envelope.ciphertext.contains("/local/machine-a/proj"));

        // Wrong sync key fails AEAD authentication.
        assert!(matches!(
            preview_replication(db_b.conn(), &envelope, "wrong-sync-passphrase!"),
            Err(ReplicationError::AuthFailed)
        ));

        // Tampering with envelope header (AAD) fails AEAD authentication.
        let mut tampered_aad = envelope.clone();
        tampered_aad.source_machine_id = "evil-machine".into();
        assert!(matches!(
            preview_replication(db_b.conn(), &tampered_aad, sync_key),
            Err(ReplicationError::AuthFailed)
        ));

        // Preview on machine B reports fast-forward for 1 workspace + 2 memories, with zero writes.
        let prev = preview_replication(db_b.conn(), &envelope, sync_key).unwrap();
        assert!(!prev.applied);
        assert_eq!(prev.fast_forward, 3);
        assert_eq!(prev.conflicts, 0);
        assert!(
            workspaces::get_by_slug(db_b.conn(), "alpha-svc")
                .unwrap()
                .is_none()
        );

        // Apply on machine B creates workspace (without machine A's local project_dir) + memories.
        let applied = apply_replication(
            db_b.conn(),
            &envelope,
            sync_key,
            ConflictStrategy::AbortOnConflict,
            3_000,
        )
        .unwrap();
        assert!(applied.applied);
        assert_eq!(applied.fast_forward, 3);
        let ws_b = workspaces::get_by_slug(db_b.conn(), "alpha-svc")
            .unwrap()
            .unwrap();
        assert_eq!(ws_b.title, "Alpha Service");
        assert_eq!(ws_b.project_dir, "");
        let mem_b = memories::read(
            db_b.conn(),
            &ws_b.id,
            SCOPE_PROJECT,
            "architecture/overview",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            mem_b.content,
            "# Alpha Overview
Stateless core."
        );
        let gmem_b = memories::read(db_b.conn(), "", SCOPE_GLOBAL, "conventions")
            .unwrap()
            .unwrap();
        assert_eq!(gmem_b.content, "# Global Conventions");

        // Re-applying the exact same envelope is idempotent (all unchanged).
        let replay = apply_replication(
            db_b.conn(),
            &envelope,
            sync_key,
            ConflictStrategy::AbortOnConflict,
            3_500,
        )
        .unwrap();
        assert_eq!(replay.unchanged, 3);
        assert_eq!(replay.fast_forward, 0);
        assert_eq!(replay.conflicts, 0);

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn f21_t2_conflict_strategies_abort_prefer_local_and_prefer_remote() {
        let (db_a, dir_a) = fresh_db("conflict-a");
        let (db_b, dir_b) = fresh_db("conflict-b");
        let sync_key = "conflict-test-sync-key-99";

        // Both machines start from synced state at t=2000.
        let ws_a = seed_ws(db_a.conn(), "shared-ws", "Initial Title", 2_000);
        memories::write(
            db_a.conn(),
            &ws_a.id,
            SCOPE_PROJECT,
            "notes",
            "v1",
            false,
            2_000,
        )
        .unwrap();
        let (init_env, _) =
            export_replication(db_a.conn(), sync_key, "machine-a", 0, 2_000).unwrap();
        apply_replication(
            db_b.conn(),
            &init_env,
            sync_key,
            ConflictStrategy::AbortOnConflict,
            2_050,
        )
        .unwrap();

        // Both machines edit `notes` independently after watermark t=2000 -> conflict!
        let ws_b = workspaces::get_by_slug(db_b.conn(), "shared-ws")
            .unwrap()
            .unwrap();
        memories::write(
            db_a.conn(),
            &ws_a.id,
            SCOPE_PROJECT,
            "notes",
            "remote-v2",
            false,
            3_000,
        )
        .unwrap();
        memories::write(
            db_b.conn(),
            &ws_b.id,
            SCOPE_PROJECT,
            "notes",
            "local-v2",
            false,
            3_100,
        )
        .unwrap();

        let (delta_env, _) =
            export_replication(db_a.conn(), sync_key, "machine-a", 2_500, 3_200).unwrap();

        // 1. abort_on_conflict rejects and keeps local state untouched.
        let abort_err = apply_replication(
            db_b.conn(),
            &delta_env,
            sync_key,
            ConflictStrategy::AbortOnConflict,
            3_300,
        )
        .unwrap_err();
        assert!(matches!(abort_err, ReplicationError::ConflictAborted(_)));
        assert_eq!(
            memories::read(db_b.conn(), &ws_b.id, SCOPE_PROJECT, "notes")
                .unwrap()
                .unwrap()
                .content,
            "local-v2"
        );

        // 2. prefer_local keeps local-v2.
        let keep_rep = apply_replication(
            db_b.conn(),
            &delta_env,
            sync_key,
            ConflictStrategy::PreferLocal,
            3_400,
        )
        .unwrap();
        assert_eq!(keep_rep.conflicts, 1);
        assert_eq!(keep_rep.items[0].action, EntityAction::KeepLocal);
        assert_eq!(
            memories::read(db_b.conn(), &ws_b.id, SCOPE_PROJECT, "notes")
                .unwrap()
                .unwrap()
                .content,
            "local-v2"
        );

        // 3. prefer_remote overwrites with remote-v2.
        let over_rep = apply_replication(
            db_b.conn(),
            &delta_env,
            sync_key,
            ConflictStrategy::PreferRemote,
            3_500,
        )
        .unwrap();
        assert_eq!(over_rep.conflicts, 1);
        assert_eq!(over_rep.items[0].action, EntityAction::OverwriteRemote);
        assert_eq!(
            memories::read(db_b.conn(), &ws_b.id, SCOPE_PROJECT, "notes")
                .unwrap()
                .unwrap()
                .content,
            "remote-v2"
        );

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }
}
