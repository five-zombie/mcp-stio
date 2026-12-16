//! Agent Support GitHub App bot configuration repository (`AS-A.1`).
//!
//! Stores singleton configuration in `agent_support_config` (`id = 1`).
//! The GitHub App private key PEM is AEAD-encrypted (`XChaCha20-Poly1305`) using
//! the external master key with AAD `agent_support:global:private_key` and is
//! never exposed in plaintext through view structs or serialization.

use std::fmt;

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::db::map_sql_err;
use crate::secrets::{self, KEY_LEN};

pub const PROVIDER_GITHUB_APP: &str = "github_app";
pub const AGENT_SUPPORT_AAD: &[u8] = b"agent_support:global:private_key";
pub const PRIVATE_KEY_MASKED_LABEL: &str = "•••••••• (PEM configured)";

pub const MAX_ALLOWED_REPOS: usize = 100;
pub const MAX_DEFAULT_LABELS: usize = 20;
pub const MAX_LABEL_LEN: usize = 50;
pub const MAX_PRIVATE_KEY_BYTES: usize = 32 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum AgentSupportError {
    Invalid(String),
    Crypto,
    Db(String),
}

impl fmt::Display for AgentSupportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentSupportError::Invalid(m) => write!(f, "{m}"),
            AgentSupportError::Crypto => {
                write!(f, "failed to encrypt or decrypt agent support private key")
            }
            AgentSupportError::Db(m) => write!(f, "database error: {m}"),
        }
    }
}

impl std::error::Error for AgentSupportError {}

fn map_db(e: rusqlite::Error) -> AgentSupportError {
    AgentSupportError::Db(map_sql_err(e, "agent_support_config").to_string())
}

/// Public masked view of `agent_support_config`. Never carries plaintext or ciphertext key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentSupportConfigView {
    pub enabled: bool,
    pub provider: String,
    pub app_id: String,
    pub installation_id: String,
    pub has_private_key: bool,
    pub private_key_masked: Option<String>,
    pub allowed_repos: Vec<String>,
    pub default_labels: Vec<String>,
    pub updated_at: i64,
}

impl Default for AgentSupportConfigView {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: PROVIDER_GITHUB_APP.to_string(),
            app_id: String::new(),
            installation_id: String::new(),
            has_private_key: false,
            private_key_masked: None,
            allowed_repos: Vec::new(),
            default_labels: Vec::new(),
            updated_at: 0,
        }
    }
}

/// Validated input for creating/updating the singleton `agent_support_config`.
pub struct AgentSupportConfigInput {
    pub enabled: bool,
    pub provider: String,
    pub app_id: String,
    pub installation_id: String,
    /// Write-only PEM private key; `None` keeps existing encrypted key unless `clear_private_key` is true.
    pub private_key_pem: Option<String>,
    pub clear_private_key: bool,
    pub allowed_repos: Vec<String>,
    pub default_labels: Vec<String>,
}

impl fmt::Debug for AgentSupportConfigInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSupportConfigInput")
            .field("enabled", &self.enabled)
            .field("provider", &self.provider)
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_private_key", &self.clear_private_key)
            .field("allowed_repos", &self.allowed_repos)
            .field("default_labels", &self.default_labels)
            .finish()
    }
}

/// Validate a GitHub repository slug in strict `owner/repo` format.
pub fn validate_repo_slug(raw: &str) -> Result<String, AgentSupportError> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(AgentSupportError::Invalid(format!(
            "invalid repository '{trimmed}': expected 'owner/repo'"
        )));
    };
    if repo.contains('/') {
        return Err(AgentSupportError::Invalid(format!(
            "invalid repository '{trimmed}': expected exactly 'owner/repo'"
        )));
    }
    if owner.is_empty()
        || owner.len() > 39
        || owner.starts_with('-')
        || owner.ends_with('-')
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(AgentSupportError::Invalid(format!(
            "invalid repository owner '{owner}'"
        )));
    }
    if repo.is_empty()
        || repo.len() > 100
        || repo == "."
        || repo == ".."
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(AgentSupportError::Invalid(format!(
            "invalid repository name '{repo}'"
        )));
    }
    Ok(format!("{owner}/{repo}"))
}

/// Validate and normalize a GitHub App ID or Client ID (`iss` claim).
pub fn validate_app_id(raw: &str) -> Result<String, AgentSupportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(AgentSupportError::Invalid(
            "app_id must be 1..=64 ASCII alphanumeric characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate and normalize a numeric GitHub App Installation ID (used in REST path segments).
pub fn validate_installation_id(raw: &str) -> Result<String, AgentSupportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 20 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AgentSupportError::Invalid(
            "installation_id must be a positive numeric ID (1..=20 digits)".to_string(),
        ));
    }
    if trimmed.bytes().all(|b| b == b'0') {
        return Err(AgentSupportError::Invalid(
            "installation_id must be greater than zero".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate and normalize a list of repository allowlist slugs (`owner/repo`), deduplicated case-insensitively.
pub fn normalize_allowed_repos(raw: &[String]) -> Result<Vec<String>, AgentSupportError> {
    if raw.len() > MAX_ALLOWED_REPOS {
        return Err(AgentSupportError::Invalid(format!(
            "allowed_repos exceeds maximum of {MAX_ALLOWED_REPOS} entries"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.trim().is_empty() {
            continue;
        }
        let clean = validate_repo_slug(entry)?;
        if !out.iter().any(|e| e.eq_ignore_ascii_case(&clean)) {
            out.push(clean);
        }
    }
    Ok(out)
}

/// Validate and normalize issue label strings, deduplicated case-insensitively.
pub fn normalize_labels(
    raw: &[String],
    max_count: usize,
) -> Result<Vec<String>, AgentSupportError> {
    let mut out: Vec<String> = Vec::with_capacity(raw.len().min(max_count));
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_LABEL_LEN {
            return Err(AgentSupportError::Invalid(format!(
                "label '{trimmed}' exceeds maximum length of {MAX_LABEL_LEN} bytes"
            )));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(AgentSupportError::Invalid(
                "labels must not contain control characters".to_string(),
            ));
        }
        if !out.iter().any(|e| e.eq_ignore_ascii_case(trimmed)) {
            if out.len() >= max_count {
                return Err(AgentSupportError::Invalid(format!(
                    "labels exceed maximum of {max_count} entries"
                )));
            }
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

/// Basic PEM shape validation for private keys prior to encryption.
pub fn validate_private_key_pem_shape(raw: &str) -> Result<String, AgentSupportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AgentSupportError::Invalid(
            "private_key must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(AgentSupportError::Invalid(format!(
            "private_key exceeds maximum size of {MAX_PRIVATE_KEY_BYTES} bytes"
        )));
    }
    if !trimmed.contains("-----BEGIN ") || !trimmed.contains("-----END ") {
        return Err(AgentSupportError::Invalid(
            "private_key must be a valid PEM-encoded RSA private key".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

struct AgentSupportRow {
    enabled: i64,
    provider: String,
    app_id: String,
    installation_id: String,
    encrypted_private_key: Option<Vec<u8>>,
    allowed_repos_json: String,
    default_labels_json: String,
    updated_at: i64,
}

/// Read the masked singleton `agent_support_config` view.
pub fn get_config_view(conn: &Connection) -> Result<AgentSupportConfigView, AgentSupportError> {
    let row: Option<AgentSupportRow> = conn
        .query_row(
            "SELECT enabled, provider, app_id, installation_id, encrypted_private_key,
                    allowed_repos_json, default_labels_json, updated_at
               FROM agent_support_config
              WHERE id = 1",
            [],
            |r| {
                Ok(AgentSupportRow {
                    enabled: r.get(0)?,
                    provider: r.get(1)?,
                    app_id: r.get(2)?,
                    installation_id: r.get(3)?,
                    encrypted_private_key: r.get(4)?,
                    allowed_repos_json: r.get(5)?,
                    default_labels_json: r.get(6)?,
                    updated_at: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(map_db)?;

    let Some(row) = row else {
        return Ok(AgentSupportConfigView::default());
    };

    let has_private_key = row
        .encrypted_private_key
        .as_ref()
        .is_some_and(|blob| !blob.is_empty());
    let allowed_repos: Vec<String> =
        serde_json::from_str(&row.allowed_repos_json).unwrap_or_default();
    let default_labels: Vec<String> =
        serde_json::from_str(&row.default_labels_json).unwrap_or_default();

    Ok(AgentSupportConfigView {
        enabled: row.enabled != 0,
        provider: row.provider,
        app_id: row.app_id,
        installation_id: row.installation_id,
        has_private_key,
        private_key_masked: has_private_key.then(|| PRIVATE_KEY_MASKED_LABEL.to_string()),
        allowed_repos,
        default_labels,
        updated_at: row.updated_at,
    })
}

/// Validate and persist `agent_support_config`, encrypting any supplied private key with `master_key`.
pub fn save_config(
    conn: &Connection,
    master_key: &[u8; KEY_LEN],
    input: &AgentSupportConfigInput,
    now: i64,
) -> Result<AgentSupportConfigView, AgentSupportError> {
    let provider = input.provider.trim().to_ascii_lowercase();
    let provider = if provider.is_empty() {
        PROVIDER_GITHUB_APP.to_string()
    } else if provider == PROVIDER_GITHUB_APP {
        provider
    } else {
        return Err(AgentSupportError::Invalid(format!(
            "unsupported provider '{provider}': expected '{PROVIDER_GITHUB_APP}'"
        )));
    };

    let app_id = validate_app_id(&input.app_id)?;
    let installation_id = validate_installation_id(&input.installation_id)?;
    let allowed_repos = normalize_allowed_repos(&input.allowed_repos)?;
    let default_labels = normalize_labels(&input.default_labels, MAX_DEFAULT_LABELS)?;

    let existing_blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT encrypted_private_key FROM agent_support_config WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?
        .flatten();

    let next_blob: Option<Vec<u8>> = if input.clear_private_key {
        None
    } else if let Some(ref raw_pem) = input.private_key_pem {
        let trimmed = raw_pem.trim();
        if trimmed.is_empty() {
            existing_blob
        } else {
            let valid_pem = validate_private_key_pem_shape(trimmed)?;
            let encrypted = secrets::encrypt(master_key, AGENT_SUPPORT_AAD, valid_pem.as_bytes())
                .map_err(|_| AgentSupportError::Crypto)?;
            Some(encrypted)
        }
    } else {
        existing_blob
    };

    if input.enabled {
        if app_id.is_empty() {
            return Err(AgentSupportError::Invalid(
                "app_id is required when Agent Support is enabled".to_string(),
            ));
        }
        if installation_id.is_empty() {
            return Err(AgentSupportError::Invalid(
                "installation_id is required when Agent Support is enabled".to_string(),
            ));
        }
        if next_blob.as_ref().is_none_or(Vec::is_empty) {
            return Err(AgentSupportError::Invalid(
                "private_key is required when Agent Support is enabled".to_string(),
            ));
        }
    }

    let allowed_repos_json =
        serde_json::to_string(&allowed_repos).map_err(|e| AgentSupportError::Db(e.to_string()))?;
    let default_labels_json =
        serde_json::to_string(&default_labels).map_err(|e| AgentSupportError::Db(e.to_string()))?;

    conn.execute(
        "INSERT INTO agent_support_config (
            id, enabled, provider, app_id, installation_id,
            encrypted_private_key, allowed_repos_json, default_labels_json, updated_at
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
            enabled               = excluded.enabled,
            provider              = excluded.provider,
            app_id                = excluded.app_id,
            installation_id       = excluded.installation_id,
            encrypted_private_key = excluded.encrypted_private_key,
            allowed_repos_json    = excluded.allowed_repos_json,
            default_labels_json   = excluded.default_labels_json,
            updated_at            = excluded.updated_at",
        params![
            i64::from(input.enabled),
            provider,
            app_id,
            installation_id,
            next_blob,
            allowed_repos_json,
            default_labels_json,
            now,
        ],
    )
    .map_err(map_db)?;

    get_config_view(conn)
}

/// Decrypt the stored GitHub App private key PEM into a zeroizing buffer for internal server use only.
pub fn load_decrypted_private_key(
    conn: &Connection,
    master_key: &[u8; KEY_LEN],
) -> Result<Option<Zeroizing<String>>, AgentSupportError> {
    let blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT encrypted_private_key FROM agent_support_config WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?
        .flatten();

    let Some(blob) = blob.filter(|b| !b.is_empty()) else {
        return Ok(None);
    };

    let pt = secrets::decrypt(master_key, AGENT_SUPPORT_AAD, &blob)
        .map_err(|_| AgentSupportError::Crypto)?;
    let pem = String::from_utf8(pt).map_err(|_| AgentSupportError::Crypto)?;
    Ok(Some(Zeroizing::new(pem)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;

    fn test_db(tag: &str) -> (std::path::PathBuf, Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-agent-support-db-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        (dir, db)
    }

    const SAMPLE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----";

    #[test]
    fn as_a1_encrypts_private_key_masks_view_and_decrypts_with_master_key() {
        let (dir, db) = test_db("encrypt");
        let key = [0x42u8; KEY_LEN];

        let initial = get_config_view(db.conn()).unwrap();
        assert!(!initial.enabled);
        assert_eq!(initial.provider, "github_app");
        assert!(!initial.has_private_key);
        assert_eq!(initial.private_key_masked, None);

        let saved = save_config(
            db.conn(),
            &key,
            &AgentSupportConfigInput {
                enabled: true,
                provider: "github_app".into(),
                app_id: "123456".into(),
                installation_id: "987654321".into(),
                private_key_pem: Some(SAMPLE_PEM.into()),
                clear_private_key: false,
                allowed_repos: vec!["five-zombie/mcp-stio".into(), "FIVE-ZOMBIE/MCP-STIO".into()],
                default_labels: vec!["agent-report".into(), "Agent-Report".into(), "bug".into()],
            },
            1_000,
        )
        .unwrap();

        assert!(saved.enabled);
        assert_eq!(saved.app_id, "123456");
        assert_eq!(saved.installation_id, "987654321");
        assert!(saved.has_private_key);
        assert_eq!(
            saved.private_key_masked.as_deref(),
            Some(PRIVATE_KEY_MASKED_LABEL)
        );
        assert_eq!(saved.allowed_repos, vec!["five-zombie/mcp-stio"]);
        assert_eq!(saved.default_labels, vec!["agent-report", "bug"]);

        // Serialized view must never contain raw PEM text.
        let view_json = serde_json::to_string(&saved).unwrap();
        assert!(!view_json.contains("BEGIN PRIVATE KEY"));

        // Raw DB column must be AEAD ciphertext, not plaintext.
        let raw_blob: Vec<u8> = db
            .conn()
            .query_row(
                "SELECT encrypted_private_key FROM agent_support_config WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(raw_blob.starts_with(secrets::BLOB_HEADER));
        assert!(!String::from_utf8_lossy(&raw_blob).contains("BEGIN PRIVATE KEY"));

        // Decrypt with matching master key succeeds; wrong key fails.
        let decrypted = load_decrypted_private_key(db.conn(), &key)
            .unwrap()
            .unwrap();
        assert_eq!(decrypted.as_str(), SAMPLE_PEM);

        let wrong_key = [0x99u8; KEY_LEN];
        assert_eq!(
            load_decrypted_private_key(db.conn(), &wrong_key).unwrap_err(),
            AgentSupportError::Crypto
        );

        // Updating without supplying private_key_pem preserves the encrypted key.
        let updated = save_config(
            db.conn(),
            &key,
            &AgentSupportConfigInput {
                enabled: true,
                provider: "github_app".into(),
                app_id: "123456".into(),
                installation_id: "987654321".into(),
                private_key_pem: None,
                clear_private_key: false,
                allowed_repos: vec!["five-zombie/mcp-stio".into()],
                default_labels: vec!["triage".into()],
            },
            2_000,
        )
        .unwrap();
        assert!(updated.has_private_key);
        assert_eq!(
            load_decrypted_private_key(db.conn(), &key)
                .unwrap()
                .unwrap()
                .as_str(),
            SAMPLE_PEM
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn as_a1_validates_repo_slugs_ids_and_enabled_requirements() {
        let (dir, db) = test_db("validate");
        let key = [0x11u8; KEY_LEN];

        // Enabled without credentials is rejected.
        assert!(
            save_config(
                db.conn(),
                &key,
                &AgentSupportConfigInput {
                    enabled: true,
                    provider: "github_app".into(),
                    app_id: String::new(),
                    installation_id: String::new(),
                    private_key_pem: None,
                    clear_private_key: false,
                    allowed_repos: vec![],
                    default_labels: vec![],
                },
                100,
            )
            .is_err()
        );

        // Invalid repo slugs rejected.
        assert!(validate_repo_slug("badrepo").is_err());
        assert!(validate_repo_slug("owner/repo/extra").is_err());
        assert!(validate_repo_slug("../evil").is_err());
        assert!(validate_repo_slug("-bad/repo").is_err());
        assert!(validate_repo_slug("owner/..").is_err());
        assert_eq!(
            validate_repo_slug("five-zombie/mcp-stio").unwrap(),
            "five-zombie/mcp-stio"
        );

        // Non-numeric installation_id rejected.
        assert!(validate_installation_id("123/../../evil").is_err());
        assert!(validate_installation_id("0").is_err());
        assert_eq!(validate_installation_id("4242").unwrap(), "4242");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
