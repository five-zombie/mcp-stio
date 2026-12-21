//! Workspace auth (F3c): bearer tokens (T-3.4) + OAuth resource
//! server (T-3.5/T-3.11).
//!
//! Tokens are stored as `SHA-256(token + pepper)` + `prefix`; the raw token
//! is never stored. Scopes are validated against a fixed allowlist — no hidden
//! wildcards and no admin scope for workspace tokens.

use rusqlite::{Connection, OptionalExtension, params};

use serde::Serialize;

use crate::db::DbError;
use crate::tickets::new_id;

/// Default expiry for newly created Bearer API tokens when blank/omitted (AUD-20: 1 year).
pub const DEFAULT_TOKEN_EXPIRY_DAYS: i64 = 365;
/// Default built-in OAuth access token TTL in seconds (AUD-20: 1 year / 365 days).
pub const DEFAULT_OAUTH_ACCESS_TTL_SECS: i64 = 365 * 24 * 3600;
/// Default built-in OAuth refresh token TTL in milliseconds (AUD-20: 1 year / 365 days).
pub const DEFAULT_OAUTH_REFRESH_TTL_MS: i64 = 365 * 24 * 60 * 60 * 1000;
/// Grace window for concurrent refresh requests hitting an already-rotated token without revoking family (AUD-21).
pub const REFRESH_GRACE_WINDOW_MS: i64 = 30_000;

/// Static scopes allowed for workspace tokens (D28; accounts-auth.md §Bearer).
/// Legacy scope `tools:write` is removed and migrated to `virtual:write`.
pub const ALLOWED_SCOPES: &[&str] = &[
    "tools:read",
    "tools:job",
    "virtual:write",
    "proxy:write",
    "tickets:read",
    "tickets:write",
    "knowledges:read",
    "knowledges:write",
    "git:read",
    "git:write",
    "gh:read",
    "gh:write",
    "queue:read",
    "metrics:read",
];

#[derive(Debug)]
pub enum AuthError {
    Db(DbError),
    InvalidScope(String),
    Invalid(String),
    NotFound,
    TokenNotFound,
    TokenExpired,
    TokenRevoked,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Db(e) => write!(f, "{e}"),
            AuthError::InvalidScope(s) => write!(f, "unknown scope: {s}"),
            AuthError::Invalid(msg) => write!(f, "{msg}"),
            AuthError::NotFound => write!(f, "workspace not found"),
            AuthError::TokenNotFound => write!(f, "token not found"),
            AuthError::TokenExpired => write!(f, "token expired"),
            AuthError::TokenRevoked => write!(f, "token already revoked"),
        }
    }
}

impl From<DbError> for AuthError {
    fn from(e: DbError) -> Self {
        AuthError::Db(e)
    }
}

fn from_db(e: rusqlite::Error) -> AuthError {
    AuthError::Db(crate::db::map_sql_err(e, "auth"))
}

/// `SHA-256(token + pepper)` — the pepper prevents precomputation against random
/// tokens and is not stored alongside the token.
pub fn hash_token(raw: &str, pepper: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    h.update(pepper);
    h.finalize().to_vec()
}

/// Derive a token-specific pepper from the master key (domain separation; the master key
/// is never used directly for token hashing).
pub fn derive_pepper(master_key: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(master_key);
    h.update(b"mcp-studio:token-pepper:v1");
    h.finalize().to_vec()
}

/// Create (plaintext, prefix). The plaintext is returned only once.
pub fn generate_token() -> (String, String) {
    use rand::RngCore;
    let mut bytes = [0u8; 20];
    rand::rng().fill_bytes(&mut bytes);
    let body = hex::encode(bytes);
    let prefix = format!("mcs_{}", &body[..8]);
    let plaintext = format!("{prefix}_{}", &body[8..]);
    (plaintext, prefix)
}

/// True when a scope follows the safe dynamic format `cmd:{execution_name}` (D28).
pub fn is_valid_cmd_scope(scope: &str) -> bool {
    let Some(cmd) = scope.strip_prefix("cmd:") else {
        return false;
    };
    if cmd.is_empty() || cmd.len() > 64 || cmd == "." || cmd == ".." {
        return false;
    }
    cmd.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate + dedupe scopes; error if any scope is unknown.
pub fn normalize_scopes(scopes: &[String]) -> Result<Vec<String>, AuthError> {
    let mut out: Vec<String> = Vec::new();
    for s in scopes {
        let s = s.trim();
        if !ALLOWED_SCOPES.contains(&s) && !is_valid_cmd_scope(s) {
            return Err(AuthError::InvalidScope(s.to_string()));
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct ApiToken {
    pub id: String,
    pub workspace_id: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug)]
pub struct CreatedToken {
    pub token: ApiToken,
    /// Plaintext; may only appear in the create/rotate response.
    pub plaintext: String,
}

#[derive(Debug, Clone)]
pub struct TokenPrincipal {
    pub token_id: String,
    pub workspace_id: String,
    pub prefix: String,
    pub scopes: Vec<String>,
}

fn scopes_json(scopes: &[String]) -> String {
    serde_json::to_string(scopes).unwrap_or_else(|_| "[]".to_string())
}

fn scopes_parse(raw: &str) -> Vec<String> {
    match serde_json::from_str::<Vec<String>>(raw) {
        Ok(list) => list,
        Err(e) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "level": "warn",
                    "msg": "corrupt scopes_json in auth store; failing closed to empty list",
                    "error": e.to_string(),
                })
            );
            Vec::new()
        }
    }
}

/// True when the principal has `scope`.
/// Per D28, `virtual:write` automatically inherits the `tools:read` permission.
pub fn has_scope(scopes: &[String], scope: &str) -> bool {
    if scopes.iter().any(|s| s == scope) {
        return true;
    }
    if scope == "tools:read" && scopes.iter().any(|s| s == "virtual:write") {
        return true;
    }
    false
}

pub fn create_token(
    conn: &Connection,
    workspace_id: &str,
    scopes: &[String],
    expires_at: Option<i64>,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedToken, AuthError> {
    let scopes = normalize_scopes(scopes)?;
    let (plaintext, prefix) = generate_token();
    let id = new_id("tok");
    conn.execute(
        "INSERT INTO api_tokens
           (id, workspace_id, token_hash, prefix, scopes_json, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            workspace_id,
            hash_token(&plaintext, pepper),
            prefix,
            scopes_json(&scopes),
            expires_at,
            now
        ],
    )
    .map_err(from_db)?;
    Ok(CreatedToken {
        token: ApiToken {
            id,
            workspace_id: workspace_id.to_string(),
            prefix,
            scopes,
            expires_at,
            last_used_at: None,
            revoked_at: None,
            created_at: now,
        },
        plaintext,
    })
}

pub fn list_tokens(conn: &Connection, workspace_id: &str) -> Result<Vec<ApiToken>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, prefix, scopes_json, expires_at, last_used_at,
                    revoked_at, created_at
               FROM api_tokens WHERE workspace_id = ?1
              ORDER BY created_at DESC",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(ApiToken {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                prefix: r.get(2)?,
                scopes: scopes_parse(&r.get::<_, String>(3)?),
                expires_at: r.get(4)?,
                last_used_at: r.get(5)?,
                revoked_at: r.get(6)?,
                created_at: r.get(7)?,
            })
        })
        .map_err(from_db)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(from_db)?);
    }
    Ok(out)
}

pub fn verify_token(
    conn: &Connection,
    raw: &str,
    now: i64,
    pepper: &[u8],
) -> Result<TokenPrincipal, AuthError> {
    let hash = hash_token(raw, pepper);
    let found = conn
        .query_row(
            "SELECT id, workspace_id, prefix, scopes_json, expires_at, revoked_at
               FROM api_tokens WHERE token_hash = ?1",
            params![hash],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((id, workspace_id, prefix, scopes, expires_at, revoked_at)) = found else {
        return Err(AuthError::TokenNotFound);
    };
    if revoked_at.is_some() {
        return Err(AuthError::TokenRevoked);
    }
    if expires_at.is_some_and(|e| e <= now) {
        return Err(AuthError::TokenExpired);
    }
    conn.execute(
        "UPDATE api_tokens SET last_used_at = ?2 WHERE id = ?1",
        params![id, now],
    )
    .map_err(from_db)?;
    Ok(TokenPrincipal {
        token_id: id,
        workspace_id,
        prefix,
        scopes: scopes_parse(&scopes),
    })
}

pub fn revoke_token(conn: &Connection, id: &str, now: i64) -> Result<bool, AuthError> {
    let n = conn
        .execute(
            "UPDATE api_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
            params![id, now],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}

/// Rotation: revoke the old token + create a new token with the same scope/expiry, in
/// a single transaction so no token is lost in between.
pub fn rotate_token(
    conn: &Connection,
    id: &str,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedToken, AuthError> {
    let found = conn
        .query_row(
            "SELECT workspace_id, scopes_json, expires_at FROM api_tokens
              WHERE id = ?1 AND revoked_at IS NULL",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;
    let Some((workspace_id, scopes, expires_at)) = found else {
        return Err(AuthError::TokenNotFound);
    };

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let result = (|| -> Result<CreatedToken, AuthError> {
        if !revoke_token(conn, id, now)? {
            return Err(AuthError::TokenRevoked);
        }
        create_token(
            conn,
            &workspace_id,
            &scopes_parse(&scopes),
            expires_at,
            now,
            pepper,
        )
    })();
    match result {
        Ok(t) => {
            conn.execute_batch("COMMIT;").map_err(from_db)?;
            Ok(t)
        }
        Err(e) => {
            // Best-effort rollback: the transaction auto-aborts if a statement fails;
            // a second rollback failure adds no information.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn purge_expired_tokens(conn: &Connection, now: i64) -> Result<usize, AuthError> {
    let n = conn
        .execute(
            "DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now],
        )
        .map_err(from_db)?;
    Ok(n)
}

/// Workspace auth mode (`bearer`/`oauth`/`none`); None if the workspace does not exist.
pub fn workspace_auth_mode(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<String>, AuthError> {
    conn.query_row(
        "SELECT auth_mode FROM workspaces WHERE id = ?1",
        params![workspace_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(from_db)
}

/// Multi-Auth method entry for a workspace (F24 / D42).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthMethodConfig {
    pub method: String,
    pub applies_to: String,
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: i64,
}

impl AuthMethodConfig {
    pub fn matches_context(&self, is_public: bool) -> bool {
        if !self.enabled {
            return false;
        }
        match self.applies_to.as_str() {
            "all" => self.method != "none",
            "local_only" => !is_public,
            "public_only" => is_public,
            _ => false,
        }
    }
}

pub fn validate_auth_method(method: &str, applies_to: &str) -> Result<(), AuthError> {
    if !matches!(method, "bearer" | "oauth" | "none") {
        return Err(AuthError::Invalid(
            "method must be one of bearer, oauth, or none".to_string(),
        ));
    }
    if !matches!(applies_to, "all" | "local_only" | "public_only") {
        return Err(AuthError::Invalid(
            "applies_to must be one of all, local_only, or public_only".to_string(),
        ));
    }
    if method == "none" && applies_to != "local_only" {
        return Err(AuthError::Invalid(
            "auth method 'none' must use applies_to='local_only'".to_string(),
        ));
    }
    Ok(())
}

/// List configured auth methods for a workspace.
/// Falls back to `workspaces.auth_mode` when `workspace_auth_methods` has no rows yet.
pub fn list_auth_methods(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<AuthMethodConfig>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT method, applies_to, enabled, updated_at
             FROM workspace_auth_methods
             WHERE workspace_id = ?1
             ORDER BY CASE method WHEN 'bearer' THEN 1 WHEN 'oauth' THEN 2 ELSE 3 END",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(AuthMethodConfig {
                method: r.get(0)?,
                applies_to: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                updated_at: r.get(3)?,
            })
        })
        .map_err(from_db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(from_db)?;

    if !rows.is_empty() {
        return Ok(rows);
    }

    let Some(legacy_mode) = workspace_auth_mode(conn, workspace_id)? else {
        return Ok(Vec::new());
    };
    let applies_to = if legacy_mode == "none" {
        "local_only"
    } else {
        "all"
    };
    Ok(vec![AuthMethodConfig {
        method: legacy_mode,
        applies_to: applies_to.to_string(),
        enabled: true,
        updated_at: 0,
    }])
}

/// Compute legacy `workspaces.auth_mode` summary from a multi-auth list.
pub fn summarize_auth_mode(methods: &[AuthMethodConfig]) -> &'static str {
    let has_bearer = methods.iter().any(|m| m.enabled && m.method == "bearer");
    let has_oauth = methods.iter().any(|m| m.enabled && m.method == "oauth");
    let has_none = methods.iter().any(|m| m.enabled && m.method == "none");
    if has_oauth && !has_bearer {
        "oauth"
    } else if has_bearer {
        "bearer"
    } else if has_none {
        "none"
    } else {
        "bearer"
    }
}

/// Atomically replace all auth methods for a workspace and sync `workspaces.auth_mode`.
pub fn set_workspace_auth_methods(
    conn: &Connection,
    workspace_id: &str,
    methods: &[AuthMethodConfig],
    now: i64,
) -> Result<Vec<AuthMethodConfig>, AuthError> {
    if methods.is_empty() {
        return Err(AuthError::Invalid(
            "at least one authentication method is required".to_string(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut normalized = Vec::with_capacity(methods.len());
    for m in methods {
        let method = m.method.trim().to_ascii_lowercase();
        let applies_to = m.applies_to.trim().to_ascii_lowercase();
        validate_auth_method(&method, &applies_to)?;
        if !seen.insert(method.clone()) {
            return Err(AuthError::Invalid(format!(
                "duplicate auth method '{method}'"
            )));
        }
        normalized.push(AuthMethodConfig {
            method,
            applies_to,
            enabled: m.enabled,
            updated_at: now,
        });
    }

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let res: Result<(), AuthError> = (|| {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = ?1)",
                params![workspace_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .map_err(from_db)?;
        if !exists {
            return Err(AuthError::NotFound);
        }
        conn.execute(
            "DELETE FROM workspace_auth_methods WHERE workspace_id = ?1",
            params![workspace_id],
        )
        .map_err(from_db)?;
        for m in &normalized {
            conn.execute(
                "INSERT INTO workspace_auth_methods (workspace_id, method, applies_to, enabled, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![workspace_id, m.method, m.applies_to, i64::from(m.enabled), now],
            )
            .map_err(from_db)?;
        }
        let summary = summarize_auth_mode(&normalized);
        conn.execute(
            "UPDATE workspaces SET auth_mode = ?2, updated_at = ?3 WHERE id = ?1",
            params![workspace_id, summary, now],
        )
        .map_err(from_db)?;
        Ok(())
    })();

    match res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(from_db)?,
        Err(e) => {
            // Best-effort rollback on a transaction that has already failed.
            crate::db::rollback_tx(conn);
            return Err(e);
        }
    }
    list_auth_methods(conn, workspace_id)
}

/// Returns true when the workspace has at least one enabled public-capable auth method
/// (`bearer` or `oauth` with `applies_to` in `('all', 'public_only')`).
pub fn workspace_allows_public_auth(
    conn: &Connection,
    workspace_id: &str,
) -> Result<bool, AuthError> {
    let methods = list_auth_methods(conn, workspace_id)?;
    Ok(methods
        .iter()
        .any(|m| m.matches_context(true) && matches!(m.method.as_str(), "bearer" | "oauth")))
}

/// Returns true when `oauth` is enabled for the workspace (in any context or specifically `is_public`).
pub fn workspace_has_oauth_enabled(
    conn: &Connection,
    workspace_id: &str,
    is_public: Option<bool>,
) -> Result<bool, AuthError> {
    let methods = list_auth_methods(conn, workspace_id)?;
    Ok(methods.iter().any(|m| {
        m.enabled
            && m.method == "oauth"
            && match is_public {
                Some(pub_ctx) => m.matches_context(pub_ctx),
                None => true,
            }
    }))
}

// ---------------------------------------------------------------- oauth config

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub workspace_id: String,
    pub issuer: String,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    pub pkce_required: bool,
    pub jwks_cache_ttl_ms: i64,
    pub introspection: bool,
    pub access_token_ttl_secs: Option<i64>,
    pub updated_at: i64,
}

pub fn upsert_oauth_config(
    conn: &Connection,
    cfg: &OAuthConfig,
    now: i64,
) -> Result<(), AuthError> {
    conn.execute(
        "INSERT INTO workspace_oauth_config
           (workspace_id, issuer, client_id, scopes_json, audience, resource,
            pkce_required, jwks_cache_ttl_ms, introspection, access_token_ttl_secs, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(workspace_id) DO UPDATE SET
            issuer = excluded.issuer,
            client_id = excluded.client_id,
            scopes_json = excluded.scopes_json,
            audience = excluded.audience,
            resource = excluded.resource,
            pkce_required = excluded.pkce_required,
            jwks_cache_ttl_ms = excluded.jwks_cache_ttl_ms,
            introspection = excluded.introspection,
            access_token_ttl_secs = excluded.access_token_ttl_secs,
            updated_at = excluded.updated_at",
        params![
            cfg.workspace_id,
            cfg.issuer,
            cfg.client_id,
            scopes_json(&cfg.scopes),
            cfg.audience,
            cfg.resource,
            i64::from(cfg.pkce_required),
            cfg.jwks_cache_ttl_ms,
            i64::from(cfg.introspection),
            cfg.access_token_ttl_secs,
            now
        ],
    )
    .map_err(from_db)?;
    Ok(())
}

pub fn get_oauth_config(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<OAuthConfig>, AuthError> {
    conn.query_row(
        "SELECT workspace_id, issuer, client_id, scopes_json, audience, resource,
                pkce_required, jwks_cache_ttl_ms, introspection, access_token_ttl_secs, updated_at
           FROM workspace_oauth_config WHERE workspace_id = ?1",
        params![workspace_id],
        |r| {
            Ok(OAuthConfig {
                workspace_id: r.get(0)?,
                issuer: r.get(1)?,
                client_id: r.get(2)?,
                scopes: scopes_parse(&r.get::<_, String>(3)?),
                audience: r.get(4)?,
                resource: r.get(5)?,
                pkce_required: r.get::<_, i64>(6)? != 0,
                jwks_cache_ttl_ms: r.get(7)?,
                introspection: r.get::<_, i64>(8)? != 0,
                access_token_ttl_secs: r.get(9)?,
                updated_at: r.get(10)?,
            })
        },
    )
    .optional()
    .map_err(from_db)
}

pub fn delete_oauth_config(conn: &Connection, workspace_id: &str) -> Result<bool, AuthError> {
    let n = conn
        .execute(
            "DELETE FROM workspace_oauth_config WHERE workspace_id = ?1",
            params![workspace_id],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}

// ---------------------------------------------------------------- OAuth 2.1 DCR & Authorization Server store

#[derive(Debug, Clone, Serialize)]
pub struct DynamicOAuthClient {
    pub client_id: String,
    pub workspace_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

pub struct NewDynamicOAuthClient<'a> {
    pub workspace_id: &'a str,
    pub client_name: &'a str,
    pub redirect_uris: &'a [String],
    pub grant_types: &'a [String],
    pub response_types: &'a [String],
    pub token_endpoint_auth_method: &'a str,
    pub client_secret_hash: Option<&'a [u8]>,
    pub scopes: &'a [String],
    pub now: i64,
}

pub fn generate_dcr_client_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("dcr_{}", hex::encode(bytes))
}

pub fn create_dynamic_client(
    conn: &Connection,
    spec: &NewDynamicOAuthClient<'_>,
) -> Result<DynamicOAuthClient, AuthError> {
    let client_id = generate_dcr_client_id();
    conn.execute(
        "INSERT INTO oauth_dynamic_clients
           (client_id, workspace_id, client_name, redirect_uris_json, grant_types_json,
            response_types_json, token_endpoint_auth_method, client_secret_hash, scopes_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            client_id,
            spec.workspace_id,
            spec.client_name,
            scopes_json(spec.redirect_uris),
            scopes_json(spec.grant_types),
            scopes_json(spec.response_types),
            spec.token_endpoint_auth_method,
            spec.client_secret_hash,
            scopes_json(spec.scopes),
            spec.now,
        ],
    )
    .map_err(from_db)?;

    Ok(DynamicOAuthClient {
        client_id,
        workspace_id: spec.workspace_id.to_string(),
        client_name: spec.client_name.to_string(),
        redirect_uris: spec.redirect_uris.to_vec(),
        grant_types: spec.grant_types.to_vec(),
        response_types: spec.response_types.to_vec(),
        token_endpoint_auth_method: spec.token_endpoint_auth_method.to_string(),
        scopes: spec.scopes.to_vec(),
        created_at: spec.now,
        last_used_at: None,
    })
}

pub fn get_dynamic_client(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
) -> Result<Option<DynamicOAuthClient>, AuthError> {
    conn.query_row(
        "SELECT client_id, workspace_id, client_name, redirect_uris_json, grant_types_json,
                response_types_json, token_endpoint_auth_method, scopes_json, created_at, last_used_at
           FROM oauth_dynamic_clients
          WHERE workspace_id = ?1 AND client_id = ?2",
        params![workspace_id, client_id],
        |r| {
            Ok(DynamicOAuthClient {
                client_id: r.get(0)?,
                workspace_id: r.get(1)?,
                client_name: r.get(2)?,
                redirect_uris: scopes_parse(&r.get::<_, String>(3)?),
                grant_types: scopes_parse(&r.get::<_, String>(4)?),
                response_types: scopes_parse(&r.get::<_, String>(5)?),
                token_endpoint_auth_method: r.get(6)?,
                scopes: scopes_parse(&r.get::<_, String>(7)?),
                created_at: r.get(8)?,
                last_used_at: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(from_db)
}

pub fn list_dynamic_clients(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<DynamicOAuthClient>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT client_id, workspace_id, client_name, redirect_uris_json, grant_types_json,
                    response_types_json, token_endpoint_auth_method, scopes_json, created_at, last_used_at
               FROM oauth_dynamic_clients
              WHERE workspace_id = ?1
              ORDER BY created_at DESC",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(DynamicOAuthClient {
                client_id: r.get(0)?,
                workspace_id: r.get(1)?,
                client_name: r.get(2)?,
                redirect_uris: scopes_parse(&r.get::<_, String>(3)?),
                grant_types: scopes_parse(&r.get::<_, String>(4)?),
                response_types: scopes_parse(&r.get::<_, String>(5)?),
                token_endpoint_auth_method: r.get(6)?,
                scopes: scopes_parse(&r.get::<_, String>(7)?),
                created_at: r.get(8)?,
                last_used_at: r.get(9)?,
            })
        })
        .map_err(from_db)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(from_db)?);
    }
    Ok(out)
}

pub fn delete_dynamic_client(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
) -> Result<bool, AuthError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let res: Result<bool, AuthError> = (|| {
        conn.execute(
            "UPDATE oauth_refresh_tokens
                SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000
              WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![workspace_id, client_id],
        )
        .map_err(from_db)?;
        conn.execute(
            "UPDATE oauth_remembered_consents
                SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000,
                    updated_at = CAST(strftime('%s','now') AS INTEGER) * 1000
              WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![workspace_id, client_id],
        )
        .map_err(from_db)?;
        conn.execute(
            "DELETE FROM oauth_single_session_grants
              WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2",
            params![workspace_id, client_id],
        )
        .map_err(from_db)?;
        let n = conn
            .execute(
                "DELETE FROM oauth_dynamic_clients WHERE workspace_id = ?1 AND client_id = ?2",
                params![workspace_id, client_id],
            )
            .map_err(from_db)?;
        Ok(n > 0)
    })();
    match res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT;").map_err(from_db)?;
            Ok(deleted)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Prune up to `max_delete` idle dynamic OAuth clients that hold no active refresh token.
pub fn prune_dynamic_clients(
    conn: &Connection,
    workspace_id: &str,
    now: i64,
    idle_ms: i64,
    max_delete: usize,
) -> Result<usize, AuthError> {
    if max_delete == 0 {
        return Ok(0);
    }
    let cutoff = now.saturating_sub(idle_ms);
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let res: Result<usize, AuthError> = (|| {
        let mut stale_ids: Vec<String> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT c.client_id
                       FROM oauth_dynamic_clients c
                      WHERE c.workspace_id = ?1
                        AND COALESCE(c.last_used_at, c.created_at) <= ?2
                        AND NOT EXISTS (
                            SELECT 1 FROM oauth_refresh_tokens r
                             WHERE r.workspace_id = c.workspace_id
                               AND r.client_id = c.client_id
                               AND r.revoked_at IS NULL
                               AND r.expires_at > ?3
                        )
                      ORDER BY COALESCE(c.last_used_at, c.created_at) ASC
                      LIMIT ?4",
                )
                .map_err(from_db)?;
            let rows = stmt
                .query_map(params![workspace_id, cutoff, now, max_delete as i64], |r| {
                    r.get(0)
                })
                .map_err(from_db)?;
            for r in rows {
                stale_ids.push(r.map_err(from_db)?);
            }
        }
        let mut deleted = 0usize;
        for cid in &stale_ids {
            conn.execute(
                "DELETE FROM oauth_remembered_consents
                  WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2",
                params![workspace_id, cid],
            )
            .map_err(from_db)?;
            conn.execute(
                "DELETE FROM oauth_single_session_grants
                  WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2",
                params![workspace_id, cid],
            )
            .map_err(from_db)?;
            deleted += conn
                .execute(
                    "DELETE FROM oauth_dynamic_clients WHERE workspace_id = ?1 AND client_id = ?2",
                    params![workspace_id, cid],
                )
                .map_err(from_db)?;
        }
        Ok(deleted)
    })();
    match res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(from_db)?;
            Ok(n)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn touch_dynamic_client(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
    now: i64,
) -> Result<(), AuthError> {
    conn.execute(
        "UPDATE oauth_dynamic_clients SET last_used_at = ?3
          WHERE workspace_id = ?1 AND client_id = ?2",
        params![workspace_id, client_id, now],
    )
    .map_err(from_db)?;
    Ok(())
}

pub fn verify_dynamic_client_secret(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
    secret: Option<&str>,
    pepper: &[u8],
) -> Result<bool, AuthError> {
    let stored: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT client_secret_hash FROM oauth_dynamic_clients
              WHERE workspace_id = ?1 AND client_id = ?2",
            params![workspace_id, client_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(from_db)?;
    let Some(maybe_hash) = stored else {
        return Ok(false);
    };
    match maybe_hash {
        None => Ok(true),
        Some(expected) => {
            let Some(raw) = secret else {
                return Ok(false);
            };
            let actual = hash_token(raw, pepper);
            if actual.len() != expected.len() {
                return Ok(false);
            }
            let mut diff = 0u8;
            for (a, b) in actual.iter().zip(expected.iter()) {
                diff |= a ^ b;
            }
            Ok(diff == 0)
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthCodeRecord {
    pub workspace_id: String,
    pub client_id: String,
    pub user_id: i64,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub single_session: bool,
}

pub struct NewAuthCode<'a> {
    pub raw_code: &'a str,
    pub workspace_id: &'a str,
    pub client_id: &'a str,
    pub user_id: i64,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub code_challenge_method: &'a str,
    pub scopes: &'a [String],
    pub resource: Option<&'a str>,
    pub single_session: bool,
    pub expires_at: i64,
    pub now: i64,
    pub pepper: &'a [u8],
}

#[derive(Debug, Clone)]
pub enum AuthCodeLookup {
    Active(AuthCodeRecord),
    /// Concurrent/retried token exchange hit a recently used code within `REFRESH_GRACE_WINDOW_MS`;
    /// caller rejects without revoking the client's active refresh tokens.
    GraceConflict,
    /// Replayed outside the grace window; family should be revoked.
    ReplayRevoked,
    InvalidOrExpired,
}

pub fn store_auth_code(conn: &Connection, spec: &NewAuthCode<'_>) -> Result<(), AuthError> {
    conn.execute(
        "DELETE FROM oauth_auth_codes WHERE expires_at <= ?1",
        params![spec.now],
    )
    .map_err(from_db)?;
    let hash = hash_token(spec.raw_code, spec.pepper);
    conn.execute(
        "INSERT INTO oauth_auth_codes
           (code_hash, workspace_id, client_id, user_id, redirect_uri, code_challenge,
            code_challenge_method, scopes_json, resource, single_session, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            hash,
            spec.workspace_id,
            spec.client_id,
            spec.user_id,
            spec.redirect_uri,
            spec.code_challenge,
            spec.code_challenge_method,
            scopes_json(spec.scopes),
            spec.resource,
            i64::from(spec.single_session),
            spec.expires_at,
            spec.now,
        ],
    )
    .map_err(from_db)?;
    Ok(())
}

/// Read-only inspection of an authorization code BEFORE validating resource, client
/// authentication, redirect_uri, and PKCE so validation failures never burn a valid code.
pub fn peek_auth_code(
    conn: &Connection,
    workspace_id: &str,
    raw_code: &str,
    now: i64,
    pepper: &[u8],
) -> Result<AuthCodeLookup, AuthError> {
    let hash = hash_token(raw_code, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, redirect_uri, code_challenge,
                    code_challenge_method, scopes_json, resource, single_session, expires_at, used_at
               FROM oauth_auth_codes
              WHERE code_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        used_at,
    )) = row
    else {
        return Ok(AuthCodeLookup::InvalidOrExpired);
    };

    if let Some(used) = used_at {
        if now.saturating_sub(used) <= REFRESH_GRACE_WINDOW_MS {
            return Ok(AuthCodeLookup::GraceConflict);
        }
        return Ok(AuthCodeLookup::ReplayRevoked);
    }

    if expires_at <= now {
        return Ok(AuthCodeLookup::InvalidOrExpired);
    }

    Ok(AuthCodeLookup::Active(AuthCodeRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

/// Atomically consume a single-use authorization code. If replayed outside
/// `REFRESH_GRACE_WINDOW_MS`, revokes refresh tokens issued for that `(workspace_id, client_id)`
/// per OAuth 2.1 while avoiding false revocations on fast network retries.
pub fn consume_auth_code(
    conn: &Connection,
    workspace_id: &str,
    raw_code: &str,
    now: i64,
    pepper: &[u8],
) -> Result<Option<AuthCodeRecord>, AuthError> {
    let hash = hash_token(raw_code, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, redirect_uri, code_challenge,
                    code_challenge_method, scopes_json, resource, single_session, expires_at, used_at
               FROM oauth_auth_codes
              WHERE code_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        used_at,
    )) = row
    else {
        return Ok(None);
    };

    if let Some(used) = used_at {
        if now.saturating_sub(used) <= REFRESH_GRACE_WINDOW_MS {
            return Ok(None);
        }
        conn.execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![ws_id, client_id, now],
        )
        .map_err(from_db)?;
        return Ok(None);
    }

    if expires_at <= now {
        return Ok(None);
    }

    let updated = conn
        .execute(
            "UPDATE oauth_auth_codes SET used_at = ?2 WHERE code_hash = ?1 AND used_at IS NULL",
            params![hash, now],
        )
        .map_err(from_db)?;
    if updated == 0 {
        return Ok(None);
    }

    Ok(Some(AuthCodeRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub workspace_id: String,
    pub client_id: String,
    pub user_id: i64,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub single_session: bool,
}

pub struct NewRefreshToken<'a> {
    pub raw_token: &'a str,
    pub workspace_id: &'a str,
    pub client_id: &'a str,
    pub user_id: i64,
    pub scopes: &'a [String],
    pub resource: Option<&'a str>,
    pub single_session: bool,
    pub expires_at: i64,
    pub now: i64,
    pub pepper: &'a [u8],
}

pub fn store_refresh_token(conn: &Connection, tok: &NewRefreshToken<'_>) -> Result<(), AuthError> {
    let hash = hash_token(tok.raw_token, tok.pepper);
    conn.execute(
        "INSERT INTO oauth_refresh_tokens
           (token_hash, workspace_id, client_id, user_id, scopes_json, resource, single_session, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            hash,
            tok.workspace_id,
            tok.client_id,
            tok.user_id,
            scopes_json(tok.scopes),
            tok.resource,
            i64::from(tok.single_session),
            tok.expires_at,
            tok.now,
        ],
    )
    .map_err(from_db)?;
    Ok(())
}

/// Rotate an active refresh token (single-use; replay revokes all tokens for the client).
pub fn consume_refresh_token(
    conn: &Connection,
    workspace_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<Option<RefreshTokenRecord>, AuthError> {
    let hash = hash_token(raw_token, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, scopes_json, resource, single_session, expires_at, revoked_at
               FROM oauth_refresh_tokens
              WHERE token_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        revoked_at,
    )) = row
    else {
        return Ok(None);
    };

    if revoked_at.is_some() {
        conn.execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![ws_id, client_id, now],
        )
        .map_err(from_db)?;
        return Ok(None);
    }

    if expires_at <= now {
        return Ok(None);
    }

    let updated = conn
        .execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?2 WHERE token_hash = ?1 AND revoked_at IS NULL",
            params![hash, now],
        )
        .map_err(from_db)?;
    if updated == 0 {
        return Ok(None);
    }

    Ok(Some(RefreshTokenRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct RefreshTokenSummary {
    pub token_id: String,
    pub client_id: String,
    pub user_id: i64,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub single_session: bool,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub rotated_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub enum RefreshTokenLookup {
    Active(RefreshTokenRecord),
    /// Concurrent refresh hit an already-rotated token within `REFRESH_GRACE_WINDOW_MS`;
    /// caller rejects without revoking the newly issued token family.
    GraceConflict,
    /// Token was previously revoked or replayed outside the grace window; family revoked.
    ReplayRevoked,
    InvalidOrExpired,
}

/// Read-only inspection of a refresh token BEFORE validating resource & client authentication
/// so failed auth/resource checks never burn an active refresh token (AUD-21).
pub fn peek_refresh_token(
    conn: &Connection,
    workspace_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<RefreshTokenLookup, AuthError> {
    let hash = hash_token(raw_token, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, scopes_json, resource, single_session,
                    expires_at, revoked_at, rotated_at
               FROM oauth_refresh_tokens
              WHERE token_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        revoked_at,
        rotated_at,
    )) = row
    else {
        return Ok(RefreshTokenLookup::InvalidOrExpired);
    };

    if let Some(rot) = rotated_at {
        if now.saturating_sub(rot) <= REFRESH_GRACE_WINDOW_MS {
            return Ok(RefreshTokenLookup::GraceConflict);
        }
        return Ok(RefreshTokenLookup::ReplayRevoked);
    }
    if revoked_at.is_some() {
        return Ok(RefreshTokenLookup::ReplayRevoked);
    }
    if expires_at <= now {
        return Ok(RefreshTokenLookup::InvalidOrExpired);
    }
    Ok(RefreshTokenLookup::Active(RefreshTokenRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

/// Atomically rotate `old_raw_token` -> `new_tok` inside a single `BEGIN IMMEDIATE` transaction
/// with a `REFRESH_GRACE_WINDOW_MS` grace window for concurrent refreshes (AUD-21).
pub fn rotate_refresh_token_atomic(
    conn: &Connection,
    workspace_id: &str,
    old_raw_token: &str,
    new_tok: &NewRefreshToken<'_>,
) -> Result<RefreshTokenLookup, AuthError> {
    let old_hash = hash_token(old_raw_token, new_tok.pepper);
    let new_hash = hash_token(new_tok.raw_token, new_tok.pepper);
    conn.execute_batch("BEGIN IMMEDIATE").map_err(from_db)?;

    let res: Result<RefreshTokenLookup, AuthError> = (|| {
        let row = conn
            .query_row(
                "SELECT workspace_id, client_id, user_id, scopes_json, resource, single_session,
                        expires_at, revoked_at, rotated_at
                   FROM oauth_refresh_tokens
                  WHERE token_hash = ?1 AND workspace_id = ?2",
                params![old_hash, workspace_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)? != 0,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(from_db)?;

        let Some((
            ws_id,
            client_id,
            user_id,
            scopes_raw,
            resource,
            single_session,
            expires_at,
            revoked_at,
            rotated_at,
        )) = row
        else {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        };

        if let Some(rot) = rotated_at {
            if new_tok.now.saturating_sub(rot) <= REFRESH_GRACE_WINDOW_MS {
                return Ok(RefreshTokenLookup::GraceConflict);
            }
            conn.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ?3
                  WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
                params![ws_id, client_id, new_tok.now],
            )
            .map_err(from_db)?;
            return Ok(RefreshTokenLookup::ReplayRevoked);
        }

        if revoked_at.is_some() {
            conn.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ?3
                  WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
                params![ws_id, client_id, new_tok.now],
            )
            .map_err(from_db)?;
            return Ok(RefreshTokenLookup::ReplayRevoked);
        }

        if expires_at <= new_tok.now {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        }

        let updated = conn
            .execute(
                "UPDATE oauth_refresh_tokens
                    SET revoked_at = ?2, rotated_at = ?2
                  WHERE token_hash = ?1 AND revoked_at IS NULL",
                params![old_hash, new_tok.now],
            )
            .map_err(from_db)?;
        if updated == 0 {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        }

        conn.execute(
            "INSERT INTO oauth_refresh_tokens
               (token_hash, workspace_id, client_id, user_id, scopes_json, resource, single_session, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                new_hash,
                new_tok.workspace_id,
                new_tok.client_id,
                new_tok.user_id,
                scopes_json(new_tok.scopes),
                new_tok.resource,
                i64::from(new_tok.single_session),
                new_tok.expires_at,
                new_tok.now,
            ],
        )
        .map_err(from_db)?;

        Ok(RefreshTokenLookup::Active(RefreshTokenRecord {
            workspace_id: ws_id,
            client_id,
            user_id,
            scopes: scopes_parse(&scopes_raw),
            resource,
            single_session,
        }))
    })();

    match res {
        Ok(outcome) => {
            conn.execute_batch("COMMIT").map_err(from_db)?;
            Ok(outcome)
        }
        Err(e) => {
            // Best-effort rollback on already-failed transaction.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn list_refresh_tokens(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<RefreshTokenSummary>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT lower(hex(token_hash)), client_id, user_id, scopes_json, resource, single_session,
                    expires_at, revoked_at, rotated_at, created_at
               FROM oauth_refresh_tokens
              WHERE workspace_id = ?1 AND revoked_at IS NULL
              ORDER BY created_at DESC
              LIMIT 100",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(RefreshTokenSummary {
                token_id: r.get(0)?,
                client_id: r.get(1)?,
                user_id: r.get(2)?,
                scopes: scopes_parse(&r.get::<_, String>(3)?),
                resource: r.get(4)?,
                single_session: r.get::<_, i64>(5)? != 0,
                expires_at: r.get(6)?,
                revoked_at: r.get(7)?,
                rotated_at: r.get(8)?,
                created_at: r.get(9)?,
            })
        })
        .map_err(from_db)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(from_db)?);
    }
    Ok(out)
}

pub fn revoke_refresh_token_by_id(
    conn: &Connection,
    workspace_id: &str,
    token_id_hex: &str,
    now: i64,
) -> Result<bool, AuthError> {
    let trimmed = token_id_hex.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let n = conn
        .execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE lower(hex(token_hash)) = lower(?1) AND workspace_id = ?2 AND revoked_at IS NULL",
            params![trimmed, workspace_id, now],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}

pub fn revoke_refresh_token(
    conn: &Connection,
    workspace_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<bool, AuthError> {
    let hash = hash_token(raw_token, pepper);
    let n = conn
        .execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE token_hash = ?1 AND workspace_id = ?2 AND revoked_at IS NULL",
            params![hash, workspace_id, now],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}

// ---------------------------------------------------------------- OAuth Remembered Consents (T-28.1, D45)

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RememberedConsent {
    pub target_kind: String,
    pub target_id: String,
    pub user_id: i64,
    pub client_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub single_session: bool,
    pub pinned_session_id: Option<String>,
    pub session_refreshed_at: Option<i64>,
    pub session_expires_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub revoked_at: Option<i64>,
}

pub struct UpsertRememberedConsent<'a> {
    pub target_kind: &'a str,
    pub target_id: &'a str,
    pub user_id: i64,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub scopes: &'a [String],
    pub single_session: bool,
    pub now: i64,
}

fn validate_remembered_target_kind(target_kind: &str) -> Result<(), AuthError> {
    if !matches!(target_kind, "workspace" | "proxy") {
        return Err(AuthError::Invalid(
            "target_kind must be 'workspace' or 'proxy'".to_string(),
        ));
    }
    Ok(())
}

fn map_remembered_consent(r: &rusqlite::Row<'_>) -> rusqlite::Result<RememberedConsent> {
    Ok(RememberedConsent {
        target_kind: r.get(0)?,
        target_id: r.get(1)?,
        user_id: r.get(2)?,
        client_id: r.get(3)?,
        redirect_uri: r.get(4)?,
        resource: r.get(5)?,
        scopes: scopes_parse(&r.get::<_, String>(6)?),
        single_session: r.get::<_, i64>(7)? != 0,
        pinned_session_id: r.get(8)?,
        session_refreshed_at: r.get(9)?,
        session_expires_at: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
        revoked_at: r.get(13)?,
    })
}

pub fn upsert_remembered_consent(
    conn: &Connection,
    spec: &UpsertRememberedConsent<'_>,
) -> Result<RememberedConsent, AuthError> {
    validate_remembered_target_kind(spec.target_kind)?;
    let scopes_str = scopes_json(spec.scopes);
    let single_session_int = i64::from(spec.single_session);
    conn.execute(
        "INSERT INTO oauth_remembered_consents
           (target_kind, target_id, user_id, client_id, redirect_uri, resource,
            scopes_json, single_session, created_at, updated_at, revoked_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, NULL)
         ON CONFLICT(target_kind, target_id, client_id, redirect_uri, resource) DO UPDATE SET
           user_id = excluded.user_id,
           scopes_json = excluded.scopes_json,
           single_session = excluded.single_session,
           pinned_session_id = CASE
             WHEN oauth_remembered_consents.single_session != excluded.single_session
               OR oauth_remembered_consents.revoked_at IS NOT NULL
             THEN NULL
             ELSE oauth_remembered_consents.pinned_session_id
           END,
           session_refreshed_at = CASE
             WHEN oauth_remembered_consents.single_session != excluded.single_session
               OR oauth_remembered_consents.revoked_at IS NOT NULL
             THEN NULL
             ELSE oauth_remembered_consents.session_refreshed_at
           END,
           session_expires_at = CASE
             WHEN oauth_remembered_consents.single_session != excluded.single_session
               OR oauth_remembered_consents.revoked_at IS NOT NULL
             THEN NULL
             ELSE oauth_remembered_consents.session_expires_at
           END,
           updated_at = excluded.updated_at,
           revoked_at = NULL",
        params![
            spec.target_kind,
            spec.target_id,
            spec.user_id,
            spec.client_id,
            spec.redirect_uri,
            spec.resource,
            scopes_str,
            single_session_int,
            spec.now,
        ],
    )
    .map_err(from_db)?;

    conn.query_row(
        "SELECT target_kind, target_id, user_id, client_id, redirect_uri, resource,
                scopes_json, single_session, pinned_session_id, session_refreshed_at,
                session_expires_at, created_at, updated_at, revoked_at
           FROM oauth_remembered_consents
          WHERE target_kind = ?1 AND target_id = ?2 AND client_id = ?3
            AND redirect_uri = ?4 AND resource = ?5",
        params![
            spec.target_kind,
            spec.target_id,
            spec.client_id,
            spec.redirect_uri,
            spec.resource,
        ],
        map_remembered_consent,
    )
    .map_err(from_db)
}

pub fn find_remembered_consent(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    client_id: &str,
    redirect_uri: &str,
    resource: &str,
) -> Result<Option<RememberedConsent>, AuthError> {
    validate_remembered_target_kind(target_kind)?;
    conn.query_row(
        "SELECT target_kind, target_id, user_id, client_id, redirect_uri, resource,
                scopes_json, single_session, pinned_session_id, session_refreshed_at,
                session_expires_at, created_at, updated_at, revoked_at
           FROM oauth_remembered_consents
          WHERE target_kind = ?1 AND target_id = ?2 AND client_id = ?3
            AND redirect_uri = ?4 AND resource = ?5 AND revoked_at IS NULL",
        params![target_kind, target_id, client_id, redirect_uri, resource],
        map_remembered_consent,
    )
    .optional()
    .map_err(from_db)
}

pub fn revoke_remembered_consent(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    client_id: &str,
    now: i64,
) -> Result<usize, AuthError> {
    validate_remembered_target_kind(target_kind)?;
    conn.execute(
        "UPDATE oauth_remembered_consents
            SET revoked_at = ?4, updated_at = ?4
          WHERE target_kind = ?1 AND target_id = ?2 AND client_id = ?3 AND revoked_at IS NULL",
        params![target_kind, target_id, client_id, now],
    )
    .map_err(from_db)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const PEPPER: &[u8] = b"test-pepper";

    fn conn() -> (std::path::PathBuf, Connection) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-auth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = crate::db::Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();
        (dir, rusqlite::Connection::open(&db_path).unwrap())
    }

    fn dev_ws() -> &'static str {
        crate::tickets::DEFAULT_WORKSPACE
    }

    #[test]
    fn token_create_use_revoke() {
        let (dir, c) = conn();
        let scopes = vec!["tools:read".to_string(), "tickets:write".to_string()];
        let created = create_token(&c, dev_ws(), &scopes, None, 100, PEPPER).unwrap();
        assert!(created.plaintext.starts_with("mcs_"));
        assert!(created.token.prefix.starts_with("mcs_"));

        let p = verify_token(&c, &created.plaintext, 200, PEPPER).unwrap();
        assert_eq!(p.token_id, created.token.id);
        assert_eq!(p.scopes, scopes);

        // fake token is rejected
        assert!(matches!(
            verify_token(&c, "mcs_fake_not-found", 200, PEPPER),
            Err(AuthError::TokenNotFound)
        ));

        assert!(revoke_token(&c, &created.token.id, 300).unwrap());
        assert!(matches!(
            verify_token(&c, &created.plaintext, 400, PEPPER),
            Err(AuthError::TokenRevoked)
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn expired_token_rejected() {
        let (dir, c) = conn();
        let created = create_token(
            &c,
            dev_ws(),
            &["tools:read".to_string()],
            Some(500),
            100,
            PEPPER,
        )
        .unwrap();
        assert!(matches!(
            verify_token(&c, &created.plaintext, 600, PEPPER),
            Err(AuthError::TokenExpired)
        ));
        assert!(verify_token(&c, &created.plaintext, 400, PEPPER).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unknown_scope_rejected() {
        let (dir, c) = conn();
        let err = create_token(&c, dev_ws(), &["admin".to_string()], None, 1, PEPPER).unwrap_err();
        assert!(matches!(err, AuthError::InvalidScope(_)));
        let legacy =
            create_token(&c, dev_ws(), &["tools:write".to_string()], None, 1, PEPPER).unwrap_err();
        assert!(matches!(legacy, AuthError::InvalidScope(_)));
        let bad_cmd =
            create_token(&c, dev_ws(), &["cmd:../sh".to_string()], None, 1, PEPPER).unwrap_err();
        assert!(matches!(bad_cmd, AuthError::InvalidScope(_)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scope_d28_inheritance_and_dynamic_cmd() {
        let scopes = vec![
            "virtual:write".to_string(),
            "tools:job".to_string(),
            "cmd:cargo".to_string(),
            "knowledges:read".to_string(),
        ];
        let norm = normalize_scopes(&scopes).unwrap();
        assert_eq!(norm.len(), 4);
        assert!(has_scope(&norm, "virtual:write"));
        assert!(has_scope(&norm, "tools:read"));
        assert!(has_scope(&norm, "tools:job"));
        assert!(has_scope(&norm, "cmd:cargo"));
        assert!(!has_scope(&norm, "proxy:write"));
    }

    #[test]
    fn rotation_revokes_old_creates_new() {
        let (dir, c) = conn();
        let created =
            create_token(&c, dev_ws(), &["tools:read".to_string()], None, 100, PEPPER).unwrap();
        let rotated = rotate_token(&c, &created.token.id, 200, PEPPER).unwrap();
        assert_ne!(rotated.plaintext, created.plaintext);
        assert!(verify_token(&c, &created.plaintext, 200, PEPPER).is_err());
        assert!(verify_token(&c, &rotated.plaintext, 200, PEPPER).is_ok());
        // scopes are preserved
        assert_eq!(rotated.token.scopes, vec!["tools:read".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_and_purge() {
        let (dir, c) = conn();
        create_token(&c, dev_ws(), &[], Some(10), 1, PEPPER).unwrap();
        create_token(&c, dev_ws(), &[], None, 2, PEPPER).unwrap();
        assert_eq!(list_tokens(&c, dev_ws()).unwrap().len(), 2);
        assert_eq!(purge_expired_tokens(&c, 100).unwrap(), 1);
        assert_eq!(list_tokens(&c, dev_ws()).unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn oauth_config_upsert_get_delete() {
        let (dir, c) = conn();
        let cfg = OAuthConfig {
            workspace_id: dev_ws().to_string(),
            issuer: "https://idp.example".to_string(),
            client_id: Some("client-1".to_string()),
            scopes: vec!["tools:read".to_string()],
            audience: Some("mcp-studio".to_string()),
            resource: Some("http://127.0.0.1:9845".to_string()),
            pkce_required: true,
            jwks_cache_ttl_ms: 600_000,
            introspection: false,
            access_token_ttl_secs: None,
            updated_at: 0,
        };
        upsert_oauth_config(&c, &cfg, 5).unwrap();
        let got = get_oauth_config(&c, dev_ws()).unwrap().unwrap();
        assert_eq!(got.issuer, "https://idp.example");
        assert!(got.pkce_required);
        assert_eq!(got.scopes, vec!["tools:read".to_string()]);

        // upsert overwrites
        let mut cfg2 = cfg.clone();
        cfg2.issuer = "https://idp2.example".to_string();
        upsert_oauth_config(&c, &cfg2, 6).unwrap();
        assert_eq!(
            get_oauth_config(&c, dev_ws()).unwrap().unwrap().issuer,
            "https://idp2.example"
        );

        assert!(delete_oauth_config(&c, dev_ws()).unwrap());
        assert!(get_oauth_config(&c, dev_ws()).unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn workspace_auth_mode_read() {
        let (dir, c) = conn();
        assert_eq!(
            workspace_auth_mode(&c, dev_ws()).unwrap().as_deref(),
            Some("none")
        );
        assert!(workspace_auth_mode(&c, "does-not-exist").unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn aud21_refresh_token_peek_atomic_rotate_grace_window_and_revoke_by_id() {
        let (dir, c) = conn();
        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();
        let scopes = vec!["tools:read".to_string()];
        let t0 = 1_000_000i64;
        store_refresh_token(
            &c,
            &NewRefreshToken {
                raw_token: "rt-1",
                workspace_id: dev_ws(),
                client_id: "cli-1",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0,
                pepper: PEPPER,
            },
        )
        .unwrap();

        // Peek is read-only and keeps rt-1 active
        assert!(matches!(
            peek_refresh_token(&c, dev_ws(), "rt-1", t0 + 100, PEPPER).unwrap(),
            RefreshTokenLookup::Active(_)
        ));
        assert!(matches!(
            peek_refresh_token(&c, dev_ws(), "rt-1", t0 + 200, PEPPER).unwrap(),
            RefreshTokenLookup::Active(_)
        ));

        // Atomic rotate rt-1 -> rt-2
        let rot = rotate_refresh_token_atomic(
            &c,
            dev_ws(),
            "rt-1",
            &NewRefreshToken {
                raw_token: "rt-2",
                workspace_id: dev_ws(),
                client_id: "cli-1",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + 500 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 500,
                pepper: PEPPER,
            },
        )
        .unwrap();
        assert!(matches!(rot, RefreshTokenLookup::Active(_)));

        // Concurrent request with rt-1 within grace window returns GraceConflict WITHOUT revoking rt-2
        let grace = rotate_refresh_token_atomic(
            &c,
            dev_ws(),
            "rt-1",
            &NewRefreshToken {
                raw_token: "rt-3",
                workspace_id: dev_ws(),
                client_id: "cli-1",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + 5_000 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 5_000,
                pepper: PEPPER,
            },
        )
        .unwrap();
        assert!(matches!(grace, RefreshTokenLookup::GraceConflict));
        assert!(matches!(
            peek_refresh_token(&c, dev_ws(), "rt-2", t0 + 6_000, PEPPER).unwrap(),
            RefreshTokenLookup::Active(_)
        ));

        // List & revoke by id
        let active = list_refresh_tokens(&c, dev_ws()).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].client_id, "cli-1");
        assert!(revoke_refresh_token_by_id(&c, dev_ws(), &active[0].token_id, t0 + 7_000).unwrap());
        assert!(list_refresh_tokens(&c, dev_ws()).unwrap().is_empty());

        // Replay of rt-1 outside grace window revokes any newly issued active token in same family
        store_refresh_token(
            &c,
            &NewRefreshToken {
                raw_token: "rt-4",
                workspace_id: dev_ws(),
                client_id: "cli-1",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + 100_000 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 10_000,
                pepper: PEPPER,
            },
        )
        .unwrap();
        let replay = rotate_refresh_token_atomic(
            &c,
            dev_ws(),
            "rt-1",
            &NewRefreshToken {
                raw_token: "rt-5",
                workspace_id: dev_ws(),
                client_id: "cli-1",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + 200_000 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 500 + REFRESH_GRACE_WINDOW_MS + 1_000,
                pepper: PEPPER,
            },
        )
        .unwrap();
        assert!(matches!(replay, RefreshTokenLookup::ReplayRevoked));
        assert!(list_refresh_tokens(&c, dev_ws()).unwrap().is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f26_auth_code_peek_grace_replay_and_dcr_pruning() {
        let (dir, c) = conn();
        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();
        let scopes = vec!["tools:read".to_string()];
        let t0 = 5_000_000i64;
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        // 1. peek_auth_code is read-only and leaves the code active
        store_auth_code(
            &c,
            &NewAuthCode {
                raw_code: "code-1",
                workspace_id: dev_ws(),
                client_id: "cli-a",
                user_id: 1,
                redirect_uri: "https://client.example/cb",
                code_challenge: challenge,
                code_challenge_method: "S256",
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + 600_000,
                now: t0,
                pepper: PEPPER,
            },
        )
        .unwrap();
        assert!(matches!(
            peek_auth_code(&c, dev_ws(), "code-1", t0 + 100, PEPPER).unwrap(),
            AuthCodeLookup::Active(_)
        ));
        assert!(
            consume_auth_code(&c, dev_ws(), "code-1", t0 + 200, PEPPER)
                .unwrap()
                .is_some()
        );

        // Store an active refresh token for cli-a
        store_refresh_token(
            &c,
            &NewRefreshToken {
                raw_token: "rt-cli-a",
                workspace_id: dev_ws(),
                client_id: "cli-a",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: false,
                expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 200,
                pepper: PEPPER,
            },
        )
        .unwrap();

        // 2. Replay within REFRESH_GRACE_WINDOW_MS returns GraceConflict and keeps rt-cli-a alive
        assert!(matches!(
            peek_auth_code(&c, dev_ws(), "code-1", t0 + 1_000, PEPPER).unwrap(),
            AuthCodeLookup::GraceConflict
        ));
        assert!(
            consume_auth_code(&c, dev_ws(), "code-1", t0 + 1_000, PEPPER)
                .unwrap()
                .is_none()
        );
        assert_eq!(list_refresh_tokens(&c, dev_ws()).unwrap().len(), 1);

        // 3. Replay outside REFRESH_GRACE_WINDOW_MS returns ReplayRevoked and revokes rt-cli-a
        let after_grace = t0 + 200 + REFRESH_GRACE_WINDOW_MS + 1;
        assert!(matches!(
            peek_auth_code(&c, dev_ws(), "code-1", after_grace, PEPPER).unwrap(),
            AuthCodeLookup::ReplayRevoked
        ));
        assert!(
            consume_auth_code(&c, dev_ws(), "code-1", after_grace, PEPPER)
                .unwrap()
                .is_none()
        );
        assert!(list_refresh_tokens(&c, dev_ws()).unwrap().is_empty());

        // 4. DCR pruning deletes oldest idle tokenless clients, preserves recent or token-holding ones
        let idle_ms = 7 * 24 * 60 * 60 * 1000i64;
        let old_ts = t0 - idle_ms - 1_000;
        let d1 = create_dynamic_client(
            &c,
            &NewDynamicOAuthClient {
                workspace_id: dev_ws(),
                client_name: "Old Idle No-Token",
                redirect_uris: &["https://c1.example/cb".into()],
                grant_types: &["authorization_code".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &scopes,
                now: old_ts,
            },
        )
        .unwrap();
        let d2 = create_dynamic_client(
            &c,
            &NewDynamicOAuthClient {
                workspace_id: dev_ws(),
                client_name: "Old With Active RT",
                redirect_uris: &["https://c2.example/cb".into()],
                grant_types: &["authorization_code".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &scopes,
                now: old_ts,
            },
        )
        .unwrap();
        store_refresh_token(
            &c,
            &NewRefreshToken {
                raw_token: "rt-d2",
                workspace_id: dev_ws(),
                client_id: &d2.client_id,
                user_id: 1,
                scopes: &scopes,
                resource: None,
                single_session: false,
                expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0,
                pepper: PEPPER,
            },
        )
        .unwrap();
        let d3 = create_dynamic_client(
            &c,
            &NewDynamicOAuthClient {
                workspace_id: dev_ws(),
                client_name: "Recent No-Token",
                redirect_uris: &["https://c3.example/cb".into()],
                grant_types: &["authorization_code".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &scopes,
                now: t0 - 1_000,
            },
        )
        .unwrap();

        let pruned = prune_dynamic_clients(&c, dev_ws(), t0, idle_ms, 16).unwrap();
        assert_eq!(pruned, 1);
        assert!(
            get_dynamic_client(&c, dev_ws(), &d1.client_id)
                .unwrap()
                .is_none()
        );
        assert!(
            get_dynamic_client(&c, dev_ws(), &d2.client_id)
                .unwrap()
                .is_some()
        );
        assert!(
            get_dynamic_client(&c, dev_ws(), &d3.client_id)
                .unwrap()
                .is_some()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f28_single_session_and_remembered_consent_roundtrip() {
        let (dir, c) = conn();
        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();
        let scopes = vec!["tools:read".to_string(), "tickets:read".to_string()];
        let t0 = 9_000_000i64;
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        store_auth_code(
            &c,
            &NewAuthCode {
                raw_code: "code-ss",
                workspace_id: dev_ws(),
                client_id: "cli-ss",
                user_id: 1,
                redirect_uri: "https://client.example/cb",
                code_challenge: challenge,
                code_challenge_method: "S256",
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: true,
                expires_at: t0 + 600_000,
                now: t0,
                pepper: PEPPER,
            },
        )
        .unwrap();
        let peeked = match peek_auth_code(&c, dev_ws(), "code-ss", t0 + 10, PEPPER).unwrap() {
            AuthCodeLookup::Active(r) => r,
            other => panic!("expected active code, got {other:?}"),
        };
        assert!(peeked.single_session);
        let consumed = consume_auth_code(&c, dev_ws(), "code-ss", t0 + 20, PEPPER)
            .unwrap()
            .unwrap();
        assert!(consumed.single_session);

        store_refresh_token(
            &c,
            &NewRefreshToken {
                raw_token: "rt-ss-1",
                workspace_id: dev_ws(),
                client_id: "cli-ss",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: true,
                expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 20,
                pepper: PEPPER,
            },
        )
        .unwrap();
        let peek_rt = match peek_refresh_token(&c, dev_ws(), "rt-ss-1", t0 + 30, PEPPER).unwrap() {
            RefreshTokenLookup::Active(r) => r,
            other => panic!("expected active rt, got {other:?}"),
        };
        assert!(peek_rt.single_session);
        let listed = list_refresh_tokens(&c, dev_ws()).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].single_session);

        let rot = rotate_refresh_token_atomic(
            &c,
            dev_ws(),
            "rt-ss-1",
            &NewRefreshToken {
                raw_token: "rt-ss-2",
                workspace_id: dev_ws(),
                client_id: "cli-ss",
                user_id: 1,
                scopes: &scopes,
                resource: Some("https://mcp.example/mcp"),
                single_session: true,
                expires_at: t0 + 500 + DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 500,
                pepper: PEPPER,
            },
        )
        .unwrap();
        match rot {
            RefreshTokenLookup::Active(r) => assert!(r.single_session),
            other => panic!("expected active rotate, got {other:?}"),
        }
        let peek_rt2 = match peek_refresh_token(&c, dev_ws(), "rt-ss-2", t0 + 600, PEPPER).unwrap()
        {
            RefreshTokenLookup::Active(r) => r,
            other => panic!("expected active rt2, got {other:?}"),
        };
        assert!(peek_rt2.single_session);

        // Remembered consent upsert / find / revoke
        let saved = upsert_remembered_consent(
            &c,
            &UpsertRememberedConsent {
                target_kind: "workspace",
                target_id: dev_ws(),
                user_id: 1,
                client_id: "cli-ss",
                redirect_uri: "https://client.example/cb",
                resource: "https://mcp.example/mcp",
                scopes: &scopes,
                single_session: true,
                now: t0 + 1_000,
            },
        )
        .unwrap();
        assert!(saved.single_session);
        assert_eq!(saved.scopes, scopes);
        assert!(saved.revoked_at.is_none());

        let found = find_remembered_consent(
            &c,
            "workspace",
            dev_ws(),
            "cli-ss",
            "https://client.example/cb",
            "https://mcp.example/mcp",
        )
        .unwrap()
        .unwrap();
        assert_eq!(found, saved);

        // Upsert updates single_session & updated_at cleanly
        let updated = upsert_remembered_consent(
            &c,
            &UpsertRememberedConsent {
                target_kind: "workspace",
                target_id: dev_ws(),
                user_id: 1,
                client_id: "cli-ss",
                redirect_uri: "https://client.example/cb",
                resource: "https://mcp.example/mcp",
                scopes: &["tools:read".to_string()],
                single_session: false,
                now: t0 + 2_000,
            },
        )
        .unwrap();
        assert!(!updated.single_session);
        assert_eq!(updated.scopes, vec!["tools:read".to_string()]);
        assert_eq!(updated.created_at, t0 + 1_000);
        assert_eq!(updated.updated_at, t0 + 2_000);

        let revoked =
            revoke_remembered_consent(&c, "workspace", dev_ws(), "cli-ss", t0 + 3_000).unwrap();
        assert_eq!(revoked, 1);
        assert!(
            find_remembered_consent(
                &c,
                "workspace",
                dev_ws(),
                "cli-ss",
                "https://client.example/cb",
                "https://mcp.example/mcp",
            )
            .unwrap()
            .is_none()
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
