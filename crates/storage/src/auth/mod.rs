//! Workspace auth (F3c): bearer tokens (T-3.4) + OAuth resource
//! server (T-3.5/T-3.11).
//!
//! Tokens are stored as `SHA-256(token + pepper)` + `prefix`; the raw token
//! is never stored. Scopes are validated against a fixed allowlist — no hidden
//! wildcards and no admin scope for workspace tokens.

use crate::db::DbError;

mod consents;
mod dcr;
mod methods;
mod oauth_codes;
mod refresh_tokens;
mod tokens;

#[cfg(test)]
mod tests;

pub use consents::{
    RememberedConsent, UpsertRememberedConsent, find_remembered_consent, revoke_remembered_consent,
    upsert_remembered_consent,
};
pub use dcr::{
    DynamicOAuthClient, NewDynamicOAuthClient, create_dynamic_client, delete_dynamic_client,
    generate_dcr_client_id, get_dynamic_client, list_dynamic_clients, prune_dynamic_clients,
    touch_dynamic_client, verify_dynamic_client_secret,
};
pub use methods::{
    AuthMethodConfig, OAuthConfig, delete_oauth_config, get_oauth_config, list_auth_methods,
    set_workspace_auth_methods, summarize_auth_mode, upsert_oauth_config, validate_auth_method,
    workspace_allows_public_auth, workspace_auth_mode, workspace_has_oauth_enabled,
};
pub use oauth_codes::{
    AuthCodeLookup, AuthCodeRecord, NewAuthCode, consume_auth_code, peek_auth_code, store_auth_code,
};
pub use refresh_tokens::{
    NewRefreshToken, RefreshTokenLookup, RefreshTokenRecord, RefreshTokenSummary,
    consume_refresh_token, list_refresh_tokens, peek_refresh_token, revoke_refresh_token,
    revoke_refresh_token_by_id, rotate_refresh_token_atomic, store_refresh_token,
};
pub use tokens::{
    ApiToken, CreatedToken, TokenPrincipal, create_token, list_tokens, purge_expired_tokens,
    revoke_token, rotate_token, verify_token,
};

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

pub(super) fn from_db(e: rusqlite::Error) -> AuthError {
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

pub(super) fn scopes_json(scopes: &[String]) -> String {
    serde_json::to_string(scopes).unwrap_or_else(|_| "[]".to_string())
}

pub(super) fn scopes_parse(raw: &str) -> Vec<String> {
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
