//! SQLite repository for Standalone Transparent MCP Proxy Gateway (`#proxy-hub`, F25 / D43).
//!
//! Manages independent multi-instance MCP reverse proxies, their listener runtime,
//! tunnel/CORS settings, passthrough + multi-auth methods (`bearer`, `oauth`),
//! scoped API tokens, and AEAD-encrypted forwarded headers / tunnel secrets.

use std::collections::{BTreeMap, HashSet};

use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use mcp_studio_core::proxy::{
    SsrfPolicy, has_crlf, is_forbidden_upstream_header, validate_upstream_url,
};

use crate::auth::{
    AuthCodeLookup, AuthCodeRecord, DynamicOAuthClient, NewAuthCode, NewDynamicOAuthClient,
    NewRefreshToken, REFRESH_GRACE_WINDOW_MS, RefreshTokenLookup, RefreshTokenRecord,
    RefreshTokenSummary, generate_dcr_client_id, generate_token, hash_token,
};
use crate::db::{DbError, map_sql_err};
use crate::secrets::{
    SecretOwnerType, delete_owner_secrets, delete_secret, get_secret, list_secret_meta, put_secret,
};

pub const DEFAULT_TIMEOUT_MS: i64 = 30_000;
pub const MIN_TIMEOUT_MS: i64 = 1_000;
pub const MAX_TIMEOUT_MS: i64 = 300_000;
pub const SECRET_HEADER_PREFIX: &str = "hdr:";
pub const SECRET_TUNNEL_TOKEN: &str = "tunnel_token";
pub const MCP_MODE_TRANSPARENT: &str = "transparent";
pub const MCP_MODE_COORDINATED: &str = "coordinated";
/// Explicit scopes recognized on Proxy Hub tokens/OAuth grants for coordinated local tools.
pub const PROXY_AGENT_SUPPORT_SCOPES: &[&str] = &["gh:write", "agent_support:write"];

pub fn normalize_mcp_mode(raw: &str) -> Result<String, ProxyHubError> {
    let norm = raw.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), MCP_MODE_TRANSPARENT | MCP_MODE_COORDINATED) {
        Ok(norm)
    } else {
        Err(ProxyHubError::Invalid(
            "mcp_mode must be 'transparent' or 'coordinated'".to_string(),
        ))
    }
}

pub fn normalize_proxy_scopes(raw: &[String]) -> Result<Vec<String>, ProxyHubError> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let s = item.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if !PROXY_AGENT_SUPPORT_SCOPES.contains(&s.as_str()) {
            return Err(ProxyHubError::Invalid(format!(
                "unsupported proxy scope '{s}'; allowed scopes: {}",
                PROXY_AGENT_SUPPORT_SCOPES.join(", ")
            )));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

pub fn has_agent_support_scope(scopes: &[String]) -> bool {
    scopes
        .iter()
        .any(|s| PROXY_AGENT_SUPPORT_SCOPES.contains(&s.as_str()))
}

#[derive(Debug)]
pub enum ProxyHubError {
    Invalid(String),
    NotFound,
    DuplicateSlug,
    DuplicateHostname,
    TokenNotFound,
    TokenExpired,
    TokenRevoked,
    Db(DbError),
}

impl std::fmt::Display for ProxyHubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(msg) => write!(f, "{msg}"),
            Self::NotFound => write!(f, "proxy instance not found"),
            Self::DuplicateSlug => write!(f, "proxy slug already exists"),
            Self::DuplicateHostname => {
                write!(f, "hostname is already used by another proxy or workspace")
            }
            Self::TokenNotFound => write!(f, "proxy token not found"),
            Self::TokenExpired => write!(f, "proxy token expired"),
            Self::TokenRevoked => write!(f, "proxy token revoked"),
            Self::Db(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ProxyHubError {}

fn map_db(e: rusqlite::Error) -> ProxyHubError {
    // Only UNIQUE failures on `proxy_instances.slug` are DuplicateSlug; CHECK/FK/other constraints stay Db errors.
    if let rusqlite::Error::SqliteFailure(ref err, ref msg) = e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && err.extended_code == 2067
        && msg
            .as_deref()
            .is_some_and(|m| m.contains("proxy_instances.slug"))
    {
        return ProxyHubError::DuplicateSlug;
    }
    ProxyHubError::Db(map_sql_err(e, "proxy_hub"))
}

fn new_id(prefix: &str) -> String {
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    format!("{prefix}-{}", hex::encode(b))
}

pub fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn slugify_title(title: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in title.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        new_id("proxy")
    } else if trimmed.len() > 64 {
        trimmed[..64].trim_end_matches('-').to_string()
    } else {
        trimmed
    }
}

pub fn normalize_target_url(target_url: &str) -> String {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

pub fn validate_target_url(target_url: &str, allow_localhost: bool) -> Result<(), ProxyHubError> {
    let normalized = normalize_target_url(target_url);
    if normalized.is_empty() {
        return Ok(());
    }
    let policy = SsrfPolicy {
        allow_private_dev: allow_localhost,
    };
    validate_upstream_url(&normalized, policy)
        .map_err(|e| ProxyHubError::Invalid(e.to_string()))?;
    Ok(())
}

pub fn validate_forwarded_headers(headers: &BTreeMap<String, String>) -> Result<(), ProxyHubError> {
    if headers.len() > 32 {
        return Err(ProxyHubError::Invalid(
            "at most 32 forwarded headers are allowed".to_string(),
        ));
    }
    for (k, v) in headers {
        let name = k.trim();
        if name.is_empty() || name.len() > 128 || has_crlf(name) || has_crlf(v) {
            return Err(ProxyHubError::Invalid(format!(
                "invalid forwarded header '{name}'"
            )));
        }
        if is_forbidden_upstream_header(name) {
            return Err(ProxyHubError::Invalid(format!(
                "header '{name}' is hop-by-hop and cannot be forwarded"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyInstance {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub host: String,
    pub preferred_port: Option<i64>,
    pub target_url: String,
    pub transport: String,
    pub mcp_mode: String,
    pub timeout_ms: i64,
    pub allow_localhost_target: bool,
    pub forwarded_headers_json: String,
    pub confirm_target_handles_auth: bool,
    pub cors_json: String,
    pub enabled: bool,
    pub auto_start: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewProxyInstance {
    pub slug: Option<String>,
    pub title: String,
    pub description: String,
    pub host: String,
    pub preferred_port: Option<u16>,
    pub target_url: String,
    pub transport: String,
    pub timeout_ms: i64,
    pub allow_localhost_target: bool,
    pub auto_start: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ProxyInstancePatch {
    pub title: Option<String>,
    pub description: Option<String>,
    pub host: Option<String>,
    pub preferred_port: Option<Option<u16>>,
    pub target_url: Option<String>,
    pub transport: Option<String>,
    pub mcp_mode: Option<String>,
    pub timeout_ms: Option<i64>,
    pub allow_localhost_target: Option<bool>,
    pub forwarded_headers_json: Option<String>,
    pub confirm_target_handles_auth: Option<bool>,
    pub cors_json: Option<String>,
    pub enabled: Option<bool>,
    pub auto_start: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyRuntime {
    pub proxy_id: String,
    pub status: String,
    pub actual_port: Option<i64>,
    pub started_at: Option<i64>,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyTunnel {
    pub proxy_id: String,
    pub provider: String,
    pub hostname: Option<String>,
    pub tunnel_id: Option<String>,
    pub runtime_status: String,
    pub dns_status: String,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAuthMethod {
    pub method: String,
    pub applies_to: String,
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: i64,
}

impl ProxyAuthMethod {
    pub fn matches_context(&self, is_public: bool) -> bool {
        if !self.enabled {
            return false;
        }
        match self.applies_to.as_str() {
            "all" => true,
            "local_only" => !is_public,
            "public_only" => is_public,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyApiToken {
    pub id: String,
    pub proxy_id: String,
    pub prefix: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct CreatedProxyToken {
    pub token: ProxyApiToken,
    pub plaintext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyOAuthConfig {
    pub proxy_id: String,
    pub issuer: String,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    pub pkce_required: bool,
    pub jwks_cache_ttl_ms: i64,
    pub access_token_ttl_secs: Option<i64>,
    pub updated_at: i64,
}

fn row_to_proxy(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProxyInstance> {
    Ok(ProxyInstance {
        id: r.get(0)?,
        slug: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        host: r.get(4)?,
        preferred_port: r.get(5)?,
        target_url: r.get(6)?,
        transport: r.get(7)?,
        mcp_mode: r.get(8)?,
        timeout_ms: r.get(9)?,
        allow_localhost_target: r.get::<_, i64>(10)? != 0,
        forwarded_headers_json: r.get(11)?,
        confirm_target_handles_auth: r.get::<_, i64>(12)? != 0,
        cors_json: r.get(13)?,
        enabled: r.get::<_, i64>(14)? != 0,
        auto_start: r.get::<_, i64>(15)? != 0,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

const SELECT_PROXY_COLS: &str = "id, slug, title, description, host, preferred_port, target_url,     transport, mcp_mode, timeout_ms, allow_localhost_target, forwarded_headers_json,     confirm_target_handles_auth, cors_json, enabled, auto_start, created_at, updated_at";

/// Create a standalone proxy instance with default `passthrough` auth, `none` tunnel, and `stopped` runtime.
pub fn create_proxy(
    conn: &Connection,
    spec: &NewProxyInstance,
    now: i64,
) -> Result<ProxyInstance, ProxyHubError> {
    let title = spec.title.trim();
    if title.is_empty() || title.len() > 120 {
        return Err(ProxyHubError::Invalid(
            "title must be between 1 and 120 characters".to_string(),
        ));
    }
    let slug = match &spec.slug {
        Some(s) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
        _ => slugify_title(title),
    };
    if !valid_slug(&slug) {
        return Err(ProxyHubError::Invalid(
            "slug must be 1..=64 lowercase alphanumeric or hyphen characters".to_string(),
        ));
    }
    if let Some(p) = spec.preferred_port
        && p < 1024
    {
        return Err(ProxyHubError::Invalid(
            "preferred_port must be between 1024 and 65535".to_string(),
        ));
    }
    let transport = spec.transport.trim().to_ascii_lowercase();
    if !matches!(transport.as_str(), "streamable" | "sse") {
        return Err(ProxyHubError::Invalid(
            "transport must be 'streamable' or 'sse'".to_string(),
        ));
    }
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&spec.timeout_ms) {
        return Err(ProxyHubError::Invalid(format!(
            "timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
        )));
    }
    let host = if spec.host.trim().is_empty() {
        mcp_studio_core::DEFAULT_BIND_HOST.to_string()
    } else {
        spec.host.trim().to_string()
    };
    let normalized_target = normalize_target_url(&spec.target_url);
    validate_target_url(&normalized_target, spec.allow_localhost_target)?;

    let id = new_id("px");
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res: Result<(), ProxyHubError> = (|| {
        conn.execute(
            "INSERT INTO proxy_instances (
                id, slug, title, description, host, preferred_port, target_url,
                transport, timeout_ms, allow_localhost_target, forwarded_headers_json,
                confirm_target_handles_auth, cors_json, enabled, auto_start, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, '{}', 0, '{\"mode\":\"auto\"}', 1, ?11, ?12, ?12)",
            params![
                id,
                slug,
                title,
                spec.description.trim(),
                host,
                spec.preferred_port.map(i64::from),
                normalized_target,
                transport,
                spec.timeout_ms,
                i64::from(spec.allow_localhost_target),
                i64::from(spec.auto_start),
                now,
            ],
        )
        .map_err(map_db)?;

        // Default auth method: passthrough (target MCP handles auth until edge auth is added).
        conn.execute(
            "INSERT INTO proxy_auth_methods (proxy_id, method, applies_to, enabled, updated_at)
             VALUES (?1, 'passthrough', 'all', 1, ?2)",
            params![id, now],
        )
        .map_err(map_db)?;

        conn.execute(
            "INSERT INTO proxy_tunnels (proxy_id, provider, hostname, tunnel_id, runtime_status, dns_status, last_error, updated_at)
             VALUES (?1, 'none', NULL, NULL, 'stopped', 'unknown', NULL, ?2)",
            params![id, now],
        )
        .map_err(map_db)?;

        conn.execute(
            "INSERT INTO proxy_runtime (proxy_id, status, actual_port, started_at, last_error, updated_at)
             VALUES (?1, 'stopped', NULL, NULL, NULL, ?2)",
            params![id, now],
        )
        .map_err(map_db)?;

        Ok(())
    })();

    match res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(map_db)?,
        Err(e) => {
            // Best-effort rollback on a transaction that has already failed.
            crate::db::rollback_tx(conn);
            return Err(e);
        }
    }

    get_proxy(conn, &id)?.ok_or(ProxyHubError::NotFound)
}

pub fn get_proxy(conn: &Connection, id: &str) -> Result<Option<ProxyInstance>, ProxyHubError> {
    let sql = format!("SELECT {SELECT_PROXY_COLS} FROM proxy_instances WHERE id = ?1");
    conn.query_row(&sql, params![id], row_to_proxy)
        .optional()
        .map_err(map_db)
}

pub fn get_proxy_by_slug(
    conn: &Connection,
    slug: &str,
) -> Result<Option<ProxyInstance>, ProxyHubError> {
    let sql = format!("SELECT {SELECT_PROXY_COLS} FROM proxy_instances WHERE slug = ?1");
    conn.query_row(&sql, params![slug], row_to_proxy)
        .optional()
        .map_err(map_db)
}

pub fn list_proxies(conn: &Connection) -> Result<Vec<ProxyInstance>, ProxyHubError> {
    let sql = format!("SELECT {SELECT_PROXY_COLS} FROM proxy_instances ORDER BY created_at ASC");
    let mut stmt = conn.prepare(&sql).map_err(map_db)?;
    let rows = stmt
        .query_map([], row_to_proxy)
        .map_err(map_db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_db)?;
    Ok(rows)
}

pub fn update_proxy(
    conn: &Connection,
    id: &str,
    patch: &ProxyInstancePatch,
    now: i64,
) -> Result<ProxyInstance, ProxyHubError> {
    let mut cur = get_proxy(conn, id)?.ok_or(ProxyHubError::NotFound)?;
    if let Some(ref t) = patch.title {
        let trimmed = t.trim();
        if trimmed.is_empty() || trimmed.len() > 120 {
            return Err(ProxyHubError::Invalid(
                "title must be between 1 and 120 characters".to_string(),
            ));
        }
        cur.title = trimmed.to_string();
    }
    if let Some(ref d) = patch.description {
        cur.description = d.trim().to_string();
    }
    if let Some(ref h) = patch.host {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            return Err(ProxyHubError::Invalid("host cannot be empty".to_string()));
        }
        cur.host = trimmed.to_string();
    }
    if let Some(pp) = patch.preferred_port {
        if let Some(p) = pp
            && p < 1024
        {
            return Err(ProxyHubError::Invalid(
                "preferred_port must be between 1024 and 65535".to_string(),
            ));
        }
        cur.preferred_port = pp.map(i64::from);
    }
    if let Some(al) = patch.allow_localhost_target {
        cur.allow_localhost_target = al;
    }
    if let Some(ref u) = patch.target_url {
        cur.target_url = normalize_target_url(u);
    }
    validate_target_url(&cur.target_url, cur.allow_localhost_target)?;

    if let Some(ref tr) = patch.transport {
        let norm = tr.trim().to_ascii_lowercase();
        if !matches!(norm.as_str(), "streamable" | "sse") {
            return Err(ProxyHubError::Invalid(
                "transport must be 'streamable' or 'sse'".to_string(),
            ));
        }
        cur.transport = norm;
    }
    if let Some(ref mm) = patch.mcp_mode {
        cur.mcp_mode = normalize_mcp_mode(mm)?;
    }
    if let Some(ms) = patch.timeout_ms {
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ms) {
            return Err(ProxyHubError::Invalid(format!(
                "timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
            )));
        }
        cur.timeout_ms = ms;
    }
    if let Some(ref hj) = patch.forwarded_headers_json {
        let parsed: BTreeMap<String, String> = serde_json::from_str(hj).map_err(|_| {
            ProxyHubError::Invalid("forwarded_headers_json must be a JSON object".to_string())
        })?;
        validate_forwarded_headers(&parsed)?;
        cur.forwarded_headers_json =
            serde_json::to_string(&parsed).unwrap_or_else(|_| "{}".to_string());
    }
    if let Some(c) = patch.confirm_target_handles_auth {
        cur.confirm_target_handles_auth = c;
    }
    if let Some(ref cj) = patch.cors_json {
        let _: serde_json::Value = serde_json::from_str(cj)
            .map_err(|_| ProxyHubError::Invalid("cors_json must be valid JSON".to_string()))?;
        cur.cors_json = cj.clone();
    }
    if let Some(en) = patch.enabled {
        cur.enabled = en;
    }
    if let Some(as_) = patch.auto_start {
        cur.auto_start = as_;
    }

    conn.execute(
        "UPDATE proxy_instances SET
            title = ?2, description = ?3, host = ?4, preferred_port = ?5,
            target_url = ?6, transport = ?7, mcp_mode = ?8, timeout_ms = ?9,
            allow_localhost_target = ?10, forwarded_headers_json = ?11,
            confirm_target_handles_auth = ?12, cors_json = ?13,
            enabled = ?14, auto_start = ?15, updated_at = ?16
         WHERE id = ?1",
        params![
            id,
            cur.title,
            cur.description,
            cur.host,
            cur.preferred_port,
            cur.target_url,
            cur.transport,
            cur.mcp_mode,
            cur.timeout_ms,
            i64::from(cur.allow_localhost_target),
            cur.forwarded_headers_json,
            i64::from(cur.confirm_target_handles_auth),
            cur.cors_json,
            i64::from(cur.enabled),
            i64::from(cur.auto_start),
            now,
        ],
    )
    .map_err(map_db)?;

    cur.updated_at = now;
    Ok(cur)
}

/// Delete a proxy instance and all of its AEAD-encrypted secrets atomically.
pub fn delete_proxy(conn: &Connection, id: &str) -> Result<bool, ProxyHubError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res: Result<usize, ProxyHubError> = (|| {
        let n = conn
            .execute("DELETE FROM proxy_instances WHERE id = ?1", params![id])
            .map_err(map_db)?;
        if n > 0 {
            delete_owner_secrets(conn, SecretOwnerType::ProxyInstance, id)
                .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))?;
            conn.execute(
                "DELETE FROM oauth_remembered_consents
                  WHERE target_kind = 'proxy' AND target_id = ?1",
                params![id],
            )
            .map_err(map_db)?;
            conn.execute(
                "DELETE FROM oauth_single_session_grants
                  WHERE target_kind = 'proxy' AND target_id = ?1",
                params![id],
            )
            .map_err(map_db)?;
            conn.execute(
                "DELETE FROM cloudflare_remote_tunnel_config
                  WHERE owner_type = 'proxy' AND owner_id = ?1",
                params![id],
            )
            .map_err(map_db)?;
        }
        Ok(n)
    })();

    match res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(n > 0)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that has already failed.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- runtime & tunnel

pub fn get_runtime(
    conn: &Connection,
    proxy_id: &str,
) -> Result<Option<ProxyRuntime>, ProxyHubError> {
    conn.query_row(
        "SELECT proxy_id, status, actual_port, started_at, last_error, updated_at
         FROM proxy_runtime WHERE proxy_id = ?1",
        params![proxy_id],
        |r| {
            Ok(ProxyRuntime {
                proxy_id: r.get(0)?,
                status: r.get(1)?,
                actual_port: r.get(2)?,
                started_at: r.get(3)?,
                last_error: r.get(4)?,
                updated_at: r.get(5)?,
            })
        },
    )
    .optional()
    .map_err(map_db)
}

pub fn upsert_runtime(conn: &Connection, rt: &ProxyRuntime) -> Result<(), ProxyHubError> {
    conn.execute(
        "INSERT INTO proxy_runtime (proxy_id, status, actual_port, started_at, last_error, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(proxy_id) DO UPDATE SET
            status = excluded.status,
            actual_port = excluded.actual_port,
            started_at = excluded.started_at,
            last_error = excluded.last_error,
            updated_at = excluded.updated_at",
        params![
            rt.proxy_id,
            rt.status,
            rt.actual_port,
            rt.started_at,
            rt.last_error,
            rt.updated_at,
        ],
    )
    .map_err(map_db)?;
    Ok(())
}

pub fn reconcile_runtime_on_boot(conn: &Connection, now: i64) -> Result<usize, ProxyHubError> {
    let n = conn
        .execute(
            "UPDATE proxy_runtime SET status = 'stopped', actual_port = NULL, updated_at = ?1
             WHERE status != 'stopped'",
            params![now],
        )
        .map_err(map_db)?;
    conn.execute(
        "UPDATE proxy_tunnels SET runtime_status = 'stopped', updated_at = ?1
         WHERE runtime_status != 'stopped'",
        params![now],
    )
    .map_err(map_db)?;
    Ok(n)
}

pub fn get_tunnel(conn: &Connection, proxy_id: &str) -> Result<Option<ProxyTunnel>, ProxyHubError> {
    conn.query_row(
        "SELECT proxy_id, provider, hostname, tunnel_id, runtime_status, dns_status, last_error, updated_at
         FROM proxy_tunnels WHERE proxy_id = ?1",
        params![proxy_id],
        |r| {
            Ok(ProxyTunnel {
                proxy_id: r.get(0)?,
                provider: r.get(1)?,
                hostname: r.get(2)?,
                tunnel_id: r.get(3)?,
                runtime_status: r.get(4)?,
                dns_status: r.get(5)?,
                last_error: r.get(6)?,
                updated_at: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(map_db)
}

pub fn is_hostname_available_for_proxy(
    conn: &Connection,
    proxy_id: &str,
    hostname: &str,
) -> Result<bool, ProxyHubError> {
    let norm = hostname.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Ok(false);
    }
    let used_by_other_proxy: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM proxy_tunnels
             WHERE proxy_id != ?1 AND provider != 'none' AND LOWER(hostname) = ?2
             LIMIT 1",
            params![proxy_id, norm],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?;
    if used_by_other_proxy.is_some() {
        return Ok(false);
    }
    let used_by_ws_tunnel: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM tunnel_config
             WHERE provider != 'none' AND LOWER(hostname) = ?1
             LIMIT 1",
            params![norm],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?;
    if used_by_ws_tunnel.is_some() {
        return Ok(false);
    }
    let used_by_ws_domain: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM workspace_domains
             WHERE LOWER(hostname) = ?1
             LIMIT 1",
            params![norm],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?;
    Ok(used_by_ws_domain.is_none())
}

pub fn proxy_has_dedicated_hostname(
    conn: &Connection,
    proxy_id: &str,
) -> Result<bool, ProxyHubError> {
    let Some(tun) = get_tunnel(conn, proxy_id)? else {
        return Ok(false);
    };
    if tun.provider == "none" {
        return Ok(false);
    }
    let Some(host) = tun
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };
    is_hostname_available_for_proxy(conn, proxy_id, host)
}

pub fn upsert_tunnel(
    conn: &Connection,
    proxy_id: &str,
    provider: &str,
    hostname: Option<&str>,
    tunnel_id: Option<&str>,
    now: i64,
) -> Result<ProxyTunnel, ProxyHubError> {
    let prov = provider.trim().to_ascii_lowercase();
    if !matches!(prov.as_str(), "none" | "cloudflare" | "external") {
        return Err(ProxyHubError::Invalid(
            "tunnel provider must be none, cloudflare, or external".to_string(),
        ));
    }
    let clean_host = if prov == "none" {
        None
    } else {
        let host = hostname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        if let Some(ref h) = host
            && !crate::tunnels::valid_hostname(h)
        {
            return Err(ProxyHubError::Invalid(
                "public hostname is not valid".to_string(),
            ));
        }
        host
    };
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res: Result<ProxyTunnel, ProxyHubError> = (|| {
        if let Some(ref h) = clean_host
            && !is_hostname_available_for_proxy(conn, proxy_id, h)?
        {
            return Err(ProxyHubError::DuplicateHostname);
        }
        conn.execute(
            "INSERT INTO proxy_tunnels (proxy_id, provider, hostname, tunnel_id, runtime_status, dns_status, last_error, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'stopped', 'unknown', NULL, ?5)
             ON CONFLICT(proxy_id) DO UPDATE SET
                provider = excluded.provider,
                hostname = excluded.hostname,
                tunnel_id = excluded.tunnel_id,
                updated_at = excluded.updated_at",
            params![proxy_id, prov, clean_host, tunnel_id, now],
        )
        .map_err(map_db)?;
        get_tunnel(conn, proxy_id)?.ok_or(ProxyHubError::NotFound)
    })();
    match res {
        Ok(tun) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(tun)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn update_tunnel_status(
    conn: &Connection,
    proxy_id: &str,
    runtime_status: &str,
    dns_status: &str,
    last_error: Option<&str>,
    now: i64,
) -> Result<(), ProxyHubError> {
    conn.execute(
        "UPDATE proxy_tunnels
         SET runtime_status = ?2, dns_status = ?3, last_error = ?4, updated_at = ?5
         WHERE proxy_id = ?1",
        params![proxy_id, runtime_status, dns_status, last_error, now],
    )
    .map_err(map_db)?;
    Ok(())
}

// ---------------------------------------------------------------- auth methods & tokens

pub fn validate_proxy_auth_method(method: &str, applies_to: &str) -> Result<(), ProxyHubError> {
    if !matches!(method, "passthrough" | "bearer" | "oauth") {
        return Err(ProxyHubError::Invalid(
            "method must be passthrough, bearer, or oauth".to_string(),
        ));
    }
    if !matches!(applies_to, "all" | "local_only" | "public_only") {
        return Err(ProxyHubError::Invalid(
            "applies_to must be all, local_only, or public_only".to_string(),
        ));
    }
    Ok(())
}

pub fn list_auth_methods(
    conn: &Connection,
    proxy_id: &str,
) -> Result<Vec<ProxyAuthMethod>, ProxyHubError> {
    let mut stmt = conn
        .prepare(
            "SELECT method, applies_to, enabled, updated_at
             FROM proxy_auth_methods
             WHERE proxy_id = ?1
             ORDER BY CASE method WHEN 'passthrough' THEN 1 WHEN 'bearer' THEN 2 ELSE 3 END",
        )
        .map_err(map_db)?;
    let rows = stmt
        .query_map(params![proxy_id], |r| {
            Ok(ProxyAuthMethod {
                method: r.get(0)?,
                applies_to: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                updated_at: r.get(3)?,
            })
        })
        .map_err(map_db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_db)?;

    if rows.is_empty() {
        return Ok(vec![ProxyAuthMethod {
            method: "passthrough".to_string(),
            applies_to: "all".to_string(),
            enabled: true,
            updated_at: 0,
        }]);
    }
    Ok(rows)
}

pub fn set_auth_methods(
    conn: &Connection,
    proxy_id: &str,
    methods: &[ProxyAuthMethod],
    now: i64,
) -> Result<Vec<ProxyAuthMethod>, ProxyHubError> {
    if methods.is_empty() {
        return Err(ProxyHubError::Invalid(
            "at least one auth method is required".to_string(),
        ));
    }
    let mut seen = HashSet::new();
    let mut norm = Vec::with_capacity(methods.len());
    for m in methods {
        let method = m.method.trim().to_ascii_lowercase();
        let applies_to = m.applies_to.trim().to_ascii_lowercase();
        validate_proxy_auth_method(&method, &applies_to)?;
        if !seen.insert(method.clone()) {
            return Err(ProxyHubError::Invalid(format!(
                "duplicate auth method '{method}'"
            )));
        }
        norm.push(ProxyAuthMethod {
            method,
            applies_to,
            enabled: m.enabled,
            updated_at: now,
        });
    }

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res: Result<(), ProxyHubError> = (|| {
        if get_proxy(conn, proxy_id)?.is_none() {
            return Err(ProxyHubError::NotFound);
        }
        conn.execute(
            "DELETE FROM proxy_auth_methods WHERE proxy_id = ?1",
            params![proxy_id],
        )
        .map_err(map_db)?;
        for m in &norm {
            conn.execute(
                "INSERT INTO proxy_auth_methods (proxy_id, method, applies_to, enabled, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![proxy_id, m.method, m.applies_to, i64::from(m.enabled), now],
            )
            .map_err(map_db)?;
        }
        Ok(())
    })();

    match res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(map_db)?,
        Err(e) => {
            // Best-effort rollback on a transaction that has already failed.
            crate::db::rollback_tx(conn);
            return Err(e);
        }
    }
    list_auth_methods(conn, proxy_id)
}

/// Returns true when the proxy is safe to expose publicly via tunnel or non-loopback bind:
/// - In `transparent` mode: either Edge Auth (`bearer`/`oauth`) is active for public traffic,
///   OR `confirm_target_handles_auth` is explicitly enabled while `passthrough` is active.
/// - In `coordinated` mode: Edge Auth (`bearer`/`oauth`) MUST be active for public traffic AND
///   `passthrough` MUST NOT be enabled for public traffic (`confirm_target_handles_auth` cannot
///   bypass Edge Auth because local MCP Studio tools such as `agent_support.create_issue` are exposed).
pub fn proxy_allows_public_tunnel(
    conn: &Connection,
    proxy: &ProxyInstance,
) -> Result<bool, ProxyHubError> {
    let methods = list_auth_methods(conn, &proxy.id)?;
    Ok(proxy_methods_allow_public_exposure(
        &proxy.mcp_mode,
        proxy.confirm_target_handles_auth,
        &methods,
    ))
}

/// Pure helper evaluating public-exposure auth safety for a given `mcp_mode`,
/// `confirm_target_handles_auth`, and auth method list (also used to validate candidate updates).
pub fn proxy_methods_allow_public_exposure(
    mcp_mode: &str,
    confirm_target_handles_auth: bool,
    methods: &[ProxyAuthMethod],
) -> bool {
    let has_edge_public = methods
        .iter()
        .any(|m| m.matches_context(true) && matches!(m.method.as_str(), "bearer" | "oauth"));
    let has_passthrough_public = methods
        .iter()
        .any(|m| m.matches_context(true) && m.method == "passthrough");
    if mcp_mode == MCP_MODE_COORDINATED {
        return has_edge_public && !has_passthrough_public;
    }
    if has_edge_public {
        return true;
    }
    has_passthrough_public && confirm_target_handles_auth
}

pub fn create_token(
    conn: &Connection,
    proxy_id: &str,
    expires_at: Option<i64>,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedProxyToken, ProxyHubError> {
    create_token_with_scopes(conn, proxy_id, expires_at, &[], now, pepper)
}

pub fn create_token_with_scopes(
    conn: &Connection,
    proxy_id: &str,
    expires_at: Option<i64>,
    scopes: &[String],
    now: i64,
    pepper: &[u8],
) -> Result<CreatedProxyToken, ProxyHubError> {
    if get_proxy(conn, proxy_id)?.is_none() {
        return Err(ProxyHubError::NotFound);
    }
    let clean_scopes = normalize_proxy_scopes(scopes)?;
    let scopes_json = serde_json::to_string(&clean_scopes).unwrap_or_else(|_| "[]".to_string());
    let (plaintext, prefix) = generate_token();
    let hash = hash_token(&plaintext, pepper);
    let id = new_id("pxtok");
    conn.execute(
        "INSERT INTO proxy_api_tokens (id, proxy_id, token_hash, prefix, scopes_json, expires_at, last_used_at, revoked_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, ?7)",
        params![id, proxy_id, hash, prefix, scopes_json, expires_at, now],
    )
    .map_err(map_db)?;
    Ok(CreatedProxyToken {
        token: ProxyApiToken {
            id,
            proxy_id: proxy_id.to_string(),
            prefix,
            scopes: clean_scopes,
            expires_at,
            last_used_at: None,
            revoked_at: None,
            created_at: now,
        },
        plaintext,
    })
}

pub fn list_tokens(conn: &Connection, proxy_id: &str) -> Result<Vec<ProxyApiToken>, ProxyHubError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, proxy_id, prefix, scopes_json, expires_at, last_used_at, revoked_at, created_at
             FROM proxy_api_tokens
             WHERE proxy_id = ?1
             ORDER BY created_at DESC",
        )
        .map_err(map_db)?;
    let rows = stmt
        .query_map(params![proxy_id], |r| {
            let scopes_raw: String = r.get(3)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
            Ok(ProxyApiToken {
                id: r.get(0)?,
                proxy_id: r.get(1)?,
                prefix: r.get(2)?,
                scopes,
                expires_at: r.get(4)?,
                last_used_at: r.get(5)?,
                revoked_at: r.get(6)?,
                created_at: r.get(7)?,
            })
        })
        .map_err(map_db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_db)?;
    Ok(rows)
}

pub fn verify_token(
    conn: &Connection,
    proxy_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<ProxyApiToken, ProxyHubError> {
    let hash = hash_token(raw_token, pepper);
    let rec = conn
        .query_row(
            "SELECT id, proxy_id, prefix, scopes_json, expires_at, last_used_at, revoked_at, created_at
             FROM proxy_api_tokens
             WHERE token_hash = ?1 AND proxy_id = ?2",
            params![hash, proxy_id],
            |r| {
                let scopes_raw: String = r.get(3)?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                Ok(ProxyApiToken {
                    id: r.get(0)?,
                    proxy_id: r.get(1)?,
                    prefix: r.get(2)?,
                    scopes,
                    expires_at: r.get(4)?,
                    last_used_at: r.get(5)?,
                    revoked_at: r.get(6)?,
                    created_at: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(map_db)?
        .ok_or(ProxyHubError::TokenNotFound)?;

    if rec.revoked_at.is_some() {
        return Err(ProxyHubError::TokenRevoked);
    }
    if let Some(exp) = rec.expires_at
        && now >= exp
    {
        return Err(ProxyHubError::TokenExpired);
    }
    conn.execute(
        "UPDATE proxy_api_tokens SET last_used_at = ?2 WHERE id = ?1",
        params![rec.id, now],
    )
    .map_err(map_db)?;
    Ok(rec)
}

pub fn has_active_token(
    conn: &Connection,
    proxy_id: &str,
    now: i64,
) -> Result<bool, ProxyHubError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM proxy_api_tokens
             WHERE proxy_id = ?1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)
             LIMIT 1",
            params![proxy_id, now],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?;
    Ok(found.is_some())
}

pub fn revoke_token(
    conn: &Connection,
    proxy_id: &str,
    token_id: &str,
    now: i64,
) -> Result<bool, ProxyHubError> {
    let n = conn
        .execute(
            "UPDATE proxy_api_tokens SET revoked_at = ?3
             WHERE id = ?1 AND proxy_id = ?2 AND revoked_at IS NULL",
            params![token_id, proxy_id, now],
        )
        .map_err(map_db)?;
    Ok(n > 0)
}

/// Rotate an active proxy API token in a single transaction: revokes the old token
/// and creates a fresh token with the same expiration policy and scopes.
pub fn rotate_token(
    conn: &Connection,
    proxy_id: &str,
    token_id: &str,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedProxyToken, ProxyHubError> {
    let found: Option<(Option<i64>, Option<i64>, String)> = conn
        .query_row(
            "SELECT expires_at, revoked_at, scopes_json FROM proxy_api_tokens
             WHERE id = ?1 AND proxy_id = ?2",
            params![token_id, proxy_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(map_db)?;
    let Some((expires_at, revoked_at, scopes_raw)) = found else {
        return Err(ProxyHubError::TokenNotFound);
    };
    if revoked_at.is_some() {
        return Err(ProxyHubError::TokenRevoked);
    }
    if expires_at.is_some_and(|exp| now >= exp) {
        return Err(ProxyHubError::TokenExpired);
    }
    let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res = (|| -> Result<CreatedProxyToken, ProxyHubError> {
        if !revoke_token(conn, proxy_id, token_id, now)? {
            return Err(ProxyHubError::TokenRevoked);
        }
        create_token_with_scopes(conn, proxy_id, expires_at, &scopes, now, pepper)
    })();
    match res {
        Ok(created) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(created)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that has already failed.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn get_oauth_config(
    conn: &Connection,
    proxy_id: &str,
) -> Result<Option<ProxyOAuthConfig>, ProxyHubError> {
    conn.query_row(
        "SELECT proxy_id, issuer, client_id, scopes_json, audience, resource,
                pkce_required, jwks_cache_ttl_ms, access_token_ttl_secs, updated_at
         FROM proxy_oauth_config WHERE proxy_id = ?1",
        params![proxy_id],
        |r| {
            let scopes_raw: String = r.get(3)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
            Ok(ProxyOAuthConfig {
                proxy_id: r.get(0)?,
                issuer: r.get(1)?,
                client_id: r.get(2)?,
                scopes,
                audience: r.get(4)?,
                resource: r.get(5)?,
                pkce_required: r.get::<_, i64>(6)? != 0,
                jwks_cache_ttl_ms: r.get(7)?,
                access_token_ttl_secs: r.get(8)?,
                updated_at: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(map_db)
}

pub fn upsert_oauth_config(
    conn: &Connection,
    cfg: &ProxyOAuthConfig,
    now: i64,
) -> Result<(), ProxyHubError> {
    if cfg.issuer.trim().is_empty() {
        return Err(ProxyHubError::Invalid(
            "oauth issuer is required".to_string(),
        ));
    }
    let scopes_json = serde_json::to_string(&cfg.scopes).unwrap_or_else(|_| "[]".to_string());
    conn.execute(
        "INSERT INTO proxy_oauth_config (
            proxy_id, issuer, client_id, scopes_json, audience, resource,
            pkce_required, jwks_cache_ttl_ms, access_token_ttl_secs, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(proxy_id) DO UPDATE SET
            issuer = excluded.issuer,
            client_id = excluded.client_id,
            scopes_json = excluded.scopes_json,
            audience = excluded.audience,
            resource = excluded.resource,
            pkce_required = excluded.pkce_required,
            jwks_cache_ttl_ms = excluded.jwks_cache_ttl_ms,
            access_token_ttl_secs = excluded.access_token_ttl_secs,
            updated_at = excluded.updated_at",
        params![
            cfg.proxy_id,
            cfg.issuer.trim(),
            cfg.client_id.as_deref().map(str::trim),
            scopes_json,
            cfg.audience.as_deref().map(str::trim),
            cfg.resource.as_deref().map(str::trim),
            i64::from(cfg.pkce_required),
            cfg.jwks_cache_ttl_ms,
            cfg.access_token_ttl_secs,
            now,
        ],
    )
    .map_err(map_db)?;
    Ok(())
}

pub fn delete_oauth_config(conn: &Connection, proxy_id: &str) -> Result<bool, ProxyHubError> {
    let n = conn
        .execute(
            "DELETE FROM proxy_oauth_config WHERE proxy_id = ?1",
            params![proxy_id],
        )
        .map_err(map_db)?;
    Ok(n > 0)
}

// ---------------------------------------------------------------- Built-in OAuth 2.1 DCR / Code / Refresh store (no MCP scopes)

fn json_str_vec(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".to_string())
}

fn parse_str_vec(raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_default()
}

pub fn create_dynamic_client(
    conn: &Connection,
    spec: &NewDynamicOAuthClient<'_>,
) -> Result<DynamicOAuthClient, ProxyHubError> {
    let client_id = generate_dcr_client_id();
    conn.execute(
        "INSERT INTO proxy_oauth_dynamic_clients
           (client_id, proxy_id, client_name, redirect_uris_json, grant_types_json,
            response_types_json, token_endpoint_auth_method, client_secret_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            client_id,
            spec.workspace_id,
            spec.client_name,
            json_str_vec(spec.redirect_uris),
            json_str_vec(spec.grant_types),
            json_str_vec(spec.response_types),
            spec.token_endpoint_auth_method,
            spec.client_secret_hash,
            spec.now,
        ],
    )
    .map_err(map_db)?;
    Ok(DynamicOAuthClient {
        client_id,
        workspace_id: spec.workspace_id.to_string(),
        client_name: spec.client_name.to_string(),
        redirect_uris: spec.redirect_uris.to_vec(),
        grant_types: spec.grant_types.to_vec(),
        response_types: spec.response_types.to_vec(),
        token_endpoint_auth_method: spec.token_endpoint_auth_method.to_string(),
        scopes: Vec::new(),
        created_at: spec.now,
        last_used_at: None,
    })
}

pub fn get_dynamic_client(
    conn: &Connection,
    proxy_id: &str,
    client_id: &str,
) -> Result<Option<DynamicOAuthClient>, ProxyHubError> {
    conn.query_row(
        "SELECT client_id, proxy_id, client_name, redirect_uris_json, grant_types_json,
                response_types_json, token_endpoint_auth_method, created_at, last_used_at
           FROM proxy_oauth_dynamic_clients
          WHERE proxy_id = ?1 AND client_id = ?2",
        params![proxy_id, client_id],
        |r| {
            Ok(DynamicOAuthClient {
                client_id: r.get(0)?,
                workspace_id: r.get(1)?,
                client_name: r.get(2)?,
                redirect_uris: parse_str_vec(&r.get::<_, String>(3)?),
                grant_types: parse_str_vec(&r.get::<_, String>(4)?),
                response_types: parse_str_vec(&r.get::<_, String>(5)?),
                token_endpoint_auth_method: r.get(6)?,
                scopes: Vec::new(),
                created_at: r.get(7)?,
                last_used_at: r.get(8)?,
            })
        },
    )
    .optional()
    .map_err(map_db)
}

pub fn list_dynamic_clients(
    conn: &Connection,
    proxy_id: &str,
) -> Result<Vec<DynamicOAuthClient>, ProxyHubError> {
    let mut stmt = conn
        .prepare(
            "SELECT client_id, proxy_id, client_name, redirect_uris_json, grant_types_json,
                    response_types_json, token_endpoint_auth_method, created_at, last_used_at
               FROM proxy_oauth_dynamic_clients
              WHERE proxy_id = ?1
              ORDER BY created_at DESC",
        )
        .map_err(map_db)?;
    let rows = stmt
        .query_map(params![proxy_id], |r| {
            Ok(DynamicOAuthClient {
                client_id: r.get(0)?,
                workspace_id: r.get(1)?,
                client_name: r.get(2)?,
                redirect_uris: parse_str_vec(&r.get::<_, String>(3)?),
                grant_types: parse_str_vec(&r.get::<_, String>(4)?),
                response_types: parse_str_vec(&r.get::<_, String>(5)?),
                token_endpoint_auth_method: r.get(6)?,
                scopes: Vec::new(),
                created_at: r.get(7)?,
                last_used_at: r.get(8)?,
            })
        })
        .map_err(map_db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_db)?;
    Ok(rows)
}

/// Delete a dynamic OAuth client for a proxy instance and revoke any active refresh tokens (T-26.3).
pub fn delete_dynamic_client(
    conn: &Connection,
    proxy_id: &str,
    client_id: &str,
) -> Result<bool, ProxyHubError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res: Result<bool, ProxyHubError> = (|| {
        conn.execute(
            "UPDATE proxy_oauth_refresh_tokens
                SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000
              WHERE proxy_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![proxy_id, client_id],
        )
        .map_err(map_db)?;
        conn.execute(
            "UPDATE oauth_remembered_consents
                SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000,
                    updated_at = CAST(strftime('%s','now') AS INTEGER) * 1000
              WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![proxy_id, client_id],
        )
        .map_err(map_db)?;
        conn.execute(
            "DELETE FROM oauth_single_session_grants
              WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
            params![proxy_id, client_id],
        )
        .map_err(map_db)?;
        let n = conn
            .execute(
                "DELETE FROM proxy_oauth_dynamic_clients WHERE proxy_id = ?1 AND client_id = ?2",
                params![proxy_id, client_id],
            )
            .map_err(map_db)?;
        Ok(n > 0)
    })();
    match res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(deleted)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Prune up to `max_delete` idle proxy dynamic OAuth clients without active refresh tokens.
pub fn prune_dynamic_clients(
    conn: &Connection,
    proxy_id: &str,
    now: i64,
    idle_ms: i64,
    max_delete: usize,
) -> Result<usize, ProxyHubError> {
    if max_delete == 0 {
        return Ok(0);
    }
    let cutoff = now.saturating_sub(idle_ms);
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res: Result<usize, ProxyHubError> = (|| {
        let mut stale_ids: Vec<String> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT c.client_id
                       FROM proxy_oauth_dynamic_clients c
                      WHERE c.proxy_id = ?1
                        AND COALESCE(c.last_used_at, c.created_at) <= ?2
                        AND NOT EXISTS (
                            SELECT 1 FROM proxy_oauth_refresh_tokens r
                             WHERE r.proxy_id = c.proxy_id
                               AND r.client_id = c.client_id
                               AND r.revoked_at IS NULL
                               AND r.expires_at > ?3
                        )
                      ORDER BY COALESCE(c.last_used_at, c.created_at) ASC
                      LIMIT ?4",
                )
                .map_err(map_db)?;
            let rows = stmt
                .query_map(params![proxy_id, cutoff, now, max_delete as i64], |r| {
                    r.get(0)
                })
                .map_err(map_db)?;
            for r in rows {
                stale_ids.push(r.map_err(map_db)?);
            }
        }
        let mut deleted = 0usize;
        for cid in &stale_ids {
            conn.execute(
                "DELETE FROM oauth_remembered_consents
                  WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
                params![proxy_id, cid],
            )
            .map_err(map_db)?;
            conn.execute(
                "DELETE FROM oauth_single_session_grants
                  WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
                params![proxy_id, cid],
            )
            .map_err(map_db)?;
            deleted += conn
                .execute(
                    "DELETE FROM proxy_oauth_dynamic_clients WHERE proxy_id = ?1 AND client_id = ?2",
                    params![proxy_id, cid],
                )
                .map_err(map_db)?;
        }
        Ok(deleted)
    })();
    match res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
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
    proxy_id: &str,
    client_id: &str,
    now: i64,
) -> Result<(), ProxyHubError> {
    conn.execute(
        "UPDATE proxy_oauth_dynamic_clients SET last_used_at = ?3
          WHERE proxy_id = ?1 AND client_id = ?2",
        params![proxy_id, client_id, now],
    )
    .map_err(map_db)?;
    Ok(())
}

pub fn verify_dynamic_client_secret(
    conn: &Connection,
    proxy_id: &str,
    client_id: &str,
    secret: Option<&str>,
    pepper: &[u8],
) -> Result<bool, ProxyHubError> {
    let stored: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT client_secret_hash FROM proxy_oauth_dynamic_clients
              WHERE proxy_id = ?1 AND client_id = ?2",
            params![proxy_id, client_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?;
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

pub fn store_auth_code(conn: &Connection, spec: &NewAuthCode<'_>) -> Result<(), ProxyHubError> {
    conn.execute(
        "DELETE FROM proxy_oauth_auth_codes WHERE expires_at <= ?1",
        params![spec.now],
    )
    .map_err(map_db)?;
    let hash = hash_token(spec.raw_code, spec.pepper);
    conn.execute(
        "INSERT INTO proxy_oauth_auth_codes
           (code_hash, proxy_id, client_id, user_id, redirect_uri, code_challenge,
            code_challenge_method, resource, single_session, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            hash,
            spec.workspace_id,
            spec.client_id,
            spec.user_id,
            spec.redirect_uri,
            spec.code_challenge,
            spec.code_challenge_method,
            spec.resource,
            i64::from(spec.single_session),
            spec.expires_at,
            spec.now,
        ],
    )
    .map_err(map_db)?;
    Ok(())
}

pub fn peek_auth_code(
    conn: &Connection,
    proxy_id: &str,
    raw_code: &str,
    now: i64,
    pepper: &[u8],
) -> Result<AuthCodeLookup, ProxyHubError> {
    let hash = hash_token(raw_code, pepper);
    let row = conn
        .query_row(
            "SELECT proxy_id, client_id, user_id, redirect_uri, code_challenge,
                    code_challenge_method, resource, single_session, expires_at, used_at
               FROM proxy_oauth_auth_codes
              WHERE code_hash = ?1 AND proxy_id = ?2",
            params![hash, proxy_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                ))
            },
        )
        .optional()
        .map_err(map_db)?;
    let Some((
        pid,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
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
        workspace_id: pid,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes: Vec::new(),
        resource,
        single_session,
    }))
}

pub fn consume_auth_code(
    conn: &Connection,
    proxy_id: &str,
    raw_code: &str,
    now: i64,
    pepper: &[u8],
) -> Result<Option<AuthCodeRecord>, ProxyHubError> {
    let hash = hash_token(raw_code, pepper);
    let row = conn
        .query_row(
            "SELECT proxy_id, client_id, user_id, redirect_uri, code_challenge,
                    code_challenge_method, resource, single_session, expires_at, used_at
               FROM proxy_oauth_auth_codes
              WHERE code_hash = ?1 AND proxy_id = ?2",
            params![hash, proxy_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                ))
            },
        )
        .optional()
        .map_err(map_db)?;
    let Some((
        pid,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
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
            "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?3
              WHERE proxy_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![pid, client_id, now],
        )
        .map_err(map_db)?;
        return Ok(None);
    }
    if expires_at <= now {
        return Ok(None);
    }
    let updated = conn
        .execute(
            "UPDATE proxy_oauth_auth_codes SET used_at = ?2 WHERE code_hash = ?1 AND used_at IS NULL",
            params![hash, now],
        )
        .map_err(map_db)?;
    if updated == 0 {
        return Ok(None);
    }
    Ok(Some(AuthCodeRecord {
        workspace_id: pid,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes: Vec::new(),
        resource,
        single_session,
    }))
}

pub fn store_refresh_token(
    conn: &Connection,
    tok: &NewRefreshToken<'_>,
) -> Result<(), ProxyHubError> {
    let hash = hash_token(tok.raw_token, tok.pepper);
    conn.execute(
        "INSERT INTO proxy_oauth_refresh_tokens
           (token_hash, proxy_id, client_id, user_id, resource, single_session, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            hash,
            tok.workspace_id,
            tok.client_id,
            tok.user_id,
            tok.resource,
            i64::from(tok.single_session),
            tok.expires_at,
            tok.now,
        ],
    )
    .map_err(map_db)?;
    Ok(())
}

pub fn consume_refresh_token(
    conn: &Connection,
    proxy_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<Option<RefreshTokenRecord>, ProxyHubError> {
    let hash = hash_token(raw_token, pepper);
    let row = conn
        .query_row(
            "SELECT proxy_id, client_id, user_id, resource, single_session, expires_at, revoked_at
               FROM proxy_oauth_refresh_tokens
              WHERE token_hash = ?1 AND proxy_id = ?2",
            params![hash, proxy_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            },
        )
        .optional()
        .map_err(map_db)?;
    let Some((pid, client_id, user_id, resource, single_session, expires_at, revoked_at)) = row
    else {
        return Ok(None);
    };
    if revoked_at.is_some() {
        conn.execute(
            "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?3
              WHERE proxy_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![pid, client_id, now],
        )
        .map_err(map_db)?;
        return Ok(None);
    }
    if expires_at <= now {
        return Ok(None);
    }
    let updated = conn
        .execute(
            "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?2 WHERE token_hash = ?1 AND revoked_at IS NULL",
            params![hash, now],
        )
        .map_err(map_db)?;
    if updated == 0 {
        return Ok(None);
    }
    Ok(Some(RefreshTokenRecord {
        workspace_id: pid,
        client_id,
        user_id,
        scopes: Vec::new(),
        resource,
        single_session,
    }))
}

/// Read-only inspection of a proxy refresh token BEFORE validating resource & client auth (AUD-21).
pub fn peek_refresh_token(
    conn: &Connection,
    proxy_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<RefreshTokenLookup, ProxyHubError> {
    let hash = hash_token(raw_token, pepper);
    let row = conn
        .query_row(
            "SELECT proxy_id, client_id, user_id, resource, single_session, expires_at, revoked_at, rotated_at
               FROM proxy_oauth_refresh_tokens
              WHERE token_hash = ?1 AND proxy_id = ?2",
            params![hash, proxy_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(map_db)?;
    let Some((
        pid,
        client_id,
        user_id,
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
        workspace_id: pid,
        client_id,
        user_id,
        scopes: Vec::new(),
        resource,
        single_session,
    }))
}

/// Atomically rotate `old_raw_token` -> `new_tok` in one `BEGIN IMMEDIATE` transaction
/// with a `REFRESH_GRACE_WINDOW_MS` grace window for concurrent refreshes (AUD-21).
pub fn rotate_refresh_token_atomic(
    conn: &Connection,
    proxy_id: &str,
    old_raw_token: &str,
    new_tok: &NewRefreshToken<'_>,
) -> Result<RefreshTokenLookup, ProxyHubError> {
    let old_hash = hash_token(old_raw_token, new_tok.pepper);
    let new_hash = hash_token(new_tok.raw_token, new_tok.pepper);
    conn.execute_batch("BEGIN IMMEDIATE").map_err(map_db)?;

    let res: Result<RefreshTokenLookup, ProxyHubError> = (|| {
        let row = conn
            .query_row(
                "SELECT proxy_id, client_id, user_id, resource, single_session, expires_at, revoked_at, rotated_at
                   FROM proxy_oauth_refresh_tokens
                  WHERE token_hash = ?1 AND proxy_id = ?2",
                params![old_hash, proxy_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i64>(4)? != 0,
                        r.get::<_, i64>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(map_db)?;

        let Some((
            pid,
            client_id,
            user_id,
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
                "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?3
                  WHERE proxy_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
                params![pid, client_id, new_tok.now],
            )
            .map_err(map_db)?;
            return Ok(RefreshTokenLookup::ReplayRevoked);
        }

        if revoked_at.is_some() {
            conn.execute(
                "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?3
                  WHERE proxy_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
                params![pid, client_id, new_tok.now],
            )
            .map_err(map_db)?;
            return Ok(RefreshTokenLookup::ReplayRevoked);
        }

        if expires_at <= new_tok.now {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        }

        let updated = conn
            .execute(
                "UPDATE proxy_oauth_refresh_tokens
                    SET revoked_at = ?2, rotated_at = ?2
                  WHERE token_hash = ?1 AND revoked_at IS NULL",
                params![old_hash, new_tok.now],
            )
            .map_err(map_db)?;
        if updated == 0 {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        }

        conn.execute(
            "INSERT INTO proxy_oauth_refresh_tokens
               (token_hash, proxy_id, client_id, user_id, resource, single_session, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                new_hash,
                new_tok.workspace_id,
                new_tok.client_id,
                new_tok.user_id,
                new_tok.resource,
                i64::from(new_tok.single_session),
                new_tok.expires_at,
                new_tok.now,
            ],
        )
        .map_err(map_db)?;

        Ok(RefreshTokenLookup::Active(RefreshTokenRecord {
            workspace_id: pid,
            client_id,
            user_id,
            scopes: Vec::new(),
            resource,
            single_session,
        }))
    })();

    match res {
        Ok(outcome) => {
            conn.execute_batch("COMMIT").map_err(map_db)?;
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
    proxy_id: &str,
) -> Result<Vec<RefreshTokenSummary>, ProxyHubError> {
    let mut stmt = conn
        .prepare(
            "SELECT lower(hex(token_hash)), client_id, user_id, resource, single_session,
                    expires_at, revoked_at, rotated_at, created_at
               FROM proxy_oauth_refresh_tokens
              WHERE proxy_id = ?1 AND revoked_at IS NULL
              ORDER BY created_at DESC
              LIMIT 100",
        )
        .map_err(map_db)?;
    let rows = stmt
        .query_map(params![proxy_id], |r| {
            Ok(RefreshTokenSummary {
                token_id: r.get(0)?,
                client_id: r.get(1)?,
                user_id: r.get(2)?,
                scopes: Vec::new(),
                resource: r.get(3)?,
                single_session: r.get::<_, i64>(4)? != 0,
                expires_at: r.get(5)?,
                revoked_at: r.get(6)?,
                rotated_at: r.get(7)?,
                created_at: r.get(8)?,
            })
        })
        .map_err(map_db)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_db)?);
    }
    Ok(out)
}

pub fn revoke_refresh_token_by_id(
    conn: &Connection,
    proxy_id: &str,
    token_id_hex: &str,
    now: i64,
) -> Result<bool, ProxyHubError> {
    let trimmed = token_id_hex.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let n = conn
        .execute(
            "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?3
              WHERE lower(hex(token_hash)) = lower(?1) AND proxy_id = ?2 AND revoked_at IS NULL",
            params![trimmed, proxy_id, now],
        )
        .map_err(map_db)?;
    Ok(n > 0)
}

pub fn revoke_refresh_token(
    conn: &Connection,
    proxy_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<bool, ProxyHubError> {
    let hash = hash_token(raw_token, pepper);
    let n = conn
        .execute(
            "UPDATE proxy_oauth_refresh_tokens SET revoked_at = ?3
              WHERE token_hash = ?1 AND proxy_id = ?2 AND revoked_at IS NULL",
            params![hash, proxy_id, now],
        )
        .map_err(map_db)?;
    Ok(n > 0)
}

// ---------------------------------------------------------------- AEAD secret headers & tunnel token

pub fn put_secret_header(
    conn: &Connection,
    master_key: &[u8; 32],
    key_version: u32,
    proxy_id: &str,
    header_name: &str,
    header_value: &str,
    now: i64,
) -> Result<(), ProxyHubError> {
    let name = header_name.trim();
    if name.is_empty()
        || has_crlf(name)
        || has_crlf(header_value)
        || is_forbidden_upstream_header(name)
    {
        return Err(ProxyHubError::Invalid(format!(
            "invalid secret header '{name}'"
        )));
    }
    let sec_name = format!("{SECRET_HEADER_PREFIX}{name}");
    put_secret(
        conn,
        master_key,
        key_version,
        SecretOwnerType::ProxyInstance,
        proxy_id,
        &sec_name,
        header_value.as_bytes(),
        now,
    )
    .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))?;
    Ok(())
}

pub fn delete_secret_header(
    conn: &Connection,
    proxy_id: &str,
    header_name: &str,
) -> Result<bool, ProxyHubError> {
    let sec_name = format!("{SECRET_HEADER_PREFIX}{}", header_name.trim());
    delete_secret(conn, SecretOwnerType::ProxyInstance, proxy_id, &sec_name)
        .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))
}

/// List names of AEAD-encrypted forwarded headers for a proxy (values are never returned).
pub fn list_secret_header_names(
    conn: &Connection,
    proxy_id: &str,
) -> Result<Vec<String>, ProxyHubError> {
    let meta = list_secret_meta(conn, SecretOwnerType::ProxyInstance, proxy_id)
        .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))?;
    Ok(meta
        .into_iter()
        .filter_map(|m| {
            m.name
                .strip_prefix(SECRET_HEADER_PREFIX)
                .map(str::to_string)
        })
        .collect())
}

/// Decrypt all secret forwarded headers for runtime request forwarding.
pub fn load_decrypted_secret_headers(
    conn: &Connection,
    master_key: &[u8; 32],
    proxy_id: &str,
) -> Result<Vec<(String, String)>, ProxyHubError> {
    let names = list_secret_header_names(conn, proxy_id)?;
    let mut out = Vec::with_capacity(names.len());
    for hname in names {
        let sec_name = format!("{SECRET_HEADER_PREFIX}{hname}");
        if let Some(bytes) = get_secret(
            conn,
            master_key,
            SecretOwnerType::ProxyInstance,
            proxy_id,
            &sec_name,
        )
        .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))?
            && let Ok(val) = String::from_utf8(bytes.to_vec())
        {
            out.push((hname, val));
        }
    }
    Ok(out)
}

pub fn put_tunnel_token(
    conn: &Connection,
    master_key: &[u8; 32],
    key_version: u32,
    proxy_id: &str,
    token: &str,
    now: i64,
) -> Result<(), ProxyHubError> {
    put_secret(
        conn,
        master_key,
        key_version,
        SecretOwnerType::ProxyInstance,
        proxy_id,
        SECRET_TUNNEL_TOKEN,
        token.as_bytes(),
        now,
    )
    .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))?;
    Ok(())
}

pub fn has_tunnel_token(conn: &Connection, proxy_id: &str) -> Result<bool, ProxyHubError> {
    crate::secrets::has_secret(
        conn,
        SecretOwnerType::ProxyInstance,
        proxy_id,
        SECRET_TUNNEL_TOKEN,
    )
    .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))
}

pub fn delete_tunnel_token(conn: &Connection, proxy_id: &str) -> Result<bool, ProxyHubError> {
    delete_secret(
        conn,
        SecretOwnerType::ProxyInstance,
        proxy_id,
        SECRET_TUNNEL_TOKEN,
    )
    .map_err(|e| ProxyHubError::Db(DbError::Sql(e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};

    fn test_db() -> Db {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_proxy_hub_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let backups = dir.join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &backups, 1_000).unwrap();
        db
    }

    #[test]
    fn f25_proxy_hub_crud_ssrf_auth_tokens_and_aead_secrets() {
        let db = test_db();
        let key = [7u8; 32];
        let pepper = [9u8; 32];
        let local_target = format!("http://{}:{}/mcp", std::net::Ipv4Addr::LOCALHOST, 9121);
        let meta_target = format!("http://{}/latest/meta-data", "169.254.169.254");

        // 1. Progressive creation by name with localhost target allowed by default
        let px = create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: None,
                title: "Serena Local".into(),
                description: "Local Serena MCP".into(),
                host: "127.0.0.1".into(),
                preferred_port: Some(9210),
                target_url: local_target,
                transport: "streamable".into(),
                timeout_ms: DEFAULT_TIMEOUT_MS,
                allow_localhost_target: true,
                auto_start: false,
            },
            2_000,
        )
        .unwrap();
        assert_eq!(px.slug, "serena-local");
        assert!(px.allow_localhost_target);

        // 2. Cloud metadata SSRF is ALWAYS blocked even when allow_localhost_target=true
        let ssrf_err = update_proxy(
            db.conn(),
            &px.id,
            &ProxyInstancePatch {
                target_url: Some(meta_target),
                ..Default::default()
            },
            2_100,
        )
        .unwrap_err();
        assert!(ssrf_err.to_string().contains("blocked"));

        // 3. Default auth is passthrough; public tunnel requires confirm_target_handles_auth or edge auth
        let methods = list_auth_methods(db.conn(), &px.id).unwrap();
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].method, "passthrough");
        assert!(!proxy_allows_public_tunnel(db.conn(), &px).unwrap());

        let px_confirmed = update_proxy(
            db.conn(),
            &px.id,
            &ProxyInstancePatch {
                confirm_target_handles_auth: Some(true),
                ..Default::default()
            },
            2_200,
        )
        .unwrap();
        assert!(proxy_allows_public_tunnel(db.conn(), &px_confirmed).unwrap());

        // 4. Multi-Auth (bearer + oauth) & token lifecycle
        set_auth_methods(
            db.conn(),
            &px.id,
            &[
                ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: 2_300,
                },
                ProxyAuthMethod {
                    method: "oauth".into(),
                    applies_to: "public_only".into(),
                    enabled: true,
                    updated_at: 2_300,
                },
            ],
            2_300,
        )
        .unwrap();
        let created = create_token(db.conn(), &px.id, None, 2_400, &pepper).unwrap();
        assert!(created.plaintext.starts_with("mcs_"));
        let verified = verify_token(db.conn(), &px.id, &created.plaintext, 2_500, &pepper).unwrap();
        assert_eq!(verified.id, created.token.id);
        assert!(revoke_token(db.conn(), &px.id, &created.token.id, 2_600).unwrap());
        assert!(matches!(
            verify_token(db.conn(), &px.id, &created.plaintext, 2_700, &pepper),
            Err(ProxyHubError::TokenRevoked)
        ));

        // 5. AEAD secret forwarded headers & cleanup on delete
        put_secret_header(
            db.conn(),
            &key,
            1,
            &px.id,
            "X-Serena-Key",
            "super-secret-val",
            2_800,
        )
        .unwrap();
        assert_eq!(
            list_secret_header_names(db.conn(), &px.id).unwrap(),
            vec!["X-Serena-Key".to_string()]
        );
        let dec = load_decrypted_secret_headers(db.conn(), &key, &px.id).unwrap();
        assert_eq!(
            dec,
            vec![("X-Serena-Key".to_string(), "super-secret-val".to_string())]
        );

        assert!(delete_proxy(db.conn(), &px.id).unwrap());
        assert!(get_proxy(db.conn(), &px.id).unwrap().is_none());
        assert!(
            list_secret_header_names(db.conn(), &px.id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn aud21_proxy_refresh_token_atomic_rotate_grace_window_and_revoke_by_id() {
        let db = test_db();
        db.conn()
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
                [],
            )
            .unwrap();
        let px = create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("px-rt-test".into()),
                title: "PX RT".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19911),
                target_url: "https://upstream.example/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: DEFAULT_TIMEOUT_MS,
                allow_localhost_target: false,
                auto_start: false,
            },
            1000,
        )
        .unwrap();
        let pepper = b"px-pepper";
        let t0 = 2_000_000i64;
        store_refresh_token(
            db.conn(),
            &NewRefreshToken {
                raw_token: "prt-1",
                workspace_id: &px.id,
                client_id: "pcli-1",
                user_id: 1,
                scopes: &[],
                resource: Some("https://px.example"),
                single_session: false,
                expires_at: t0 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0,
                pepper,
            },
        )
        .unwrap();

        assert!(matches!(
            peek_refresh_token(db.conn(), &px.id, "prt-1", t0 + 100, pepper).unwrap(),
            RefreshTokenLookup::Active(_)
        ));

        let rot = rotate_refresh_token_atomic(
            db.conn(),
            &px.id,
            "prt-1",
            &NewRefreshToken {
                raw_token: "prt-2",
                workspace_id: &px.id,
                client_id: "pcli-1",
                user_id: 1,
                scopes: &[],
                resource: Some("https://px.example"),
                single_session: false,
                expires_at: t0 + 500 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 500,
                pepper,
            },
        )
        .unwrap();
        assert!(matches!(rot, RefreshTokenLookup::Active(_)));

        // Concurrent request within grace window does NOT revoke prt-2
        let grace = rotate_refresh_token_atomic(
            db.conn(),
            &px.id,
            "prt-1",
            &NewRefreshToken {
                raw_token: "prt-3",
                workspace_id: &px.id,
                client_id: "pcli-1",
                user_id: 1,
                scopes: &[],
                resource: Some("https://px.example"),
                single_session: false,
                expires_at: t0 + 5_000 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 5_000,
                pepper,
            },
        )
        .unwrap();
        assert!(matches!(grace, RefreshTokenLookup::GraceConflict));

        let active = list_refresh_tokens(db.conn(), &px.id).unwrap();
        assert_eq!(active.len(), 1);
        assert!(
            revoke_refresh_token_by_id(db.conn(), &px.id, &active[0].token_id, t0 + 6_000).unwrap()
        );
        assert!(list_refresh_tokens(db.conn(), &px.id).unwrap().is_empty());
    }

    #[test]
    fn f26_proxy_auth_code_peek_grace_replay_and_dcr_pruning() {
        let db = test_db();
        db.conn()
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
                [],
            )
            .unwrap();
        let px = create_proxy(
            db.conn(),
            &NewProxyInstance {
                slug: Some("px-f26-test".into()),
                title: "PX F26".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19912),
                target_url: "https://upstream.example/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: DEFAULT_TIMEOUT_MS,
                allow_localhost_target: false,
                auto_start: false,
            },
            1000,
        )
        .unwrap();
        let pepper = b"px-pepper";
        let t0 = 5_000_000i64;
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        store_auth_code(
            db.conn(),
            &NewAuthCode {
                raw_code: "px-code-1",
                workspace_id: &px.id,
                client_id: "pcli-a",
                user_id: 1,
                redirect_uri: "https://client.example/cb",
                code_challenge: challenge,
                code_challenge_method: "S256",
                scopes: &[],
                resource: Some("https://px.example"),
                single_session: false,
                expires_at: t0 + 600_000,
                now: t0,
                pepper,
            },
        )
        .unwrap();
        assert!(matches!(
            peek_auth_code(db.conn(), &px.id, "px-code-1", t0 + 100, pepper).unwrap(),
            AuthCodeLookup::Active(_)
        ));
        assert!(
            consume_auth_code(db.conn(), &px.id, "px-code-1", t0 + 200, pepper)
                .unwrap()
                .is_some()
        );
        store_refresh_token(
            db.conn(),
            &NewRefreshToken {
                raw_token: "prt-cli-a",
                workspace_id: &px.id,
                client_id: "pcli-a",
                user_id: 1,
                scopes: &[],
                resource: Some("https://px.example"),
                single_session: false,
                expires_at: t0 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0 + 200,
                pepper,
            },
        )
        .unwrap();

        // Grace window replay preserves active refresh token
        assert!(matches!(
            peek_auth_code(db.conn(), &px.id, "px-code-1", t0 + 1_000, pepper).unwrap(),
            AuthCodeLookup::GraceConflict
        ));
        assert!(
            consume_auth_code(db.conn(), &px.id, "px-code-1", t0 + 1_000, pepper)
                .unwrap()
                .is_none()
        );
        assert_eq!(list_refresh_tokens(db.conn(), &px.id).unwrap().len(), 1);

        // Post-grace replay revokes refresh token family
        let after_grace = t0 + 200 + REFRESH_GRACE_WINDOW_MS + 1;
        assert!(matches!(
            peek_auth_code(db.conn(), &px.id, "px-code-1", after_grace, pepper).unwrap(),
            AuthCodeLookup::ReplayRevoked
        ));
        assert!(
            consume_auth_code(db.conn(), &px.id, "px-code-1", after_grace, pepper)
                .unwrap()
                .is_none()
        );
        assert!(list_refresh_tokens(db.conn(), &px.id).unwrap().is_empty());

        // DCR pruning deletes oldest idle tokenless clients only
        let idle_ms = 7 * 24 * 60 * 60 * 1000i64;
        let old_ts = t0 - idle_ms - 1_000;
        let d1 = create_dynamic_client(
            db.conn(),
            &NewDynamicOAuthClient {
                workspace_id: &px.id,
                client_name: "Idle Proxy Client",
                redirect_uris: &["https://c1.example/cb".into()],
                grant_types: &["authorization_code".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &[],
                now: old_ts,
            },
        )
        .unwrap();
        let d2 = create_dynamic_client(
            db.conn(),
            &NewDynamicOAuthClient {
                workspace_id: &px.id,
                client_name: "Active Proxy Client",
                redirect_uris: &["https://c2.example/cb".into()],
                grant_types: &["authorization_code".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &[],
                now: old_ts,
            },
        )
        .unwrap();
        store_refresh_token(
            db.conn(),
            &NewRefreshToken {
                raw_token: "prt-d2",
                workspace_id: &px.id,
                client_id: &d2.client_id,
                user_id: 1,
                scopes: &[],
                resource: None,
                single_session: false,
                expires_at: t0 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
                now: t0,
                pepper,
            },
        )
        .unwrap();

        let pruned = prune_dynamic_clients(db.conn(), &px.id, t0, idle_ms, 16).unwrap();
        assert_eq!(pruned, 1);
        assert!(
            get_dynamic_client(db.conn(), &px.id, &d1.client_id)
                .unwrap()
                .is_none()
        );
        assert!(
            get_dynamic_client(db.conn(), &px.id, &d2.client_id)
                .unwrap()
                .is_some()
        );

        // Explicit delete revokes active refresh tokens and removes the DCR client (T-26.3).
        assert!(delete_dynamic_client(db.conn(), &px.id, &d2.client_id).unwrap());
        assert!(!delete_dynamic_client(db.conn(), &px.id, &d2.client_id).unwrap());
        assert!(
            get_dynamic_client(db.conn(), &px.id, &d2.client_id)
                .unwrap()
                .is_none()
        );
        assert!(list_refresh_tokens(db.conn(), &px.id).unwrap().is_empty());
    }

    #[test]
    fn aud_t3_01_t3_02_delete_proxy_and_prune_clean_polymorphic_oauth_rows() {
        let db = test_db();
        let c = db.conn();
        c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
             VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
            [],
        )
        .unwrap();
        let px = create_proxy(
            c,
            &NewProxyInstance {
                slug: Some("px-clean-t3".into()),
                title: "PX Clean T3".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19933),
                target_url: "https://upstream.example/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: DEFAULT_TIMEOUT_MS,
                allow_localhost_target: false,
                auto_start: false,
            },
            1000,
        )
        .unwrap();

        let cli = create_dynamic_client(
            c,
            &NewDynamicOAuthClient {
                workspace_id: &px.id,
                client_name: "idle-client",
                redirect_uris: &["https://client.example/cb".into()],
                grant_types: &["authorization_code".into()],
                response_types: &["code".into()],
                token_endpoint_auth_method: "none",
                client_secret_hash: None,
                scopes: &[],
                now: 1000,
            },
        )
        .unwrap();
        c.execute(
            "INSERT INTO oauth_remembered_consents
               (target_kind, target_id, user_id, client_id, redirect_uri, resource, scopes_json, single_session, created_at, updated_at)
             VALUES ('proxy', ?1, 1, ?2, 'https://client.example/cb', '', '[]', 1, 1000, 1000)",
            params![&px.id, &cli.client_id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO oauth_single_session_grants
               (target_kind, target_id, grant_subject, client_id, session_key, created_at, last_refreshed_at, last_seen, expires_at)
             VALUES ('proxy', ?1, 'sub-idle', ?2, 'sess-idle', 1000, 1000, 1000, 9999999)",
            params![&px.id, &cli.client_id],
        )
        .unwrap();

        // Pruning idle DCR client also cleans its remembered consent and single-session grant.
        let pruned = prune_dynamic_clients(c, &px.id, 10_000, 1_000, 10).unwrap();
        assert_eq!(pruned, 1);
        let rc_after_prune: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_remembered_consents WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
                params![&px.id, &cli.client_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rc_after_prune, 0);
        let ssg_after_prune: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_single_session_grants WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
                params![&px.id, &cli.client_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ssg_after_prune, 0);

        // Re-insert polymorphic rows for another client and delete the proxy itself.
        c.execute(
            "INSERT INTO oauth_remembered_consents
               (target_kind, target_id, user_id, client_id, redirect_uri, resource, scopes_json, single_session, created_at, updated_at)
             VALUES ('proxy', ?1, 1, 'cli-keep', 'https://client.example/cb', '', '[]', 1, 1000, 1000)",
            params![&px.id],
        )
        .unwrap();
        c.execute(
            "INSERT INTO oauth_single_session_grants
               (target_kind, target_id, grant_subject, client_id, session_key, created_at, last_refreshed_at, last_seen, expires_at)
             VALUES ('proxy', ?1, 'sub-keep', 'cli-keep', 'sess-keep', 1000, 1000, 1000, 9999999)",
            params![&px.id],
        )
        .unwrap();

        assert!(delete_proxy(c, &px.id).unwrap());
        let rc_after_del: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_remembered_consents WHERE target_kind = 'proxy' AND target_id = ?1",
                params![&px.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rc_after_del, 0);
        let ssg_after_del: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_single_session_grants WHERE target_kind = 'proxy' AND target_id = ?1",
                params![&px.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ssg_after_del, 0);
    }

    #[test]
    fn as_d1_coordinated_mcp_mode_public_guard_and_token_scopes() {
        let db = test_db();
        let c = db.conn();
        let pepper = [0x33u8; 32];
        let px = create_proxy(
            c,
            &NewProxyInstance {
                slug: Some("px-coord-guard".into()),
                title: "Coordinated Guard".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19944),
                target_url: "https://upstream.example/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: DEFAULT_TIMEOUT_MS,
                allow_localhost_target: false,
                auto_start: false,
            },
            1_000,
        )
        .unwrap();
        assert_eq!(px.mcp_mode, MCP_MODE_TRANSPARENT);

        // Invalid mcp_mode is rejected.
        let invalid = update_proxy(
            c,
            &px.id,
            &ProxyInstancePatch {
                mcp_mode: Some("invalid-mode".into()),
                ..Default::default()
            },
            1_100,
        )
        .unwrap_err();
        assert!(matches!(invalid, ProxyHubError::Invalid(_)));

        // Switch to coordinated + confirm_target_handles_auth=true still CANNOT allow public passthrough.
        let px_coord = update_proxy(
            c,
            &px.id,
            &ProxyInstancePatch {
                mcp_mode: Some(MCP_MODE_COORDINATED.into()),
                confirm_target_handles_auth: Some(true),
                ..Default::default()
            },
            1_200,
        )
        .unwrap();
        assert_eq!(px_coord.mcp_mode, MCP_MODE_COORDINATED);
        assert!(!proxy_allows_public_tunnel(c, &px_coord).unwrap());

        // Enabling bearer AND passthrough for public traffic is STILL rejected in coordinated mode.
        set_auth_methods(
            c,
            &px.id,
            &[
                ProxyAuthMethod {
                    method: "passthrough".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: 1_300,
                },
                ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: 1_300,
                },
            ],
            1_300,
        )
        .unwrap();
        assert!(!proxy_allows_public_tunnel(c, &px_coord).unwrap());

        // Restricting passthrough to local_only + bearer for public_only allows public tunnel.
        set_auth_methods(
            c,
            &px.id,
            &[
                ProxyAuthMethod {
                    method: "passthrough".into(),
                    applies_to: "local_only".into(),
                    enabled: true,
                    updated_at: 1_400,
                },
                ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "public_only".into(),
                    enabled: true,
                    updated_at: 1_400,
                },
            ],
            1_400,
        )
        .unwrap();
        assert!(proxy_allows_public_tunnel(c, &px_coord).unwrap());

        // Scoped proxy API tokens: default empty, explicit gh:write preserved across rotate, invalid rejected.
        let tok_default = create_token(c, &px.id, None, 1_500, &pepper).unwrap();
        assert!(tok_default.token.scopes.is_empty());
        assert!(!has_agent_support_scope(&tok_default.token.scopes));

        let bad_scope =
            create_token_with_scopes(c, &px.id, None, &["tickets:write".into()], 1_501, &pepper)
                .unwrap_err();
        assert!(matches!(bad_scope, ProxyHubError::Invalid(_)));

        let tok_scoped =
            create_token_with_scopes(c, &px.id, None, &["GH:WRITE".into()], 1_502, &pepper)
                .unwrap();
        assert_eq!(tok_scoped.token.scopes, vec!["gh:write".to_string()]);
        assert!(has_agent_support_scope(&tok_scoped.token.scopes));

        let verified = verify_token(c, &px.id, &tok_scoped.plaintext, 1_510, &pepper).unwrap();
        assert_eq!(verified.scopes, vec!["gh:write".to_string()]);

        let rotated = rotate_token(c, &px.id, &tok_scoped.token.id, 1_520, &pepper).unwrap();
        assert_eq!(rotated.token.scopes, vec!["gh:write".to_string()]);
    }

    #[test]
    fn map_db_distinguishes_duplicate_slug_from_check_constraint() {
        let db = test_db();
        let c = db.conn();
        let spec = NewProxyInstance {
            slug: Some("dup-check".into()),
            title: "Dup Check".into(),
            description: String::new(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            target_url: format!("http://{}:{}/mcp", std::net::Ipv4Addr::LOCALHOST, 9121),
            transport: "streamable".into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_localhost_target: true,
            auto_start: false,
        };
        let px = create_proxy(c, &spec, 1_000).unwrap();

        let dup_err = create_proxy(c, &spec, 1_001).unwrap_err();
        assert!(matches!(dup_err, ProxyHubError::DuplicateSlug), "{dup_err}");

        let check_err =
            update_tunnel_status(c, &px.id, "pending", "pending", None, 1_002).unwrap_err();
        assert!(
            matches!(check_err, ProxyHubError::Db(DbError::Constraint)),
            "expected Db(Constraint), got {check_err:?}"
        );
    }
}
