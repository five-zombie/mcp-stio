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

use crate::auth::{generate_token, hash_token};
use crate::db::{DbError, map_sql_err};
use crate::secrets::{
    SecretOwnerType, delete_owner_secrets, delete_secret, get_secret, list_secret_meta, put_secret,
};

pub const DEFAULT_TIMEOUT_MS: i64 = 30_000;
pub const MIN_TIMEOUT_MS: i64 = 1_000;
pub const MAX_TIMEOUT_MS: i64 = 300_000;
pub const SECRET_HEADER_PREFIX: &str = "hdr:";
pub const SECRET_TUNNEL_TOKEN: &str = "tunnel_token";

#[derive(Debug)]
pub enum ProxyHubError {
    Invalid(String),
    NotFound,
    DuplicateSlug,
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
            Self::TokenNotFound => write!(f, "proxy token not found"),
            Self::TokenExpired => write!(f, "proxy token expired"),
            Self::TokenRevoked => write!(f, "proxy token revoked"),
            Self::Db(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ProxyHubError {}

fn map_db(e: rusqlite::Error) -> ProxyHubError {
    let mapped = map_sql_err(e, "proxy_hub");
    match &mapped {
        DbError::Constraint => ProxyHubError::DuplicateSlug,
        _ => ProxyHubError::Db(mapped),
    }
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

pub fn validate_target_url(target_url: &str, allow_localhost: bool) -> Result<(), ProxyHubError> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let policy = SsrfPolicy {
        allow_private_dev: allow_localhost,
    };
    validate_upstream_url(trimmed, policy).map_err(|e| ProxyHubError::Invalid(e.to_string()))?;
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
        timeout_ms: r.get(8)?,
        allow_localhost_target: r.get::<_, i64>(9)? != 0,
        forwarded_headers_json: r.get(10)?,
        confirm_target_handles_auth: r.get::<_, i64>(11)? != 0,
        cors_json: r.get(12)?,
        enabled: r.get::<_, i64>(13)? != 0,
        auto_start: r.get::<_, i64>(14)? != 0,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

const SELECT_PROXY_COLS: &str = "id, slug, title, description, host, preferred_port, target_url,     transport, timeout_ms, allow_localhost_target, forwarded_headers_json,     confirm_target_handles_auth, cors_json, enabled, auto_start, created_at, updated_at";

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
        "127.0.0.1".to_string()
    } else {
        spec.host.trim().to_string()
    };
    validate_target_url(&spec.target_url, spec.allow_localhost_target)?;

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
                spec.target_url.trim(),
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
            let _ = conn.execute_batch("ROLLBACK;");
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
        cur.target_url = u.trim().to_string();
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
            target_url = ?6, transport = ?7, timeout_ms = ?8,
            allow_localhost_target = ?9, forwarded_headers_json = ?10,
            confirm_target_handles_auth = ?11, cors_json = ?12,
            enabled = ?13, auto_start = ?14, updated_at = ?15
         WHERE id = ?1",
        params![
            id,
            cur.title,
            cur.description,
            cur.host,
            cur.preferred_port,
            cur.target_url,
            cur.transport,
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
            let _ = conn.execute_batch("ROLLBACK;");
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
    let clean_host = hostname
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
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
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    list_auth_methods(conn, proxy_id)
}

/// Returns true when the proxy is safe to expose publicly via tunnel:
/// either at least one edge auth method (`bearer`/`oauth`) is active for public traffic,
/// OR `confirm_target_handles_auth` is explicitly enabled while `passthrough` is active.
pub fn proxy_allows_public_tunnel(
    conn: &Connection,
    proxy: &ProxyInstance,
) -> Result<bool, ProxyHubError> {
    let methods = list_auth_methods(conn, &proxy.id)?;
    let has_edge_public = methods
        .iter()
        .any(|m| m.matches_context(true) && matches!(m.method.as_str(), "bearer" | "oauth"));
    if has_edge_public {
        return Ok(true);
    }
    let has_passthrough_public = methods
        .iter()
        .any(|m| m.matches_context(true) && m.method == "passthrough");
    Ok(has_passthrough_public && proxy.confirm_target_handles_auth)
}

pub fn create_token(
    conn: &Connection,
    proxy_id: &str,
    expires_at: Option<i64>,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedProxyToken, ProxyHubError> {
    if get_proxy(conn, proxy_id)?.is_none() {
        return Err(ProxyHubError::NotFound);
    }
    let (plaintext, prefix) = generate_token();
    let hash = hash_token(&plaintext, pepper);
    let id = new_id("pxtok");
    conn.execute(
        "INSERT INTO proxy_api_tokens (id, proxy_id, token_hash, prefix, expires_at, last_used_at, revoked_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6)",
        params![id, proxy_id, hash, prefix, expires_at, now],
    )
    .map_err(map_db)?;
    Ok(CreatedProxyToken {
        token: ProxyApiToken {
            id,
            proxy_id: proxy_id.to_string(),
            prefix,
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
            "SELECT id, proxy_id, prefix, expires_at, last_used_at, revoked_at, created_at
             FROM proxy_api_tokens
             WHERE proxy_id = ?1
             ORDER BY created_at DESC",
        )
        .map_err(map_db)?;
    let rows = stmt
        .query_map(params![proxy_id], |r| {
            Ok(ProxyApiToken {
                id: r.get(0)?,
                proxy_id: r.get(1)?,
                prefix: r.get(2)?,
                expires_at: r.get(3)?,
                last_used_at: r.get(4)?,
                revoked_at: r.get(5)?,
                created_at: r.get(6)?,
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
            "SELECT id, proxy_id, prefix, expires_at, last_used_at, revoked_at, created_at
             FROM proxy_api_tokens
             WHERE token_hash = ?1 AND proxy_id = ?2",
            params![hash, proxy_id],
            |r| {
                Ok(ProxyApiToken {
                    id: r.get(0)?,
                    proxy_id: r.get(1)?,
                    prefix: r.get(2)?,
                    expires_at: r.get(3)?,
                    last_used_at: r.get(4)?,
                    revoked_at: r.get(5)?,
                    created_at: r.get(6)?,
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

pub fn get_oauth_config(
    conn: &Connection,
    proxy_id: &str,
) -> Result<Option<ProxyOAuthConfig>, ProxyHubError> {
    conn.query_row(
        "SELECT proxy_id, issuer, client_id, scopes_json, audience, resource, pkce_required, jwks_cache_ttl_ms, updated_at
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
                updated_at: r.get(8)?,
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
            pkce_required, jwks_cache_ttl_ms, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(proxy_id) DO UPDATE SET
            issuer = excluded.issuer,
            client_id = excluded.client_id,
            scopes_json = excluded.scopes_json,
            audience = excluded.audience,
            resource = excluded.resource,
            pkce_required = excluded.pkce_required,
            jwks_cache_ttl_ms = excluded.jwks_cache_ttl_ms,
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
}
