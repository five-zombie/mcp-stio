//! Workspace auth (F3c) for the MCP listener: bearer (T-3.4) + OAuth resource
//! server (T-3.5/T-3.11).
//!
//! Order: the workspace chooses an `auth_mode` (`bearer`/`oauth`/`none`). For
//! `bearer`/`oauth`, a request must carry a valid `Authorization: Bearer`
//! before touching the core. `none` is valid only for a loopback listener (dev);
//! non-loopback host validation + tunnel live in F3b/F5.
//!
//! OAuth: the server is a resource server (not an IdP). The JWT access token
//! is verified against the issuer JWKS + `iss`/`aud`/`exp`/scope; RFC 9728
//! metadata is published via `/.well-known/oauth-protected-resource` and the
//! `401` challenge includes `resource_metadata`.
//!
//! Concurrency note: async functions never hold the DB lock across
//! `.await` (JWKS fetch via `spawn_blocking`).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::tools::ToolRuntime;
use mcp_studio_storage::auth as repo;
use mcp_studio_storage::auth::OAuthConfig;

/// Test fixture workspace ID (production has no built-in default workspace).
#[cfg(test)]
pub fn default_workspace() -> &'static str {
    mcp_studio_storage::tickets::DEFAULT_WORKSPACE
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalKind {
    /// `auth: none` (dev loopback), without a token.
    Open,
    Bearer,
    OAuth,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub workspace_id: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub kind: PrincipalKind,
    pub single_session: bool,
    pub client_id: Option<String>,
}

#[derive(Debug)]
pub struct AuthDenied {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub challenge: Option<String>,
}

impl AuthDenied {
    pub(crate) fn new(status: u16, code: &'static str, message: impl Into<String>) -> AuthDenied {
        AuthDenied {
            status,
            code,
            message: message.into(),
            challenge: None,
        }
    }
}

pub enum AuthResult {
    Allowed(Principal),
    Denied(AuthDenied),
}

/// Minimum scope per tool (accounts-auth.md §Bearer). No admin scope.
pub fn required_scope(tool: &str) -> &'static str {
    match tool {
        "workflow.status" | "plan.list" | "plan.read" | "plan.validate" | "ticket.list"
        | "ticket.read" | "ticket.check" | "ticket.notices" | "ticket.history"
        | "ticket.request" | "dispute.list" | "dispute.open" | "dispute.vote" => "tickets:read",
        "job.status"
        | "job.log"
        | "job.wait"
        | "job.list"
        | "cmd.list"
        | "cmd.status"
        | "session.alias"
        | "session.set_manifest"
        | "session.set_env_report"
        | "session.reputation"
        | "file.read"
        | "file.list"
        | "code.grep"
        | "symbol.list"
        | "symbol.find"
        | "symbol.references"
        | "symbol.hover"
        | "symbol.workspace_symbols"
        | "batch.exec"
        | "tools.schema"
        | "profile.get"
        | "profile.set_user"
        | "profile.skip"
        | "profile.mark_audit_done"
        | "profile.defer_audit" => "tools:read",
        "job.start" | "job.cancel" | "cmd.exec" | "cmd.kill" | "session.run_probe"
        | "web.fetch" | "web.crawl" => "tools:job",
        "buffer.open"
        | "buffer.patch"
        | "buffer.preview"
        | "buffer.commit"
        | "buffer.discard"
        | "buffer.branch"
        | "buffer.branch_drop"
        | "buffer.branch_promote"
        | "buffer.provenance"
        | "virtual.merge"
        | "asset.copy" => "virtual:write",
        t if t.starts_with("symbol.") => "virtual:write",
        "knowledge.list" | "knowledge.read" | "memory.list" | "memory.read" | "asset.list"
        | "asset.meta" | "asset.read" | "asset.extract" | "asset.video_frames" => "knowledges:read",
        "knowledge.write"
        | "knowledge.scaffold"
        | "memory.write"
        | "memory.rename"
        | "memory.delete"
        | "memory.onboarding"
        | "profile.set_project" => "knowledges:write",
        "git.status" | "git.diff" | "git.log" | "git.branch_list" => "git:read",
        "git.add" | "git.commit" | "git.branch_create" | "git.checkout" | "git.push" => "git:write",
        "gh.actions_list" | "gh.actions_view" | "gh.actions_logs" | "gh.pr_list" | "gh.pr_view" => {
            "gh:read"
        }
        "gh.actions_rerun" | "gh.pr_create" | "gh.pr_comment" | "agent_support.create_issue" => {
            "gh:write"
        }
        _ => "tickets:write",
    }
}

fn all_scopes() -> Vec<String> {
    repo::ALLOWED_SCOPES.iter().map(|s| s.to_string()).collect()
}

fn host_without_port(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_ascii_lowercase();
    }
    trimmed.split(':').next().unwrap_or("").to_ascii_lowercase()
}

fn is_loopback_host_header(raw: &str) -> bool {
    let h = host_without_port(raw);
    h.is_empty() || mcp_studio_core::is_loopback_host(&h)
}

/// Detect whether an incoming MCP request arrived via a public/tunnel host rather than loopback.
///
/// Fail-closed: if Cloudflare headers are present OR either `X-Forwarded-Host` or `Host`
/// indicates a non-loopback host, classify the request as public so a spoofed
/// `X-Forwarded-Host: 127.0.0.1` can never downgrade a public request to `local_only`.
pub fn is_public_request(headers: &HeaderMap) -> bool {
    if headers.contains_key("cf-connecting-ip") {
        return true;
    }
    if let Some(xfh) = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !is_loopback_host_header(xfh)
    {
        return true;
    }
    if let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !is_loopback_host_header(host)
    {
        return true;
    }
    false
}

/// Pin JWT verification to asymmetric JWS algorithms and cross-check against `jwk.alg` when present.
pub(crate) fn validate_asymmetric_jwt_alg(
    alg: jsonwebtoken::Algorithm,
    jwk: &jsonwebtoken::jwk::Jwk,
) -> Result<jsonwebtoken::Algorithm, &'static str> {
    use jsonwebtoken::Algorithm;
    use jsonwebtoken::jwk::KeyAlgorithm;

    let expected_key_alg = match alg {
        Algorithm::RS256 => KeyAlgorithm::RS256,
        Algorithm::RS384 => KeyAlgorithm::RS384,
        Algorithm::RS512 => KeyAlgorithm::RS512,
        Algorithm::PS256 => KeyAlgorithm::PS256,
        Algorithm::PS384 => KeyAlgorithm::PS384,
        Algorithm::PS512 => KeyAlgorithm::PS512,
        Algorithm::ES256 => KeyAlgorithm::ES256,
        Algorithm::ES384 => KeyAlgorithm::ES384,
        Algorithm::EdDSA => KeyAlgorithm::EdDSA,
        _ => return Err("unsupported or non-asymmetric JWT algorithm"),
    };
    if let Some(jwk_alg) = jwk.common.key_algorithm
        && jwk_alg != expected_key_alg
    {
        return Err("JWT header algorithm does not match JWKS key algorithm");
    }
    Ok(alg)
}

/// Return true when an enabled OAuth auth method matches the request context (`T-PERF.2.2`).
pub(crate) fn workspace_oauth_active(
    methods: &[repo::AuthMethodConfig],
    is_public: Option<bool>,
) -> bool {
    methods.iter().any(|m| {
        m.enabled
            && m.method == "oauth"
            && match is_public {
                Some(pub_ctx) => m.matches_context(pub_ctx),
                None => true,
            }
    })
}

/// Fail-closed `WWW-Authenticate` challenge builder (RFC 9728 when OAuth is active).
pub fn try_challenge_for_context(
    rt: &ToolRuntime,
    workspace_id: &str,
    resource_base: &str,
    is_public: Option<bool>,
) -> Result<String, String> {
    let methods = rt.cached_auth_methods(workspace_id).inspect_err(|_| {
        rt.metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    })?;
    if workspace_oauth_active(&methods, is_public) {
        Ok(format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
            resource_base.trim_end_matches('/')
        ))
    } else {
        Ok("Bearer realm=\"mcp-studio\"".to_string())
    }
}

/// `WWW-Authenticate` challenge for bearer/oauth clients (RFC 9728 when OAuth is active).
/// Returns `None` on database failure rather than silently downgrading to non-OAuth realm.
pub fn challenge_for_context(
    rt: &ToolRuntime,
    workspace_id: &str,
    resource_base: &str,
    is_public: Option<bool>,
) -> Option<String> {
    match try_challenge_for_context(rt, workspace_id, resource_base, is_public) {
        Ok(ch) => Some(ch),
        Err(err) => {
            eprintln!("warn: failed to build auth challenge (workspace_id={workspace_id}): {err}");
            None
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = raw[7..].trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// Authenticate a single MCP request for a workspace. `resource_base` is used to
/// build `resource_metadata` in the OAuth challenge.
pub async fn authenticate_with_state(
    state: &crate::http::AppState,
    workspace_id: &str,
    headers: &HeaderMap,
    now: i64,
    resource_base: &str,
) -> AuthResult {
    authenticate(&state.runtime, workspace_id, headers, now, resource_base).await
}

pub async fn authenticate(
    rt: &ToolRuntime,
    workspace_id: &str,
    headers: &HeaderMap,
    now: i64,
    resource_base: &str,
) -> AuthResult {
    let is_public = is_public_request(headers);
    match rt.cached_workspace(workspace_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return AuthResult::Denied(AuthDenied::new(
                500,
                "internal_error",
                "workspace not found",
            ));
        }
        Err(e) => {
            return AuthResult::Denied(AuthDenied::new(500, "internal_error", e));
        }
    }
    let methods = match rt.cached_auth_methods(workspace_id) {
        Ok(m) => m,
        Err(e) => {
            return AuthResult::Denied(AuthDenied::new(500, "internal_error", e));
        }
    };

    let allow_bearer = methods
        .iter()
        .any(|m| m.method == "bearer" && m.matches_context(is_public));
    let allow_oauth = methods
        .iter()
        .any(|m| m.method == "oauth" && m.matches_context(is_public));
    let allow_none = !is_public
        && methods
            .iter()
            .any(|m| m.method == "none" && m.matches_context(false));

    match bearer_token(headers) {
        None => {
            if allow_none {
                return AuthResult::Allowed(Principal {
                    workspace_id: workspace_id.to_string(),
                    subject: "dev".to_string(),
                    scopes: all_scopes(),
                    kind: PrincipalKind::Open,
                    single_session: false,
                    client_id: None,
                });
            }
            let msg = if allow_oauth && !allow_bearer {
                "an OAuth access token is required"
            } else if allow_bearer || allow_oauth {
                "a Bearer token is required"
            } else {
                "no authentication method is enabled for this endpoint context"
            };
            AuthResult::Denied(need_auth_ctx(
                rt,
                workspace_id,
                resource_base,
                Some(is_public),
                msg,
            ))
        }
        Some(raw) => {
            let is_opaque_api_token = raw.starts_with("mcs_") && raw.split('.').count() != 3;
            let route_to_bearer = if allow_bearer && allow_oauth {
                is_opaque_api_token
            } else {
                allow_bearer
            };
            let route_to_oauth = if allow_bearer && allow_oauth {
                !is_opaque_api_token
            } else {
                allow_oauth
            };

            if route_to_bearer {
                let check = {
                    let conn = crate::timing::lock_db_timed(&rt.db);
                    repo::verify_token(conn.conn(), &raw, now, &rt.token_pepper)
                };
                match check {
                    Ok(p) if p.workspace_id == workspace_id => AuthResult::Allowed(Principal {
                        workspace_id: p.workspace_id,
                        subject: p.prefix,
                        scopes: p.scopes,
                        kind: PrincipalKind::Bearer,
                        single_session: false,
                        client_id: None,
                    }),
                    Ok(_) => AuthResult::Denied(need_auth_ctx(
                        rt,
                        workspace_id,
                        resource_base,
                        Some(is_public),
                        "token does not belong to this workspace",
                    )),
                    Err(e) => AuthResult::Denied(need_auth_ctx(
                        rt,
                        workspace_id,
                        resource_base,
                        Some(is_public),
                        e.to_string(),
                    )),
                }
            } else if route_to_oauth {
                match authenticate_oauth(rt, workspace_id, &raw, now, resource_base).await {
                    Ok(p) => AuthResult::Allowed(p),
                    Err(msg) => AuthResult::Denied(need_auth_ctx(
                        rt,
                        workspace_id,
                        resource_base,
                        Some(is_public),
                        msg,
                    )),
                }
            } else if allow_none {
                AuthResult::Allowed(Principal {
                    workspace_id: workspace_id.to_string(),
                    subject: "dev".to_string(),
                    scopes: all_scopes(),
                    kind: PrincipalKind::Open,
                    single_session: false,
                    client_id: None,
                })
            } else {
                AuthResult::Denied(need_auth_ctx(
                    rt,
                    workspace_id,
                    resource_base,
                    Some(is_public),
                    "no authentication method is enabled for this endpoint context",
                ))
            }
        }
    }
}

fn need_auth_ctx(
    rt: &ToolRuntime,
    workspace_id: &str,
    resource_base: &str,
    is_public: Option<bool>,
    message: impl Into<String>,
) -> AuthDenied {
    match try_challenge_for_context(rt, workspace_id, resource_base, is_public) {
        Ok(challenge) => {
            let mut d = AuthDenied::new(401, "unauthorized", message);
            d.challenge = Some(challenge);
            d
        }
        Err(err) => {
            eprintln!(
                "warn: failed to determine auth challenge (workspace_id={workspace_id}): {err}"
            );
            AuthDenied::new(
                500,
                "db_error",
                format!("failed to load workspace auth methods: {err}"),
            )
        }
    }
}

/// Check the principal scope; missing → 403 (`forbidden`), not 500.
pub fn check_scope(principal: &Principal, scope: &str) -> Result<(), AuthDenied> {
    if repo::has_scope(&principal.scopes, scope) {
        Ok(())
    } else {
        Err(AuthDenied::new(
            403,
            "forbidden",
            format!("token does not have scope '{scope}'"),
        ))
    }
}

// ---------------------------------------------------------------- oauth

async fn authenticate_oauth(
    rt: &ToolRuntime,
    workspace_id: &str,
    token: &str,
    now: i64,
    resource_base: &str,
) -> Result<Principal, String> {
    let (cfg, builtin) = crate::oauth_provider::resolved_config(rt, workspace_id, resource_base)
        .map_err(|e| e.to_string())?;
    let jwks = if builtin {
        crate::oauth_provider::workspace_jwks(rt, workspace_id, now)?
    } else {
        jwks_for(&cfg, now, rt.ssrf_policy()).await?
    };
    verify_oauth_jwt(token, &cfg, &jwks, now)
}

/// Verify an access JWT against the JWKS + `iss`/`aud`/`exp`/scope claims.
/// Split from the JWKS fetch so it can be tested without the network.
pub fn verify_oauth_jwt(
    token: &str,
    cfg: &OAuthConfig,
    jwks: &jsonwebtoken::jwk::JwkSet,
    now: i64,
) -> Result<Principal, String> {
    use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};

    let header = decode_header(token).map_err(|e| format!("invalid JWT header: {e}"))?;

    let jwk = jwks
        .keys
        .iter()
        .find(|k| match (&header.kid, &k.common.key_id) {
            (Some(kid), Some(id)) => kid == id,
            _ => true,
        })
        .ok_or_else(|| "JWKS does not contain the token kid".to_string())?;
    let alg = validate_asymmetric_jwt_alg(header.alg, jwk).map_err(str::to_string)?;
    let dec = DecodingKey::from_jwk(jwk).map_err(|e| format!("invalid JWKS key: {e}"))?;

    let mut validation = Validation::new(alg);
    validation.validate_nbf = true;
    validation.leeway = 60;
    validation.set_issuer(std::slice::from_ref(&cfg.issuer));
    let mut audiences: Vec<String> = Vec::new();
    if let Some(a) = &cfg.audience {
        audiences.push(a.clone());
    }
    if let Some(r) = &cfg.resource {
        audiences.push(r.clone());
    }
    if !audiences.is_empty() {
        validation.set_audience(&audiences);
    }

    let data = decode::<Value>(token, &dec, &validation)
        .map_err(|e| format!("OAuth token rejected: {e}"))?;
    let claims = &data.claims;

    let subject = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or("oauth")
        .to_string();
    let scopes = parse_scopes(claims);

    // `exp` is required and must not have passed; jsonwebtoken also validates
    // it, but the explicit guard here uses the caller's `now` (deterministic)
    // and rejects tokens without `exp` with a clear message.
    match claims.get("exp").and_then(|v| v.as_i64()) {
        Some(exp) if exp * 1000 >= now - 60_000 => {}
        Some(_) => return Err("OAuth token expired".to_string()),
        None => return Err("OAuth token missing exp claim".to_string()),
    }

    // The token scopes must intersect the workspace scopes (when configured).
    if !cfg.scopes.is_empty() && !scopes.iter().any(|s| cfg.scopes.contains(s)) {
        return Err("token scope not allowed by workspace".to_string());
    }

    let single_session = claims
        .get("single_session")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let client_id = claims
        .get("client_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(Principal {
        workspace_id: cfg.workspace_id.clone(),
        subject,
        scopes,
        kind: PrincipalKind::OAuth,
        single_session,
        client_id,
    })
}

fn parse_scopes(claims: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(s) = claims.get("scope").and_then(|v| v.as_str()) {
        for p in s.split_whitespace() {
            out.push(p.to_string());
        }
    }
    if let Some(scp) = claims.get("scp") {
        match scp {
            Value::String(s) => {
                for p in s.split_whitespace() {
                    out.push(p.to_string());
                }
            }
            Value::Array(a) => {
                for v in a {
                    if let Some(p) = v.as_str() {
                        out.push(p.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Metadata RFC 9728 `oauth-protected-resource`.
pub fn protected_resource_metadata(
    rt: &ToolRuntime,
    workspace_id: &str,
    resource_base: &str,
) -> Option<Value> {
    let methods = match rt.cached_auth_methods(workspace_id) {
        Ok(m) => m,
        Err(err) => {
            rt.metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            eprintln!(
                "warn: failed to load workspace auth methods for protected resource metadata (workspace_id={workspace_id}): {err}"
            );
            return None;
        }
    };
    if !workspace_oauth_active(&methods, None) {
        return None;
    }
    let (cfg, _) = crate::oauth_provider::resolved_config(rt, workspace_id, resource_base).ok()?;
    let resource = cfg
        .resource
        .clone()
        .unwrap_or_else(|| format!("{resource_base}/mcp"));
    Some(json!({
        "resource": resource,
        "authorization_servers": [cfg.issuer],
        "scopes_supported": cfg.scopes,
        "bearer_methods_supported": ["header"],
    }))
}

// ---------------------------------------------------------------- jwks cache

const MAX_JWKS_CACHE_ENTRIES: usize = 128;

struct CacheEntry {
    jwks: jsonwebtoken::jwk::JwkSet,
    expires_at: i64,
}

fn jwks_cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn insert_jwks_cache_in(
    cache: &mut HashMap<String, CacheEntry>,
    key: String,
    jwks: jsonwebtoken::jwk::JwkSet,
    expires_at: i64,
    now: i64,
) {
    cache.retain(|_, entry| entry.expires_at > now);
    if !cache.contains_key(&key)
        && cache.len() >= MAX_JWKS_CACHE_ENTRIES
        && let Some(oldest_key) = cache
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(k, _)| k.clone())
    {
        cache.remove(&oldest_key);
    }
    cache.insert(key, CacheEntry { jwks, expires_at });
}

fn reclaim_jwks_cache_in(
    cache: &mut HashMap<String, CacheEntry>,
    level: mcp_studio_core::resources::PressureLevel,
    now: i64,
    allow_shrink: bool,
) -> usize {
    use mcp_studio_core::resources::PressureLevel;
    let before = cache.len();
    if before == 0 {
        return 0;
    }
    match level {
        PressureLevel::Normal | PressureLevel::Tight => {
            cache.retain(|_, entry| entry.expires_at > now);
        }
        PressureLevel::Contention => {
            cache.retain(|_, entry| entry.expires_at > now);
            let evict_count = cache.len() / 2;
            if evict_count > 0 {
                let mut by_exp: Vec<(i64, String)> = cache
                    .iter()
                    .map(|(k, v)| (v.expires_at, k.clone()))
                    .collect();
                by_exp.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                for (_, k) in by_exp.into_iter().take(evict_count) {
                    cache.remove(&k);
                }
            }
        }
        PressureLevel::Critical => {
            cache.clear();
        }
    }
    let removed = before.saturating_sub(cache.len());
    if allow_shrink && removed > 0 {
        cache.shrink_to_fit();
    }
    removed
}

/// Cooperatively reclaim cached JWKS entries under memory pressure (`D48`).
pub fn reclaim_jwks_cache(
    level: mcp_studio_core::resources::PressureLevel,
    now: i64,
    allow_shrink: bool,
) -> usize {
    let mut cache = mcp_studio_core::lock(jwks_cache());
    reclaim_jwks_cache_in(&mut cache, level, now, allow_shrink)
}

pub(crate) async fn jwks_for(
    cfg: &OAuthConfig,
    now: i64,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<jsonwebtoken::jwk::JwkSet, String> {
    if let Ok(cache) = jwks_cache().lock()
        && let Some(entry) = cache.get(&cfg.issuer)
        && now < entry.expires_at
    {
        return Ok(entry.jwks.clone());
    }

    let issuer = cfg.issuer.clone();
    let ttl = cfg.jwks_cache_ttl_ms;
    let jwks = tokio::task::spawn_blocking(move || fetch_jwks(&issuer, policy))
        .await
        .map_err(|_| "failed to run JWKS fetch".to_string())??;

    if let Ok(mut cache) = jwks_cache().lock() {
        insert_jwks_cache_in(
            &mut cache,
            cfg.issuer.clone(),
            jwks.clone(),
            now.saturating_add(ttl.max(1)),
            now,
        );
    }
    Ok(jwks)
}

/// Fetch the JWKS: discover `jwks_uri` from the issuer metadata, then download the JWKS.
fn fetch_jwks(
    issuer: &str,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<jsonwebtoken::jwk::JwkSet, String> {
    let jwks_uri = discover_jwks_uri(issuer, policy)?;
    let value = http_get_json(&jwks_uri, policy)?;
    serde_json::from_value(value).map_err(|e| format!("invalid JWKS: {e}"))
}

fn discover_jwks_uri(
    issuer: &str,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<String, String> {
    let base = issuer.trim_end_matches('/');
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        if let Ok(v) = http_get_json(&format!("{base}{path}"), policy)
            && let Some(uri) = v.get("jwks_uri").and_then(|x| x.as_str())
        {
            return Ok(uri.to_string());
        }
    }
    Err(format!("jwks_uri not found at issuer {issuer}"))
}

const MAX_JWKS_RESPONSE_BYTES: usize = 512 * 1024;

fn http_get_json(url: &str, policy: mcp_studio_core::proxy::SsrfPolicy) -> Result<Value, String> {
    let (_status, text) = crate::outbound::http_get_text(
        url,
        Duration::from_secs(5),
        MAX_JWKS_RESPONSE_BYTES,
        policy,
    )
    .map_err(|e| format!("HTTP GET {url} failed: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("response {url} is not JSON: {e}"))
}

// ---------------------------------------------------------------------------
// Cloudflare Access JWT edge validation (F17: T-17.3)
// ---------------------------------------------------------------------------

pub const CF_ACCESS_JWT_HEADER: &str = "cf-access-jwt-assertion";

#[derive(Debug, Clone)]
pub struct CfAccessConfig {
    /// Normalized team domain, e.g. `myteam.cloudflareaccess.com`.
    pub team_domain: String,
    /// Cloudflare Access Application Audience (AUD) tag.
    pub aud: String,
    /// Optional explicit JWKS URL override (defaults to `https://{team_domain}/cdn-cgi/access/certs`).
    pub jwks_url: Option<String>,
}

impl CfAccessConfig {
    pub fn issuer(&self) -> String {
        let dom = self
            .team_domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        format!("https://{dom}")
    }

    pub fn effective_jwks_url(&self) -> String {
        if let Some(ref custom) = self.jwks_url {
            let c = custom.trim();
            if !c.is_empty() {
                return c.to_string();
            }
        }
        format!("{}/cdn-cgi/access/certs", self.issuer())
    }
}

/// Verify a `Cf-Access-Jwt-Assertion` JWT against a Cloudflare Access JWKS and `aud`.
/// Split from network fetch so unit tests can verify with a local mock JWKS.
pub fn verify_cf_access_jwt(
    token: &str,
    cfg: &CfAccessConfig,
    jwks: &jsonwebtoken::jwk::JwkSet,
    now: i64,
) -> Result<String, String> {
    use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};

    let header = decode_header(token).map_err(|e| format!("invalid CF Access JWT header: {e}"))?;
    let jwk = jwks
        .keys
        .iter()
        .find(|k| match (&header.kid, &k.common.key_id) {
            (Some(kid), Some(id)) => kid == id,
            _ => true,
        })
        .ok_or_else(|| "Cloudflare Access JWKS does not contain the token kid".to_string())?;
    let alg = validate_asymmetric_jwt_alg(header.alg, jwk).map_err(str::to_string)?;
    let dec = DecodingKey::from_jwk(jwk)
        .map_err(|e| format!("invalid Cloudflare Access JWKS key: {e}"))?;

    let issuer = cfg.issuer();
    let mut validation = Validation::new(alg);
    validation.validate_nbf = true;
    validation.leeway = 60;
    validation.set_issuer(std::slice::from_ref(&issuer));
    validation.set_audience(std::slice::from_ref(&cfg.aud));

    let data = decode::<Value>(token, &dec, &validation)
        .map_err(|e| format!("Cloudflare Access JWT rejected: {e}"))?;
    let claims = &data.claims;

    match claims.get("exp").and_then(|v| v.as_i64()) {
        Some(exp) if exp * 1000 >= now - 60_000 => {}
        Some(_) => return Err("Cloudflare Access JWT expired".to_string()),
        None => return Err("Cloudflare Access JWT missing exp claim".to_string()),
    }

    let identity = claims
        .get("email")
        .and_then(|v| v.as_str())
        .or_else(|| claims.get("sub").and_then(|v| v.as_str()))
        .unwrap_or("cf-access-user")
        .to_string();
    Ok(identity)
}

async fn cf_access_jwks_for(
    jwks_url: &str,
    now: i64,
    policy: mcp_studio_core::proxy::SsrfPolicy,
) -> Result<jsonwebtoken::jwk::JwkSet, String> {
    let cache_key = format!("cf-access:{jwks_url}");
    if let Ok(cache) = jwks_cache().lock()
        && let Some(entry) = cache.get(&cache_key)
        && now < entry.expires_at
    {
        return Ok(entry.jwks.clone());
    }

    let url = jwks_url.to_string();
    let jwks = tokio::task::spawn_blocking(move || {
        let value = http_get_json(&url, policy)?;
        serde_json::from_value::<jsonwebtoken::jwk::JwkSet>(value)
            .map_err(|e| format!("invalid Cloudflare Access JWKS: {e}"))
    })
    .await
    .map_err(|_| "failed to run Cloudflare Access JWKS fetch".to_string())??;

    if let Ok(mut cache) = jwks_cache().lock() {
        insert_jwks_cache_in(
            &mut cache,
            cache_key,
            jwks.clone(),
            now.saturating_add(600_000),
            now,
        );
    }
    Ok(jwks)
}

/// Enforce optional Cloudflare Access JWT edge validation when configured on the workspace tunnel.
/// Never replaces workspace bearer/oauth auth — runs as an additional ingress layer.
pub async fn verify_cf_access_header_with_state(
    state: &crate::http::AppState,
    workspace_id: &str,
    headers: &HeaderMap,
    now: i64,
) -> Result<(), AuthDenied> {
    let cf_cfg = {
        let Ok(tcfg_opt) = state.runtime.cached_tunnel_config(workspace_id) else {
            return Ok(());
        };
        let Some(tcfg) = tcfg_opt.as_ref() else {
            return Ok(());
        };
        match (
            tcfg.cf_access_team_domain.as_deref(),
            tcfg.cf_access_aud.as_deref(),
        ) {
            (Some(team_domain), Some(aud))
                if !team_domain.trim().is_empty() && !aud.trim().is_empty() =>
            {
                CfAccessConfig {
                    team_domain: team_domain.to_string(),
                    aud: aud.to_string(),
                    jwks_url: tcfg.cf_access_jwks_url.clone(),
                }
            }
            _ => return Ok(()),
        }
    };

    let Some(token) = headers
        .get(CF_ACCESS_JWT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(AuthDenied {
            status: 401,
            code: "cf_access_required",
            message: "missing Cf-Access-Jwt-Assertion header required by workspace ingress policy"
                .to_string(),
            challenge: None,
        });
    };

    let jwks_url = cf_cfg.effective_jwks_url();
    let jwks = cf_access_jwks_for(&jwks_url, now, state.runtime.ssrf_policy())
        .await
        .map_err(|e| AuthDenied {
            status: 401,
            code: "cf_access_invalid",
            message: e,
            challenge: None,
        })?;

    verify_cf_access_jwt(token, &cf_cfg, &jwks, now)
        .map(|_| ())
        .map_err(|e| AuthDenied {
            status: 401,
            code: "cf_access_invalid",
            message: e,
            challenge: None,
        })
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::jwk::JwkSet;
    use rusqlite::params;

    const ISSUER: &str = "https://idp.example";
    const AUD: &str = "mcp-studio";

    // RSA 2048 fixture (test-only) — only for signature verification tests.
    const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCoz4JQZjMvKoUZ
K7cDwgZKn8cKs5qnFrnnTLYHyipqq822YF7IzeJSMJoN9DSPrUKwKYPznq0EJCIs
Nu7hua0LNoFVtk7WI1G6hdpp+5xogyp1TXWxvsKAzW5vo6SKXaLKcmfG2n/uAu+V
p/kRNnMyhBixYizLU0YfjtpnuugcGUxdhEQd/R5H/JMhsgvgm6sNRmdZhkyBLxKA
6wVCrl6+Nm52vfrCN1+aWmePUrEJXh7Xy9SfZNT0j27H4TOiWIS5S3kZeV30RhQ/
vJPInuGOEiDkJZKBa1uL4xG4LdBrlXeYrwjw/ofAG39upE9lD27ISOqj1yZXfYDL
46+vncjFAgMBAAECggEAApRRvZQjbGJ1ei0i0ksb5TGMG/WZDVnF2qYkV2/5rGfl
K2WcCDtKp7D/WGFkQISIJCzx6TRuZ20GiAf1nigcmxWQHx6xi4i0eBD9rOiV7E6V
//UnzsNRHdIZcvc+103IgZ0+NU/K7FEsZdiLXFZG9d+3w/MFdlovO6b6/JOxdhZF
5oOJQjciYK1oAcGaDpshfyKTGL2TzQhEwwb++AzFhENqgE2MXoM6cFYWsNpRznDU
sbwPnQJ0bAVL/7TRbLZXUWTsDh4P2FlmOq6zPf/0tLgwQ+RgN5SBsTB3sLCx0JlX
5f7s0m+mYHSsAUtK9VOw5s/nGeo7qiG92cB4SYtGGQKBgQDV7JBiUir1DgiB0UYF
n5MrNXqh5VqXIoq4SnldE4dK/zGZbLe82rRht2wvp1/VxyLp4JXql1wwO/CIVg2/
BDJVJdriTLSNonGTRwnPrKPmiGV6/QvED5RPMd3bfm7nOkk9sJaNLgyMtbtUglnK
6XXU8ffKkz5sMVK/dF8wzQs8ewKBgQDKA2emRkX0ajAlggnncdpWwO1Mzn9Dvw/Q
0NZh6L1FlpXD2FZ1+TwIa5YDeWiZilFfzxjv7rog4gdRFmkXzPj83k1pTfA+autT
IYV6G45d7BPpziivRGLRKKjWHw9omzFu5V40EZBF+g+Uko/U1U2stHvmN6oPrXUN
7d+dFkkrvwKBgHwx+yEZ0xayLv4vIRfirO5I/gk/vng/9YlIs2z2CXXg8krAc2uR
DWgttQF1io3yLrLZUDAB7+OQ6PQ+AX0EUrRcZdc78RbJWGbIt0l6US1lwoTEpDAP
W2se6E6l+H0Fub+25bDRKzgFydwmUTscjuwyDkntcjAd8ox0Y09Ru1RBAoGAQPcf
WiW3UYbkvOs47Cl9IfEhX1X5L3w+RdUjXJFQbRSkTTtBcucYG00eDTf6H4aP7NPZ
HTAUw4Zs+/LNEU5ltEx5cKgT3r7btvxMxJwgCKxnKwWVp+fCL6l3woRynB1spFE3
Hl+Xmil04T7Q6o0+UZApWDwGgMwznKsnAomsNlkCgYEAswoHIa62xiE897YxUktt
z9kt/ycWWK/1C7iyHoSifK067sccHFuEF5Tum7nl52c0z6e4Pfcu24eddFs1mkbq
IOhNSXXIvYX7P+nDV5baOcEA5rXNFdRsQKCMGKMw8J4h0N8kYVF8OtxpGNhFQrpn
LW+sxsD83UbTkMOaquwR5Ec=
-----END PRIVATE KEY-----";

    const JWKS_JSON: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"test-key-1","n":"qM-CUGYzLyqFGSu3A8IGSp_HCrOapxa550y2B8oqaqvNtmBeyM3iUjCaDfQ0j61CsCmD856tBCQiLDbu4bmtCzaBVbZO1iNRuoXaafucaIMqdU11sb7CgM1ub6Okil2iynJnxtp_7gLvlaf5ETZzMoQYsWIsy1NGH47aZ7roHBlMXYREHf0eR_yTIbIL4JurDUZnWYZMgS8SgOsFQq5evjZudr36wjdfmlpnj1KxCV4e18vUn2TU9I9ux-EzoliEuUt5GXld9EYUP7yTyJ7hjhIg5CWSgWtbi-MRuC3Qa5V3mK8I8P6HwBt_bqRPZQ9uyEjqo9cmV32Ay-Ovr53IxQ","e":"AQAB"}]}"#;

    fn cfg() -> OAuthConfig {
        OAuthConfig {
            workspace_id: "ws-dev-0001".to_string(),
            issuer: ISSUER.to_string(),
            client_id: Some("client".to_string()),
            scopes: vec!["tools:read".to_string(), "tickets:write".to_string()],
            audience: Some(AUD.to_string()),
            resource: None,
            pkce_required: true,
            jwks_cache_ttl_ms: 600_000,
            introspection: false,
            access_token_ttl_secs: None,
            updated_at: 0,
        }
    }

    fn jwks() -> JwkSet {
        serde_json::from_str(JWKS_JSON).unwrap()
    }

    fn sign(claims: Value) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key-1".to_string());
        let key = EncodingKey::from_rsa_pem(PRIVATE_PEM.as_bytes()).unwrap();
        encode(&header, &claims, &key).unwrap()
    }

    fn claims(exp_offset_secs: i64, scope: &str, aud: &str) -> Value {
        let exp = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64)
            + exp_offset_secs;
        json!({
            "sub": "agent-7",
            "iss": ISSUER,
            "aud": aud,
            "scope": scope,
            "exp": exp,
        })
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    #[test]
    fn jwt_valid_accepted_with_scope() {
        let token = sign(claims(3600, "tools:read tickets:write", AUD));
        let p = verify_oauth_jwt(&token, &cfg(), &jwks(), now_ms()).unwrap();
        assert_eq!(p.subject, "agent-7");
        assert_eq!(p.kind, PrincipalKind::OAuth);
        assert!(repo::has_scope(&p.scopes, "tools:read"));
    }

    #[test]
    fn jwt_wrong_audience_rejected() {
        let token = sign(claims(3600, "tools:read", "other"));
        let err = verify_oauth_jwt(&token, &cfg(), &jwks(), now_ms()).unwrap_err();
        assert!(err.contains("rejected"), "{err}");
    }

    #[test]
    fn jwt_wrong_issuer_rejected() {
        let mut c = claims(3600, "tools:read", AUD);
        c["iss"] = json!("https://evil.example");
        let token = sign(c);
        assert!(verify_oauth_jwt(&token, &cfg(), &jwks(), now_ms()).is_err());
    }

    #[test]
    fn cf_access_jwt_valid_and_rejections() {
        let cf_cfg = CfAccessConfig {
            team_domain: "myteam.cloudflareaccess.com".to_string(),
            aud: "cf-app-aud-123".to_string(),
            jwks_url: None,
        };
        assert_eq!(cf_cfg.issuer(), "https://myteam.cloudflareaccess.com");
        assert_eq!(
            cf_cfg.effective_jwks_url(),
            "https://myteam.cloudflareaccess.com/cdn-cgi/access/certs"
        );

        let exp = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64)
            + 3600;
        let valid_tok = sign(json!({
            "iss": "https://myteam.cloudflareaccess.com",
            "aud": ["cf-app-aud-123"],
            "email": "dev@example.com",
            "sub": "user-42",
            "exp": exp,
        }));
        let id = verify_cf_access_jwt(&valid_tok, &cf_cfg, &jwks(), now_ms()).unwrap();
        assert_eq!(id, "dev@example.com");

        // Wrong aud rejected
        let bad_aud = sign(json!({
            "iss": "https://myteam.cloudflareaccess.com",
            "aud": ["wrong-aud"],
            "email": "dev@example.com",
            "exp": exp,
        }));
        assert!(verify_cf_access_jwt(&bad_aud, &cf_cfg, &jwks(), now_ms()).is_err());

        // Wrong issuer rejected
        let bad_iss = sign(json!({
            "iss": "https://evil.cloudflareaccess.com",
            "aud": ["cf-app-aud-123"],
            "email": "dev@example.com",
            "exp": exp,
        }));
        assert!(verify_cf_access_jwt(&bad_iss, &cf_cfg, &jwks(), now_ms()).is_err());

        // Expired token rejected
        let expired = sign(json!({
            "iss": "https://myteam.cloudflareaccess.com",
            "aud": ["cf-app-aud-123"],
            "email": "dev@example.com",
            "exp": exp - 7200,
        }));
        assert!(verify_cf_access_jwt(&expired, &cf_cfg, &jwks(), now_ms()).is_err());
    }

    #[test]
    fn jwt_expired_rejected() {
        let token = sign(claims(-3600, "tools:read", AUD));
        assert!(verify_oauth_jwt(&token, &cfg(), &jwks(), now_ms()).is_err());
    }

    #[test]
    fn jwt_scope_outside_workspace_rejected() {
        let token = sign(claims(3600, "queue:read", AUD));
        let err = verify_oauth_jwt(&token, &cfg(), &jwks(), now_ms()).unwrap_err();
        assert!(err.contains("scope"), "{err}");
    }

    #[test]
    fn jwt_corrupt_signature_rejected() {
        let mut token = sign(claims(3600, "tools:read", AUD));
        token.push('x');
        assert!(verify_oauth_jwt(&token, &cfg(), &jwks(), now_ms()).is_err());
    }

    // ------------------------------------------------------------ auth wiring

    fn rt_with_auth_mode(mode: &str) -> (std::path::PathBuf, std::sync::Arc<ToolRuntime>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-srvauth-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        {
            let conn = mcp_studio_core::lock(&rt.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET auth_mode = ?1 WHERE id = ?2",
                    params![mode, default_workspace()],
                )
                .unwrap();
        }
        (dir, rt)
    }

    fn set_oauth(rt: &ToolRuntime) {
        let conn = mcp_studio_core::lock(&rt.db);
        repo::upsert_oauth_config(
            conn.conn(),
            &OAuthConfig {
                workspace_id: default_workspace().to_string(),
                issuer: ISSUER.to_string(),
                client_id: None,
                scopes: vec![],
                audience: None,
                resource: None,
                pkce_required: true,
                jwks_cache_ttl_ms: 600_000,
                introspection: false,
                access_token_ttl_secs: None,
                updated_at: 0,
            },
            1,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn bearer_without_token_rejected_401_with_challenge() {
        let (dir, rt) = rt_with_auth_mode("bearer");
        let res = authenticate(
            &rt,
            default_workspace(),
            &HeaderMap::new(),
            now_ms(),
            "http://127.0.0.1:9845",
        )
        .await;
        match res {
            AuthResult::Denied(d) => {
                assert_eq!(d.status, 401);
                assert!(d.challenge.unwrap().starts_with("Bearer realm="));
            }
            _ => panic!("expected rejection"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn bearer_token_valid_accepted_and_scope_enforced() {
        let (dir, rt) = rt_with_auth_mode("bearer");
        let created = {
            let conn = mcp_studio_core::lock(&rt.db);
            repo::create_token(
                conn.conn(),
                default_workspace(),
                &["tickets:read".to_string()],
                None,
                10,
                &rt.token_pepper,
            )
            .unwrap()
        };
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", created.plaintext).parse().unwrap(),
        );
        let res = authenticate(&rt, default_workspace(), &h, now_ms(), "http://x").await;
        match res {
            AuthResult::Allowed(p) => {
                assert_eq!(p.kind, PrincipalKind::Bearer);
                assert!(check_scope(&p, "tickets:read").is_ok());
                assert_eq!(check_scope(&p, "tickets:write").unwrap_err().status, 403);
            }
            _ => panic!("expected acceptance"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn auth_none_gives_full_scope() {
        let (dir, rt) = rt_with_auth_mode("none");
        let res = authenticate(
            &rt,
            default_workspace(),
            &HeaderMap::new(),
            now_ms(),
            "http://127.0.0.1:9845",
        )
        .await;
        match res {
            AuthResult::Allowed(p) => {
                assert_eq!(p.kind, PrincipalKind::Open);
                assert!(check_scope(&p, "virtual:write").is_ok());
                assert!(check_scope(&p, "tools:job").is_ok());
            }
            _ => panic!("auth none must be allowed"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn oauth_without_token_challenge_resource_metadata() {
        let (dir, rt) = rt_with_auth_mode("oauth");
        set_oauth(&rt);
        let res = authenticate(
            &rt,
            default_workspace(),
            &HeaderMap::new(),
            now_ms(),
            "http://127.0.0.1:9845",
        )
        .await;
        match res {
            AuthResult::Denied(d) => {
                assert_eq!(d.status, 401);
                assert!(d.challenge.unwrap().contains("resource_metadata="));
            }
            _ => panic!("expected rejection"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn required_scope_mapping() {
        assert_eq!(required_scope("ticket.list"), "tickets:read");
        assert_eq!(required_scope("ticket.update"), "tickets:write");
        assert_eq!(required_scope("ticket.delete"), "tickets:write");
        assert_eq!(required_scope("escalate_to_architect"), "tickets:write");
        assert_eq!(required_scope("job.status"), "tools:read");
        assert_eq!(required_scope("job.wait"), "tools:read");
        assert_eq!(required_scope("job.list"), "tools:read");
        assert_eq!(required_scope("job.start"), "tools:job");
        assert_eq!(required_scope("job.cancel"), "tools:job");
        assert_eq!(required_scope("buffer.open"), "virtual:write");
        assert_eq!(required_scope("symbol.replace"), "virtual:write");
        assert_eq!(required_scope("knowledge.read"), "knowledges:read");
        assert_eq!(required_scope("knowledge.write"), "knowledges:write");
        assert_eq!(required_scope("session.alias"), "tools:read");
    }

    /// Full path: jwks_uri discovery + JWKS fetch over HTTP + JWT verification.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oauth_end_to_end_via_jwks_http() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let issuer_srv = issuer.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut sock) = stream else {
                    break;
                };
                let issuer = issuer_srv.clone();
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf);
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let body = if req.contains("/.well-known/openid-configuration") {
                        format!("{{\"jwks_uri\":\"{issuer}/jwks.json\"}}")
                    } else {
                        JWKS_JSON.to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                });
            }
        });

        let (dir, rt) = rt_with_auth_mode("oauth");
        rt.set_allow_private_dev(true);
        {
            let conn = mcp_studio_core::lock(&rt.db);
            repo::upsert_oauth_config(
                conn.conn(),
                &OAuthConfig {
                    workspace_id: default_workspace().to_string(),
                    issuer: issuer.clone(),
                    client_id: None,
                    scopes: vec![],
                    audience: Some(AUD.to_string()),
                    resource: None,
                    pkce_required: true,
                    jwks_cache_ttl_ms: 600_000,
                    introspection: false,
                    access_token_ttl_secs: None,
                    updated_at: 0,
                },
                1,
            )
            .unwrap();
        }

        let mut c = claims(3600, "tools:read", AUD);
        c["iss"] = json!(issuer);
        let token = sign(c);

        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let res = authenticate(&rt, default_workspace(), &h, now_ms(), "http://x").await;
        match res {
            AuthResult::Allowed(p) => {
                assert_eq!(p.kind, PrincipalKind::OAuth);
                assert_eq!(p.subject, "agent-7");
                assert!(repo::has_scope(&p.scopes, "tools:read"));
            }
            AuthResult::Denied(d) => panic!("expected acceptance: {}", d.message),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f24_multi_auth_bearer_and_oauth_context_routing_and_rfc9728() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let issuer_srv = issuer.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut sock) = stream else {
                    break;
                };
                let issuer = issuer_srv.clone();
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf);
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let body = if req.contains("/.well-known/openid-configuration") {
                        format!(r#"{{"jwks_uri":"{issuer}/jwks.json"}}"#)
                    } else {
                        JWKS_JSON.to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                });
            }
        });

        let (dir, rt) = rt_with_auth_mode("bearer");
        rt.set_allow_private_dev(true);
        let now = now_ms();
        let ws = default_workspace();

        // Enable BOTH bearer (local_only) and oauth (all), plus create a Bearer mcs_* token & OAuth config.
        let bearer_raw = {
            let conn = mcp_studio_core::lock(&rt.db);
            repo::set_workspace_auth_methods(
                conn.conn(),
                ws,
                &[
                    repo::AuthMethodConfig {
                        method: "bearer".into(),
                        applies_to: "local_only".into(),
                        enabled: true,
                        updated_at: now,
                    },
                    repo::AuthMethodConfig {
                        method: "oauth".into(),
                        applies_to: "all".into(),
                        enabled: true,
                        updated_at: now,
                    },
                ],
                now,
            )
            .unwrap();
            repo::upsert_oauth_config(
                conn.conn(),
                &OAuthConfig {
                    workspace_id: ws.to_string(),
                    issuer: issuer.clone(),
                    client_id: Some("client-f24".into()),
                    scopes: vec!["tools:read".into()],
                    audience: Some("mcp-studio".into()),
                    resource: Some("https://mcp.example.com/mcp".into()),
                    pkce_required: true,
                    jwks_cache_ttl_ms: 60_000,
                    introspection: false,
                    access_token_ttl_secs: None,
                    updated_at: now,
                },
                now,
            )
            .unwrap();
            repo::create_token(
                conn.conn(),
                ws,
                &["tools:read".into()],
                None,
                now,
                &rt.token_pepper,
            )
            .unwrap()
            .plaintext
        };
        assert!(bearer_raw.starts_with("mcs_"));

        let mut c = claims(300, "tools:read", "mcp-studio");
        c["iss"] = json!(issuer);
        c["resource"] = json!("https://mcp.example.com/mcp");
        let jwt = sign(c);

        // 1. Local request with mcs_* token -> accepted as Bearer
        let mut h_local_bearer = HeaderMap::new();
        h_local_bearer.insert(axum::http::header::HOST, "127.0.0.1:9845".parse().unwrap());
        h_local_bearer.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer_raw}").parse().unwrap(),
        );
        match authenticate(&rt, ws, &h_local_bearer, now, "https://mcp.example.com").await {
            AuthResult::Allowed(p) => assert_eq!(p.kind, PrincipalKind::Bearer),
            AuthResult::Denied(d) => panic!("expected local bearer acceptance: {}", d.message),
        }

        // 2. Local request with JWT -> accepted as OAuth simultaneously on the same workspace
        let mut h_local_jwt = HeaderMap::new();
        h_local_jwt.insert(axum::http::header::HOST, "127.0.0.1:9845".parse().unwrap());
        h_local_jwt.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {jwt}").parse().unwrap(),
        );
        match authenticate(&rt, ws, &h_local_jwt, now, "https://mcp.example.com").await {
            AuthResult::Allowed(p) => assert_eq!(p.kind, PrincipalKind::OAuth),
            AuthResult::Denied(d) => panic!("expected local oauth acceptance: {}", d.message),
        }

        // 3. Public request (X-Forwarded-Host) with mcs_* token -> rejected because bearer is local_only,
        //    and 401 response includes RFC 9728 resource_metadata because oauth is active!
        let mut h_pub_bearer = HeaderMap::new();
        h_pub_bearer.insert("x-forwarded-host", "mcp.example.com".parse().unwrap());
        h_pub_bearer.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer_raw}").parse().unwrap(),
        );
        match authenticate(&rt, ws, &h_pub_bearer, now, "https://mcp.example.com").await {
            AuthResult::Denied(d) => {
                assert_eq!(d.status, 401);
                assert!(
                    d.challenge
                        .as_deref()
                        .unwrap_or("")
                        .contains("resource_metadata=")
                );
            }
            AuthResult::Allowed(_) => panic!("local_only bearer must be rejected on public host"),
        }

        // 4. Public request with JWT -> accepted because oauth applies_to=all
        let mut h_pub_jwt = HeaderMap::new();
        h_pub_jwt.insert("x-forwarded-host", "mcp.example.com".parse().unwrap());
        h_pub_jwt.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {jwt}").parse().unwrap(),
        );
        match authenticate(&rt, ws, &h_pub_jwt, now, "https://mcp.example.com").await {
            AuthResult::Allowed(p) => assert_eq!(p.kind, PrincipalKind::OAuth),
            AuthResult::Denied(d) => panic!("expected public oauth acceptance: {}", d.message),
        }

        // 5. `none` (local_only) + `bearer` (public_only): local unauth allowed, public unauth rejected
        {
            let conn = mcp_studio_core::lock(&rt.db);
            repo::set_workspace_auth_methods(
                conn.conn(),
                ws,
                &[
                    repo::AuthMethodConfig {
                        method: "none".into(),
                        applies_to: "local_only".into(),
                        enabled: true,
                        updated_at: now,
                    },
                    repo::AuthMethodConfig {
                        method: "bearer".into(),
                        applies_to: "public_only".into(),
                        enabled: true,
                        updated_at: now,
                    },
                ],
                now,
            )
            .unwrap();
        }
        rt.invalidate_workspace_meta(ws);
        let mut h_local_open = HeaderMap::new();
        h_local_open.insert(axum::http::header::HOST, "127.0.0.1:9845".parse().unwrap());
        match authenticate(&rt, ws, &h_local_open, now, "https://mcp.example.com").await {
            AuthResult::Allowed(p) => assert_eq!(p.kind, PrincipalKind::Open),
            AuthResult::Denied(d) => panic!("local none must allow unauth: {}", d.message),
        }
        let mut h_pub_open = HeaderMap::new();
        h_pub_open.insert("x-forwarded-host", "mcp.example.com".parse().unwrap());
        match authenticate(&rt, ws, &h_pub_open, now, "https://mcp.example.com").await {
            AuthResult::Denied(d) => assert_eq!(d.status, 401),
            AuthResult::Allowed(_) => panic!("public unauth must never be allowed"),
        }

        // 7. Spoofed X-Forwarded-Host: 127.0.0.1 with a public Host header must STILL be classified as public (AUD-T2-01)
        let mut h_spoof = HeaderMap::new();
        h_spoof.insert(axum::http::header::HOST, "mcp.example.com".parse().unwrap());
        h_spoof.insert("x-forwarded-host", "127.0.0.1:9845".parse().unwrap());
        assert!(
            is_public_request(&h_spoof),
            "non-loopback Host must not be downgraded to local by X-Forwarded-Host: 127.0.0.1"
        );
        match authenticate(&rt, ws, &h_spoof, now, "https://mcp.example.com").await {
            AuthResult::Denied(d) => assert_eq!(d.status, 401),
            AuthResult::Allowed(_) => {
                panic!("spoofed X-Forwarded-Host must never bypass public auth")
            }
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn jwt_algorithm_pinning_rejects_symmetric_and_mismatched_jwk_alg() {
        let jwks = jwks();
        let jwk = &jwks.keys[0];
        assert!(validate_asymmetric_jwt_alg(jsonwebtoken::Algorithm::HS256, jwk).is_err());
        assert!(validate_asymmetric_jwt_alg(jsonwebtoken::Algorithm::HS384, jwk).is_err());
        assert!(validate_asymmetric_jwt_alg(jsonwebtoken::Algorithm::HS512, jwk).is_err());
        assert!(validate_asymmetric_jwt_alg(jsonwebtoken::Algorithm::ES256, jwk).is_err());
        assert_eq!(
            validate_asymmetric_jwt_alg(jsonwebtoken::Algorithm::RS256, jwk),
            Ok(jsonwebtoken::Algorithm::RS256)
        );
    }

    #[test]
    fn aud_t6_03_jwks_cache_evicts_expired_and_enforces_cap() {
        let mut cache: HashMap<String, CacheEntry> = HashMap::new();
        let sample = jwks();
        let now = 10_000i64;
        for i in 0..(MAX_JWKS_CACHE_ENTRIES + 16) {
            insert_jwks_cache_in(
                &mut cache,
                format!("https://idp-{i}.example"),
                sample.clone(),
                now + 1_000 + (i as i64),
                now,
            );
        }
        assert_eq!(cache.len(), MAX_JWKS_CACHE_ENTRIES);
        // Earliest-expiring entries were evicted while newest are retained.
        assert!(!cache.contains_key("https://idp-0.example"));
        assert!(cache.contains_key(&format!(
            "https://idp-{}.example",
            MAX_JWKS_CACHE_ENTRIES + 15
        )));
    }

    #[test]
    fn jwks_cache_reclaim_evicts_expired_and_scales_by_pressure() {
        use mcp_studio_core::resources::PressureLevel;
        let mut cache: HashMap<String, CacheEntry> = HashMap::new();
        let sample = jwks();
        // 2 expired + 6 live
        for i in 0..8 {
            let exp = if i < 2 { 500 } else { 5_000 + (i as i64) * 100 };
            cache.insert(
                format!("https://idp-{i}.example"),
                CacheEntry {
                    jwks: sample.clone(),
                    expires_at: exp,
                },
            );
        }
        assert_eq!(
            reclaim_jwks_cache_in(&mut cache, PressureLevel::Tight, 1_000, false),
            2
        );
        assert_eq!(cache.len(), 6);
        assert_eq!(
            reclaim_jwks_cache_in(&mut cache, PressureLevel::Contention, 1_000, false),
            3
        );
        assert_eq!(cache.len(), 3);
        assert_eq!(
            reclaim_jwks_cache_in(&mut cache, PressureLevel::Critical, 1_000, true),
            3
        );
        assert!(cache.is_empty());
    }

    #[tokio::test]
    async fn t_perf_2_2_challenge_for_context_fails_closed_on_db_error() {
        use std::sync::atomic::Ordering;

        let (dir, rt) = rt_with_auth_mode("bearer");
        let ws = default_workspace();
        let now = 1_700_000_000_000i64;

        // Warm cache first, then simulate DB loss and invalidate synchronously.
        assert_eq!(
            try_challenge_for_context(&rt, ws, "https://mcp.example.com", Some(false)).unwrap(),
            "Bearer realm=\"mcp-studio\""
        );
        {
            let conn = mcp_studio_core::lock(&rt.db);
            conn.conn()
                .execute("DROP TABLE workspace_auth_methods", [])
                .unwrap();
        }
        rt.invalidate_workspace_meta(ws);

        assert!(
            try_challenge_for_context(&rt, ws, "https://mcp.example.com", Some(false)).is_err()
        );
        assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 1);

        // Public wrapper must return None instead of silently downgrading to non-OAuth realm.
        assert_eq!(
            challenge_for_context(&rt, ws, "https://mcp.example.com", Some(true)),
            None
        );
        assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 2);

        // `authenticate` surfaces 500 db_error when auth methods cannot be loaded.
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::HOST, "127.0.0.1:9845".parse().unwrap());
        match authenticate(&rt, ws, &headers, now, "https://mcp.example.com").await {
            AuthResult::Denied(d) => {
                assert_eq!(d.status, 500);
                assert_eq!(d.code, "internal_error");
                assert!(d.challenge.is_none());
            }
            AuthResult::Allowed(_) => panic!("auth must fail closed when auth methods table fails"),
        }

        // Verify `need_auth_ctx` itself returns 500 db_error with no downgraded challenge.
        let denied = need_auth_ctx(
            &rt,
            ws,
            "https://mcp.example.com",
            Some(true),
            "token missing",
        );
        assert_eq!(denied.status, 500);
        assert_eq!(denied.code, "db_error");
        assert!(denied.challenge.is_none());
        assert_eq!(rt.metrics.persist_errors.load(Ordering::Relaxed), 3);

        std::fs::remove_dir_all(&dir).ok();
    }
}
