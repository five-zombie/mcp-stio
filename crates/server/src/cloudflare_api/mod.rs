//! Cloudflare Remote Tunnel Control Plane Sync (Fase 36 / F36: T-36.2, T-36.3).
//!
//! Provisions remotely-managed Cloudflare Tunnels (`cfd_tunnel`) and Zone DNS `CNAME`
//! records directly via the official Cloudflare REST API v4 for both Workspaces and
//! Standalone Proxy Hub (`#proxy-hub`) instances under strict least-privilege and
//! blast-radius boundaries:
//! - Extracts `(account_id, tunnel_id)` from Base64 `TUNNEL_TOKEN` without exposing the
//!   tunnel secret `"s"`.
//! - Verifies Cloudflare API Tokens are active AND rejects over-privileged tokens
//!   (`422 overprivileged_api_token`) via read-only negative capability probes against
//!   `/user/tokens`, `/accounts/{id}/members`, and `/accounts/{id}/workers/scripts`.
//! - Restricts public hostnames to `[single-label dedicated subdomain] + [authorized zone]`
//!   (blocking root apex `@`, wildcards `*`, multi-level dots, and reserved labels), locks
//!   DNS records strictly to `CNAME -> <tunnel_id>.cfargotunnel.com`, and locks local origin
//!   hosts strictly to loopback (`127.0.0.1`, `localhost`, `::1`).
//! - Protects external user applications ("other homes") sharing the same tunnel or zone by
//!   tagging `mcp-studio` DNS records with `comment: "managed-by:mcp-studio:<type>:<id>"`
//!   (`<= 100` chars) and refusing (`409 external_resource_protected`) to overwrite any
//!   pre-existing ingress route or DNS record not owned by this instance.
//! - Auto-syncs `http://127.0.0.1:<actual_port>` on listener start/restart/fallback
//!   without holding the SQLite mutex across network I/O.

mod client;
mod guards;
mod handlers;
#[cfg(test)]
mod tests;

pub(crate) use client::fetch_zones_and_routes_inventory;
pub use client::{
    CleanupExecutionSpec, CloudflareCleanupOutcome, CloudflareDiscoveredRoute,
    CloudflareSyncOutcome, CloudflareZoneOption, SyncExecutionSpec, execute_cloudflare_cleanup,
    execute_cloudflare_sync, fetch_authorized_zones, merge_cloudflare_ingress,
    remove_cloudflare_ingress_rule,
};
pub(crate) use guards::{
    check_hostname_external_conflict, verify_hostname_subdomain_safety_without_dns,
    verify_loopback_service_url,
};
pub use guards::{ingress_contains_hostname_rule, verify_least_privilege_api_token};
pub use handlers::{
    CleanupOrphanRouteBody, CloudflareGlobalPutBody, CloudflareRemotePutBody,
    global_cf_settings_get, global_cf_settings_put, global_cf_settings_verify,
    maybe_spawn_auto_sync_proxy_port, maybe_spawn_auto_sync_workspace_port,
    prepare_proxy_cloudflare_cleanup, proxy_cf_remote_cleanup_orphan, proxy_cf_remote_get,
    proxy_cf_remote_put, proxy_cf_remote_sync, proxy_cf_remote_zones, run_proxy_cloudflare_cleanup,
    workspace_cf_remote_cleanup_orphan, workspace_cf_remote_get, workspace_cf_remote_put,
    workspace_cf_remote_sync, workspace_cf_remote_zones,
};
pub(crate) use handlers::{
    CloudflareCreds, cleanup_orphan_with_creds, run_cloudflare_cleanup_report,
};

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::control::{ApiError, host_bracket};
use crate::http::SharedState;
use crate::tunnel::TUNNEL_SECRET_NAME;
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::proxy_hub::{self as proxy_repo, ProxyHubError, SECRET_TUNNEL_TOKEN};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnel_hosts;
use mcp_studio_storage::tunnels::{
    self, CF_API_TOKEN_SECRET_NAME, CF_GLOBAL_SECRET_OWNER_ID, CF_REMOTE_OWNER_PROXY,
    CF_REMOTE_OWNER_TUNNEL_HOST, CF_REMOTE_OWNER_WORKSPACE, CloudflareRemoteTunnelConfig,
    TunnelError, valid_cf_identifier,
};
use mcp_studio_storage::workspaces;

pub const CLOUDFLARE_API_V4_BASE: &str = "https://api.cloudflare.com/client/v4";
pub const CF_MANAGED_COMMENT_PREFIX: &str = "managed-by:mcp-studio";
const CF_HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const CF_MAX_RESPONSE_BYTES: usize = 256 * 1024;

pub(crate) fn resolve_cf_endpoint(_state: &SharedState) -> (String, SsrfPolicy) {
    #[cfg(test)]
    {
        if let Some(override_ep) = mcp_studio_core::lock(&_state.control.cf_test_endpoint).clone() {
            return override_ep;
        }
    }
    (CLOUDFLARE_API_V4_BASE.to_string(), SsrfPolicy::default())
}

/// Deterministic Cloudflare DNS `comment` tag (`<= 100` ASCII chars for Free-plan compatibility)
/// identifying the exact MCP Studio workspace or proxy owner that created the CNAME record.
pub fn managed_dns_comment(owner_type: &str, owner_id: &str) -> String {
    let clean_type: String = owner_type
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    let prefix = format!("{CF_MANAGED_COMMENT_PREFIX}:{clean_type}:");
    let max_id_len = 100usize.saturating_sub(prefix.len());
    let clean_id: String = owner_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(max_id_len)
        .collect();
    format!("{prefix}{clean_id}")
}

// ---------------------------------------------------------------- Base64 TUNNEL_TOKEN extractor

fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let mut sextets: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        sextets.push(val);
    }
    if sextets.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(sextets.len() * 3 / 4);
    let mut i = 0;
    while i < sextets.len() {
        let rem = sextets.len() - i;
        let b0 = sextets[i];
        let b1 = sextets[i + 1];
        out.push((b0 << 2) | (b1 >> 4));
        if rem >= 3 {
            let b2 = sextets[i + 2];
            out.push((b1 << 4) | (b2 >> 2));
            if rem >= 4 {
                let b3 = sextets[i + 3];
                out.push((b2 << 6) | b3);
            }
        }
        i += 4;
    }
    Some(out)
}

/// Decode a Cloudflare `TUNNEL_TOKEN` Base64 JSON payload (`{"a":"...","t":"...","s":"..."}`)
/// and return `(account_id, tunnel_id)` without exposing `"s"`.
pub fn extract_ids_from_tunnel_token(raw_token: &str) -> Option<(String, String)> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut decoded = decode_base64_flexible(trimmed)?;
    let parsed: Option<(String, String)> =
        serde_json::from_slice::<Value>(&decoded)
            .ok()
            .and_then(|v| {
                let acc = v.get("a")?.as_str()?.trim().to_string();
                let tun = v.get("t")?.as_str()?.trim().to_string();
                if valid_cf_identifier(&acc) && valid_cf_identifier(&tun) {
                    Some((acc, tun))
                } else {
                    None
                }
            });
    decoded.fill(0);
    parsed
}

// ---------------------------------------------------------------- Pure Ingress Merge & Ownership Guards

pub fn build_origin_request_json(cfg: &CloudflareRemoteTunnelConfig) -> Value {
    let mut map = serde_json::Map::new();
    if let Some(v) = cfg.connect_timeout_secs {
        map.insert("connectTimeout".into(), json!(v));
    }
    if let Some(v) = cfg.tls_timeout_secs {
        map.insert("tlsTimeout".into(), json!(v));
    }
    if let Some(v) = cfg.tcp_keep_alive_secs {
        map.insert("tcpKeepAlive".into(), json!(v));
    }
    if let Some(v) = cfg.keep_alive_timeout_secs {
        map.insert("keepAliveTimeout".into(), json!(v));
    }
    if let Some(v) = cfg.keep_alive_connections {
        map.insert("keepAliveConnections".into(), json!(v));
    }
    if cfg.no_tls_verify {
        map.insert("noTLSVerify".into(), json!(true));
    }
    if cfg.no_happy_eyeballs {
        map.insert("noHappyEyeballs".into(), json!(true));
    }
    if let Some(ref hh) = cfg.http_host_header
        && !hh.trim().is_empty()
    {
        map.insert("httpHostHeader".into(), json!(hh.trim()));
    }
    Value::Object(map)
}

#[derive(Debug)]
pub struct CfWireError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl CfWireError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn into_api_error(self) -> ApiError {
        ApiError::owned(self.status, self.code, self.message)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct KnownStudioOwner {
    pub(crate) owner_type: String,
    pub(crate) owner_id: String,
    pub(crate) owner_name: String,
    pub(crate) hostname: String,
}

pub(super) struct ResolvedOwnerContext {
    owner_type: &'static str,
    owner_id: String,
    provider: String,
    hostname: Option<String>,
    allows_public_auth: bool,
    cfg: CloudflareRemoteTunnelConfig,
    account_id: Option<String>,
    account_id_source: &'static str,
    tunnel_id: Option<String>,
    tunnel_id_source: &'static str,
    effective_port: Option<u16>,
    effective_service_url: Option<String>,
    has_override_api_token: bool,
    has_global_api_token: bool,
    api_token: Option<String>,
}

impl ResolvedOwnerContext {
    pub(super) fn api_token_source(&self) -> &'static str {
        if self.has_override_api_token {
            "override"
        } else if self.has_global_api_token {
            "global"
        } else {
            "none"
        }
    }

    fn to_view_json(&self) -> Value {
        let effective_dns_ttl = 1_u32;
        let target_cname = self
            .tunnel_id
            .as_deref()
            .map(|tid| format!("{tid}.cfargotunnel.com"));
        let ready = self.provider == "cloudflare"
            && self.allows_public_auth
            && self.hostname.as_deref().is_some_and(|h| !h.is_empty())
            && self.account_id.is_some()
            && self.tunnel_id.is_some()
            && self.effective_service_url.is_some()
            && self.api_token.is_some();

        json!({
            "config": self.cfg,
            "resolved": {
                "provider": self.provider,
                "hostname": self.hostname,
                "account_id": self.account_id,
                "account_id_source": self.account_id_source,
                "tunnel_id": self.tunnel_id,
                "tunnel_id_source": self.tunnel_id_source,
                "dns_record_type": "CNAME",
                "dns_target_cname": target_cname,
                "managed_dns_comment": managed_dns_comment(self.owner_type, &self.owner_id),
                "effective_port": self.effective_port,
                "effective_service_url": self.effective_service_url,
                "effective_dns_ttl": effective_dns_ttl,
                "has_override_api_token": self.has_override_api_token,
                "has_global_api_token": self.has_global_api_token,
                "api_token_source": self.api_token_source(),
                "allows_public_auth": self.allows_public_auth,
                "ready_to_sync": ready,
            }
        })
    }
}

pub(crate) fn map_storage_err(e: TunnelError) -> ApiError {
    match e {
        TunnelError::InvalidCloudflareRemoteConfig(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        TunnelError::DuplicateDomain => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_domain",
            "selected subdomain and domain is already used by another workspace, proxy, or tunnel host",
        ),
        TunnelError::InvalidHostname => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_hostname",
            "composed public hostname is not valid",
        ),
        other => ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            other.to_string(),
        ),
    }
}

pub(super) fn map_proxy_err(e: ProxyHubError) -> ApiError {
    match e {
        ProxyHubError::DuplicateHostname => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_domain",
            "selected subdomain and domain is already used by another workspace or proxy",
        ),
        ProxyHubError::Invalid(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        other => ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            other.to_string(),
        ),
    }
}

pub(crate) fn format_origin_service_url(scheme: &str, host: &str, port: u16) -> String {
    let bracketed = host_bracket(host);
    format!("{scheme}://{bracketed}:{port}")
}

fn read_optional_secret_utf8(
    state: &SharedState,
    conn: &rusqlite::Connection,
    owner_type: SecretOwnerType,
    owner_id: &str,
    secret_name: &str,
    context: &str,
) -> Result<Option<String>, ApiError> {
    let raw = match secrets::get_secret(
        conn,
        &state.runtime.master_key.key,
        owner_type,
        owner_id,
        secret_name,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(e) => {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to read Cloudflare secret",
                &[
                    crate::logging::field("owner_id", owner_id),
                    crate::logging::field("secret_name", secret_name),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            return Err(ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret_error",
                format!("failed to read {context}"),
            ));
        }
    };
    let text = std::str::from_utf8(&raw).map_err(|_| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.warn(
            "stored Cloudflare secret is not valid UTF-8",
            &[
                crate::logging::field("owner_id", owner_id),
                crate::logging::field("secret_name", secret_name),
            ],
        );
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret_error",
            format!("stored {context} is not valid UTF-8"),
        )
    })?;
    Ok(Some(text.to_string()))
}

pub(super) fn resolve_workspace_context(
    state: &SharedState,
    workspace_id: &str,
) -> Result<ResolvedOwnerContext, ApiError> {
    let live_port = state.control.supervisor.actual_port(workspace_id);
    let db = mcp_studio_core::lock(&state.runtime.db);
    let ws = workspaces::get(db.conn(), workspace_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))?;

    let tun_cfg = tunnels::get_config(db.conn(), &ws.id).map_err(map_storage_err)?;
    let provider = tun_cfg
        .as_ref()
        .map(|t| t.provider.clone())
        .unwrap_or_else(|| "none".into());
    let stored_hostname = tun_cfg
        .and_then(|t| t.hostname)
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());

    let allows_public_auth =
        mcp_studio_storage::auth::workspace_allows_public_auth(db.conn(), &ws.id).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to check workspace public auth allowance",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?;

    let cfg = tunnels::get_cf_remote_config(db.conn(), CF_REMOTE_OWNER_WORKSPACE, &ws.id)
        .map_err(map_storage_err)?
        .unwrap_or_else(|| {
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, &ws.id)
        });

    let hostname = cfg.composed_hostname().or(stored_hostname);

    let token_extracted = read_optional_secret_utf8(
        state,
        db.conn(),
        SecretOwnerType::Tunnel,
        &ws.id,
        TUNNEL_SECRET_NAME,
        "workspace tunnel token",
    )?
    .and_then(|s| extract_ids_from_tunnel_token(&s));

    let global_cf = tunnels::get_cf_global_settings(db.conn()).map_err(map_storage_err)?;

    let (account_id, account_id_source) = if let Some(ref a) = global_cf.account_id {
        (Some(a.clone()), "global")
    } else if let Some(ref a) = cfg.account_id {
        (Some(a.clone()), "explicit")
    } else if let Some((ref a, _)) = token_extracted {
        (Some(a.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let (tunnel_id, tunnel_id_source) = if let Some(ref t) = global_cf.tunnel_id {
        (Some(t.clone()), "global")
    } else if let Some(ref t) = cfg.tunnel_id {
        (Some(t.clone()), "explicit")
    } else if let Some((_, ref t)) = token_extracted {
        (Some(t.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let override_tok = read_optional_secret_utf8(
        state,
        db.conn(),
        SecretOwnerType::Tunnel,
        &ws.id,
        CF_API_TOKEN_SECRET_NAME,
        "workspace Cloudflare API token override",
    )?
    .filter(|s| !s.trim().is_empty());

    let global_tok = read_optional_secret_utf8(
        state,
        db.conn(),
        SecretOwnerType::Tunnel,
        CF_GLOBAL_SECRET_OWNER_ID,
        CF_API_TOKEN_SECRET_NAME,
        "global Cloudflare API token",
    )?
    .filter(|s| !s.trim().is_empty());

    let has_override_api_token = override_tok.is_some();
    let has_global_api_token = global_tok.is_some();
    let api_token = override_tok.or(global_tok);

    let effective_port = cfg
        .origin_port_override
        .or(live_port)
        .or_else(|| ws.preferred_port.and_then(|p| u16::try_from(p).ok()));
    let effective_service_url =
        effective_port.map(|p| format_origin_service_url(&cfg.origin_scheme, &cfg.origin_host, p));

    Ok(ResolvedOwnerContext {
        owner_type: CF_REMOTE_OWNER_WORKSPACE,
        owner_id: ws.id,
        provider,
        hostname,
        allows_public_auth,
        cfg,
        account_id,
        account_id_source,
        tunnel_id,
        tunnel_id_source,
        effective_port,
        effective_service_url,
        has_override_api_token,
        has_global_api_token,
        api_token,
    })
}

pub(super) fn resolve_proxy_context(
    state: &SharedState,
    proxy_id: &str,
) -> Result<ResolvedOwnerContext, ApiError> {
    let live_port = state.control.proxy_hub.actual_port(proxy_id);
    let db = mcp_studio_core::lock(&state.runtime.db);
    let px = proxy_repo::get_proxy(db.conn(), proxy_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "proxy instance not found",
            )
        })?;

    let tun = proxy_repo::get_tunnel(db.conn(), &px.id).map_err(map_proxy_err)?;
    let provider = tun
        .as_ref()
        .map(|t| t.provider.clone())
        .unwrap_or_else(|| "none".into());
    let stored_hostname = tun
        .as_ref()
        .and_then(|t| t.hostname.as_deref())
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let proxy_tun_id = tun
        .and_then(|t| t.tunnel_id)
        .map(|t| t.trim().to_string())
        .filter(|t| valid_cf_identifier(t));

    let allows_public_auth =
        proxy_repo::proxy_allows_public_tunnel(db.conn(), &px).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to check proxy public tunnel allowance",
                &[
                    crate::logging::field("proxy_id", &px.id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?;

    let cfg = tunnels::get_cf_remote_config(db.conn(), CF_REMOTE_OWNER_PROXY, &px.id)
        .map_err(map_storage_err)?
        .unwrap_or_else(|| {
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_PROXY, &px.id)
        });

    let hostname = cfg.composed_hostname().or(stored_hostname);

    let token_extracted = read_optional_secret_utf8(
        state,
        db.conn(),
        SecretOwnerType::ProxyInstance,
        &px.id,
        SECRET_TUNNEL_TOKEN,
        "proxy tunnel token",
    )?
    .and_then(|s| extract_ids_from_tunnel_token(&s));

    let global_cf = tunnels::get_cf_global_settings(db.conn()).map_err(map_storage_err)?;

    let (account_id, account_id_source) = if let Some(ref a) = global_cf.account_id {
        (Some(a.clone()), "global")
    } else if let Some(ref a) = cfg.account_id {
        (Some(a.clone()), "explicit")
    } else if let Some((ref a, _)) = token_extracted {
        (Some(a.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let (tunnel_id, tunnel_id_source) = if let Some(ref t) = global_cf.tunnel_id {
        (Some(t.clone()), "global")
    } else if let Some(ref t) = cfg.tunnel_id {
        (Some(t.clone()), "explicit")
    } else if let Some(ref pt) = proxy_tun_id {
        (Some(pt.clone()), "proxy_tunnel")
    } else if let Some((_, ref t)) = token_extracted {
        (Some(t.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let override_tok = read_optional_secret_utf8(
        state,
        db.conn(),
        SecretOwnerType::ProxyInstance,
        &px.id,
        CF_API_TOKEN_SECRET_NAME,
        "proxy Cloudflare API token override",
    )?
    .filter(|s| !s.trim().is_empty());

    let global_tok = read_optional_secret_utf8(
        state,
        db.conn(),
        SecretOwnerType::Tunnel,
        CF_GLOBAL_SECRET_OWNER_ID,
        CF_API_TOKEN_SECRET_NAME,
        "global Cloudflare API token",
    )?
    .filter(|s| !s.trim().is_empty());

    let has_override_api_token = override_tok.is_some();
    let has_global_api_token = global_tok.is_some();
    let api_token = override_tok.or(global_tok);

    let effective_port = cfg
        .origin_port_override
        .or(live_port)
        .or_else(|| px.preferred_port.and_then(|p| u16::try_from(p).ok()));
    let effective_service_url =
        effective_port.map(|p| format_origin_service_url(&cfg.origin_scheme, &cfg.origin_host, p));

    Ok(ResolvedOwnerContext {
        owner_type: CF_REMOTE_OWNER_PROXY,
        owner_id: px.id,
        provider,
        hostname,
        allows_public_auth,
        cfg,
        account_id,
        account_id_source,
        tunnel_id,
        tunnel_id_source,
        effective_port,
        effective_service_url,
        has_override_api_token,
        has_global_api_token,
        api_token,
    })
}

// ---------------------------------------------------------------- Request Body & Save Helper

pub(crate) fn collect_known_studio_owners(
    conn: &rusqlite::Connection,
) -> Result<Vec<KnownStudioOwner>, ApiError> {
    let remote_cfgs = tunnels::list_cf_remote_configs(conn).map_err(map_storage_err)?;
    let mut out = Vec::new();
    for c in remote_cfgs {
        let Some(host) = c.composed_hostname().or(c.last_synced_hostname.clone()) else {
            continue;
        };
        let owner_name = match c.owner_type.as_str() {
            CF_REMOTE_OWNER_WORKSPACE => workspaces::get(conn, &c.owner_id)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "database error",
                    )
                })?
                .map(|w| w.title)
                .unwrap_or_else(|| c.owner_id.clone()),
            CF_REMOTE_OWNER_PROXY => proxy_repo::get_proxy(conn, &c.owner_id)
                .map_err(map_proxy_err)?
                .map(|p| p.slug)
                .unwrap_or_else(|| c.owner_id.clone()),
            CF_REMOTE_OWNER_TUNNEL_HOST => tunnel_hosts::get_tunnel_host(conn, &c.owner_id)
                .map_err(|e| {
                    ApiError::owned(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        e.to_string(),
                    )
                })?
                .map(|th| format!("Tunnel Host: {}", th.label))
                .unwrap_or_else(|| format!("Tunnel Host: {}", c.owner_id)),
            _ => c.owner_id.clone(),
        };
        out.push(KnownStudioOwner {
            owner_type: c.owner_type,
            owner_id: c.owner_id,
            owner_name,
            hostname: host,
        });
    }
    Ok(out)
}
