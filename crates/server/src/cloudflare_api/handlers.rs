//! Control Plane Axum handlers, secret persistence, background port auto-sync,
//! and orphan route cleanup for Cloudflare Remote Tunnels.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::client::{
    CleanupExecutionSpec, CloudflareCleanupOutcome, CloudflareDiscoveredRoute,
    CloudflareSyncOutcome, CloudflareZoneOption, SyncExecutionSpec, cf_json_request,
    execute_cloudflare_cleanup, execute_cloudflare_sync, fetch_zones_and_routes_inventory,
    find_matching_zone_id, percent_encode_query_val, probe_global_cf_status,
    verify_tunnel_config_access,
};
use super::guards::{
    check_hostname_external_conflict, verify_hostname_subdomain_safety_without_dns,
    verify_least_privilege_api_token, verify_loopback_service_url,
};
use super::{
    CfWireError, ResolvedOwnerContext, collect_known_studio_owners, format_origin_service_url,
    managed_dns_comment, map_proxy_err, map_storage_err, resolve_cf_endpoint,
    resolve_proxy_context, resolve_workspace_context,
};
use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::proxy_hub as proxy_repo;
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnels::{
    self, CF_API_TOKEN_SECRET_NAME, CF_GLOBAL_SECRET_OWNER_ID, CF_REMOTE_OWNER_PROXY,
    CF_REMOTE_OWNER_WORKSPACE, CloudflareRemoteTunnelConfig, TunnelConfig,
    normalize_loopback_origin_host, validate_cf_subdomain, validate_cf_zone_name,
};

#[derive(Debug, Deserialize)]
pub struct CloudflareRemotePutBody {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub subdomain: Option<String>,
    #[serde(default)]
    pub zone_name: Option<String>,
    #[serde(default = "default_scheme")]
    pub origin_scheme: String,
    #[serde(default = "default_origin_host")]
    pub origin_host: String,
    #[serde(default)]
    pub origin_port_override: Option<u16>,
    #[serde(default = "default_true")]
    pub auto_sync_port: bool,
    #[serde(default = "default_true")]
    pub manage_dns: bool,
    #[serde(default = "default_true")]
    pub dns_proxied: bool,
    #[serde(default = "default_ttl")]
    pub dns_ttl: u32,
    #[serde(default)]
    pub connect_timeout_secs: Option<u32>,
    #[serde(default)]
    pub tls_timeout_secs: Option<u32>,
    #[serde(default)]
    pub tcp_keep_alive_secs: Option<u32>,
    #[serde(default)]
    pub keep_alive_timeout_secs: Option<u32>,
    #[serde(default)]
    pub keep_alive_connections: Option<u32>,
    #[serde(default)]
    pub http_host_header: Option<String>,
    #[serde(default)]
    pub no_tls_verify: bool,
    #[serde(default)]
    pub no_happy_eyeballs: bool,
    /// Write-only Cloudflare API Token (never returned in GET).
    #[serde(default)]
    pub api_token: Option<String>,
    /// When true, stores `api_token` as the shared instance-global default (`__global__`);
    /// when false, stores it as an owner-specific override.
    #[serde(default = "default_true")]
    pub save_token_as_global: bool,
    #[serde(default)]
    pub clear_override_api_token: bool,
    #[serde(default)]
    pub clear_global_api_token: bool,
}

fn default_scheme() -> String {
    "http".into()
}
fn default_origin_host() -> String {
    mcp_studio_core::DEFAULT_BIND_HOST.into()
}
fn default_true() -> bool {
    true
}
fn default_ttl() -> u32 {
    1
}

// Persists remote tunnel settings, AEAD secrets, and audit trail in one validated boundary.
#[allow(clippy::too_many_arguments)]
async fn persist_remote_config_and_secrets(
    state: &SharedState,
    owner_type: &'static str,
    owner_id: &str,
    secret_owner_type: SecretOwnerType,
    existing_ctx: &ResolvedOwnerContext,
    body: &CloudflareRemotePutBody,
    user_id: i64,
    now: i64,
) -> Result<(), ApiError> {
    // Pre-validate subdomain & loopback host before any network call
    let clean_sub = match body.subdomain.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw_sub) => Some(validate_cf_subdomain(raw_sub).map_err(map_storage_err)?),
    };
    let clean_zone = match body.zone_name.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw_zone) => Some(validate_cf_zone_name(raw_zone).map_err(map_storage_err)?),
    };
    normalize_loopback_origin_host(&body.origin_host).map_err(map_storage_err)?;

    let resolved_acc = body
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing_ctx.account_id.clone());
    let resolved_tun = body
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing_ctx.tunnel_id.clone());

    // Verify any newly supplied API Token OUTSIDE the SQLite lock!
    // Over-privileged tokens are rejected BEFORE touching `secrets`.
    let new_token = body
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref tok) = new_token {
        let (api_base, policy) = resolve_cf_endpoint(state);
        let acc_for_probe = resolved_acc.clone();
        let tok_clone = tok.clone();
        tokio::task::spawn_blocking(move || {
            verify_least_privilege_api_token(
                &api_base,
                &tok_clone,
                acc_for_probe.as_deref(),
                policy,
            )
        })
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Cloudflare token verification worker failed",
            )
        })?
        .map_err(CfWireError::into_api_error)?;
    }

    // Immediate rejection when selecting a hostname/zone used externally outside MCP Studio
    if let (Some(sub), Some(zname)) = (clean_sub.as_deref(), clean_zone.as_deref()) {
        let target_host = format!("{sub}.{zname}");
        let effective_tok = new_token.clone().or_else(|| existing_ctx.api_token.clone());
        let known_owners = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            collect_known_studio_owners(db.conn())?
        };
        if let Some(tok_for_check) = effective_tok {
            let (api_base, policy) = resolve_cf_endpoint(state);
            let acc_c = resolved_acc.clone();
            let tun_c = resolved_tun.clone();
            let zid_c = body.zone_id.clone();
            let zname_c = zname.to_string();
            let host_c = target_host.clone();
            let otype = owner_type;
            let oid = owner_id.to_string();
            tokio::task::spawn_blocking(move || {
                check_hostname_external_conflict(
                    &api_base,
                    &tok_for_check,
                    acc_c.as_deref(),
                    tun_c.as_deref(),
                    zid_c.as_deref(),
                    &zname_c,
                    &host_c,
                    otype,
                    &oid,
                    &known_owners,
                    policy,
                )
            })
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Cloudflare route ownership check worker failed",
                )
            })?
            .map_err(CfWireError::into_api_error)?;
        }
    }

    let cfg = CloudflareRemoteTunnelConfig {
        owner_type: owner_type.to_string(),
        owner_id: owner_id.to_string(),
        account_id: body.account_id.clone(),
        tunnel_id: body.tunnel_id.clone(),
        zone_id: body.zone_id.clone(),
        subdomain: body.subdomain.clone(),
        zone_name: body.zone_name.clone(),
        origin_scheme: body.origin_scheme.clone(),
        origin_host: body.origin_host.clone(),
        origin_port_override: body.origin_port_override,
        auto_sync_port: body.auto_sync_port,
        manage_dns: body.manage_dns,
        dns_proxied: body.dns_proxied,
        dns_ttl: body.dns_ttl,
        connect_timeout_secs: body.connect_timeout_secs,
        tls_timeout_secs: body.tls_timeout_secs,
        tcp_keep_alive_secs: body.tcp_keep_alive_secs,
        keep_alive_timeout_secs: body.keep_alive_timeout_secs,
        keep_alive_connections: body.keep_alive_connections,
        http_host_header: body.http_host_header.clone(),
        no_tls_verify: body.no_tls_verify,
        no_happy_eyeballs: body.no_happy_eyeballs,
        last_synced_at: None,
        last_synced_service: None,
        last_synced_hostname: None,
        last_sync_status: "never".into(),
        last_sync_error: None,
        updated_at: now,
    };

    let mut workspace_tunnel_updated = false;
    let db_res: Result<(), ApiError> = (|| {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let saved_cfg =
            tunnels::upsert_cf_remote_config(db.conn(), &cfg, now).map_err(map_storage_err)?;

        // Auto-propagate `[subdomain].[zone_name]` to the owner's primary tunnel hostname
        if let Some(composed) = saved_cfg.composed_hostname() {
            if owner_type == CF_REMOTE_OWNER_WORKSPACE {
                let existing_tun =
                    tunnels::get_config(db.conn(), owner_id).map_err(map_storage_err)?;
                let next_tun = match existing_tun {
                    Some(mut t) => {
                        t.provider = "cloudflare".into();
                        t.hostname = Some(composed);
                        t.public_url = None;
                        t.updated_at = now;
                        t
                    }
                    None => TunnelConfig {
                        workspace_id: owner_id.to_string(),
                        provider: "cloudflare".into(),
                        hostname: Some(composed),
                        public_url: None,
                        command: None,
                        auto_start: false,
                        health_path: "/health".into(),
                        trusted_proxy_cidrs_json: "[]".into(),
                        verify_public_url: false,
                        cf_access_team_domain: None,
                        cf_access_aud: None,
                        cf_access_jwks_url: None,
                        updated_at: now,
                    },
                };
                tunnels::upsert_config(db.conn(), &next_tun, now).map_err(map_storage_err)?;
                workspace_tunnel_updated = true;
            } else if owner_type == CF_REMOTE_OWNER_PROXY {
                let existing_px_tun =
                    proxy_repo::get_tunnel(db.conn(), owner_id).map_err(map_proxy_err)?;
                let tun_id_to_keep = saved_cfg.tunnel_id.as_deref().or_else(|| {
                    existing_px_tun
                        .as_ref()
                        .and_then(|t| t.tunnel_id.as_deref())
                });
                proxy_repo::upsert_tunnel(
                    db.conn(),
                    owner_id,
                    "cloudflare",
                    Some(&composed),
                    tun_id_to_keep,
                    now,
                )
                .map_err(map_proxy_err)?;
            }
        }

        if body.clear_override_api_token {
            secrets::delete_secret(
                db.conn(),
                secret_owner_type,
                owner_id,
                CF_API_TOKEN_SECRET_NAME,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to clear override Cloudflare API token",
                )
            })?;
        }
        if body.clear_global_api_token {
            secrets::delete_secret(
                db.conn(),
                SecretOwnerType::Tunnel,
                CF_GLOBAL_SECRET_OWNER_ID,
                CF_API_TOKEN_SECRET_NAME,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to clear global Cloudflare API token",
                )
            })?;
        }

        if let Some(ref raw_tok) = new_token {
            let kv = secrets::current_key_version(db.conn()).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to read current key_version",
                )
            })?;
            let (target_owner_type, target_owner_id) = if body.save_token_as_global {
                (SecretOwnerType::Tunnel, CF_GLOBAL_SECRET_OWNER_ID)
            } else {
                (secret_owner_type, owner_id)
            };
            secrets::put_secret(
                db.conn(),
                &state.runtime.master_key.key,
                kv,
                target_owner_type,
                target_owner_id,
                CF_API_TOKEN_SECRET_NAME,
                raw_tok.as_bytes(),
                now,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to store encrypted Cloudflare API token",
                )
            })?;
        }

        let uid = user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "tunnel.cloudflare_remote.update",
            Some(owner_type),
            Some(owner_id),
            now,
        );
        Ok(())
    })();
    if workspace_tunnel_updated {
        state.runtime.invalidate_workspace_meta(owner_id);
    }
    db_res
}

fn validate_ready_for_sync(
    ctx: &ResolvedOwnerContext,
    api_base_url: &str,
    ssrf_policy: SsrfPolicy,
) -> Result<SyncExecutionSpec, ApiError> {
    if ctx.provider != "cloudflare" {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_provider",
            "switch Tunnel Provider to 'cloudflare' before syncing to Cloudflare API",
        ));
    }
    if !ctx.allows_public_auth {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "public_requires_auth",
            "public exposure requires bearer/oauth authentication (or passthrough confirmation on proxy)",
        ));
    }
    let hostname = ctx.hostname.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_hostname",
            "enter a dedicated Subdomain and select a Domain first before syncing to Cloudflare",
        )
    })?;
    verify_hostname_subdomain_safety_without_dns(&hostname, &ctx.cfg)
        .map_err(CfWireError::into_api_error)?;
    let api_token = ctx.api_token.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "Cloudflare API Token is not configured yet",
        )
    })?;
    let account_id = ctx.account_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_account_id",
            "Cloudflare Account ID could not be resolved; paste a TUNNEL_TOKEN or enter Account ID explicitly",
        )
    })?;
    let tunnel_id = ctx.tunnel_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_tunnel_id",
            "Cloudflare Tunnel ID could not be resolved; paste a TUNNEL_TOKEN or enter Tunnel ID explicitly",
        )
    })?;
    let service_url = ctx.effective_service_url.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_origin_port",
            "no active or preferred listener port is set yet; start the listener or enter a Port Override",
        )
    })?;
    verify_loopback_service_url(&service_url, &ctx.cfg).map_err(CfWireError::into_api_error)?;

    Ok(SyncExecutionSpec {
        api_base_url: api_base_url.to_string(),
        ssrf_policy,
        api_token,
        account_id,
        tunnel_id,
        hostname,
        service_url,
        cfg: ctx.cfg.clone(),
    })
}

pub(super) async fn run_sync_and_record(
    state: &SharedState,
    ctx: ResolvedOwnerContext,
    api_base_url: &str,
    ssrf_policy: SsrfPolicy,
    actor_user_id: Option<i64>,
) -> Result<CloudflareSyncOutcome, ApiError> {
    let spec = validate_ready_for_sync(&ctx, api_base_url, ssrf_policy)?;
    let owner_type = ctx.owner_type;
    let owner_id = ctx.owner_id.clone();

    let sync_res = tokio::task::spawn_blocking(move || execute_cloudflare_sync(&spec))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Cloudflare sync background worker failed",
            )
        })?;

    let finished_now = now_ms();
    match sync_res {
        Ok(outcome) => {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = tunnels::record_cf_remote_sync_outcome(
                db.conn(),
                owner_type,
                &owner_id,
                outcome.zone_id.as_deref(),
                "synced",
                Some(&outcome.service_url),
                Some(&outcome.hostname),
                None,
                finished_now,
            ) {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to persist Cloudflare sync outcome",
                    &[field("owner_id", &owner_id), field("error", &e.to_string())],
                );
            }
            let actor_type = if actor_user_id.is_some() {
                "user"
            } else {
                "system"
            };
            let uid_str = actor_user_id.map(|u| u.to_string());
            audit_conn_target(
                &state.control.logger,
                db.conn(),
                actor_type,
                uid_str.as_deref(),
                "tunnel.cloudflare_remote.sync",
                Some(owner_type),
                Some(&owner_id),
                finished_now,
            );
            Ok(outcome)
        }
        Err(wire_err) => {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = tunnels::record_cf_remote_sync_outcome(
                db.conn(),
                owner_type,
                &owner_id,
                None,
                "error",
                None,
                None,
                Some(&wire_err.message),
                finished_now,
            ) {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to persist Cloudflare sync error outcome",
                    &[field("owner_id", &owner_id), field("error", &e.to_string())],
                );
            }
            Err(wire_err.into_api_error())
        }
    }
}

async fn list_zones_for_context(
    state: &SharedState,
    ctx: &ResolvedOwnerContext,
) -> Result<(Vec<CloudflareZoneOption>, Vec<CloudflareDiscoveredRoute>), ApiError> {
    let api_token = ctx.api_token.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "save a least-privilege Cloudflare API Token first to load your authorized domains",
        )
    })?;
    let account_id = ctx.account_id.clone();
    let tunnel_id = ctx.tunnel_id.clone();
    let owner_type = ctx.owner_type;
    let owner_id = ctx.owner_id.clone();
    let known_owners = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        collect_known_studio_owners(db.conn())?
    };
    let (api_base, policy) = resolve_cf_endpoint(state);
    tokio::task::spawn_blocking(move || {
        fetch_zones_and_routes_inventory(
            &api_base,
            &api_token,
            account_id.as_deref(),
            tunnel_id.as_deref(),
            owner_type,
            &owner_id,
            &known_owners,
            policy,
        )
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Cloudflare zone listing worker failed",
        )
    })?
    .map_err(CfWireError::into_api_error)
}

// ---------------------------------------------------------------- Live Port Auto-Sync Hooks (T-36.3)

pub fn maybe_spawn_auto_sync_workspace_port(
    state: SharedState,
    workspace_id: String,
    actual_port: u16,
) {
    let (api_base, policy) = resolve_cf_endpoint(&state);
    maybe_spawn_auto_sync_workspace_port_with_endpoint(
        state,
        workspace_id,
        actual_port,
        &api_base,
        policy,
    );
}

pub(crate) fn maybe_spawn_auto_sync_workspace_port_with_endpoint(
    state: SharedState,
    workspace_id: String,
    actual_port: u16,
    api_base: &str,
    policy: SsrfPolicy,
) {
    let Ok(mut ctx) = resolve_workspace_context(&state, &workspace_id) else {
        return;
    };
    if ctx.provider != "cloudflare"
        || !ctx.cfg.auto_sync_port
        || ctx.cfg.origin_port_override.is_some()
        || !ctx.allows_public_auth
        || ctx.api_token.is_none()
        || ctx.account_id.is_none()
        || ctx.tunnel_id.is_none()
    {
        return;
    }
    let Some(ref hostname) = ctx.hostname else {
        return;
    };
    let desired_service =
        format_origin_service_url(&ctx.cfg.origin_scheme, &ctx.cfg.origin_host, actual_port);
    if ctx.cfg.last_sync_status == "synced"
        && ctx.cfg.last_synced_service.as_deref() == Some(desired_service.as_str())
        && ctx.cfg.last_synced_hostname.as_deref() == Some(hostname.as_str())
    {
        return;
    }
    ctx.effective_port = Some(actual_port);
    ctx.effective_service_url = Some(desired_service);
    let base_owned = api_base.to_string();
    tokio::spawn(async move {
        if let Err(e) = run_sync_and_record(&state, ctx, &base_owned, policy, None).await {
            state.control.logger.warn(
                "auto-sync of workspace port to Cloudflare Tunnel failed",
                &[
                    field("workspace_id", &workspace_id),
                    field("code", e.code()),
                    field("error", e.message()),
                ],
            );
        }
    });
}

pub fn maybe_spawn_auto_sync_proxy_port(state: SharedState, proxy_id: String, actual_port: u16) {
    let Ok(mut ctx) = resolve_proxy_context(&state, &proxy_id) else {
        return;
    };
    if ctx.provider != "cloudflare"
        || !ctx.cfg.auto_sync_port
        || ctx.cfg.origin_port_override.is_some()
        || !ctx.allows_public_auth
        || ctx.api_token.is_none()
        || ctx.account_id.is_none()
        || ctx.tunnel_id.is_none()
    {
        return;
    }
    let Some(ref hostname) = ctx.hostname else {
        return;
    };
    let desired_service =
        format_origin_service_url(&ctx.cfg.origin_scheme, &ctx.cfg.origin_host, actual_port);
    if ctx.cfg.last_sync_status == "synced"
        && ctx.cfg.last_synced_service.as_deref() == Some(desired_service.as_str())
        && ctx.cfg.last_synced_hostname.as_deref() == Some(hostname.as_str())
    {
        return;
    }
    ctx.effective_port = Some(actual_port);
    ctx.effective_service_url = Some(desired_service);
    let (api_base, policy) = resolve_cf_endpoint(&state);
    tokio::spawn(async move {
        if let Err(e) = run_sync_and_record(&state, ctx, &api_base, policy, None).await {
            state.control.logger.warn(
                "auto-sync of proxy port to Cloudflare Tunnel failed",
                &[
                    field("proxy_id", &proxy_id),
                    field("code", e.code()),
                    field("error", e.message()),
                ],
            );
        }
    });
}

// ---------------------------------------------------------------- Global Cloudflare Settings

#[derive(Debug, Deserialize)]
pub struct CloudflareGlobalPutBody {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub clear_api_token: bool,
}

async fn build_global_cf_status_payload(state: &SharedState) -> Result<Value, ApiError> {
    let (global, raw_token, sync_targets) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let global = tunnels::get_cf_global_settings(db.conn()).map_err(map_storage_err)?;
        let raw_token = secrets::get_secret(
            db.conn(),
            &state.runtime.master_key.key,
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
        )
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("failed to read global Cloudflare API token: {e}"),
            )
        })?
        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
        .filter(|s| !s.trim().is_empty());

        let remote_targets =
            tunnels::list_cf_remote_sync_targets(db.conn()).map_err(map_storage_err)?;
        let targets: Vec<Value> = remote_targets
            .into_iter()
            .map(|t| {
                json!({
                    "owner_type": t.owner_type,
                    "owner_id": t.owner_id,
                    "owner_name": t.owner_name,
                    "provider": t.provider,
                    "hostname": t.hostname,
                    "last_sync_status": t.last_sync_status,
                    "last_synced_service": t.last_synced_service,
                    "last_synced_hostname": t.last_synced_hostname,
                    "last_sync_error": t.last_sync_error,
                    "last_synced_at": t.last_synced_at,
                })
            })
            .collect();
        (global, raw_token, targets)
    };

    let has_api_token = raw_token.is_some();
    let (api_base, policy) = resolve_cf_endpoint(state);
    let acc_clone = global.account_id.clone();
    let tun_clone = global.tunnel_id.clone();
    let verification = tokio::task::spawn_blocking(move || {
        probe_global_cf_status(
            &api_base,
            raw_token.as_deref(),
            acc_clone.as_deref(),
            tun_clone.as_deref(),
            policy,
        )
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Cloudflare status verification worker failed",
        )
    })?;

    Ok(json!({
        "account_id": global.account_id,
        "tunnel_id": global.tunnel_id,
        "has_api_token": has_api_token,
        "updated_at": global.updated_at,
        "verification": verification,
        "sync_targets": sync_targets,
    }))
}

/// `GET /api/v1/system/cloudflare`
pub async fn global_cf_settings_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let data = build_global_cf_status_payload(&state).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `POST /api/v1/system/cloudflare/verify`
pub async fn global_cf_settings_verify(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let data = build_global_cf_status_payload(&state).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `PUT /api/v1/system/cloudflare`
pub async fn global_cf_settings_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloudflareGlobalPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let clean_acc = body
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_tun = body
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let new_token = body
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let existing_token = if new_token.is_none() && !body.clear_api_token {
        let db = mcp_studio_core::lock(&state.runtime.db);
        secrets::get_secret(
            db.conn(),
            &state.runtime.master_key.key,
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
        )
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("failed to read global Cloudflare API token: {e}"),
            )
        })?
        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
    } else {
        None
    };

    let effective_token = new_token.clone().or(existing_token);
    if let Some(tok_to_check) = effective_token {
        let (api_base, policy) = resolve_cf_endpoint(&state);
        let acc_probe = clean_acc.clone();
        let tun_probe = clean_tun.clone();
        tokio::task::spawn_blocking(move || -> Result<(), CfWireError> {
            verify_least_privilege_api_token(
                &api_base,
                &tok_to_check,
                acc_probe.as_deref(),
                policy,
            )?;
            if let (Some(acc), Some(tun)) = (acc_probe.as_deref(), tun_probe.as_deref()) {
                verify_tunnel_config_access(&api_base, &tok_to_check, acc, tun, policy)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Cloudflare token verification worker failed",
            )
        })?
        .map_err(CfWireError::into_api_error)?;
    }

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        tunnels::upsert_cf_global_settings(
            db.conn(),
            clean_acc.as_deref(),
            clean_tun.as_deref(),
            now,
        )
        .map_err(map_storage_err)?;

        if body.clear_api_token {
            secrets::delete_secret(
                db.conn(),
                SecretOwnerType::Tunnel,
                CF_GLOBAL_SECRET_OWNER_ID,
                CF_API_TOKEN_SECRET_NAME,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to clear global Cloudflare API token",
                )
            })?;
        }
        if let Some(ref raw_tok) = new_token {
            let kv = secrets::current_key_version(db.conn()).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to read current key_version",
                )
            })?;
            secrets::put_secret(
                db.conn(),
                &state.runtime.master_key.key,
                kv,
                SecretOwnerType::Tunnel,
                CF_GLOBAL_SECRET_OWNER_ID,
                CF_API_TOKEN_SECRET_NAME,
                raw_tok.as_bytes(),
                now,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to store encrypted global Cloudflare API token",
                )
            })?;
        }

        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "tunnel.cloudflare_global.update",
            Some("system"),
            Some(CF_GLOBAL_SECRET_OWNER_ID),
            now,
        );
    }

    let data = build_global_cf_status_payload(&state).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

// ---------------------------------------------------------------- HTTP Handlers (Workspaces & Proxies)

/// `GET /api/v1/workspaces/{id}/tunnel/cloudflare`
pub async fn workspace_cf_remote_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_workspace_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `GET /api/v1/workspaces/{id}/tunnel/cloudflare/zones`
pub async fn workspace_cf_remote_zones(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_workspace_context(&state, &id)?;
    let (zones, routes) = list_zones_for_context(&state, &ctx).await?;
    Ok(Json(json!({ "data": { "zones": zones, "routes": routes } })).into_response())
}

/// `PUT /api/v1/workspaces/{id}/tunnel/cloudflare`
pub async fn workspace_cf_remote_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloudflareRemotePutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let existing_ctx = resolve_workspace_context(&state, &id)?;
    persist_remote_config_and_secrets(
        &state,
        CF_REMOTE_OWNER_WORKSPACE,
        &id,
        SecretOwnerType::Tunnel,
        &existing_ctx,
        &body,
        auth.user_id,
        now,
    )
    .await?;
    let ctx = resolve_workspace_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `POST /api/v1/workspaces/{id}/tunnel/cloudflare/sync`
pub async fn workspace_cf_remote_sync(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_workspace_context(&state, &id)?;
    let (api_base, policy) = resolve_cf_endpoint(&state);
    let outcome = run_sync_and_record(&state, ctx, &api_base, policy, Some(auth.user_id)).await?;
    let verify_now = now_ms();
    let st_bg = state.clone();
    let ws_bg = id.clone();
    let verify_outcome = match tokio::task::spawn_blocking(move || {
        st_bg.control.tunnels.verify(&st_bg, &ws_bg, verify_now)
    })
    .await
    {
        Ok(Ok(v)) => Some(v),
        Ok(Err(err)) => {
            state.control.logger.warn(
                "post-sync workspace DNS/health verification failed",
                &[
                    field("workspace_id", &id),
                    field("code", err.code),
                    field("error", &err.message),
                ],
            );
            None
        }
        Err(join_err) => {
            state.control.logger.warn(
                "post-sync workspace verify worker failed",
                &[
                    field("workspace_id", &id),
                    field("error", &join_err.to_string()),
                ],
            );
            None
        }
    };
    let refreshed = resolve_workspace_context(&state, &id)?;
    Ok(Json(json!({
        "data": {
            "sync": outcome,
            "remote": refreshed.to_view_json(),
            "verify": verify_outcome,
        }
    }))
    .into_response())
}

/// `GET /api/v1/proxies/{id}/tunnel/cloudflare`
pub async fn proxy_cf_remote_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_proxy_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `GET /api/v1/proxies/{id}/tunnel/cloudflare/zones`
pub async fn proxy_cf_remote_zones(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_proxy_context(&state, &id)?;
    let (zones, routes) = list_zones_for_context(&state, &ctx).await?;
    Ok(Json(json!({ "data": { "zones": zones, "routes": routes } })).into_response())
}

/// `PUT /api/v1/proxies/{id}/tunnel/cloudflare`
pub async fn proxy_cf_remote_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloudflareRemotePutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let existing_ctx = resolve_proxy_context(&state, &id)?;
    persist_remote_config_and_secrets(
        &state,
        CF_REMOTE_OWNER_PROXY,
        &id,
        SecretOwnerType::ProxyInstance,
        &existing_ctx,
        &body,
        auth.user_id,
        now,
    )
    .await?;
    let ctx = resolve_proxy_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `POST /api/v1/proxies/{id}/tunnel/cloudflare/sync`
pub async fn proxy_cf_remote_sync(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_proxy_context(&state, &id)?;
    let (api_base, policy) = resolve_cf_endpoint(&state);
    let outcome = run_sync_and_record(&state, ctx, &api_base, policy, Some(auth.user_id)).await?;
    let verify_now = now_ms();
    let st_bg = state.clone();
    let px_bg = id.clone();
    let verify_outcome = match tokio::task::spawn_blocking(move || {
        st_bg
            .control
            .proxy_hub
            .verify_tunnel(&st_bg, &px_bg, verify_now)
    })
    .await
    {
        Ok(Ok(v)) => Some(v),
        Ok(Err(err)) => {
            state.control.logger.warn(
                "post-sync proxy DNS/health verification failed",
                &[
                    field("proxy_id", &id),
                    field("code", err.code),
                    field("error", &err.message),
                ],
            );
            None
        }
        Err(join_err) => {
            state.control.logger.warn(
                "post-sync proxy verify worker failed",
                &[
                    field("proxy_id", &id),
                    field("error", &join_err.to_string()),
                ],
            );
            None
        }
    };
    let refreshed = resolve_proxy_context(&state, &id)?;
    Ok(Json(json!({
        "data": {
            "sync": outcome,
            "remote": refreshed.to_view_json(),
            "verify": verify_outcome,
        }
    }))
    .into_response())
}

#[derive(Debug, Deserialize)]
pub struct CleanupOrphanRouteBody {
    pub hostname: String,
    #[serde(default)]
    pub zone_id: Option<String>,
}

/// Snapshot the remote Cloudflare state for a proxy BEFORE local SQLite deletion removes
/// `cloudflare_remote_tunnel_config` and per-proxy secrets. Returns `None` if the proxy
/// never synced a remote Cloudflare hostname or has no API token configured.
pub fn prepare_proxy_cloudflare_cleanup(
    state: &SharedState,
    proxy_id: &str,
) -> Option<CleanupExecutionSpec> {
    let ctx = resolve_proxy_context(state, proxy_id).ok()?;
    let hostname = ctx
        .cfg
        .last_synced_hostname
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())?
        .to_ascii_lowercase();
    let api_token = ctx.api_token?;
    let (api_base_url, ssrf_policy) = resolve_cf_endpoint(state);
    Some(CleanupExecutionSpec {
        api_base_url,
        api_token,
        account_id: ctx.account_id,
        tunnel_id: ctx.tunnel_id,
        zone_id: ctx.cfg.zone_id,
        hostname,
        expected_dns_comment: managed_dns_comment(CF_REMOTE_OWNER_PROXY, &ctx.owner_id),
        manage_dns: ctx.cfg.manage_dns,
        ssrf_policy,
    })
}

/// Execute best-effort Cloudflare remote cleanup after local proxy deletion.
/// Failures are logged and surfaced in the returned JSON object without blocking deletion.
pub(crate) async fn run_cloudflare_cleanup_report(
    state: &SharedState,
    owner_type: &str,
    owner_id: &str,
    spec: CleanupExecutionSpec,
) -> Value {
    let hostname = spec.hostname.clone();
    let res = tokio::task::spawn_blocking(move || execute_cloudflare_cleanup(&spec)).await;
    match res {
        Ok(Ok(outcome)) => {
            state.control.logger.info(
                "cloudflare remote cleanup completed",
                &[
                    field("owner_type", owner_type),
                    field("owner_id", owner_id),
                    field("hostname", &outcome.hostname),
                    field("ingress_action", &outcome.ingress_action),
                    field("dns_action", &outcome.dns_action),
                ],
            );
            json!({
                "status": "ok",
                "hostname": outcome.hostname,
                "ingress_action": outcome.ingress_action,
                "dns_action": outcome.dns_action,
                "preserved_sibling_rules": outcome.preserved_sibling_rules,
            })
        }
        Ok(Err(cf_err)) => {
            state.control.logger.warn(
                "cloudflare remote cleanup failed",
                &[
                    field("owner_type", owner_type),
                    field("owner_id", owner_id),
                    field("hostname", &hostname),
                    field("code", cf_err.code),
                    field("error", &cf_err.message),
                ],
            );
            json!({
                "status": "error",
                "hostname": hostname,
                "code": cf_err.code,
                "message": cf_err.message,
            })
        }
        Err(join_err) => {
            state.control.logger.warn(
                "cloudflare remote cleanup worker failed",
                &[
                    field("owner_type", owner_type),
                    field("owner_id", owner_id),
                    field("hostname", &hostname),
                    field("error", &join_err.to_string()),
                ],
            );
            json!({
                "status": "error",
                "hostname": hostname,
                "code": "internal_error",
                "message": "Cloudflare cleanup worker failed",
            })
        }
    }
}

pub async fn run_proxy_cloudflare_cleanup(
    state: &SharedState,
    proxy_id: &str,
    spec: CleanupExecutionSpec,
) -> Value {
    run_cloudflare_cleanup_report(state, CF_REMOTE_OWNER_PROXY, proxy_id, spec).await
}

#[derive(Debug, Clone)]
pub(crate) struct CloudflareCreds {
    pub(crate) api_token: Option<String>,
    pub(crate) account_id: Option<String>,
    pub(crate) tunnel_id: Option<String>,
}

pub(crate) async fn cleanup_orphan_with_creds(
    state: &SharedState,
    owner_type: &'static str,
    owner_id: &str,
    creds: CloudflareCreds,
    body: CleanupOrphanRouteBody,
    actor_user_id: i64,
) -> Result<CloudflareCleanupOutcome, ApiError> {
    let CloudflareCreds {
        api_token,
        account_id,
        tunnel_id,
    } = creds;
    let hostname = body.hostname.trim().trim_matches('.').to_ascii_lowercase();
    if hostname.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "hostname is required",
        ));
    }
    let api_token = api_token.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "save a least-privilege Cloudflare API Token first to clean up orphaned routes",
        )
    })?;
    let known_owners = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        collect_known_studio_owners(db.conn())?
    };
    let (api_base, policy) = resolve_cf_endpoint(state);
    let preferred_zone_id = body.zone_id.clone();
    let self_comment = managed_dns_comment(owner_type, owner_id);
    let hostname_bg = hostname.clone();

    let outcome = tokio::task::spawn_blocking(move || -> Result<CloudflareCleanupOutcome, CfWireError> {
        let base = api_base.trim_end_matches('/');
        let zone_id = find_matching_zone_id(
            base,
            &api_token,
            account_id.as_deref(),
            preferred_zone_id.as_deref(),
            &hostname_bg,
            policy,
        )?
        .ok_or_else(|| {
            CfWireError::new(
                StatusCode::NOT_FOUND,
                "zone_not_found",
                format!("no authorized Cloudflare zone matches '{hostname_bg}'"),
            )
        })?;

        let list_dns_url = format!(
            "{base}/zones/{zone_id}/dns_records?name={}",
            percent_encode_query_val(&hostname_bg)
        );
        let records = cf_json_request("GET", &list_dns_url, &api_token, None, policy)?;
        let arr = records.as_array().cloned().unwrap_or_default();

        let mut verified_orphan_comment: Option<String> = None;
        for rec in &arr {
            let rec_name = rec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .trim_matches('.');
            if !rec_name.eq_ignore_ascii_case(&hostname_bg) {
                continue;
            }
            let rec_type = rec
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if rec_type != "CNAME" {
                continue;
            }
            let rec_comment = rec
                .get("comment")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if rec_comment == self_comment {
                continue;
            }
            let Some(rest) = rec_comment.strip_prefix("managed-by:mcp-studio:") else {
                continue;
            };
            let is_active_owner = known_owners
                .iter()
                .any(|k| format!("{}:{}", k.owner_type, k.owner_id) == rest);
            if !is_active_owner {
                verified_orphan_comment = Some(rec_comment.to_string());
                break;
            }
        }

        let Some(orphan_comment) = verified_orphan_comment else {
            return Err(CfWireError::new(
                StatusCode::CONFLICT,
                "route_not_orphan",
                format!(
                    "'{hostname_bg}' is not an orphaned MCP Studio route (it may be external or still owned by an active workspace, proxy, or tunnel host)"
                ),
            ));
        };

        let spec = CleanupExecutionSpec {
            api_base_url: api_base,
            api_token,
            account_id,
            tunnel_id,
            zone_id: Some(zone_id),
            hostname: hostname_bg,
            expected_dns_comment: orphan_comment,
            manage_dns: true,
            ssrf_policy: policy,
        };
        execute_cloudflare_cleanup(&spec)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Cloudflare orphan cleanup worker failed",
        )
    })?
    .map_err(CfWireError::into_api_error)?;

    let db = mcp_studio_core::lock(&state.runtime.db);
    let uid_str = actor_user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        db.conn(),
        "user",
        Some(uid_str.as_str()),
        "tunnel.cloudflare_remote.cleanup_orphan",
        Some(owner_type),
        Some(owner_id),
        now_ms(),
    );

    Ok(outcome)
}

async fn cleanup_orphan_for_context(
    state: &SharedState,
    ctx: &ResolvedOwnerContext,
    body: CleanupOrphanRouteBody,
    actor_user_id: i64,
) -> Result<CloudflareCleanupOutcome, ApiError> {
    cleanup_orphan_with_creds(
        state,
        ctx.owner_type,
        &ctx.owner_id,
        CloudflareCreds {
            api_token: ctx.api_token.clone(),
            account_id: ctx.account_id.clone(),
            tunnel_id: ctx.tunnel_id.clone(),
        },
        body,
        actor_user_id,
    )
    .await
}

/// `POST /api/v1/workspaces/{id}/tunnel/cloudflare/cleanup-orphan`
pub async fn workspace_cf_remote_cleanup_orphan(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CleanupOrphanRouteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_workspace_context(&state, &id)?;
    let outcome = cleanup_orphan_for_context(&state, &ctx, body, auth.user_id).await?;
    Ok(Json(json!({ "data": outcome })).into_response())
}

/// `POST /api/v1/proxies/{id}/tunnel/cloudflare/cleanup-orphan`
pub async fn proxy_cf_remote_cleanup_orphan(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CleanupOrphanRouteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_proxy_context(&state, &id)?;
    let outcome = cleanup_orphan_for_context(&state, &ctx, body, auth.user_id).await?;
    Ok(Json(json!({ "data": outcome })).into_response())
}

// ---------------------------------------------------------------- Tests
