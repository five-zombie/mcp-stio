//! Control Plane REST API for Global Menu: Standalone Tunnel Host (`#tunnel-hosts`, F41 / FR-16).
//!
//! Manages Cloudflare Remote Tunnel routes decoupled from `workspaces` and `proxy_instances`,
//! reusing the shared instance-global Cloudflare credentials (`0014_cloudflare_global_settings.sql`
//! and AEAD secret `cloudflare_api_token` under `SecretOwnerType::Tunnel` / `"__global__"`),
//! tagging every DNS CNAME record with `managed-by:mcp-studio:tunnel_host:<id>`, and locking
//! origin hosts strictly to loopback with a mandatory manual port (`1..=65535`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::cloudflare_api::{
    CfWireError, CleanupExecutionSpec, CleanupOrphanRouteBody, CloudflareCreds, SyncExecutionSpec,
    check_hostname_external_conflict, cleanup_orphan_with_creds, collect_known_studio_owners,
    execute_cloudflare_sync, fetch_zones_and_routes_inventory, format_origin_service_url,
    managed_dns_comment, map_storage_err, resolve_cf_endpoint, run_cloudflare_cleanup_report,
    verify_hostname_subdomain_safety_without_dns, verify_loopback_service_url,
};
use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::proxy_hub as proxy_repo;
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnel_hosts::{
    self, NewTunnelHost, TunnelHostError, TunnelHostWithConfig, UpdateTunnelHost,
};
use mcp_studio_storage::tunnels::{
    self, CF_API_TOKEN_SECRET_NAME, CF_GLOBAL_SECRET_OWNER_ID, CF_REMOTE_OWNER_PROXY,
    CF_REMOTE_OWNER_TUNNEL_HOST, CF_REMOTE_OWNER_WORKSPACE, CloudflareGlobalSettings,
    CloudflareRemoteTunnelConfig, normalize_loopback_origin_host, validate_cf_subdomain,
    validate_cf_zone_name,
};
use mcp_studio_storage::workspaces;

const SCOPE_TUNNEL_HOST: &str = "tunnel_host";
const SCOPE_ALL_MANAGED: &str = "all_managed";

#[derive(Debug, Deserialize, Default)]
pub struct ListTunnelHostsQuery {
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TunnelHostPutBody {
    pub label: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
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
    #[serde(default, alias = "origin_port_override")]
    pub origin_port: Option<u16>,
    #[serde(default = "default_true")]
    pub manage_dns: bool,
    #[serde(default = "default_true")]
    pub dns_proxied: bool,
    #[serde(default = "default_ttl")]
    pub dns_ttl: u32,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u32,
    #[serde(default = "default_tls_timeout")]
    pub tls_timeout_secs: u32,
    #[serde(default = "default_tcp_keep_alive")]
    pub tcp_keep_alive_secs: u32,
    #[serde(default = "default_keep_alive_timeout")]
    pub keep_alive_timeout_secs: u32,
    #[serde(default = "default_keep_alive_conns")]
    pub keep_alive_connections: u32,
    #[serde(default)]
    pub http_host_header: Option<String>,
    #[serde(default)]
    pub no_tls_verify: bool,
    #[serde(default)]
    pub no_happy_eyeballs: bool,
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
fn default_connect_timeout() -> u32 {
    30
}
fn default_tls_timeout() -> u32 {
    10
}
fn default_tcp_keep_alive() -> u32 {
    30
}
fn default_keep_alive_timeout() -> u32 {
    90
}
fn default_keep_alive_conns() -> u32 {
    100
}

fn map_host_err(e: TunnelHostError) -> ApiError {
    match e {
        TunnelHostError::Invalid(msg) => {
            let code = if msg.contains("origin_port_override") || msg.contains("origin_port") {
                "invalid_origin_port"
            } else {
                "invalid_config"
            };
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, code, msg)
        }
        TunnelHostError::DuplicateSlug => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_slug",
            "a tunnel host with this slug already exists",
        ),
        TunnelHostError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "tunnel host not found")
        }
        TunnelHostError::Tunnel(te) => map_storage_err(te),
        TunnelHostError::Db(de) => ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            de.to_string(),
        ),
    }
}

fn load_global_cf_creds(
    conn: &rusqlite::Connection,
    master_key: &[u8; 32],
) -> Result<(CloudflareGlobalSettings, Option<String>), ApiError> {
    let global = tunnels::get_cf_global_settings(conn).map_err(map_storage_err)?;
    let raw_token = secrets::get_secret(
        conn,
        master_key,
        SecretOwnerType::Tunnel,
        CF_GLOBAL_SECRET_OWNER_ID,
        CF_API_TOKEN_SECRET_NAME,
    )
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret_error",
            "failed to read global Cloudflare API token",
        )
    })?
    .and_then(|bytes| std::str::from_utf8(&bytes).ok().map(str::to_string))
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
    Ok((global, raw_token))
}

fn resolve_account_and_tunnel(
    global: &CloudflareGlobalSettings,
    cfg: &CloudflareRemoteTunnelConfig,
) -> (Option<String>, Option<String>) {
    let acc = global.account_id.clone().or_else(|| cfg.account_id.clone());
    let tun = global.tunnel_id.clone().or_else(|| cfg.tunnel_id.clone());
    (acc, tun)
}

fn build_tunnel_host_item_json(
    entry: &TunnelHostWithConfig,
    global: &CloudflareGlobalSettings,
    has_global_token: bool,
) -> Value {
    let host = &entry.host;
    let cf = &entry.cloudflare;
    let hostname = cf
        .composed_hostname()
        .or_else(|| cf.last_synced_hostname.clone());
    let effective_port = cf.origin_port_override;
    let effective_service_url =
        effective_port.map(|p| format_origin_service_url(&cf.origin_scheme, &cf.origin_host, p));
    let (account_id, tunnel_id) = resolve_account_and_tunnel(global, cf);
    let target_cname = tunnel_id
        .as_deref()
        .map(|tid| format!("{tid}.cfargotunnel.com"));
    let ready = host.enabled
        && hostname.as_deref().is_some_and(|h| !h.is_empty())
        && account_id.is_some()
        && tunnel_id.is_some()
        && effective_service_url.is_some()
        && has_global_token;

    json!({
        "id": host.id,
        "slug": host.slug,
        "label": host.label,
        "description": host.description,
        "enabled": host.enabled,
        "readonly": false,
        "owner_type": CF_REMOTE_OWNER_TUNNEL_HOST,
        "owner_id": host.id,
        "owner_name": format!("Tunnel Host: {}", host.label),
        "hostname": hostname,
        "origin_scheme": cf.origin_scheme,
        "origin_host": cf.origin_host,
        "origin_port": cf.origin_port_override,
        "effective_port": effective_port,
        "effective_service_url": effective_service_url,
        "dns_record_type": "CNAME",
        "dns_target_cname": target_cname,
        "effective_dns_ttl": 1_u32,
        "managed_dns_comment": managed_dns_comment(CF_REMOTE_OWNER_TUNNEL_HOST, &host.id),
        "account_id": account_id,
        "tunnel_id": tunnel_id,
        "api_token_source": if has_global_token { "global" } else { "none" },
        "ready_to_sync": ready,
        "last_sync_status": cf.last_sync_status,
        "last_synced_at": cf.last_synced_at,
        "last_synced_service": cf.last_synced_service,
        "last_synced_hostname": cf.last_synced_hostname,
        "last_sync_error": cf.last_sync_error,
        "created_at": host.created_at,
        "updated_at": host.updated_at,
        "cloudflare": cf,
    })
}

fn build_other_managed_item_json(
    conn: &rusqlite::Connection,
    live_ws_port: Option<u16>,
    live_px_port: Option<u16>,
    cf: &CloudflareRemoteTunnelConfig,
    global: &CloudflareGlobalSettings,
    has_global_token: bool,
) -> Result<Value, ApiError> {
    let (owner_name, enabled, fallback_port) = match cf.owner_type.as_str() {
        CF_REMOTE_OWNER_WORKSPACE => {
            match workspaces::get(conn, &cf.owner_id).map_err(|e| {
                ApiError::owned(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    format!("failed to load workspace '{}': {e}", cf.owner_id),
                )
            })? {
                Some(w) => (
                    w.title,
                    w.enabled,
                    live_ws_port.or_else(|| w.preferred_port.and_then(|p| u16::try_from(p).ok())),
                ),
                None => (cf.owner_id.clone(), false, live_ws_port),
            }
        }
        CF_REMOTE_OWNER_PROXY => {
            match proxy_repo::get_proxy(conn, &cf.owner_id).map_err(|e| {
                ApiError::owned(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    format!("failed to load proxy '{}': {e}", cf.owner_id),
                )
            })? {
                Some(p) => (
                    p.slug,
                    p.enabled,
                    live_px_port
                        .or_else(|| p.preferred_port.and_then(|port| u16::try_from(port).ok())),
                ),
                None => (cf.owner_id.clone(), false, live_px_port),
            }
        }
        _ => (cf.owner_id.clone(), false, None),
    };
    let hostname = cf
        .composed_hostname()
        .or_else(|| cf.last_synced_hostname.clone());
    let effective_port = cf.origin_port_override.or(fallback_port);
    let effective_service_url = effective_port
        .map(|p| format_origin_service_url(&cf.origin_scheme, &cf.origin_host, p))
        .or_else(|| cf.last_synced_service.clone());
    let (account_id, tunnel_id) = resolve_account_and_tunnel(global, cf);
    let target_cname = tunnel_id
        .as_deref()
        .map(|tid| format!("{tid}.cfargotunnel.com"));

    Ok(json!({
        "id": format!("{}:{}", cf.owner_type, cf.owner_id),
        "slug": cf.owner_id,
        "label": owner_name,
        "description": "",
        "enabled": enabled,
        "readonly": true,
        "owner_type": cf.owner_type,
        "owner_id": cf.owner_id,
        "owner_name": owner_name,
        "hostname": hostname,
        "origin_scheme": cf.origin_scheme,
        "origin_host": cf.origin_host,
        "origin_port": cf.origin_port_override,
        "effective_port": effective_port,
        "effective_service_url": effective_service_url,
        "dns_record_type": "CNAME",
        "dns_target_cname": target_cname,
        "effective_dns_ttl": 1_u32,
        "managed_dns_comment": managed_dns_comment(&cf.owner_type, &cf.owner_id),
        "account_id": account_id,
        "tunnel_id": tunnel_id,
        "api_token_source": if has_global_token { "global" } else { "none" },
        "ready_to_sync": false,
        "last_sync_status": cf.last_sync_status,
        "last_synced_at": cf.last_synced_at,
        "last_synced_service": cf.last_synced_service,
        "last_synced_hostname": cf.last_synced_hostname,
        "last_sync_error": cf.last_sync_error,
        "updated_at": cf.updated_at,
        "cloudflare": cf,
    }))
}

fn build_cf_config_from_body(
    owner_id: &str,
    body: &TunnelHostPutBody,
    now: i64,
) -> Result<(CloudflareRemoteTunnelConfig, Option<String>, Option<String>), ApiError> {
    let port = body.origin_port.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin_port",
            "origin_port is required for tunnel_host (1..=65535)",
        )
    })?;
    if port == 0 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin_port",
            "origin_port must be between 1 and 65535",
        ));
    }

    let clean_sub = match body.subdomain.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(validate_cf_subdomain(raw).map_err(|e| {
            ApiError::owned(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_subdomain",
                e.to_string(),
            )
        })?),
    };
    let clean_zone = match body.zone_name.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(validate_cf_zone_name(raw).map_err(map_storage_err)?),
    };
    if clean_sub.is_some() != clean_zone.is_some() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_subdomain",
            "both subdomain and zone_name must be provided together",
        ));
    }

    let origin_host = normalize_loopback_origin_host(&body.origin_host).map_err(|e| {
        ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin_host",
            e.to_string(),
        )
    })?;

    let cfg = CloudflareRemoteTunnelConfig {
        owner_type: CF_REMOTE_OWNER_TUNNEL_HOST.to_string(),
        owner_id: owner_id.to_string(),
        account_id: body.account_id.clone(),
        tunnel_id: body.tunnel_id.clone(),
        zone_id: body.zone_id.clone(),
        subdomain: clean_sub.clone(),
        zone_name: clean_zone.clone(),
        origin_scheme: body.origin_scheme.clone(),
        origin_host,
        origin_port_override: Some(port),
        auto_sync_port: false,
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

    Ok((cfg, clean_sub, clean_zone))
}

async fn validate_hostname_availability(
    state: &SharedState,
    current_owner_id: &str,
    sub: &str,
    zone_name: &str,
    zone_id: Option<&str>,
    creds: CloudflareCreds,
) -> Result<(), ApiError> {
    let CloudflareCreds {
        api_token,
        account_id,
        tunnel_id,
    } = creds;
    let target_host = format!("{sub}.{zone_name}");
    let known_owners = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        collect_known_studio_owners(db.conn())
    };

    // Always reject collisions against other local MCP Studio owners, even without a token.
    if let Some(other) = known_owners.iter().find(|k| {
        k.hostname.eq_ignore_ascii_case(&target_host)
            && !(k.owner_type == CF_REMOTE_OWNER_TUNNEL_HOST && k.owner_id == current_owner_id)
    }) {
        return Err(ApiError::owned(
            StatusCode::CONFLICT,
            "external_resource_protected",
            format!(
                "hostname '{target_host}' is already assigned to MCP Studio {} '{}'; choose a dedicated subdomain",
                other.owner_type, other.owner_name
            ),
        ));
    }

    if let Some(tok) = api_token {
        let (api_base, policy) = resolve_cf_endpoint(state);
        let zid_c = zone_id.map(str::to_string);
        let zname_c = zone_name.to_string();
        let host_c = target_host;
        let oid_c = current_owner_id.to_string();
        tokio::task::spawn_blocking(move || {
            check_hostname_external_conflict(
                &api_base,
                &tok,
                account_id.as_deref(),
                tunnel_id.as_deref(),
                zid_c.as_deref(),
                &zname_c,
                &host_c,
                CF_REMOTE_OWNER_TUNNEL_HOST,
                &oid_c,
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

    Ok(())
}

fn emit_tunnel_host_event(state: &SharedState, action: &str, id: &str) {
    state.control.publish_event(
        "tunnel_host.updated",
        json!({
            "action": action,
            "id": id,
            "ts": now_ms(),
        })
        .to_string(),
    );
}

// ---------------------------------------------------------------- Handlers

/// `GET /api/v1/tunnel-hosts?scope=tunnel_host|all_managed`
pub async fn tunnel_hosts_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<ListTunnelHostsQuery>,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let scope = query
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(SCOPE_TUNNEL_HOST);
    if !matches!(scope, SCOPE_TUNNEL_HOST | SCOPE_ALL_MANAGED) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope must be 'tunnel_host' or 'all_managed'",
        ));
    }

    let (items, global, has_global_token, tunnel_host_count) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let (global, raw_token) = load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?;
        let has_token = raw_token.is_some();
        let hosts =
            tunnel_hosts::list_tunnel_hosts_with_configs(db.conn()).map_err(map_host_err)?;
        let th_count = hosts.len();
        let mut items: Vec<Value> = hosts
            .iter()
            .map(|entry| build_tunnel_host_item_json(entry, &global, has_token))
            .collect();

        if scope == SCOPE_ALL_MANAGED {
            let all_cf = tunnels::list_cf_remote_configs(db.conn()).map_err(map_storage_err)?;
            for cf in all_cf {
                if cf.owner_type == CF_REMOTE_OWNER_TUNNEL_HOST {
                    continue;
                }
                let live_ws = if cf.owner_type == CF_REMOTE_OWNER_WORKSPACE {
                    state.control.supervisor.actual_port(&cf.owner_id)
                } else {
                    None
                };
                let live_px = if cf.owner_type == CF_REMOTE_OWNER_PROXY {
                    state.control.proxy_hub.actual_port(&cf.owner_id)
                } else {
                    None
                };
                items.push(build_other_managed_item_json(
                    db.conn(),
                    live_ws,
                    live_px,
                    &cf,
                    &global,
                    has_token,
                )?);
            }
        }
        (items, global, has_token, th_count)
    };

    Ok(Json(json!({
        "data": {
            "scope": scope,
            "tunnel_host_count": tunnel_host_count,
            "global": {
                "account_id": global.account_id,
                "tunnel_id": global.tunnel_id,
                "has_api_token": has_global_token,
            },
            "items": items,
        }
    }))
    .into_response())
}

/// `GET /api/v1/tunnel-hosts/zones`
///
/// Returns authorized Cloudflare DNS zones plus MCP Studio managed routes ONLY
/// (routes classified as `external` are intentionally excluded).
pub async fn tunnel_hosts_zones(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let (global, raw_token, known_owners) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let (global, raw_token) = load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?;
        let owners = collect_known_studio_owners(db.conn());
        (global, raw_token, owners)
    };
    let api_token = raw_token.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "configure the global Cloudflare API Token in Global Settings first to load domains",
        )
    })?;
    let (api_base, policy) = resolve_cf_endpoint(&state);
    let acc = global.account_id;
    let tun = global.tunnel_id;
    let (zones, all_routes) = tokio::task::spawn_blocking(move || {
        fetch_zones_and_routes_inventory(
            &api_base,
            &api_token,
            acc.as_deref(),
            tun.as_deref(),
            CF_REMOTE_OWNER_TUNNEL_HOST,
            "",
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
    .map_err(CfWireError::into_api_error)?;

    let managed_routes: Vec<_> = all_routes
        .into_iter()
        .filter(|r| r.ownership != "external")
        .collect();

    Ok(Json(json!({
        "data": {
            "zones": zones,
            "routes": managed_routes,
        }
    }))
    .into_response())
}

/// `GET /api/v1/tunnel-hosts/{id}`
pub async fn tunnel_hosts_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let (entry, global, has_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let entry = tunnel_hosts::get_tunnel_host_with_config(db.conn(), &id)
            .map_err(map_host_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "tunnel host not found")
            })?;
        let (global, raw_token) = load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?;
        (entry, global, raw_token.is_some())
    };
    Ok(Json(json!({
        "data": build_tunnel_host_item_json(&entry, &global, has_token)
    }))
    .into_response())
}

/// `POST /api/v1/tunnel-hosts`
pub async fn tunnel_hosts_create(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<TunnelHostPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (cf_cfg, clean_sub, clean_zone) = build_cf_config_from_body("", &body, now)?;
    let (global, raw_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?
    };
    let (resolved_acc, resolved_tun) = resolve_account_and_tunnel(&global, &cf_cfg);

    if let (Some(sub), Some(zone)) = (clean_sub.as_deref(), clean_zone.as_deref()) {
        validate_hostname_availability(
            &state,
            "",
            sub,
            zone,
            cf_cfg.zone_id.as_deref(),
            CloudflareCreds {
                api_token: raw_token.clone(),
                account_id: resolved_acc,
                tunnel_id: resolved_tun,
            },
        )
        .await?;
    }

    let created = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let entry = tunnel_hosts::create_tunnel_host(
            db.conn(),
            &NewTunnelHost {
                slug: body.slug.clone(),
                label: body.label.clone(),
                description: body.description.clone(),
                enabled: body.enabled,
                cloudflare: cf_cfg,
            },
            now,
        )
        .map_err(map_host_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "tunnel_host.create",
            Some(CF_REMOTE_OWNER_TUNNEL_HOST),
            Some(&entry.host.id),
            now,
        );
        entry
    };

    emit_tunnel_host_event(&state, "created", &created.host.id);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": build_tunnel_host_item_json(&created, &global, raw_token.is_some())
        })),
    )
        .into_response())
}

/// `PUT /api/v1/tunnel-hosts/{id}`
pub async fn tunnel_hosts_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<TunnelHostPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (cf_cfg, clean_sub, clean_zone) = build_cf_config_from_body(&id, &body, now)?;
    let (global, raw_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if tunnel_hosts::get_tunnel_host(db.conn(), &id)
            .map_err(map_host_err)?
            .is_none()
        {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "tunnel host not found",
            ));
        }
        load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?
    };
    let (resolved_acc, resolved_tun) = resolve_account_and_tunnel(&global, &cf_cfg);

    if let (Some(sub), Some(zone)) = (clean_sub.as_deref(), clean_zone.as_deref()) {
        validate_hostname_availability(
            &state,
            &id,
            sub,
            zone,
            cf_cfg.zone_id.as_deref(),
            CloudflareCreds {
                api_token: raw_token.clone(),
                account_id: resolved_acc,
                tunnel_id: resolved_tun,
            },
        )
        .await?;
    }

    let updated = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let entry = tunnel_hosts::update_tunnel_host(
            db.conn(),
            &id,
            &UpdateTunnelHost {
                slug: body.slug.clone(),
                label: Some(body.label.clone()),
                description: Some(body.description.clone()),
                enabled: Some(body.enabled),
                cloudflare: Some(cf_cfg),
            },
            now,
        )
        .map_err(map_host_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "tunnel_host.update",
            Some(CF_REMOTE_OWNER_TUNNEL_HOST),
            Some(&entry.host.id),
            now,
        );
        entry
    };

    emit_tunnel_host_event(&state, "updated", &updated.host.id);
    Ok(Json(json!({
        "data": build_tunnel_host_item_json(&updated, &global, raw_token.is_some())
    }))
    .into_response())
}

fn build_sync_spec(
    entry: &TunnelHostWithConfig,
    global: &CloudflareGlobalSettings,
    raw_token: Option<String>,
    api_base_url: &str,
    ssrf_policy: SsrfPolicy,
) -> Result<SyncExecutionSpec, ApiError> {
    if !entry.host.enabled {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tunnel_host_disabled",
            "enable this tunnel host before syncing to Cloudflare API",
        ));
    }
    let hostname = entry.cloudflare.composed_hostname().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_hostname",
            "enter a dedicated Subdomain and select a Domain before syncing to Cloudflare",
        )
    })?;
    verify_hostname_subdomain_safety_without_dns(&hostname, &entry.cloudflare)
        .map_err(CfWireError::into_api_error)?;
    let api_token = raw_token.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "global Cloudflare API Token is not configured yet",
        )
    })?;
    let (account_id_opt, tunnel_id_opt) = resolve_account_and_tunnel(global, &entry.cloudflare);
    let account_id = account_id_opt.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_account_id",
            "global Cloudflare Account ID is not configured yet",
        )
    })?;
    let tunnel_id = tunnel_id_opt.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_tunnel_id",
            "global Cloudflare Tunnel ID is not configured yet",
        )
    })?;
    let port = entry
        .cloudflare
        .origin_port_override
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_origin_port",
                "origin_port is required for tunnel_host (1..=65535)",
            )
        })?;
    let service_url = format_origin_service_url(
        &entry.cloudflare.origin_scheme,
        &entry.cloudflare.origin_host,
        port,
    );
    verify_loopback_service_url(&service_url, &entry.cloudflare)
        .map_err(CfWireError::into_api_error)?;

    Ok(SyncExecutionSpec {
        api_base_url: api_base_url.to_string(),
        ssrf_policy,
        api_token,
        account_id,
        tunnel_id,
        hostname,
        service_url,
        cfg: entry.cloudflare.clone(),
    })
}

/// `POST /api/v1/tunnel-hosts/{id}/sync`
pub async fn tunnel_hosts_sync(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (entry, global, raw_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let entry = tunnel_hosts::get_tunnel_host_with_config(db.conn(), &id)
            .map_err(map_host_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "tunnel host not found")
            })?;
        let (global, raw_token) = load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?;
        (entry, global, raw_token)
    };

    let (api_base, policy) = resolve_cf_endpoint(&state);
    let spec = build_sync_spec(&entry, &global, raw_token.clone(), &api_base, policy)?;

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
            let refreshed = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                if let Err(e) = tunnels::record_cf_remote_sync_outcome(
                    db.conn(),
                    CF_REMOTE_OWNER_TUNNEL_HOST,
                    &id,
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
                        "failed to persist tunnel host sync outcome",
                        &[field("tunnel_host_id", &id), field("error", &e.to_string())],
                    );
                }
                let uid = auth.user_id.to_string();
                audit_conn_target(
                    &state.control.logger,
                    db.conn(),
                    "user",
                    Some(&uid),
                    "tunnel_host.sync",
                    Some(CF_REMOTE_OWNER_TUNNEL_HOST),
                    Some(&id),
                    finished_now,
                );
                tunnel_hosts::get_tunnel_host_with_config(db.conn(), &id)
                    .map_err(map_host_err)?
                    .ok_or_else(|| {
                        ApiError::new(StatusCode::NOT_FOUND, "not_found", "tunnel host not found")
                    })?
            };
            emit_tunnel_host_event(&state, "synced", &id);
            Ok(Json(json!({
                "data": {
                    "sync": outcome,
                    "item": build_tunnel_host_item_json(&refreshed, &global, raw_token.is_some()),
                }
            }))
            .into_response())
        }
        Err(wire_err) => {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = tunnels::record_cf_remote_sync_outcome(
                db.conn(),
                CF_REMOTE_OWNER_TUNNEL_HOST,
                &id,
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
                    "failed to persist tunnel host sync error outcome",
                    &[field("tunnel_host_id", &id), field("error", &e.to_string())],
                );
            }
            Err(wire_err.into_api_error())
        }
    }
}

/// `DELETE /api/v1/tunnel-hosts/{id}`
pub async fn tunnel_hosts_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (entry, global, raw_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let entry = tunnel_hosts::get_tunnel_host_with_config(db.conn(), &id)
            .map_err(map_host_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "tunnel host not found")
            })?;
        let (global, raw_token) = load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?;
        (entry, global, raw_token)
    };

    let cleanup_report = match (
        entry
            .cloudflare
            .last_synced_hostname
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty()),
        raw_token,
    ) {
        (Some(synced_host), Some(api_token)) => {
            let (account_id, tunnel_id) = resolve_account_and_tunnel(&global, &entry.cloudflare);
            let (api_base_url, ssrf_policy) = resolve_cf_endpoint(&state);
            let spec = CleanupExecutionSpec {
                api_base_url,
                api_token,
                account_id,
                tunnel_id,
                zone_id: entry.cloudflare.zone_id.clone(),
                hostname: synced_host.to_ascii_lowercase(),
                expected_dns_comment: managed_dns_comment(CF_REMOTE_OWNER_TUNNEL_HOST, &id),
                manage_dns: entry.cloudflare.manage_dns,
                ssrf_policy,
            };
            run_cloudflare_cleanup_report(&state, CF_REMOTE_OWNER_TUNNEL_HOST, &id, spec).await
        }
        (Some(synced_host), None) => json!({
            "status": "skipped",
            "hostname": synced_host.to_ascii_lowercase(),
            "reason": "global_api_token_missing",
        }),
        (None, _) => json!({
            "status": "skipped",
            "reason": "never_synced",
        }),
    };

    let deleted = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ok = tunnel_hosts::delete_tunnel_host(db.conn(), &id).map_err(map_host_err)?;
        if ok {
            let uid = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                db.conn(),
                "user",
                Some(&uid),
                "tunnel_host.delete",
                Some(CF_REMOTE_OWNER_TUNNEL_HOST),
                Some(&id),
                now_ms(),
            );
        }
        ok
    };
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "tunnel host not found",
        ));
    }

    emit_tunnel_host_event(&state, "deleted", &id);
    Ok(Json(json!({
        "data": {
            "deleted": true,
            "id": id,
            "cloudflare_cleanup": cleanup_report,
        }
    }))
    .into_response())
}

/// `POST /api/v1/tunnel-hosts/cleanup-orphan`
pub async fn tunnel_hosts_cleanup_orphan(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CleanupOrphanRouteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (global, raw_token) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        load_global_cf_creds(db.conn(), &state.runtime.master_key.key)?
    };
    let outcome = cleanup_orphan_with_creds(
        &state,
        CF_REMOTE_OWNER_TUNNEL_HOST,
        CF_GLOBAL_SECRET_OWNER_ID,
        CloudflareCreds {
            api_token: raw_token,
            account_id: global.account_id,
            tunnel_id: global.tunnel_id,
        },
        body,
        auth.user_id,
    )
    .await?;
    Ok(Json(json!({ "data": outcome })).into_response())
}

// ---------------------------------------------------------------- Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::control;
    use axum::body::{Body, to_bytes};
    use axum::extract::{Path as AxPath, Query as AxQuery};
    use axum::http::Request;
    use axum::routing::{get, put};
    use mcp_studio_core::DEFAULT_BIND_HOST;
    use mcp_studio_storage::accounts;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    fn loop_url(port: u16) -> String {
        format!("http://{DEFAULT_BIND_HOST}:{port}")
    }

    #[derive(Default)]
    struct MockCfState {
        ingress_rules: Vec<Value>,
        dns_records: Vec<Value>,
        deleted_dns_ids: Vec<String>,
        put_config_calls: u32,
        dns_write_calls: u32,
    }

    async fn spawn_mock_cf(
        expected_token: String,
        initial: MockCfState,
    ) -> (String, Arc<Mutex<MockCfState>>) {
        let st = Arc::new(Mutex::new(initial));
        let st_c = st.clone();
        let tok_c = expected_token.clone();
        let app = axum::Router::new()
            .route(
                "/client/v4/user/tokens/verify",
                get({
                    let t = tok_c.clone();
                    move |h: HeaderMap| {
                        let t = t.clone();
                        async move {
                            let ok = h
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v == format!("Bearer {t}"));
                            if ok {
                                Json(json!({ "success": true, "result": { "status": "active" } }))
                                    .into_response()
                            } else {
                                (
                                    StatusCode::UNAUTHORIZED,
                                    Json(json!({ "success": false, "errors": [{ "message": "bad token" }] })),
                                )
                                    .into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/client/v4/user/tokens",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "success": false, "errors": [{ "message": "forbidden" }] })),
                    )
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/members",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "success": false, "errors": [{ "message": "forbidden" }] })),
                    )
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/workers/scripts",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "success": false, "errors": [{ "message": "forbidden" }] })),
                    )
                }),
            )
            .route(
                "/client/v4/zones",
                get(|| async {
                    Json(json!({
                        "success": true,
                        "result": [{ "id": "zone_1", "name": "agentdev.web.id", "status": "active" }]
                    }))
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/cfd_tunnel/{tun}/configurations",
                get({
                    let st = st_c.clone();
                    move || {
                        let st = st.clone();
                        async move {
                            let s = st.lock().unwrap();
                            Json(json!({
                                "success": true,
                                "result": {
                                    "source": "cloudflare",
                                    "config": { "ingress": s.ingress_rules }
                                }
                            }))
                        }
                    }
                })
                .put({
                    let st = st_c.clone();
                    move |Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.put_config_calls += 1;
                            if let Some(arr) = payload
                                .get("config")
                                .and_then(|c| c.get("ingress"))
                                .and_then(Value::as_array)
                            {
                                s.ingress_rules = arr.clone();
                            }
                            Json(json!({
                                "success": true,
                                "result": { "config": { "ingress": s.ingress_rules } }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records",
                get({
                    let st = st_c.clone();
                    move |AxQuery(q): AxQuery<std::collections::HashMap<String, String>>| {
                        let st = st.clone();
                        async move {
                            let s = st.lock().unwrap();
                            let name_filter = q.get("name").cloned();
                            let filtered: Vec<Value> = s
                                .dns_records
                                .iter()
                                .filter(|r| match &name_filter {
                                    None => true,
                                    Some(n) => r
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .is_some_and(|rn| rn.eq_ignore_ascii_case(n)),
                                })
                                .cloned()
                                .collect();
                            Json(json!({ "success": true, "result": filtered }))
                        }
                    }
                })
                .post({
                    let st = st_c.clone();
                    move |Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.dns_write_calls += 1;
                            let id = format!("dns_{}", s.dns_write_calls);
                            let mut rec = payload;
                            rec["id"] = json!(id);
                            s.dns_records.push(rec.clone());
                            Json(json!({ "success": true, "result": rec }))
                        }
                    }
                }),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records/{rid}",
                put({
                    let st = st_c.clone();
                    move |AxPath((_zid, rid)): AxPath<(String, String)>,
                          Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.dns_write_calls += 1;
                            let mut rec = payload;
                            rec["id"] = json!(rid);
                            if let Some(pos) = s
                                .dns_records
                                .iter()
                                .position(|r| r.get("id").and_then(Value::as_str) == Some(&rid))
                            {
                                s.dns_records[pos] = rec.clone();
                            }
                            Json(json!({ "success": true, "result": rec }))
                        }
                    }
                })
                .delete({
                    let st = st_c.clone();
                    move |AxPath((_zid, rid)): AxPath<(String, String)>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.deleted_dns_ids.push(rid.clone());
                            s.dns_records
                                .retain(|r| r.get("id").and_then(Value::as_str) != Some(&rid));
                            Json(json!({ "success": true, "result": { "id": rid } }))
                        }
                    }
                })
                .patch({
                    let st = st_c.clone();
                    move |AxPath((_zid, rid)): AxPath<(String, String)>,
                          Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.dns_write_calls += 1;
                            let mut updated = Value::Null;
                            if let Some(pos) = s
                                .dns_records
                                .iter()
                                .position(|r| r.get("id").and_then(Value::as_str) == Some(&rid))
                            {
                                let mut obj = s.dns_records[pos].clone();
                                if let (Some(dst), Some(src)) =
                                    (obj.as_object_mut(), payload.as_object())
                                {
                                    for (k, v) in src {
                                        dst.insert(k.clone(), v.clone());
                                    }
                                }
                                s.dns_records[pos] = obj.clone();
                                updated = obj;
                            }
                            Json(json!({ "success": true, "result": updated }))
                        }
                    }
                }),
            )
            .with_state(st);

        let bind_addr = format!("{DEFAULT_BIND_HOST}:0");
        let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/client/v4"), st_c)
    }

    async fn setup_test_app() -> (std::path::PathBuf, SharedState, String, String, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-th-api-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1).unwrap();
        let rt = crate::tools::ToolRuntime::new(db, 60_000);
        let cfg = Config {
            data_dir: Some(dir.clone()),
            control_plane_host: DEFAULT_BIND_HOST.into(),
            control_plane_port: 18787,
            trusted_dir_projects: vec![dir.clone()],
            ..Default::default()
        };
        let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
        let state = crate::http::build_state(&cfg, &dir.to_string_lossy(), rt, None, logger);

        let h = accounts::hash_password("strong-pass-2026").unwrap();
        let (cookie, csrf, ws_id) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = accounts::new_token();
            let c = accounts::new_token();
            let th = accounts::token_hash(&t);
            let ch = accounts::token_hash(&c);
            accounts::insert_session(
                db.conn(),
                &accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some(DEFAULT_BIND_HOST),
                    user_agent: None,
                },
            )
            .unwrap();
            let ws = workspaces::create(
                db.conn(),
                &workspaces::NewWorkspace {
                    slug: "alpha-ws".into(),
                    title: "Alpha WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: DEFAULT_BIND_HOST.into(),
                    preferred_port: Some(19100),
                    mcp_name: "alpha".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap();
            let mut ws_cf =
                CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, &ws.id);
            ws_cf.subdomain = Some("alpha".into());
            ws_cf.zone_name = Some("agentdev.web.id".into());
            tunnels::upsert_cf_remote_config(db.conn(), &ws_cf, 100).unwrap();
            (format!("mcp_studio_session={t}"), c, ws.id)
        };
        (dir, state, cookie, csrf, ws_id)
    }

    async fn send_json(
        app: &axum::Router,
        method: &str,
        uri: &str,
        cookie: &str,
        csrf: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let host_hdr = format!("{DEFAULT_BIND_HOST}:18787");
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", host_hdr)
            .header("cookie", cookie);
        if let Some(c) = csrf {
            req = req.header("x-csrf-token", c);
        }
        let payload = if let Some(b) = body {
            req = req.header("content-type", "application/json");
            Body::from(b.to_string())
        } else {
            Body::empty()
        };
        let res = app
            .clone()
            .oneshot(req.body(payload).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn f41_t41_2_tunnel_hosts_crud_filter_sync_ownership_cleanup_and_orphan() {
        let cf_token = "cf_scoped_tok_tunnel_host_test";
        let ext_svc = loop_url(4000);
        let orphan_svc = loop_url(4099);
        let grafana_svc = loop_url(3000);
        let initial = MockCfState {
            ingress_rules: vec![
                json!({ "hostname": "blog.agentdev.web.id", "service": ext_svc }),
                json!({ "hostname": "orphan.agentdev.web.id", "service": orphan_svc }),
                json!({ "service": "http_status:404" }),
            ],
            dns_records: vec![
                json!({
                    "id": "dns_ext_1",
                    "type": "CNAME",
                    "name": "blog.agentdev.web.id",
                    "content": "tun_global_1.cfargotunnel.com",
                    "proxied": true,
                    "ttl": 1,
                    "comment": "external manual app"
                }),
                json!({
                    "id": "dns_orphan_1",
                    "type": "CNAME",
                    "name": "orphan.agentdev.web.id",
                    "content": "tun_global_1.cfargotunnel.com",
                    "proxied": true,
                    "ttl": 1,
                    "comment": "managed-by:mcp-studio:tunnel_host:th-deleted-999"
                }),
            ],
            ..Default::default()
        };
        let (mock_base, mock_state) = spawn_mock_cf(cf_token.into(), initial).await;
        let (dir, state, cookie, csrf, ws_id) = setup_test_app().await;
        let dev_policy = SsrfPolicy {
            allow_private_dev: true,
        };
        *mcp_studio_core::lock(&state.control.cf_test_endpoint) = Some((mock_base, dev_policy));

        let app = control::router(state.clone());

        // Configure global Cloudflare credentials.
        let (st, global_res) = send_json(
            &app,
            "PUT",
            "/api/v1/system/cloudflare",
            &cookie,
            Some(&csrf),
            Some(json!({
                "account_id": "acc_global_1",
                "tunnel_id": "tun_global_1",
                "api_token": cf_token
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{global_res}");

        // Reject missing CSRF on create.
        let (st, _) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts",
            &cookie,
            None,
            Some(json!({
                "label": "No CSRF",
                "origin_port": 3000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Reject missing port, port 0, non-loopback origin_host, and invalid scope.
        let (st, body) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts",
            &cookie,
            Some(&csrf),
            Some(json!({
                "label": "Missing Port",
                "origin_host": DEFAULT_BIND_HOST
            })),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"]["code"], "invalid_origin_port");

        let (st, body) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts",
            &cookie,
            Some(&csrf),
            Some(json!({
                "label": "LAN Origin",
                "origin_host": "192.168.1.25",
                "origin_port": 3000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"]["code"], "invalid_origin_host");

        let (st, body) = send_json(
            &app,
            "GET",
            "/api/v1/tunnel-hosts?scope=external",
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_scope");

        // Reject collisions with external route (`blog`) and existing workspace (`alpha`).
        let (st, body) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts",
            &cookie,
            Some(&csrf),
            Some(json!({
                "label": "Collision Ext",
                "subdomain": "blog",
                "zone_name": "agentdev.web.id",
                "zone_id": "zone_1",
                "origin_host": DEFAULT_BIND_HOST,
                "origin_port": 3000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "external_resource_protected");

        let (st, body) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts",
            &cookie,
            Some(&csrf),
            Some(json!({
                "label": "Collision WS",
                "subdomain": "alpha",
                "zone_name": "agentdev.web.id",
                "zone_id": "zone_1",
                "origin_host": DEFAULT_BIND_HOST,
                "origin_port": 3000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "external_resource_protected");

        // Create a valid standalone tunnel host.
        let (st, created) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts",
            &cookie,
            Some(&csrf),
            Some(json!({
                "label": "Grafana Local",
                "description": "Local dashboard",
                "subdomain": "grafana",
                "zone_name": "agentdev.web.id",
                "zone_id": "zone_1",
                "origin_scheme": "http",
                "origin_host": DEFAULT_BIND_HOST,
                "origin_port": 3000,
                "connect_timeout_secs": 45
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{created}");
        assert!(!created.to_string().contains(cf_token));
        let th_id = created["data"]["id"].as_str().unwrap().to_string();
        let expected_comment = format!("managed-by:mcp-studio:tunnel_host:{th_id}");
        assert_eq!(created["data"]["managed_dns_comment"], expected_comment);
        assert_eq!(created["data"]["effective_service_url"], grafana_svc);

        // Default list returns ONLY tunnel_host entries (no workspace, no external).
        let (st, list_default) =
            send_json(&app, "GET", "/api/v1/tunnel-hosts", &cookie, None, None).await;
        assert_eq!(st, StatusCode::OK, "{list_default}");
        assert_eq!(list_default["data"]["scope"], "tunnel_host");
        let def_items = list_default["data"]["items"].as_array().unwrap();
        assert_eq!(def_items.len(), 1);
        assert_eq!(def_items[0]["owner_type"], "tunnel_host");
        assert!(!list_default.to_string().contains("blog.agentdev.web.id"));

        // `scope=all_managed` includes tunnel_host + workspace, excludes external (`blog`).
        let (st, list_all) = send_json(
            &app,
            "GET",
            "/api/v1/tunnel-hosts?scope=all_managed",
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{list_all}");
        let all_items = list_all["data"]["items"].as_array().unwrap();
        assert_eq!(all_items.len(), 2);
        assert!(
            all_items
                .iter()
                .any(|i| i["owner_type"] == "tunnel_host" && i["readonly"] == false)
        );
        assert!(
            all_items
                .iter()
                .any(|i| i["owner_type"] == "workspace" && i["readonly"] == true)
        );
        assert!(!list_all.to_string().contains("blog.agentdev.web.id"));

        // Zones endpoint excludes external routes.
        let (st, zones_res) = send_json(
            &app,
            "GET",
            "/api/v1/tunnel-hosts/zones",
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{zones_res}");
        let zroutes = zones_res["data"]["routes"].as_array().unwrap();
        assert!(zroutes.iter().all(|r| r["ownership"] != "external"));
        assert!(zroutes.iter().any(|r| {
            r["hostname"] == "orphan.agentdev.web.id" && r["ownership"] == "mcp_studio_orphan"
        }));

        // Sync creates DNS CNAME tagged with tunnel_host comment and preserves sibling rules.
        let (st, sync_res) = send_json(
            &app,
            "POST",
            &format!("/api/v1/tunnel-hosts/{th_id}/sync"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{sync_res}");
        assert_eq!(sync_res["data"]["item"]["last_sync_status"], "synced");
        {
            let ms = mock_state.lock().unwrap();
            let dns_rec = ms
                .dns_records
                .iter()
                .find(|r| r["name"] == "grafana.agentdev.web.id")
                .unwrap();
            assert_eq!(dns_rec["comment"], expected_comment);
            assert_eq!(dns_rec["type"], "CNAME");
            assert!(
                ms.ingress_rules
                    .iter()
                    .any(|r| r["hostname"] == "blog.agentdev.web.id")
            );
            assert!(ms.ingress_rules.iter().any(|r| {
                r["hostname"] == "grafana.agentdev.web.id" && r["service"] == grafana_svc
            }));
            assert_eq!(
                ms.ingress_rules.last().unwrap()["service"],
                "http_status:404"
            );
        }

        // Workspace route inventory recognizes `tunnel_host` as managed `mcp_studio_other`.
        let (st, ws_zones) = send_json(
            &app,
            "GET",
            &format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare/zones"),
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ws_zones}");
        let th_route = ws_zones["data"]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["hostname"] == "grafana.agentdev.web.id")
            .unwrap();
        assert_eq!(th_route["ownership"], "mcp_studio_other");
        assert_eq!(
            th_route["owner_label"],
            "MCP Studio (Tunnel Host: Grafana Local)"
        );

        // Workspace PUT colliding with tunnel_host is rejected.
        let (st, col_ws) = send_json(
            &app,
            "PUT",
            &format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "subdomain": "grafana",
                "zone_name": "agentdev.web.id",
                "zone_id": "zone_1",
                "origin_host": DEFAULT_BIND_HOST
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{col_ws}");
        assert_eq!(col_ws["error"]["code"], "external_resource_protected");

        // PUT updates port & disables host -> sync rejected while disabled.
        let (st, upd) = send_json(
            &app,
            "PUT",
            &format!("/api/v1/tunnel-hosts/{th_id}"),
            &cookie,
            Some(&csrf),
            Some(json!({
                "label": "Grafana Updated",
                "enabled": false,
                "subdomain": "grafana",
                "zone_name": "agentdev.web.id",
                "zone_id": "zone_1",
                "origin_host": DEFAULT_BIND_HOST,
                "origin_port": 3001
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{upd}");
        assert_eq!(upd["data"]["effective_port"], 3001);
        assert_eq!(upd["data"]["last_sync_status"], "synced");

        let (st, dis_sync) = send_json(
            &app,
            "POST",
            &format!("/api/v1/tunnel-hosts/{th_id}/sync"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{dis_sync}");
        assert_eq!(dis_sync["error"]["code"], "tunnel_host_disabled");

        // Cleanup orphan rejects external (`blog`) and removes genuine orphan (`orphan`).
        let (st, ext_cl) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts/cleanup-orphan",
            &cookie,
            Some(&csrf),
            Some(json!({ "hostname": "blog.agentdev.web.id", "zone_id": "zone_1" })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{ext_cl}");
        assert_eq!(ext_cl["error"]["code"], "route_not_orphan");

        let (st, orp_cl) = send_json(
            &app,
            "POST",
            "/api/v1/tunnel-hosts/cleanup-orphan",
            &cookie,
            Some(&csrf),
            Some(json!({ "hostname": "orphan.agentdev.web.id", "zone_id": "zone_1" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{orp_cl}");
        assert_eq!(orp_cl["data"]["dns_action"], "deleted");

        // DELETE cleans up remote DNS + ingress and removes local DB rows without affecting external/ws.
        let (st, del_res) = send_json(
            &app,
            "DELETE",
            &format!("/api/v1/tunnel-hosts/{th_id}"),
            &cookie,
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{del_res}");
        assert_eq!(del_res["data"]["deleted"], true);
        assert_eq!(del_res["data"]["cloudflare_cleanup"]["status"], "ok");
        assert_eq!(
            del_res["data"]["cloudflare_cleanup"]["dns_action"],
            "deleted"
        );
        assert_eq!(
            del_res["data"]["cloudflare_cleanup"]["ingress_action"],
            "removed"
        );
        {
            let ms = mock_state.lock().unwrap();
            assert!(
                !ms.ingress_rules
                    .iter()
                    .any(|r| r["hostname"] == "grafana.agentdev.web.id")
            );
            assert!(
                ms.ingress_rules
                    .iter()
                    .any(|r| r["hostname"] == "blog.agentdev.web.id")
            );
        }

        // Confirm local rows gone and audit events recorded without token leak.
        let (st, _) = send_json(
            &app,
            "GET",
            &format!("/api/v1/tunnel-hosts/{th_id}"),
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let (st, audit_res) = send_json(&app, "GET", "/api/v1/audit", &cookie, None, None).await;
        assert_eq!(st, StatusCode::OK);
        let audit_str = audit_res.to_string();
        assert!(!audit_str.contains(cf_token));
        for action in [
            "tunnel_host.create",
            "tunnel_host.update",
            "tunnel_host.sync",
            "tunnel_host.delete",
            "tunnel.cloudflare_remote.cleanup_orphan",
        ] {
            assert!(audit_str.contains(action), "missing audit action {action}");
        }

        // Global Cloudflare status payload also recognizes tunnel_host rows cleanly.
        let (st, gcf) = send_json(
            &app,
            "GET",
            "/api/v1/system/cloudflare",
            &cookie,
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{gcf}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn build_other_managed_item_propagates_db_errors_instead_of_masking_as_missing() {
        let empty_conn = rusqlite::Connection::open_in_memory().unwrap();
        let global = CloudflareGlobalSettings {
            account_id: None,
            tunnel_id: None,
            updated_at: 0,
        };

        for owner_type in [CF_REMOTE_OWNER_WORKSPACE, CF_REMOTE_OWNER_PROXY] {
            let cf = CloudflareRemoteTunnelConfig::default_for(owner_type, "missing-id");
            let err = build_other_managed_item_json(&empty_conn, None, None, &cf, &global, false)
                .expect_err("DB read error must not be masked as missing row");
            let resp = err.into_response();
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }

        // Valid schema with genuinely absent row still falls back to owner_id without error.
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-th-missing-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1).unwrap();
        let cf_ws = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-gone");
        let Ok(item) =
            build_other_managed_item_json(db.conn(), Some(9911), None, &cf_ws, &global, false)
        else {
            panic!("expected fallback item for absent workspace row");
        };
        assert_eq!(item["owner_name"], "ws-gone");
        assert_eq!(item["enabled"], false);
        assert_eq!(item["effective_port"], 9911);
        std::fs::remove_dir_all(&dir).ok();
    }
}
