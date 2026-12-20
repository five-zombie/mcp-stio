use axum::http::StatusCode;
use serde_json::{Value, json};

use super::TunnelHostPutBody;
use crate::cloudflare_api::{
    CfWireError, CloudflareCreds, SyncExecutionSpec, check_hostname_external_conflict,
    collect_known_studio_owners, format_origin_service_url, managed_dns_comment, map_storage_err,
    resolve_cf_endpoint, verify_hostname_subdomain_safety_without_dns, verify_loopback_service_url,
};
use crate::control::{ApiError, now_ms};
use crate::http::SharedState;
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::proxy_hub as proxy_repo;
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnel_hosts::{TunnelHostError, TunnelHostWithConfig};
use mcp_studio_storage::tunnels::{
    self, CF_API_TOKEN_SECRET_NAME, CF_GLOBAL_SECRET_OWNER_ID, CF_REMOTE_OWNER_PROXY,
    CF_REMOTE_OWNER_TUNNEL_HOST, CF_REMOTE_OWNER_WORKSPACE, CloudflareGlobalSettings,
    CloudflareRemoteTunnelConfig, normalize_loopback_origin_host, validate_cf_subdomain,
    validate_cf_zone_name,
};
use mcp_studio_storage::workspaces;

pub(super) fn map_host_err(e: TunnelHostError) -> ApiError {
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

pub(super) fn load_global_cf_creds(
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

pub(super) fn resolve_account_and_tunnel(
    global: &CloudflareGlobalSettings,
    cfg: &CloudflareRemoteTunnelConfig,
) -> (Option<String>, Option<String>) {
    let acc = global.account_id.clone().or_else(|| cfg.account_id.clone());
    let tun = global.tunnel_id.clone().or_else(|| cfg.tunnel_id.clone());
    (acc, tun)
}

pub(super) fn build_tunnel_host_item_json(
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

pub(super) fn build_other_managed_item_json(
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

pub(super) fn build_cf_config_from_body(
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

pub(super) async fn validate_hostname_availability(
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
        collect_known_studio_owners(db.conn())?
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

pub(super) fn emit_tunnel_host_event(state: &SharedState, action: &str, id: &str) {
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

pub(super) fn build_sync_spec(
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
