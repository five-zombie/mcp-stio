use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::helpers::{
    build_cf_config_from_body, build_other_managed_item_json, build_sync_spec,
    build_tunnel_host_item_json, emit_tunnel_host_event, load_global_cf_creds, map_host_err,
    resolve_account_and_tunnel, validate_hostname_availability,
};
use super::{ListTunnelHostsQuery, SCOPE_ALL_MANAGED, SCOPE_TUNNEL_HOST, TunnelHostPutBody};
use crate::cloudflare_api::{
    CfWireError, CleanupExecutionSpec, CleanupOrphanRouteBody, CloudflareCreds,
    cleanup_orphan_with_creds, collect_known_studio_owners, execute_cloudflare_sync,
    fetch_zones_and_routes_inventory, managed_dns_comment, map_storage_err, resolve_cf_endpoint,
    run_cloudflare_cleanup_report,
};
use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_storage::tunnel_hosts::{self, NewTunnelHost, UpdateTunnelHost};
use mcp_studio_storage::tunnels::{
    self, CF_GLOBAL_SECRET_OWNER_ID, CF_REMOTE_OWNER_PROXY, CF_REMOTE_OWNER_TUNNEL_HOST,
    CF_REMOTE_OWNER_WORKSPACE,
};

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
        let owners = collect_known_studio_owners(db.conn())?;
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
