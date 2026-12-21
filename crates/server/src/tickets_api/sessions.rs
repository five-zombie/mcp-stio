//! Connected MCP session listing, alias rename, breaker reset, and delegation toggles.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;

use super::{RenameSessionAliasBody, ensure_workspace, resolve_actor_username};

fn session_record_json(s: &mcp_studio_storage::mcp_sessions::McpSessionRecord) -> Value {
    json!({
        "session_id": s.session_key,
        "session_source": s.session_source,
        "alias": s.alias,
        "agent_id": s.agent_id,
        "protocol_version": s.protocol_version,
        "idle_ttl_ms": s.idle_ttl_ms,
        "created_at": s.created_at,
        "last_seen": s.last_seen,
        "expires_at": s.expires_at,
        "knowledge_write_delegated": s.knowledge_write_delegated,
        "ticket_create_delegated": s.ticket_create_delegated,
        "lsp_exec_delegated": s.lsp_exec_delegated,
        "active_tickets": s.active_tickets,
    })
}

/// `GET /api/v1/workspaces/{id}/sessions` — list active agent sessions in this workspace (D29).
pub async fn workspace_sessions_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let ws = ensure_workspace(&state, &id)?;

    let (rep_policy, session_entries) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cap_policy = mcp_studio_storage::capability::get_workspace_policy(conn.conn(), &ws.id)
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load workspace capability policy",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
        let raw_sessions =
            mcp_studio_storage::mcp_sessions::list_active_sessions(conn.conn(), &ws.id, now)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "db_error",
                        "database error",
                    )
                })?;
        let mut out = Vec::with_capacity(raw_sessions.len());
        for s in raw_sessions {
            let manifest = mcp_studio_storage::capability::get_session_manifest(
                conn.conn(),
                &ws.id,
                &s.session_key,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load session capability manifest",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            let profile = mcp_studio_storage::capability::get_session_profile(
                conn.conn(),
                &ws.id,
                &s.session_key,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load session capability profile",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            let reputations = mcp_studio_storage::reputation::list_session_reputations(
                conn.conn(),
                &ws.id,
                &manifest,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load session reputations",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
            out.push((s, manifest, profile, reputations));
        }
        (cap_policy.reputation_policy(), out)
    };
    let sessions: Vec<Value> = session_entries
        .iter()
        .map(|(s, manifest, profile, reputations)| {
            let mut obj = session_record_json(s);
            let breaker = state
                .runtime
                .inspect_session_breaker(&ws.id, &s.session_key, now);
            let derived_tier = mcp_studio_core::reputation::derive_session_tier(
                manifest,
                reputations,
                &rep_policy,
                now,
            );
            let mut total_obs: u64 = 0;
            let mut rep_models = Vec::with_capacity(manifest.len());
            for m in manifest {
                let rec = mcp_studio_core::reputation::lookup_reputation(reputations, m);
                let eff = mcp_studio_core::reputation::compute_effective_reputation(
                    rec,
                    &rep_policy,
                    now,
                );
                total_obs = total_obs.saturating_add(eff.total_observations);
                rep_models.push(json!({
                    "model_entry_key": m.model_entry_key,
                    "provider": m.provider,
                    "family": m.family,
                    "version": m.version,
                    "effort": m.effort.as_str(),
                    "tickets_completed": rec.map_or(0, |r| r.tickets_completed),
                    "tickets_rejected": rec.map_or(0, |r| r.tickets_rejected),
                    "disputes_lost": rec.map_or(0, |r| r.disputes_lost),
                    "raw_rate": eff.raw_rate,
                    "effective_rate": eff.effective_rate,
                    "total_observations": eff.total_observations,
                    "is_cold_start": eff.is_cold_start,
                    "is_stale": eff.is_stale,
                    "decay_factor": eff.decay_factor,
                    "derived_tier": eff.derived_tier.as_str(),
                    "measured_at": rec.map_or(0, |r| r.measured_at),
                }));
            }
            if let Some(map) = obj.as_object_mut() {
                map.insert(
                    "circuit_breaker".to_string(),
                    serde_json::to_value(&breaker).unwrap_or_else(|_| json!({"status": "healthy"})),
                );
                map.insert(
                    "available_window".to_string(),
                    json!(profile.available_window.as_str()),
                );
                map.insert("env_report".to_string(), json!(profile.env_report));
                map.insert("derived_tier".to_string(), json!(derived_tier.as_str()));
                map.insert("model_manifest".to_string(), json!(manifest));
                map.insert(
                    "reputation".to_string(),
                    json!({
                        "derived_tier": derived_tier.as_str(),
                        "total_observations": total_obs,
                        "decay_days": rep_policy.decay_days,
                        "cold_start_rate": rep_policy.cold_start_rate,
                        "min_samples": rep_policy.min_samples,
                        "models": rep_models,
                    }),
                );
            }
            obj
        })
        .collect();

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "workspace_id": ws.id, "sessions": sessions } })),
    )
        .into_response())
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/alias` — rename an active session alias from Dashboard (D29).
pub async fn workspace_session_rename_alias(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RenameSessionAliasBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let alias = mcp_studio_storage::mcp_sessions::normalize_alias(&body.alias).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_alias",
            "alias must be 0..=48 safe characters without control or markup characters",
        )
    })?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        mcp_studio_storage::mcp_sessions::set_alias(
            conn.conn(),
            &ws.id,
            &session_id,
            &alias,
            "user",
            Some(&username),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "active agent session not found or expired",
            )
        })?
    };

    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "session": session_record_json(&updated) } })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DelegateLspExecBody {
    pub delegated: bool,
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/lsp-exec` — grant or revoke
/// per-session LSP execution delegation from Dashboard (CSRF-protected + audited).
pub async fn workspace_session_set_lsp_exec_delegate(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DelegateLspExecBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        mcp_studio_storage::mcp_sessions::set_lsp_exec_delegate(
            conn.conn(),
            &ws.id,
            &session_id,
            body.delegated,
            "user",
            Some(&username),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "active agent session not found or expired",
            )
        })?
    };

    state.control.logger.info(
        "session lsp_exec delegation updated",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("session_id", &updated.session_key),
            crate::logging::field(
                "delegated",
                if updated.lsp_exec_delegated {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );
    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "session": session_record_json(&updated) } })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/sessions/{session_id}/reset-breaker` — operator reset for
/// a session's runaway loop circuit breaker (CSRF-protected + audited, F34: T-34.2).
pub async fn workspace_session_reset_breaker(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let was_tracked = state.runtime.reset_session_breaker(&ws.id, &session_id);
    let status = state
        .runtime
        .inspect_session_breaker(&ws.id, &session_id, now);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        let meta = json!({
            "workspace_id": ws.id,
            "session_id": session_id,
            "was_tracked": was_tracked,
        })
        .to_string();
        if let Err(e) = mcp_studio_storage::accounts::insert_audit(
            conn.conn(),
            "user",
            Some(&username),
            "session.circuit_breaker_reset",
            Some("mcp_session"),
            Some(&session_id),
            None,
            &meta,
            now,
        ) {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to write audit_log for session.circuit_breaker_reset",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("session_id", &session_id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
        }
    }

    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id, "session_id": session_id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws.id,
                "session_id": session_id,
                "reset": true,
                "was_tracked": was_tracked,
                "circuit_breaker": status,
            }
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DelegateKnowledgeWriteBody {
    pub delegated: bool,
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/knowledge-write` — grant or revoke
/// per-session `knowledge.write` delegation from Dashboard (CSRF-protected + audited).
pub async fn workspace_session_set_knowledge_write_delegate(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DelegateKnowledgeWriteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        mcp_studio_storage::mcp_sessions::set_knowledge_write_delegate(
            conn.conn(),
            &ws.id,
            &session_id,
            body.delegated,
            "user",
            Some(&username),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "active agent session not found or expired",
            )
        })?
    };

    state.control.logger.info(
        "session knowledge.write delegation updated",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("session_id", &updated.session_key),
            crate::logging::field(
                "delegated",
                if updated.knowledge_write_delegated {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );
    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "session": session_record_json(&updated) } })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct DelegateTicketCreateBody {
    pub delegated: bool,
}

/// `PATCH /api/v1/workspaces/{id}/sessions/{session_id}/ticket-create` — grant or revoke
/// per-session ticket lifecycle delegation (`ticket.create`, `ticket.delete`, `ticket.freeze`,
/// `plan.create`, `plan.update`, `plan.promote`) from Dashboard (CSRF-protected + audited).
pub async fn workspace_session_set_ticket_create_delegate(
    State(state): State<SharedState>,
    Path((id, session_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DelegateTicketCreateBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;

    let updated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let username = resolve_actor_username(&state, conn.conn(), auth.user_id)?;
        mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
            conn.conn(),
            &ws.id,
            &session_id,
            body.delegated,
            "user",
            Some(&username),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "session_not_found",
                "active agent session not found or expired",
            )
        })?
    };

    state.control.logger.info(
        "session ticket.create delegation updated",
        &[
            crate::logging::field("workspace_id", &ws.id),
            crate::logging::field("session_id", &updated.session_key),
            crate::logging::field(
                "delegated",
                if updated.ticket_create_delegated {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );
    state.control.publish_event(
        "workspace.session_updated",
        json!({ "workspace_id": ws.id }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "session": session_record_json(&updated) } })),
    )
        .into_response())
}
