//! Control Plane API & SSE helpers for Multi-Lead Governance Disputes (F39 / T-39.3 / RFC #3).
//!
//! Security boundary (`D21`):
//! - All endpoints require an authenticated Control Plane session cookie.
//! - State-mutating endpoints (`resolve`, `escalate`) require a valid CSRF token (`x-csrf-token`).
//! - Every query is strictly scoped to `workspace_id`.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_core::disputes::{BallotSnapshot, DisputeResolution, DisputeState, evaluate_tally};
use mcp_studio_storage::disputes::{
    self as disp_repo, DisputeError, DisputeRecord, DisputeTallyResult, DisputeVoteRecord,
    GovernanceEvent,
};
use mcp_studio_storage::workspaces as ws_repo;

#[derive(Deserialize, Default)]
pub struct DisputesQuery {
    pub state: Option<String>,
    pub ticket_id: Option<String>,
    pub since_ts: Option<i64>,
    pub last_seen_id: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Deserialize, Default)]
pub struct ResolveDisputeBody {
    pub resolution: Option<String>,
    pub reason: Option<String>,
    pub rationale: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct EscalateDisputeBody {
    pub reason: Option<String>,
    pub rationale: Option<String>,
}

/// Serialize a persisted `DisputeRecord` for MCP tools, REST API, and SSE payloads.
pub fn dispute_record_json(d: &DisputeRecord) -> Value {
    json!({
        "id": d.id,
        "workspace_id": d.workspace_id,
        "subject_ticket_id": d.subject_ticket_id,
        "opened_by_session_id": d.opened_by_session_id,
        "scope_kind": d.scope_kind.as_str(),
        "wave_key": d.wave_key,
        "issue_fingerprint": d.issue_fingerprint,
        "position_a": d.position_a,
        "position_b": d.position_b,
        "state": d.state.as_str(),
        "resolution": d.resolution.map(DisputeResolution::as_str),
        "final": d.final_flag,
        "voting_closes_at": d.voting_closes_at,
        "created_at": d.created_at,
        "resolved_at": d.resolved_at,
    })
}

/// Serialize a persisted `DisputeVoteRecord` for MCP tools and Control Plane API.
pub fn dispute_vote_json(v: &DisputeVoteRecord) -> Value {
    json!({
        "id": v.id,
        "dispute_id": v.dispute_id,
        "session_key": v.session_key,
        "voter_role": v.voter_role.as_str(),
        "vote": v.vote.as_str(),
        "rationale": v.rationale,
        "evidence_refs": v.evidence_refs,
        "verified_evidence_count": v.verified_evidence_count,
        "author_excluded": v.author_excluded,
        "computed_weight": v.computed_weight,
        "created_at": v.created_at,
    })
}

/// Serialize a durable `GovernanceEvent` (backed by `audit_log`) for catch-up cursors (`R5`).
pub fn governance_event_json(ev: &GovernanceEvent) -> Value {
    let metadata: Value = serde_json::from_str(&ev.metadata_json).unwrap_or_else(|_| json!({}));
    json!({
        "id": ev.id,
        "event": ev.event,
        "workspace_id": ev.workspace_id,
        "action": ev.action,
        "target_type": ev.target_type,
        "target_id": ev.target_id,
        "metadata": metadata,
        "created_at": ev.created_at,
    })
}

/// Serialize a full `DisputeTallyResult` (`dispute`, `votes`, `tally`).
pub fn dispute_tally_result_json(res: &DisputeTallyResult) -> Value {
    json!({
        "dispute": dispute_record_json(&res.dispute),
        "votes": res.votes.iter().map(dispute_vote_json).collect::<Vec<_>>(),
        "tally": res.tally,
    })
}

/// Look up the durable `audit_log.id` for a newly-emitted governance event so live SSE frames
/// include an `id:` cursor aligned with `GET /api/v1/events` catch-up replay (`R5`).
pub fn governance_event_id_for(
    state: &SharedState,
    workspace_id: &str,
    event_name: &str,
    target_id: Option<&str>,
) -> Option<String> {
    let res = state.runtime.with_reader(|db| {
        disp_repo::latest_governance_event_id(db.conn(), workspace_id, event_name, target_id)
    });
    match res {
        Ok(id) => id,
        Err(e) => {
            state.control.logger.warn(
                "failed to resolve governance SSE event id",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("event", event_name),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            None
        }
    }
}

/// Publish SSE events and webhooks when a dispute transitions to `resolved` or `escalated`.
pub fn publish_dispute_outcome_events(state: &SharedState, res: &DisputeTallyResult, tool: &str) {
    let event_name = match res.dispute.state {
        DisputeState::Resolved => "dispute.resolved",
        DisputeState::Escalated => "dispute.escalated",
        _ => return,
    };
    let event_id = governance_event_id_for(
        state,
        &res.dispute.workspace_id,
        event_name,
        Some(&res.dispute.id),
    );
    let mut payload_val = json!({
        "event": event_name,
        "workspace_id": res.dispute.workspace_id,
        "dispute_id": res.dispute.id,
        "ticket_id": res.dispute.subject_ticket_id,
        "state": res.dispute.state.as_str(),
        "resolution": res.dispute.resolution.map(DisputeResolution::as_str),
        "final": res.dispute.final_flag,
        "tally": res.tally,
        "tool": tool,
    });
    if let Some(ref eid) = event_id
        && let Some(obj) = payload_val.as_object_mut()
    {
        obj.insert("event_id".to_string(), json!(eid));
    }
    let payload = payload_val.to_string();
    state.control.publish_event(event_name, payload.clone());
    state.control.publish_event(
        "ticket.updated",
        json!({
            "workspace_id": res.dispute.workspace_id,
            "ticket_id": res.dispute.subject_ticket_id,
            "dispute_id": res.dispute.id,
            "state": res.dispute.state.as_str(),
            "tool": tool,
        })
        .to_string(),
    );
    crate::observability::dispatch_webhooks_for_event(
        state,
        Some(&res.dispute.workspace_id),
        event_name,
        payload,
    );
}

fn ensure_workspace(state: &SharedState, ws_id: &str) -> Result<String, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let found = ws_repo::get(conn.conn(), ws_id).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        )
    })?;
    match found {
        Some(w) => Ok(w.id),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            "workspace not found",
        )),
    }
}

fn map_dispute_err_to_api(e: DisputeError) -> ApiError {
    match e {
        DisputeError::NotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "dispute_not_found",
            "dispute not found",
        ),
        DisputeError::TicketNotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "ticket_not_found",
            "subject ticket not found",
        ),
        DisputeError::Validation(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_params", msg)
        }
        DisputeError::EvidenceRequired(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "evidence_required", msg)
        }
        DisputeError::WaveCapExceeded {
            wave_key,
            used,
            cap,
        } => ApiError::owned(
            StatusCode::TOO_MANY_REQUESTS,
            "disputes_wave_cap_exceeded",
            format!("disputes_per_wave_cap exceeded for wave '{wave_key}' ({used}/{cap})"),
        ),
        DisputeError::FinalizedIssue {
            existing_dispute_id,
            issue_fingerprint,
        } => ApiError::owned(
            StatusCode::CONFLICT,
            "dispute_finalized",
            format!(
                "issue '{issue_fingerprint}' is already finalized by dispute '{existing_dispute_id}'"
            ),
        ),
        DisputeError::AlreadyActiveOnTicket {
            existing_dispute_id,
        } => ApiError::owned(
            StatusCode::CONFLICT,
            "dispute_already_active",
            format!("ticket already has active dispute '{existing_dispute_id}'"),
        ),
        DisputeError::NotVotable(msg) => {
            ApiError::owned(StatusCode::CONFLICT, "dispute_not_votable", msg)
        }
        DisputeError::DuplicateVote => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_vote",
            "session has already voted on this dispute",
        ),
        DisputeError::VotingWindowNotClosed { voting_closes_at } => ApiError::owned(
            StatusCode::CONFLICT,
            "voting_window_not_closed",
            format!("voting window has not closed yet (closes at {voting_closes_at})"),
        ),
        DisputeError::NotLead(msg) => ApiError::owned(StatusCode::FORBIDDEN, "forbidden", msg),
        DisputeError::InvalidTransition(msg) => {
            ApiError::owned(StatusCode::CONFLICT, "invalid_state", msg)
        }
        DisputeError::ReopenRequiresNewEvidence(msg) => ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reopen_requires_new_evidence",
            msg,
        ),
        DisputeError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        ),
    }
}

fn operator_actor_id(state: &SharedState, user_id: i64) -> Result<String, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let user = mcp_studio_storage::accounts::get_user(conn.conn()).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.warn(
            "failed to resolve operator actor id",
            &[crate::logging::field("error", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        )
    })?;
    Ok(user
        .map(|u| u.username)
        .unwrap_or_else(|| format!("user:{user_id}")))
}

/// `GET /api/v1/workspaces/{id}/disputes` — list disputes with votes, tally, and catch-up events (`R5`).
pub async fn disputes_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<DisputesQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws_id = ensure_workspace(&state, &id)?;

    let state_filter =
        match q
            .state
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        {
            Some(raw) => Some(DisputeState::parse(raw).map_err(|e| {
                ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_state", e)
            })?),
            None => None,
        };
    let ticket_filter = q
        .ticket_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = q.limit.unwrap_or(50).clamp(1, 200);

    let (items, catchup_json, latest_id, latest_ts) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let policy = mcp_studio_storage::capability::get_workspace_policy(conn.conn(), &ws_id)
            .map_err(|e| {
                state.control.logger.error(
                    "failed to load workspace capability policy for disputes list",
                    &[
                        crate::logging::field("workspace_id", &ws_id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "database error",
                )
            })?;
        let disputes = disp_repo::list_disputes(
            conn.conn(),
            &ws_id,
            state_filter,
            ticket_filter,
            q.since_ts,
            limit,
        )
        .map_err(map_dispute_err_to_api)?;
        let mut items = Vec::with_capacity(disputes.len());
        for d in &disputes {
            let votes = disp_repo::list_dispute_votes(conn.conn(), &ws_id, &d.id)
                .map_err(map_dispute_err_to_api)?;
            let ballots: Vec<BallotSnapshot> =
                votes.iter().map(DisputeVoteRecord::as_ballot).collect();
            let tally = evaluate_tally(
                &ballots,
                d.voting_closes_at,
                policy.dispute_quorum_min_voters,
                now,
            );
            items.push(json!({
                "dispute": dispute_record_json(d),
                "votes": votes.iter().map(dispute_vote_json).collect::<Vec<_>>(),
                "tally": tally,
            }));
        }
        let catchup = disp_repo::list_governance_events(
            conn.conn(),
            Some(&ws_id),
            q.since_ts,
            q.last_seen_id.as_deref(),
            limit,
        )
        .map_err(map_dispute_err_to_api)?;
        let latest_id = catchup.last().map(|e| e.id.clone());
        let latest_ts = catchup.last().map(|e| e.created_at);
        let catchup_json: Vec<Value> = catchup.iter().map(governance_event_json).collect();
        (items, catchup_json, latest_id, latest_ts)
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws_id,
                "disputes": items,
                "catchup_events": catchup_json,
                "cursor": {
                    "latest_event_id": latest_id,
                    "latest_event_ts": latest_ts,
                }
            }
        })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/disputes/{dispute_id}` — inspect one dispute, ballots, tally, and audit trail.
pub async fn dispute_get(
    State(state): State<SharedState>,
    Path((id, dispute_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws_id = ensure_workspace(&state, &id)?;

    let detail = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let d = disp_repo::get_dispute(conn.conn(), &ws_id, &dispute_id)
            .map_err(map_dispute_err_to_api)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "dispute_not_found",
                    "dispute not found",
                )
            })?;
        let db_api_err = |ctx: &str, err: String| {
            state.control.logger.error(
                ctx,
                &[
                    crate::logging::field("workspace_id", &ws_id),
                    crate::logging::field("dispute_id", &dispute_id),
                    crate::logging::field("error", &err),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        };
        let policy = mcp_studio_storage::capability::get_workspace_policy(conn.conn(), &ws_id)
            .map_err(|e| {
                db_api_err(
                    "failed to load workspace capability policy for dispute detail",
                    e.to_string(),
                )
            })?;
        let votes = disp_repo::list_dispute_votes(conn.conn(), &ws_id, &d.id)
            .map_err(map_dispute_err_to_api)?;
        let ballots: Vec<BallotSnapshot> = votes.iter().map(DisputeVoteRecord::as_ballot).collect();
        let tally = evaluate_tally(
            &ballots,
            d.voting_closes_at,
            policy.dispute_quorum_min_voters,
            now,
        );
        let mut stmt = conn
            .conn()
            .prepare(
                "SELECT id, actor_type, actor_id, action, metadata_json, created_at
                 FROM audit_log
                 WHERE workspace_id = ?1 AND target_type = 'dispute' AND target_id = ?2
                 ORDER BY created_at DESC LIMIT 30",
            )
            .map_err(|e| db_api_err("failed to prepare dispute audit query", e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![&ws_id, &d.id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "actor_type": r.get::<_, String>(1)?,
                    "actor_id": r.get::<_, Option<String>>(2)?,
                    "action": r.get::<_, String>(3)?,
                    "metadata": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!({})),
                    "created_at": r.get::<_, i64>(5)?,
                }))
            })
            .map_err(|e| db_api_err("failed to query dispute audit rows", e.to_string()))?;
        let mut audit_rows = Vec::new();
        for row in rows {
            audit_rows.push(
                row.map_err(|e| db_api_err("failed to read dispute audit row", e.to_string()))?,
            );
        }
        json!({
            "dispute": dispute_record_json(&d),
            "votes": votes.iter().map(dispute_vote_json).collect::<Vec<_>>(),
            "tally": tally,
            "audit": audit_rows,
        })
    };

    Ok((StatusCode::OK, Json(json!({ "data": detail }))).into_response())
}

/// `POST /api/v1/workspaces/{id}/disputes/{dispute_id}/resolve` — operator resolution / disagree-and-commit.
pub async fn dispute_resolve(
    State(state): State<SharedState>,
    Path((id, dispute_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ResolveDisputeBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let actor = operator_actor_id(&state, auth.user_id)?;

    let requested = match body
        .resolution
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(DisputeResolution::parse(raw).map_err(|e| {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_resolution", e)
        })?),
        None => None,
    };
    let reason = body
        .reason
        .as_deref()
        .or(body.rationale.as_deref())
        .map(str::trim)
        .unwrap_or("");

    let resolved = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        disp_repo::resolve_dispute(
            conn.conn(),
            &ws_id,
            &dispute_id,
            true,
            requested,
            reason,
            "user",
            Some(&actor),
            now,
        )
        .map_err(map_dispute_err_to_api)?
    };
    publish_dispute_outcome_events(&state, &resolved, "control_plane.dispute_resolve");

    Ok((
        StatusCode::OK,
        Json(json!({ "data": dispute_tally_result_json(&resolved) })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/disputes/{dispute_id}/escalate` — escalate dispute to human principal.
pub async fn dispute_escalate(
    State(state): State<SharedState>,
    Path((id, dispute_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<EscalateDisputeBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let actor = operator_actor_id(&state, auth.user_id)?;
    let reason = body
        .reason
        .as_deref()
        .or(body.rationale.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("escalated via dashboard");

    let escalated = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        disp_repo::resolve_dispute(
            conn.conn(),
            &ws_id,
            &dispute_id,
            true,
            Some(DisputeResolution::EscalatedToHuman),
            reason,
            "user",
            Some(&actor),
            now,
        )
        .map_err(map_dispute_err_to_api)?
    };
    publish_dispute_outcome_events(&state, &escalated, "control_plane.dispute_escalate");

    Ok((
        StatusCode::OK,
        Json(json!({ "data": dispute_tally_result_json(&escalated) })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::config::{Config, Level};
    use crate::control;
    use crate::http::build_state;
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;
    use mcp_studio_core::capability::{
        CostClass, ModelManifestEntry, ModelPrivacy, ReasoningEffort, TicketRequirements,
        WorkspaceCapabilityPolicy,
    };
    use mcp_studio_core::reputation::{ModelReputationKey, ReputationOutcome};

    const CP_HOST: &str = "127.0.0.1:8787";

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn seed_session(
        conn: &rusqlite::Connection,
        ws_id: &str,
        sid: &str,
        is_lead: bool,
        rep_ok: u64,
        now: i64,
    ) {
        mcp_studio_storage::mcp_sessions::upsert_session(
            conn,
            ws_id,
            sid,
            mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
            Some(sid),
            "2025-06-18",
            mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
            now,
        )
        .unwrap();
        if is_lead {
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                conn,
                ws_id,
                sid,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let fam = format!("fam-{sid}");
        mcp_studio_storage::capability::set_session_manifest(
            conn,
            ws_id,
            sid,
            &[ModelManifestEntry {
                model_entry_key: format!("google/{fam}@high"),
                model_name: fam.clone(),
                provider: "google".into(),
                family: fam.clone(),
                version: "1".into(),
                effort: ReasoningEffort::High,
                raw_effort: String::new(),
                context_window: 128_000,
                cost_class: CostClass::Medium,
                privacy: ModelPrivacy::Cloud,
                endpoint_hint: String::new(),
                credential_tag: String::new(),
                verified_on_prem: false,
            }],
            None,
            "oauth",
            Some(sid),
            now,
        )
        .unwrap();
        let key = ModelReputationKey {
            provider: "google".into(),
            family: fam,
            version: "1".into(),
            effort: ReasoningEffort::High,
        };
        for i in 0..rep_ok {
            mcp_studio_storage::reputation::record_reputation_outcome(
                conn,
                ws_id,
                &key,
                ReputationOutcome::Completed,
                now + i as i64,
            )
            .unwrap();
        }
        mcp_studio_storage::capability::record_knowledge_read(
            conn,
            ws_id,
            sid,
            ".knowledges/docs/spec.md",
            "sha-spec",
            now,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn g39_multi_lead_dispute_voting_and_finality() {
        assert!(mcp_studio_core::queue::is_tool_idempotent("dispute.list"));
        assert_eq!(crate::auth::required_scope("dispute.list"), "tickets:read");
        assert_eq!(crate::auth::required_scope("dispute.open"), "tickets:read");
        assert_eq!(crate::auth::required_scope("dispute.vote"), "tickets:read");
        assert_eq!(
            crate::auth::required_scope("dispute.resolve"),
            "tickets:write"
        );
        assert_eq!(
            crate::auth::required_scope("dispute.disagree_and_commit"),
            "tickets:write"
        );

        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-g39-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj_a = dir.join("proj-a");
        let proj_b = dir.join("proj-b");
        std::fs::create_dir_all(proj_a.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj_a.join("src")).unwrap();
        let spec_body = (1..=12)
            .map(|n| format!("Line {n}: # Spec"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(proj_a.join(".knowledges/docs/spec.md"), spec_body).unwrap();
        std::fs::create_dir_all(proj_b.join(".knowledges/docs")).unwrap();
        std::fs::create_dir_all(proj_b.join("src")).unwrap();

        let db_path = dir.join("g39.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let now = now_ms();

        let (ws_a, ws_b, t_disp, t_sib, prov_id) = {
            let conn = db.conn();
            let wa = mcp_studio_storage::workspaces::create(
                conn,
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "g39-ws-a".into(),
                    title: "Gate G39 WS A".into(),
                    description: String::new(),
                    project_dir: proj_a.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-g39-a".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now,
            )
            .unwrap();
            let wb = mcp_studio_storage::workspaces::create(
                conn,
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "g39-ws-b".into(),
                    title: "Gate G39 WS B".into(),
                    description: String::new(),
                    project_dir: proj_b.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-g39-b".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now + 1,
            )
            .unwrap();
            mcp_studio_storage::capability::set_workspace_policy(
                conn,
                &wa.id,
                &WorkspaceCapabilityPolicy {
                    dispute_voting_window_ms: 4_000,
                    dispute_quorum_min_voters: 3,
                    disputes_per_wave_cap: 2,
                    ..WorkspaceCapabilityPolicy::default()
                },
                "user",
                Some("operator"),
                now + 2,
            )
            .unwrap();

            let td = mcp_studio_storage::tickets::create_ticket_with_manifest_and_requirements(
                conn,
                &wa.id,
                "hub_rewrap.go order dispute",
                "RFC #3 real-run scenario",
                None,
                r#"[{"op":"update","path":"secret/hub_rewrap.go"}]"#,
                r#"[".knowledges/docs/spec.md"]"#,
                &TicketRequirements::default(),
                None,
                now + 3,
            )
            .unwrap();
            let ts = mcp_studio_storage::tickets::create_ticket_with_manifest_and_requirements(
                conn,
                &wa.id,
                "Sibling ticket must keep flowing",
                "",
                None,
                r#"[{"op":"update","path":"src/other.rs"}]"#,
                r#"[".knowledges/docs/spec.md"]"#,
                &TicketRequirements::default(),
                None,
                now + 4,
            )
            .unwrap();

            for (sid, is_lead, rep_ok) in [
                ("s-author", false, 5),
                ("s-lead-plan", true, 3),
                ("s-lead-audit", true, 0),
                ("s-w1", false, 5),
                ("s-w2", false, 5),
                ("s-w3", false, 5),
                ("s-bare", false, 5),
                ("s-oob", false, 5),
            ] {
                seed_session(conn, &wa.id, sid, is_lead, rep_ok, now + 5);
            }
            seed_session(conn, &wb.id, "s-b", false, 3, now + 5);
            mcp_studio_storage::capability::record_knowledge_read(
                conn,
                &wa.id,
                "s-w1",
                ".knowledges/docs/spec-v2.md",
                "sha-spec-v2",
                now + 5,
            )
            .unwrap();

            // Author claims td and writes edit_provenance.
            let c = mcp_studio_storage::tickets::try_claim_with_capability(
                conn,
                &wa.id,
                &td.id,
                "s-author",
                Some("s-author"),
                None,
                now + 6,
                None,
            )
            .unwrap()
            .unwrap();
            let pid = mcp_studio_storage::edit_provenance::record_entry_with_session(
                conn,
                &wa.id,
                &td.id,
                "s-author",
                Some("s-author"),
                c.selected_model_key.as_deref(),
                "secret/hub_rewrap.go",
                "published",
                "h0",
                "h1",
                "",
                "",
                now + 7,
            )
            .unwrap();
            (wa, wb, td, ts, pid)
        };

        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            crate::tools::DEV_PEPPER.to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x39u8; 32], 1),
            vec![proj_a.clone(), proj_b.clone()],
        );
        rt.start_queue();
        let state = build_state(
            &Config::default(),
            &dir.to_string_lossy(),
            rt.clone(),
            Some("tok-g39-api"),
            Arc::new(Logger::new(Level::Error)),
        );
        let app = control::router(state.clone());

        // Setup operator session & CSRF.
        let mut setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header(header::HOST, CP_HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-setup-token", "tok-g39-api")
            .body(Body::from(
                json!({
                    "username": "operator",
                    "display_name": "Operator",
                    "password": "password-g39-strong-2026"
                })
                .to_string(),
            ))
            .unwrap();
        setup_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45039))));
        let setup_res = app.clone().oneshot(setup_req).await.unwrap();
        assert_eq!(setup_res.status(), StatusCode::CREATED);
        let cookie = setup_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = read_json(setup_res).await["data"]["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();

        // 1. Open dispute #1 with verified provenance ref via MCP.
        let open1 = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w1",
                Some("s-w1"),
                &json!({
                    "name": "dispute.open",
                    "arguments": {
                        "subject_ticket_id": t_disp.id,
                        "scope_kind": "test_result",
                        "wave_key": "wave-39",
                        "issue_fingerprint": "hub-rewrap-order",
                        "position_a": {
                            "summary": "Reorder breaks keyring rotation",
                            "rationale": "reproduced against provenance commit",
                            "evidence_refs": [format!("provenance:{prov_id}")]
                        },
                        "position_b": {
                            "summary": "Reorder is acceptable",
                            "rationale": "smoke tests passed",
                            "evidence_refs": [".knowledges/docs/spec.md"]
                        }
                    }
                }),
            )
            .await
            .unwrap();
        let d1_id = open1["dispute_id"].as_str().unwrap().to_string();
        assert_eq!(open1["state"], "voting");
        assert_eq!(open1["frozen_only_ticket"], true);

        // Sibling ticket claims cleanly while t_disp is frozen.
        let sib_claim = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w2",
                Some("s-w2"),
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": t_sib.id } }),
            )
            .await
            .unwrap();
        assert_eq!(sib_claim["state"], "claimed");

        // Author vote (weight 0, excluded), bare opinion vote (weight 0), lead-audit down (2.0 * 0.5 = 1.0),
        // 3 proven workers up (3 * 1.0 = 3.0 -> 3/4 = 0.75 >= 2/3).
        let v_author = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-author",
                Some("s-author"),
                &json!({
                    "name": "dispute.vote",
                    "arguments": {
                        "dispute_id": d1_id,
                        "vote": "down",
                        "rationale": "I wrote it",
                        "evidence_refs": [format!("provenance:{prov_id}")]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(v_author["vote"]["author_excluded"], true);
        assert_eq!(v_author["vote"]["computed_weight"], 0.0);

        let v_bare = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-bare",
                Some("s-bare"),
                &json!({
                    "name": "dispute.vote",
                    "arguments": {
                        "dispute_id": d1_id,
                        "vote": "down",
                        "rationale": "gut feeling",
                        "evidence_refs": []
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(v_bare["vote"]["verified_evidence_count"], 0);
        assert_eq!(v_bare["vote"]["computed_weight"], 0.0);

        // Out-of-bounds spec line ref fails server-side line check and counts as unverified (weight 0).
        let v_oob = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-oob",
                Some("s-oob"),
                &json!({
                    "name": "dispute.vote",
                    "arguments": {
                        "dispute_id": d1_id,
                        "vote": "down",
                        "rationale": "nonexistent line",
                        "evidence_refs": ["spec:.knowledges/docs/spec.md:999"]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(v_oob["vote"]["verified_evidence_count"], 0);
        assert_eq!(v_oob["vote"]["computed_weight"], 0.0);

        rt.call_in_workspace_with_session(
            &ws_a.id,
            "s-lead-audit",
            Some("s-lead-audit"),
            &json!({
                "name": "dispute.vote",
                "arguments": {
                    "dispute_id": d1_id,
                    "vote": "down",
                    "rationale": "spec allows it",
                    "evidence_refs": ["spec:.knowledges/docs/spec.md:10"]
                }
            }),
        )
        .await
        .unwrap();
        for sid in ["s-w1", "s-w2", "s-w3"] {
            rt.call_in_workspace_with_session(
                &ws_a.id,
                sid,
                Some(sid),
                &json!({
                    "name": "dispute.vote",
                    "arguments": {
                        "dispute_id": d1_id,
                        "vote": "up",
                        "rationale": "confirmed defect",
                        "evidence_refs": [format!("provenance:{prov_id}")]
                    }
                }),
            )
            .await
            .unwrap();
        }

        // Worker cannot call dispute.resolve or disagree_and_commit.
        let worker_res = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w1",
                Some("s-w1"),
                &json!({ "name": "dispute.resolve", "arguments": { "dispute_id": d1_id } }),
            )
            .await
            .unwrap_err();
        assert_eq!(worker_res.code, "ticket_create_not_delegated");

        // Advance janitor past 4s voting window -> auto-resolves d1 as Approve (final=true).
        let (_, _, _, due_resolved) = rt.run_janitor_tick_full(now_ms() + 10_000).unwrap();
        assert_eq!(due_resolved.len(), 1);
        assert_eq!(due_resolved[0].dispute.id, d1_id);
        assert_eq!(due_resolved[0].dispute.state, DisputeState::Resolved);
        assert_eq!(
            due_resolved[0].dispute.resolution,
            Some(DisputeResolution::Approve)
        );
        assert!(due_resolved[0].dispute.final_flag);
        assert_eq!(due_resolved[0].tally.distinct_binding_voters, 4);
        {
            let db = mcp_studio_core::lock(&rt.db);
            let rep = mcp_studio_storage::reputation::get_reputation(
                db.conn(),
                &ws_a.id,
                &ModelReputationKey {
                    provider: "google".into(),
                    family: "fam-s-author".into(),
                    version: "1".into(),
                    effort: ReasoningEffort::High,
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(rep.tickets_completed, 5);
            assert_eq!(rep.disputes_lost, 1);
            assert!((rep.acceptance_rate - (5.0 / 6.0)).abs() < 1e-9);
        }

        // Finality prevents re-disputing same issue_fingerprint.
        let redispute = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-lead-plan",
                Some("s-lead-plan"),
                &json!({
                    "name": "dispute.open",
                    "arguments": {
                        "subject_ticket_id": t_disp.id,
                        "scope_kind": "test_result",
                        "wave_key": "wave-39",
                        "issue_fingerprint": "hub-rewrap-order",
                        "position_a": {
                            "summary": "Re-open settled bug",
                            "evidence_refs": [".knowledges/docs/spec.md"]
                        }
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(redispute.code, "dispute_finalized");

        // 2. Open dispute #2 in wave-39, disagree_and_commit via MCP (lead-gated, final=false),
        //    then verify wave cap (2/2) blocks #3.
        let open2 = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w1",
                Some("s-w1"),
                &json!({
                    "name": "dispute.open",
                    "arguments": {
                        "subject_ticket_id": t_disp.id,
                        "scope_kind": "spec_compliance",
                        "wave_key": "wave-39",
                        "issue_fingerprint": "op-contract-mismatch",
                        "position_a": {
                            "summary": "op mismatch",
                            "evidence_refs": [".knowledges/docs/spec.md"]
                        }
                    }
                }),
            )
            .await
            .unwrap();
        let d2_id = open2["dispute_id"].as_str().unwrap().to_string();

        // CSRF guard on REST escalate endpoint.
        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{}/disputes/{}/escalate",
                        ws_a.id, d2_id
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"reason":"needs human"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // Escalate via REST with CSRF, then resolve via REST as disagree_and_commit.
        let esc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{}/disputes/{}/escalate",
                        ws_a.id, d2_id
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"reason":"needs principal review"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(esc_res.status(), StatusCode::OK);
        assert_eq!(
            read_json(esc_res).await["data"]["dispute"]["state"],
            "escalated"
        );

        let dac_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{}/disputes/{}/resolve",
                        ws_a.id, d2_id
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"resolution":"disagree_and_commit","rationale":"unblock wave"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dac_res.status(), StatusCode::OK);
        let dac_json = read_json(dac_res).await;
        assert_eq!(
            dac_json["data"]["dispute"]["resolution"],
            "disagree_and_commit"
        );
        assert_eq!(dac_json["data"]["dispute"]["final"], false);

        // Wave cap (2/2) blocks opening dispute #3 in wave-39.
        let cap_err = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w1",
                Some("s-w1"),
                &json!({
                    "name": "dispute.open",
                    "arguments": {
                        "subject_ticket_id": t_disp.id,
                        "scope_kind": "api_consistency",
                        "wave_key": "wave-39",
                        "issue_fingerprint": "extra-issue",
                        "position_a": {
                            "summary": "over cap",
                            "evidence_refs": [".knowledges/docs/spec-v2.md"]
                        }
                    }
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(cap_err.code, "disputes_wave_cap_exceeded");

        // 3. Catch-up cursor (R5) via MCP dispute.list, REST GET /disputes, and SSE /api/v1/events.
        let list_all = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w1",
                Some("s-w1"),
                &json!({ "name": "dispute.list", "arguments": { "since_ts": 0 } }),
            )
            .await
            .unwrap();
        let evs = list_all["catchup_events"].as_array().unwrap();
        assert!(
            evs.len() >= 4,
            "expected >=4 governance events, got {evs:?}"
        );
        let first_id = evs[0]["id"].as_str().unwrap().to_string();

        let list_after = rt
            .call_in_workspace_with_session(
                &ws_a.id,
                "s-w1",
                Some("s-w1"),
                &json!({
                    "name": "dispute.list",
                    "arguments": { "last_seen_id": first_id }
                }),
            )
            .await
            .unwrap();
        let evs_after = list_after["catchup_events"].as_array().unwrap();
        assert_eq!(evs_after.len(), evs.len() - 1);
        assert!(evs_after.iter().all(|e| e["id"] != first_id));

        // SSE /api/v1/events replays durable governance events after Last-Event-ID.
        let sse_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/events?once=true&workspace_id={}", ws_a.id))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("last-event-id", &first_id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_res.status(), StatusCode::OK);
        let sse_body = String::from_utf8(
            sse_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(sse_body.contains("event: status"), "{sse_body}");
        assert!(
            sse_body.contains("event: dispute.resolved")
                || sse_body.contains("event: dispute.escalated"),
            "{sse_body}"
        );
        assert!(!sse_body.contains(&format!("id: {first_id}")), "{sse_body}");

        // 4. D21 isolation: ws_b sees zero disputes and zero catch-up events from ws_a.
        let b_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{}/disputes?since_ts=0",
                        ws_b.id
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_res.status(), StatusCode::OK);
        let b_json = read_json(b_res).await;
        assert!(b_json["data"]["disputes"].as_array().unwrap().is_empty());
        assert!(
            b_json["data"]["catchup_events"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let b_detail = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{}/disputes/{}", ws_b.id, d1_id))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_detail.status(), StatusCode::NOT_FOUND);

        std::fs::remove_dir_all(&dir).ok();
    }
}
