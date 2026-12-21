//! Dispute governance tool handlers (`dispute.*`) and error mapping.

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::{ToolDispatchCtx, ToolRuntime};

impl ToolRuntime {
    pub(super) fn dispatch_dispute_tool(
        &self,
        conn: &rusqlite::Connection,
        tool: &str,
        ctx: &ToolDispatchCtx<'_>,
    ) -> Result<Value, ToolFailure> {
        let ToolDispatchCtx {
            workspace_id,
            agent_id,
            session_id,
            args,
            now,
        } = *ctx;
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);
        match tool {
            "dispute.open" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to open a dispute",
                        )
                    })?;
                let subject_ticket_id = arg("subject_ticket_id").ok_or_else(|| {
                    ToolFailure::new("invalid_params", "subject_ticket_id is required")
                })?;
                let raw_scope = arg("scope_kind")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "scope_kind is required"))?;
                let scope_kind = mcp_studio_core::disputes::DisputeScopeKind::parse(&raw_scope)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let pos_a_val = args
                    .get("position_a")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "position_a is required"))?;
                let position_a: mcp_studio_core::disputes::DisputePosition =
                    serde_json::from_value(pos_a_val.clone()).map_err(|e| {
                        ToolFailure::new("invalid_params", format!("invalid position_a: {e}"))
                    })?;
                let position_b: Option<mcp_studio_core::disputes::DisputePosition> =
                    match args.get("position_b") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                            ToolFailure::new("invalid_params", format!("invalid position_b: {e}"))
                        })?),
                    };
                let d = mcp_studio_storage::disputes::open_dispute(
                    conn,
                    workspace_id,
                    &mcp_studio_storage::disputes::OpenDisputeInput {
                        subject_ticket_id,
                        opened_by_session_id: sid.to_string(),
                        scope_kind,
                        wave_key: arg("wave_key"),
                        issue_fingerprint: arg("issue_fingerprint"),
                        position_a,
                        position_b,
                    },
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                Ok(json!({
                    "dispute_id": d.id,
                    "ticket_id": d.subject_ticket_id,
                    "state": d.state.as_str(),
                    "frozen_only_ticket": true,
                    "dispute": crate::disputes_api::dispute_record_json(&d),
                }))
            }
            "dispute.vote" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to vote on a dispute",
                        )
                    })?;
                let dispute_id = arg("dispute_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dispute_id is required"))?;
                let raw_vote = arg("vote")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "vote is required"))?;
                let vote = mcp_studio_core::disputes::VoteChoice::parse(&raw_vote)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let rationale = arg("rationale")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "rationale is required"))?;
                let evidence_refs: Vec<String> = args
                    .get("evidence_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let (vote_rec, tally_res) = mcp_studio_storage::disputes::cast_vote(
                    conn,
                    workspace_id,
                    &mcp_studio_storage::disputes::CastVoteInput {
                        dispute_id,
                        session_key: sid.to_string(),
                        vote,
                        rationale,
                        evidence_refs,
                    },
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                Ok(json!({
                    "dispute_id": tally_res.dispute.id,
                    "ticket_id": tally_res.dispute.subject_ticket_id,
                    "state": tally_res.dispute.state.as_str(),
                    "resolution": tally_res.dispute.resolution.map(mcp_studio_core::disputes::DisputeResolution::as_str),
                    "final": tally_res.dispute.final_flag,
                    "vote": crate::disputes_api::dispute_vote_json(&vote_rec),
                    "dispute": crate::disputes_api::dispute_record_json(&tally_res.dispute),
                    "votes": tally_res.votes.iter().map(crate::disputes_api::dispute_vote_json).collect::<Vec<_>>(),
                    "tally": tally_res.tally,
                }))
            }
            "dispute.list" => {
                let state_filter = match arg("state")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
                {
                    Some(raw) => Some(
                        mcp_studio_core::disputes::DisputeState::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                    None => None,
                };
                let ticket_filter = arg("subject_ticket_id")
                    .or_else(|| arg("ticket_id"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let since_ts = args.get("since_ts").and_then(|v| v.as_i64());
                let last_seen_id = arg("last_seen_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(50)
                    .clamp(1, 200);
                let policy =
                    mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                        .unwrap_or_default();
                let disputes = mcp_studio_storage::disputes::list_disputes(
                    conn,
                    workspace_id,
                    state_filter,
                    ticket_filter.as_deref(),
                    since_ts,
                    limit,
                )
                .map_err(fail_dispute)?;
                let mut items = Vec::with_capacity(disputes.len());
                for d in &disputes {
                    let votes =
                        mcp_studio_storage::disputes::list_dispute_votes(conn, workspace_id, &d.id)
                            .map_err(fail_dispute)?;
                    let ballots: Vec<mcp_studio_core::disputes::BallotSnapshot> = votes
                        .iter()
                        .map(mcp_studio_storage::disputes::DisputeVoteRecord::as_ballot)
                        .collect();
                    let tally = mcp_studio_core::disputes::evaluate_tally(
                        &ballots,
                        d.voting_closes_at,
                        policy.dispute_quorum_min_voters,
                        now,
                    );
                    items.push(json!({
                        "dispute": crate::disputes_api::dispute_record_json(d),
                        "votes": votes.iter().map(crate::disputes_api::dispute_vote_json).collect::<Vec<_>>(),
                        "tally": tally,
                    }));
                }
                let catchup = mcp_studio_storage::disputes::list_governance_events(
                    conn,
                    Some(workspace_id),
                    since_ts,
                    last_seen_id.as_deref(),
                    limit,
                )
                .map_err(fail_dispute)?;
                let latest_event_id = catchup.last().map(|e| e.id.clone());
                let latest_event_ts = catchup.last().map(|e| e.created_at);
                Ok(json!({
                    "workspace_id": workspace_id,
                    "disputes": items,
                    "catchup_events": catchup.iter().map(crate::disputes_api::governance_event_json).collect::<Vec<_>>(),
                    "cursor": {
                        "latest_event_id": latest_event_id,
                        "latest_event_ts": latest_event_ts,
                    },
                }))
            }
            "dispute.resolve" => {
                let dispute_id = arg("dispute_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dispute_id is required"))?;
                let requested = match arg("resolution")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => Some(
                        mcp_studio_core::disputes::DisputeResolution::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                    None => None,
                };
                let reason = arg("reason")
                    .or_else(|| arg("rationale"))
                    .unwrap_or_default();
                let res = mcp_studio_storage::disputes::resolve_dispute(
                    conn,
                    workspace_id,
                    &dispute_id,
                    true,
                    requested,
                    &reason,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                let mut v = crate::disputes_api::dispute_tally_result_json(&res);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("dispute_id".to_string(), json!(res.dispute.id));
                    obj.insert(
                        "ticket_id".to_string(),
                        json!(res.dispute.subject_ticket_id),
                    );
                    obj.insert("state".to_string(), json!(res.dispute.state.as_str()));
                    obj.insert(
                        "resolution".to_string(),
                        json!(
                            res.dispute
                                .resolution
                                .map(mcp_studio_core::disputes::DisputeResolution::as_str)
                        ),
                    );
                    obj.insert("final".to_string(), json!(res.dispute.final_flag));
                }
                Ok(v)
            }
            "dispute.disagree_and_commit" => {
                let dispute_id = arg("dispute_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dispute_id is required"))?;
                let rationale = arg("rationale")
                    .or_else(|| arg("reason"))
                    .ok_or_else(|| ToolFailure::new("invalid_params", "rationale is required"))?;
                let res = mcp_studio_storage::disputes::disagree_and_commit(
                    conn,
                    workspace_id,
                    &dispute_id,
                    true,
                    &rationale,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(fail_dispute)?;
                let mut v = crate::disputes_api::dispute_tally_result_json(&res);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("dispute_id".to_string(), json!(res.dispute.id));
                    obj.insert(
                        "ticket_id".to_string(),
                        json!(res.dispute.subject_ticket_id),
                    );
                    obj.insert("state".to_string(), json!(res.dispute.state.as_str()));
                    obj.insert(
                        "resolution".to_string(),
                        json!(
                            res.dispute
                                .resolution
                                .map(mcp_studio_core::disputes::DisputeResolution::as_str)
                        ),
                    );
                    obj.insert("final".to_string(), json!(res.dispute.final_flag));
                }
                Ok(v)
            }
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }
}

pub(super) fn fail_dispute(e: mcp_studio_storage::disputes::DisputeError) -> ToolFailure {
    use mcp_studio_storage::disputes::DisputeError;
    match e {
        DisputeError::Validation(msg) => ToolFailure::new("invalid_params", msg),
        DisputeError::NotFound => ToolFailure::new("not_found", "dispute not found"),
        DisputeError::TicketNotFound => {
            ToolFailure::new("ticket_not_found", "subject ticket not found")
        }
        DisputeError::EvidenceRequired(msg) => ToolFailure::new("evidence_required", msg),
        DisputeError::WaveCapExceeded {
            wave_key,
            used,
            cap,
        } => ToolFailure::new(
            "disputes_wave_cap_exceeded",
            format!("disputes_per_wave_cap exceeded for wave '{wave_key}' ({used}/{cap})"),
        ),
        DisputeError::FinalizedIssue {
            existing_dispute_id,
            issue_fingerprint,
        } => ToolFailure::new(
            "dispute_finalized",
            format!(
                "issue '{issue_fingerprint}' is already finalized by dispute '{existing_dispute_id}'"
            ),
        ),
        DisputeError::AlreadyActiveOnTicket {
            existing_dispute_id,
        } => ToolFailure::new(
            "dispute_already_active",
            format!("ticket already has active dispute '{existing_dispute_id}'"),
        ),
        DisputeError::NotVotable(msg) => ToolFailure::new("dispute_not_votable", msg),
        DisputeError::DuplicateVote => ToolFailure::new(
            "duplicate_vote",
            "session has already voted on this dispute",
        ),
        DisputeError::VotingWindowNotClosed { voting_closes_at } => ToolFailure::new(
            "voting_window_not_closed",
            format!("voting window has not closed yet (closes at {voting_closes_at})"),
        ),
        DisputeError::NotLead(msg) => ToolFailure::new("ticket_create_not_delegated", msg),
        DisputeError::InvalidTransition(msg) => ToolFailure::new("invalid_state", msg),
        DisputeError::ReopenRequiresNewEvidence(msg) => {
            ToolFailure::new("reopen_requires_new_evidence", msg)
        }
        DisputeError::Db(db) => ToolFailure::new("db_error", db.to_string()),
    }
}
