//! Piggybacked operator notes and notice formatting isolated per workspace and session.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use mcp_studio_storage::tickets as repo;

use super::{
    ToolRuntime, can_ticket_create_conn, now_ms, workspace_knowledge_dir, workspace_project_dir,
};

pub(super) fn operator_note_json(n: &repo::TicketNote) -> Value {
    json!({
        "id": n.id,
        "ticket_id": n.ticket_id,
        "author": n.author,
        "category": n.category,
        "note": n.note,
        "acked_by_agent": n.acked_by_agent,
        "acked_at": n.acked_at,
        "created_at": n.created_at,
        "instruction": "Operator sent an early-action note. Call ticket.read to review context and adjust before your next mutation or commit.",
    })
}

/// Strict session-level ownership check (D29 / T-9.9):
/// when both caller and ticket carry a session ID, the session IDs MUST match —
/// even if the same agent/token opened two different sessions.
pub(super) fn ticket_owned_by(t: &repo::Ticket, agent_id: &str, session_id: Option<&str>) -> bool {
    match (session_id, t.mcp_session_id.as_deref()) {
        (Some(caller_sid), Some(ticket_sid)) => caller_sid == ticket_sid,
        _ => t.owner_agent.as_deref() == Some(agent_id),
    }
}

/// Unacked operator notes piggybacked on every `tools/call` response (`_operator_notes`, D27 / T-9.3 / D29).
pub fn pending_operator_notes_for_workspace(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
) -> Vec<Value> {
    let conn = mcp_studio_core::lock(&rt.db);
    let ticket_ids: Vec<String> = repo::list_tickets(conn.conn(), workspace_id, None)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            !matches!(t.state.as_str(), "done" | "cancelled")
                && (ticket_owned_by(t, agent_id, session_id) || t.owner_agent.is_none())
        })
        .map(|t| t.id)
        .collect();
    repo::pending_ticket_notes(conn.conn(), workspace_id, &ticket_ids)
        .unwrap_or_default()
        .iter()
        .map(operator_note_json)
        .collect()
}

/// Notices piggybacked, isolated per workspace & session (D23, T-3.9, A9 background jobs, D29).
#[cfg(test)]
pub fn pending_notices_for_workspace(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
) -> Vec<Value> {
    pending_notices_for_workspace_with_session(rt, workspace_id, agent_id, None)
}

pub fn pending_notices_for_workspace_with_session(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
) -> Vec<Value> {
    let mut out: Vec<Value> = {
        let conn = mcp_studio_core::lock(&rt.db);
        let now = now_ms();
        let is_lead = match can_ticket_create_conn(conn.conn(), workspace_id, session_id, now) {
            Ok(v) => v,
            Err(e) => {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to check ticket.create delegation for pending notices",
                        "workspace_id": workspace_id,
                        "error": e.message,
                    })
                );
                false
            }
        };
        let owned: Vec<String> = repo::list_tickets(conn.conn(), workspace_id, None)
            .unwrap_or_default()
            .into_iter()
            .filter(|t| {
                ticket_owned_by(t, agent_id, session_id)
                    || (session_id.is_some() && t.created_by_session_id.as_deref() == session_id)
                    || (is_lead && t.state == "requested")
            })
            .map(|t| t.id)
            .collect();
        let mut items: Vec<Value> = repo::pending_notices(conn.conn(), workspace_id, &owned)
            .unwrap_or_default()
            .iter()
            .map(notice_json)
            .collect();
        // Phase 35 (T-35.2): piggyback pending cross-workspace contract change events once on delivery.
        let cw_events = mcp_studio_storage::contract_watchers::list_pending_events_for_consumer(
            conn.conn(),
            workspace_id,
            20,
        )
        .unwrap_or_default();
        if !cw_events.is_empty() {
            let ack_ids: Vec<String> = cw_events.iter().map(|e| e.id.clone()).collect();
            for ev in &cw_events {
                let target_desc = if ev.target_symbol.is_empty() {
                    ev.target_path.clone()
                } else {
                    format!("{}::{}", ev.target_path, ev.target_symbol)
                };
                items.push(json!({
                    "id": ev.id,
                    "kind": "contract.upstream_changed",
                    "subscription_id": ev.subscription_id,
                    "provider_workspace_id": ev.provider_workspace_id,
                    "watch_kind": ev.watch_kind,
                    "target_path": ev.target_path,
                    "target_symbol": ev.target_symbol,
                    "previous_hash": ev.previous_hash,
                    "new_hash": ev.new_hash,
                    "created_ticket_id": ev.created_ticket_id,
                    "created_at": ev.created_at,
                    "message": format!(
                        "Upstream contract changed in provider workspace '{}' at '{}': {} -> {}",
                        ev.provider_workspace_id, target_desc, ev.previous_hash, ev.new_hash
                    ),
                }));
            }
            if let Err(e) = mcp_studio_storage::contract_watchers::ack_events(
                conn.conn(),
                workspace_id,
                &ack_ids,
            ) {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to ack delivered contract_watcher events",
                        "workspace_id": workspace_id,
                        "error": e.to_string(),
                    })
                );
            }
        }
        items
    };
    for jn in rt.jobs.take_notices(workspace_id, agent_id) {
        out.push(json!({
            "kind": "job.completed",
            "job_id": jn.job_id,
            "label": jn.label,
            "status": jn.status.as_str(),
            "exit_code": jn.exit_code,
            "elapsed_ms": jn.elapsed_ms,
            "message": jn.summary,
            "finished_at_ms": jn.finished_at_ms,
        }));
    }
    // Server-side audit cadence piggyback notice (F23 / D41).
    let (proj_dir_opt, knowledge_dir, changes_since_audit, deferral) = {
        let conn = mcp_studio_core::lock(&rt.db);
        let pdir = match workspace_project_dir(conn.conn(), workspace_id) {
            Ok(d) => d,
            Err(e) => {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to load workspace project_dir for audit_due notice",
                        "workspace_id": workspace_id,
                        "error": e.message,
                    })
                );
                None
            }
        };
        let kdir = match workspace_knowledge_dir(conn.conn(), workspace_id) {
            Ok(k) => k,
            Err(e) => {
                rt.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to load workspace knowledge_dir for audit_due notice",
                        "workspace_id": workspace_id,
                        "error": e.message,
                    })
                );
                crate::knowledges::KNOWLEDGES_DIR.to_string()
            }
        };
        (
            pdir,
            kdir,
            mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), workspace_id)
                .unwrap_or(0),
            mcp_studio_storage::profile::get_workspace_audit_deferral(conn.conn(), workspace_id)
                .unwrap_or_default(),
        )
    };
    if let Some(dir) = proj_dir_opt
        && let Ok(Some(proj)) = crate::knowledges::read_project_profile_in(&dir, &knowledge_dir)
        && mcp_studio_core::profile::is_audit_due(
            Some(&proj),
            changes_since_audit,
            deferral.deferred_until_changes,
        )
    {
        out.push(json!({
            "kind": "audit_due",
            "changes_since_audit": changes_since_audit,
            "audit_cadence": proj.audit_cadence.as_str(),
            "audit_skills": proj.audit_skills,
            "message": format!(
                "Audit is due ({changes_since_audit} changes since last audit, cadence={}). Run selected audit skills and call profile.mark_audit_done when complete.",
                proj.audit_cadence.as_str()
            ),
        }));
    }
    out
}

pub(super) fn notice_json(n: &repo::Notice) -> Value {
    json!({
        "id": n.id,
        "ticket_id": n.ticket_id,
        "from_ticket": n.from_ticket,
        "symbol": n.symbol,
        "kind": n.kind,
        "message": n.message,
    })
}
