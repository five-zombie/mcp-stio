//! Dispute evidence verification, ticket authorship checks, and reputation adjustments.

use std::io::{BufRead, BufReader};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::disputes::{
    DisputeResolution, DisputeScopeKind, ParsedEvidenceRef, parse_evidence_ref,
};
use mcp_studio_core::reputation::{
    ReputationOutcome, compute_effective_reputation, lookup_reputation,
};

use super::{DisputeError, DisputeRecord, EvidenceVerification, from_sql};
use crate::db::DbError;
use crate::tickets::get_ticket;

const MAX_SPEC_SCAN_BYTES: usize = 8 * 1024 * 1024;

pub(super) fn verify_spec_line_on_disk(
    conn: &Connection,
    workspace_id: &str,
    rel_path: &str,
    line: u64,
) -> Result<bool, DisputeError> {
    if line == 0 {
        return Ok(false);
    }
    let Some(ws) = crate::workspaces::get(conn, workspace_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
    else {
        return Ok(false);
    };
    let proj_dir = ws.project_dir.trim();
    if proj_dir.is_empty() {
        return Ok(false);
    }
    let Ok(resolved) =
        mcp_studio_core::policy::resolve_safe_path(Path::new(proj_dir), rel_path, &[], false, &[])
    else {
        return Ok(false);
    };
    let Ok(file) = std::fs::File::open(&resolved) else {
        return Ok(false);
    };
    let mut reader = BufReader::new(file);
    let mut buf = String::new();
    let mut seen: u64 = 0;
    let mut scanned_bytes: usize = 0;
    loop {
        buf.clear();
        let Ok(n) = reader.read_line(&mut buf) else {
            return Ok(false);
        };
        if n == 0 {
            return Ok(false);
        }
        scanned_bytes = scanned_bytes.saturating_add(n);
        if scanned_bytes > MAX_SPEC_SCAN_BYTES {
            return Ok(false);
        }
        seen = seen.saturating_add(1);
        if seen >= line {
            return Ok(true);
        }
    }
}

/// Verify evidence references strictly server-side against `workspace_id` records.
///
/// - `knowledge:<path>` -> `session_knowledge_reads` for `(workspace_id, session_key, path)`
/// - `spec:<path>:<line>` -> `session_knowledge_reads` AND `1 <= line <= file line count` on disk
/// - `verification:<alias_or_id>` -> `ticket_command_verifications` for `(workspace_id, subject_ticket_id)`
/// - `provenance:<id>` -> `edit_provenance` for `(workspace_id, subject_ticket_id, id)`
pub fn verify_evidence_refs(
    conn: &Connection,
    workspace_id: &str,
    subject_ticket_id: &str,
    session_key: &str,
    refs: &[String],
) -> Result<EvidenceVerification, DisputeError> {
    let mut out = EvidenceVerification::default();
    for raw in refs {
        let Ok(parsed) = parse_evidence_ref(raw) else {
            out.unverified_refs.push(raw.clone());
            continue;
        };
        let ok = match parsed {
            ParsedEvidenceRef::KnowledgeRead { path } => {
                let sql = "SELECT 1 FROM session_knowledge_reads
                           WHERE workspace_id = ?1 AND session_key = ?2 AND path = ?3 LIMIT 1";
                conn.query_row(sql, params![workspace_id, session_key, path], |_| Ok(1i64))
                    .optional()
                    .map_err(|e| from_sql(e, sql))?
                    .is_some()
            }
            ParsedEvidenceRef::SpecLine { path, line } => {
                let sql = "SELECT 1 FROM session_knowledge_reads
                           WHERE workspace_id = ?1 AND session_key = ?2 AND path = ?3 LIMIT 1";
                let read_ok = conn
                    .query_row(sql, params![workspace_id, session_key, path], |_| Ok(1i64))
                    .optional()
                    .map_err(|e| from_sql(e, sql))?
                    .is_some();
                read_ok && verify_spec_line_on_disk(conn, workspace_id, &path, line)?
            }
            ParsedEvidenceRef::VerificationGate { target } => {
                let sql = "SELECT 1 FROM ticket_command_verifications
                           WHERE workspace_id = ?1 AND ticket_id = ?2
                             AND (alias = ?3 OR command_id = ?3)
                           LIMIT 1";
                conn.query_row(
                    sql,
                    params![workspace_id, subject_ticket_id, target],
                    |_| Ok(1i64),
                )
                .optional()
                .map_err(|e| from_sql(e, sql))?
                .is_some()
            }
            ParsedEvidenceRef::EditProvenance { id } => {
                let sql = "SELECT 1 FROM edit_provenance
                           WHERE workspace_id = ?1 AND ticket_id = ?2 AND id = ?3 LIMIT 1";
                conn.query_row(sql, params![workspace_id, subject_ticket_id, id], |_| {
                    Ok(1i64)
                })
                .optional()
                .map_err(|e| from_sql(e, sql))?
                .is_some()
            }
        };
        if ok {
            out.verified_refs.push(raw.clone());
        } else {
            out.unverified_refs.push(raw.clone());
        }
    }
    Ok(out)
}

/// Anti-spoofing author exclusion check across `tickets`, `edit_provenance`, and `audit_log`.
pub fn is_session_ticket_author(
    conn: &Connection,
    workspace_id: &str,
    subject_ticket_id: &str,
    session_key: &str,
) -> Result<bool, DisputeError> {
    let clean_sid = session_key.trim();
    if clean_sid.is_empty() {
        return Ok(false);
    }
    if let Some(t) = get_ticket(conn, workspace_id, subject_ticket_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
        && (t.mcp_session_id.as_deref() == Some(clean_sid)
            || t.created_by_session_id.as_deref() == Some(clean_sid))
    {
        return Ok(true);
    }

    let sql_prov = "SELECT 1 FROM edit_provenance
                    WHERE workspace_id = ?1 AND ticket_id = ?2
                      AND mcp_session_id = ?3
                      AND op IN ('published','deleted')
                    LIMIT 1";
    let in_prov = conn
        .query_row(
            sql_prov,
            params![workspace_id, subject_ticket_id, clean_sid],
            |_| Ok(1i64),
        )
        .optional()
        .map_err(|e| from_sql(e, sql_prov))?
        .is_some();
    if in_prov {
        return Ok(true);
    }

    let sql_audit = "SELECT 1 FROM audit_log
                     WHERE workspace_id = ?1
                       AND target_type = 'ticket'
                       AND target_id = ?2
                       AND action IN ('ticket.claim','ticket.transition')
                       AND CASE WHEN json_valid(metadata_json)
                                THEN json_extract(metadata_json, '$.mcp_session_id')
                                ELSE NULL
                           END = ?3
                     LIMIT 1";
    let in_audit = conn
        .query_row(
            sql_audit,
            params![workspace_id, subject_ticket_id, clean_sid],
            |_| Ok(1i64),
        )
        .optional()
        .map_err(|e| from_sql(e, sql_audit))?
        .is_some();
    Ok(in_audit)
}

pub(super) fn compute_session_reputation_multiplier(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    now_ms: i64,
) -> Result<f64, DisputeError> {
    let cap_policy = crate::capability::get_workspace_policy(conn, workspace_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    let rep_policy = cap_policy.reputation_policy();
    let manifest = crate::capability::get_session_manifest(conn, workspace_id, session_key)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    if manifest.is_empty() {
        return Ok(rep_policy.cold_start_rate.clamp(0.0, 1.0));
    }
    let reps = crate::reputation::list_session_reputations(conn, workspace_id, &manifest)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    let mut best = 0.0_f64;
    for entry in &manifest {
        let rec = lookup_reputation(&reps, entry);
        let eff = compute_effective_reputation(rec, &rep_policy, now_ms);
        if eff.effective_rate > best {
            best = eff.effective_rate;
        }
    }
    Ok(best.clamp(0.0, 1.0))
}

/// Records `ReputationOutcome::DisputeLost` on the subject ticket's attributed model when a
/// final work-quality dispute resolves against the ticket author.
///
/// - External challenger opens (`!opener_is_author`) + finalized `Approve` => author lost.
/// - Ticket author appeals (`opener_is_author`) + finalized `Reject` => author lost.
/// - `Split`, `DisagreeAndCommit` (`final = false`), and `ClaimDecision` never penalize.
pub(super) fn record_dispute_lost_if_applicable(
    conn: &Connection,
    workspace_id: &str,
    dispute: &DisputeRecord,
    resolution: DisputeResolution,
    is_final: bool,
    now_ms: i64,
) -> Result<(), DisputeError> {
    if !is_final
        || !matches!(
            resolution,
            DisputeResolution::Approve | DisputeResolution::Reject
        )
        || dispute.scope_kind == DisputeScopeKind::ClaimDecision
    {
        return Ok(());
    }
    let opener_is_author = is_session_ticket_author(
        conn,
        workspace_id,
        &dispute.subject_ticket_id,
        &dispute.opened_by_session_id,
    )?;
    let author_lost = (!opener_is_author && resolution == DisputeResolution::Approve)
        || (opener_is_author && resolution == DisputeResolution::Reject);
    if !author_lost {
        return Ok(());
    }
    let Some(ticket) = get_ticket(conn, workspace_id, &dispute.subject_ticket_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
    else {
        return Ok(());
    };
    crate::reputation::record_ticket_reputation_outcome(
        conn,
        workspace_id,
        &ticket.id,
        ticket.mcp_session_id.as_deref(),
        ticket.selected_model_key.as_deref(),
        ReputationOutcome::DisputeLost,
        now_ms,
    )
    .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?;
    Ok(())
}

pub(super) fn unfreeze_ticket_for_dispute(
    conn: &Connection,
    workspace_id: &str,
    ticket_id: &str,
    dispute_id: &str,
    now_ms: i64,
) -> Result<(), DisputeError> {
    let Some(t) = get_ticket(conn, workspace_id, ticket_id)
        .map_err(|e| DisputeError::Db(DbError::Sql(e.to_string())))?
    else {
        return Ok(());
    };
    if t.active_dispute_id.as_deref() != Some(dispute_id) {
        return Ok(());
    }
    let next_expires = match (t.claim_expires_at, t.claim_hold_at) {
        (Some(exp), Some(held_at)) => {
            let delta = now_ms.saturating_sub(held_at).max(0);
            Some(exp.saturating_add(delta))
        }
        (exp, _) => exp,
    };
    let sql = "UPDATE tickets
               SET active_dispute_id = NULL,
                   claim_hold_at = NULL,
                   claim_expires_at = ?1,
                   updated_at = ?2
               WHERE workspace_id = ?3 AND id = ?4 AND active_dispute_id = ?5";
    conn.execute(
        sql,
        params![next_expires, now_ms, workspace_id, ticket_id, dispute_id],
    )
    .map_err(|e| from_sql(e, sql))?;
    Ok(())
}
