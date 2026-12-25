//! Commit Parity Gate orchestration for `buffer.commit` and `virtual.merge` (`F44` / `T-44.3`):
//! comment validation, `parity_explanations` & `split_mappings` parsing, lock-free external caller
//! collection from `symbol_index`, bounded per-ticket rejection counting, and `audit_log` recording.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::Ordering;

use serde::Deserialize;
use serde_json::{Value, json};

use mcp_studio_ast_engine::{AstLanguage, list_symbols_in};
use mcp_studio_core::commit_parity::{
    CommitParityReport, DEFAULT_MAX_PARITY_EXEMPT_RETRIES, ExplanationError, ParityExplanation,
    SplitMapping, SymbolCallerRef, validate_commit_comment,
};
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::tickets::{FileOp, FileTarget};
use mcp_studio_storage::tickets as repo;

use crate::virtual_editor::CommitParityAuditSummary;

use super::super::ToolRuntime;

const MAX_TRACKED_PARITY_TICKETS: usize = 1_024;

#[derive(Debug, Deserialize)]
struct Phase1ParityRejectionPayload {
    code: String,
    reason: String,
    bundle_sha256: String,
    report: CommitParityReport,
    #[serde(default)]
    explanation_errors: Vec<ExplanationError>,
}

#[derive(Debug, Deserialize)]
struct Phase1ParityEscalatePayload {
    bundle_sha256: String,
    report: CommitParityReport,
    #[serde(default)]
    explanations: Vec<ParityExplanation>,
    #[serde(default)]
    escalation_reasons: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Phase1ParityApprovalMismatchPayload {
    approved_bundle_sha256: String,
    actual_bundle_sha256: String,
}

fn normalize_rel(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s.trim_start_matches('/').to_string()
}

/// Validate mandatory `comment` argument on `buffer.commit`.
pub(super) fn parse_commit_comment(args: &Value) -> Result<String, ToolFailure> {
    let raw = args
        .get("comment")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    validate_commit_comment(raw).map_err(|e| {
        ToolFailure::new(
            "invalid_params",
            format!(
                "commit comment rejected: {e} (provide a concrete technical comment >= 15 chars and >= 3 distinct non-generic tokens)"
            ),
        )
    })
}

/// Validate optional top-level `comment` and per-ticket `ticket_comments` map on `virtual.merge`.
pub(super) fn parse_merge_comments(
    args: &Value,
) -> Result<(Option<String>, HashMap<String, String>), ToolFailure> {
    let default_comment = match args.get("comment") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                ToolFailure::new("invalid_params", "virtual.merge comment must be a string")
            })?;
            Some(validate_commit_comment(raw).map_err(|e| {
                ToolFailure::new(
                    "invalid_params",
                    format!("virtual.merge comment rejected: {e}"),
                )
            })?)
        }
    };

    let mut per_ticket = HashMap::new();
    if let Some(raw_map) = args.get("ticket_comments")
        && !raw_map.is_null()
    {
        let obj = raw_map.as_object().ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                "ticket_comments must be an object mapping ticket_id to comment string",
            )
        })?;
        for (tid, val) in obj {
            let raw = val.as_str().ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    format!("ticket_comments['{tid}'] must be a string"),
                )
            })?;
            let valid = validate_commit_comment(raw).map_err(|e| {
                ToolFailure::new(
                    "invalid_params",
                    format!("ticket_comments['{tid}'] rejected: {e}"),
                )
            })?;
            per_ticket.insert(tid.clone(), valid);
        }
    }
    Ok((default_comment, per_ticket))
}

/// Parse optional `parity_explanations` array from MCP tool arguments.
pub(super) fn parse_parity_explanations(
    args: &Value,
) -> Result<Vec<ParityExplanation>, ToolFailure> {
    let Some(raw) = args.get("parity_explanations") else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let arr = raw.as_array().ok_or_else(|| {
        ToolFailure::new("invalid_params", "parity_explanations must be an array")
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let entry: ParityExplanation = serde_json::from_value(item.clone()).map_err(|e| {
            ToolFailure::new(
                "invalid_params",
                format!(
                    "invalid parity_explanations entry (expected {{symbol, path?, reason, impact, replacement}}): {e}"
                ),
            )
        })?;
        out.push(entry);
    }
    Ok(out)
}

/// Parse optional `split_mappings` array from MCP tool arguments.
pub(super) fn parse_split_mappings(args: &Value) -> Result<Vec<SplitMapping>, ToolFailure> {
    let Some(raw) = args.get("split_mappings") else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let arr = raw
        .as_array()
        .ok_or_else(|| ToolFailure::new("invalid_params", "split_mappings must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let entry: SplitMapping = serde_json::from_value(item.clone()).map_err(|e| {
            ToolFailure::new(
                "invalid_params",
                format!(
                    "invalid split_mappings entry (expected {{from_path, from_symbol, to_path, to_symbol}}): {e}"
                ),
            )
        })?;
        out.push(entry);
    }
    Ok(out)
}

impl ToolRuntime {
    /// Collect external callers from `workspace_symbol_refs` for every baseline symbol touched by
    /// `ticket_id` without nesting `self.db` and `self.virtual_editor` locks (`T-44.3`).
    pub(super) fn collect_external_callers_for_ticket(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        proj_dir: &Path,
        manifest: &[FileTarget],
    ) -> Result<BTreeMap<String, Vec<SymbolCallerRef>>, ToolFailure> {
        let open_trunks = {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.ticket_open_base_trunks(workspace_id, ticket_id)
        };

        let mut touched_paths: BTreeSet<String> =
            manifest.iter().map(|t| normalize_rel(&t.path)).collect();
        for (p, _) in &open_trunks {
            touched_paths.insert(normalize_rel(p));
        }

        // Extract baseline symbol names outside both `self.db` and `self.virtual_editor` locks.
        let mut sym_names: BTreeSet<String> = BTreeSet::new();
        for (rel_path, base_bytes) in &open_trunks {
            let Some(lang) = AstLanguage::from_path(rel_path) else {
                continue;
            };
            if let Ok(text) = std::str::from_utf8(base_bytes)
                && let Ok(syms) = list_symbols_in(text, lang)
            {
                for s in syms {
                    sym_names.insert(s.name.clone());
                    if let Some((_, leaf)) = s.name.rsplit_once("::") {
                        sym_names.insert(leaf.to_string());
                    }
                }
            }
        }
        for target in manifest {
            if target.op != FileOp::Delete || target.symbol.is_some() {
                continue;
            }
            let Some(lang) = AstLanguage::from_path(&target.path) else {
                continue;
            };
            let abs = proj_dir.join(&target.path);
            if let Ok(text) = std::fs::read_to_string(&abs)
                && let Ok(syms) = list_symbols_in(&text, lang)
            {
                for s in syms {
                    sym_names.insert(s.name.clone());
                    if let Some((_, leaf)) = s.name.rsplit_once("::") {
                        sym_names.insert(leaf.to_string());
                    }
                }
            }
        }

        if sym_names.is_empty() {
            return Ok(BTreeMap::new());
        }

        let mut callers: BTreeMap<String, Vec<SymbolCallerRef>> = BTreeMap::new();
        let conn = mcp_studio_core::lock(&self.db);
        for name in sym_names {
            let refs = mcp_studio_storage::symbol_index::find_references(
                conn.conn(),
                workspace_id,
                &name,
                None,
            )
            .map_err(|e| {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                ToolFailure::new(
                    "db_error",
                    format!("failed querying symbol_index callers for '{name}': {e}"),
                )
            })?;
            let ext: Vec<SymbolCallerRef> = refs
                .into_iter()
                .filter(|r| !touched_paths.contains(&normalize_rel(&r.path)))
                .map(|r| SymbolCallerRef {
                    path: normalize_rel(&r.path),
                    line: r.line,
                })
                .collect();
            if !ext.is_empty() {
                callers.insert(name, ext);
            }
        }
        Ok(callers)
    }

    /// Increment per-ticket parity rejection counter, record `commit_parity.rejected` in
    /// `audit_log`, and return a structured rejection with split/caller diagnostics.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_commit_parity_rejection(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        comment: &str,
        raw_payload: &str,
        now: i64,
    ) -> ToolFailure {
        let parsed: Phase1ParityRejectionPayload = match serde_json::from_str(raw_payload) {
            Ok(p) => p,
            Err(e) => {
                return ToolFailure::new(
                    "commit_parity_rejected",
                    format!("commit parity gate rejected commit (payload decode error: {e})"),
                );
            }
        };

        let reject_count = {
            let mut map = mcp_studio_core::lock(&self.parity_reject_counts);
            let key = (workspace_id.to_string(), ticket_id.to_string());
            if map.len() >= MAX_TRACKED_PARITY_TICKETS
                && !map.contains_key(&key)
                && let Some(drop_key) = map.keys().next().cloned()
            {
                map.remove(&drop_key);
            }
            let entry = map.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };

        let meta = json!({
            "code": parsed.code,
            "comment": comment,
            "bundle_sha256": parsed.bundle_sha256,
            "parity_reject_count": reject_count,
            "losses_count": parsed.report.losses.len(),
            "explanation_errors_count": parsed.explanation_errors.len(),
        });
        let meta_str = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
        {
            let conn = mcp_studio_core::lock(&self.db);
            if repo::audit(
                conn.conn(),
                "system",
                Some(agent_id),
                "commit_parity.rejected",
                Some(workspace_id),
                Some("ticket"),
                Some(ticket_id),
                &meta_str,
                now,
            )
            .is_err()
            {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        let data = json!({
            "bundle_sha256": parsed.bundle_sha256,
            "report": parsed.report,
            "explanation_errors": parsed.explanation_errors,
            "parity_reject_count": reject_count,
            "max_exempt_retries": DEFAULT_MAX_PARITY_EXEMPT_RETRIES,
        });
        ToolFailure::new(&parsed.code, parsed.reason).with_data(data)
    }

    /// Freeze the ticket and its virtual buffers to `pending` (`PENDING_REASON_PARITY_REVIEW`),
    /// persist the structured review payload in `ticket_notes` and `audit_log`
    /// (`commit_parity.review_requested`), emit SSE `ticket.parity_review_requested`, and return
    /// a structured `pending_human_review` response without modifying disk or tripping
    /// `SessionGuardTracker` (`F44` / `T-44.4`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_commit_parity_escalation(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        comment: &str,
        raw_payload: &str,
        now: i64,
    ) -> ToolFailure {
        let parsed: Phase1ParityEscalatePayload = match serde_json::from_str(raw_payload) {
            Ok(p) => p,
            Err(e) => {
                return ToolFailure::new(
                    "pending_human_review",
                    format!("commit requires human parity review (payload decode error: {e})"),
                );
            }
        };

        let review_payload = json!({
            "kind": "commit_parity_review_request",
            "bundle_sha256": parsed.bundle_sha256,
            "comment": comment,
            "missing": parsed.report.losses,
            "split_map": parsed.report.split_matches,
            "parity_explanations": parsed.explanations,
            "escalation_reasons": parsed.escalation_reasons,
            "reduction_pct": parsed.report.reduction_pct,
            "losses_count": parsed.report.losses.len(),
        });
        let payload_str = match serde_json::to_string(&review_payload) {
            Ok(s) => s,
            Err(e) => {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                return ToolFailure::new(
                    "internal_error",
                    format!("failed to serialize commit parity review payload: {e}"),
                );
            }
        };

        // Step 1: Atomically freeze ticket in SQLite (`pending`) + persist `ticket_notes` & `audit_log`.
        let freeze_res = {
            let conn = mcp_studio_core::lock(&self.db);
            repo::freeze_ticket_for_parity_review(
                conn.conn(),
                workspace_id,
                ticket_id,
                agent_id,
                &payload_str,
                now,
            )
        };
        let (frozen_ticket, note_id, audit_id) = match freeze_res {
            Ok(res) => res,
            Err(e) => {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                return ToolFailure::new(
                    "db_error",
                    format!("failed to freeze ticket '{ticket_id}' for human parity review: {e}"),
                );
            }
        };

        // Step 2: Freeze virtual buffers for this ticket (outside `self.db` lock; `QuiesceGate`
        // was already released in Phase-1 cleanup before escalation returned).
        {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            ve.freeze_ticket(workspace_id, ticket_id);
        }

        // Step 3: Emit live SSE `ticket.parity_review_requested` (+ `ticket.updated`) outside all locks.
        let sse_payload = json!({
            "event": "ticket.parity_review_requested",
            "event_id": audit_id,
            "workspace_id": workspace_id,
            "ticket_id": ticket_id,
            "state": frozen_ticket.state,
            "pending_reason": frozen_ticket.pending_reason,
            "bundle_sha256": parsed.bundle_sha256,
            "comment": comment,
            "losses_count": parsed.report.losses.len(),
            "note_id": note_id,
            "created_at": now,
        });
        self.emit_control_event("ticket.parity_review_requested", sse_payload);
        self.emit_control_event(
            "ticket.updated",
            json!({
                "workspace_id": workspace_id,
                "ticket_id": ticket_id,
                "state": frozen_ticket.state,
                "pending_reason": frozen_ticket.pending_reason,
                "action": "parity_review_requested",
            }),
        );

        let data = json!({
            "ticket_id": ticket_id,
            "state": frozen_ticket.state,
            "pending_reason": frozen_ticket.pending_reason,
            "note_id": note_id,
            "audit_id": audit_id,
            "bundle_sha256": parsed.bundle_sha256,
            "comment": comment,
            "missing": parsed.report.losses,
            "split_map": parsed.report.split_matches,
            "parity_explanations": parsed.explanations,
            "report": parsed.report,
            "explanations": parsed.explanations,
            "escalation_reasons": parsed.escalation_reasons,
            "human_review_required": true,
        });
        ToolFailure::new(
            "pending_human_review",
            format!(
                "commit for ticket '{ticket_id}' involves public contract or capability reduction; ticket and virtual buffers are frozen pending human parity review in the Dashboard"
            ),
        )
        .with_data(data)
    }

    /// Invalidate a stale one-time human parity approval immediately when the staged buffer hash
    /// changed even 1 byte after operator approval, and reject the commit fail-closed (`T-44.5`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_commit_parity_approval_mismatch(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        approval: Option<&repo::ParityHumanApproval>,
        raw_payload: &str,
        now: i64,
    ) -> ToolFailure {
        let parsed: Phase1ParityApprovalMismatchPayload = match serde_json::from_str(raw_payload) {
            Ok(p) => p,
            Err(e) => {
                return ToolFailure::new(
                    "parity_approval_bundle_mismatch",
                    format!(
                        "human parity approval invalidated because staged buffer changed (decode error: {e})"
                    ),
                );
            }
        };

        let token = approval
            .map(|a| a.approval_token.as_str())
            .unwrap_or("unknown");
        {
            let conn = mcp_studio_core::lock(&self.db);
            if repo::record_parity_approval_invalidated(
                conn.conn(),
                workspace_id,
                ticket_id,
                agent_id,
                token,
                &parsed.approved_bundle_sha256,
                &parsed.actual_bundle_sha256,
                now,
            )
            .is_err()
            {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        ToolFailure::new(
            "parity_approval_bundle_mismatch",
            format!(
                "human parity approval for ticket '{ticket_id}' was invalidated because the staged buffer changed (approved bundle {}, actual bundle {}); re-submit commit for parity verification",
                parsed.approved_bundle_sha256, parsed.actual_bundle_sha256
            ),
        )
        .with_data(json!({
            "ticket_id": ticket_id,
            "approved_bundle_sha256": parsed.approved_bundle_sha256,
            "actual_bundle_sha256": parsed.actual_bundle_sha256,
            "approval_invalidated": true,
        }))
    }

    /// Clear tracked parity rejection counter for `(workspace_id, ticket_id)` on commit or discard.
    pub(super) fn clear_ticket_parity_reject_count(&self, workspace_id: &str, ticket_id: &str) {
        let mut map = mcp_studio_core::lock(&self.parity_reject_counts);
        map.remove(&(workspace_id.to_string(), ticket_id.to_string()));
    }

    /// Record validated commit `comment`, `bundle_sha256`, `provenance_ids`, optional
    /// `commit_parity.auto_approved`, and consume any single-use human approval after atomic
    /// publish succeeds (`T-44.3`, `T-44.5`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_commit_parity_audit(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        comment: &str,
        provenance_ids: &[i64],
        committed_paths: &[String],
        parity_summary: &CommitParityAuditSummary,
        human_approval: Option<&repo::ParityHumanApproval>,
        now: i64,
    ) {
        self.clear_ticket_parity_reject_count(workspace_id, ticket_id);

        let commit_meta = json!({
            "comment": comment,
            "bundle_sha256": parity_summary.bundle_sha256,
            "provenance_ids": provenance_ids,
            "paths": committed_paths,
            "parity_auto_approved": parity_summary.auto_approved,
            "parity_human_approved": parity_summary.human_approved,
            "split_matches_count": parity_summary.split_matches_count,
        });
        let commit_meta_str =
            serde_json::to_string(&commit_meta).unwrap_or_else(|_| "{}".to_string());

        let conn = mcp_studio_core::lock(&self.db);
        if repo::audit(
            conn.conn(),
            "system",
            Some(agent_id),
            "buffer.commit",
            Some(workspace_id),
            Some("ticket"),
            Some(ticket_id),
            &commit_meta_str,
            now,
        )
        .is_err()
        {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        }

        if parity_summary.human_approved
            && let Some(app) = human_approval
            && repo::record_parity_approval_consumed(
                conn.conn(),
                workspace_id,
                ticket_id,
                agent_id,
                &app.approval_token,
                &parity_summary.bundle_sha256,
                &app.approved_by,
                now,
            )
            .is_err()
        {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        }

        if parity_summary.auto_approved {
            let auto_meta = json!({
                "comment": comment,
                "bundle_sha256": parity_summary.bundle_sha256,
                "verified_notes": parity_summary.verified_notes,
            });
            let auto_meta_str =
                serde_json::to_string(&auto_meta).unwrap_or_else(|_| "{}".to_string());
            if repo::audit(
                conn.conn(),
                "system",
                Some(agent_id),
                "commit_parity.auto_approved",
                Some(workspace_id),
                Some("ticket"),
                Some(ticket_id),
                &auto_meta_str,
                now,
            )
            .is_err()
            {
                self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
