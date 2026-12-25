//! Shift-left SRP hints (`buffer.patch`, `symbol.insert`, `symbol.replace`),
//! `buffer.commit` SRP gate orchestration, scoped audited waivers, `srp_reject_count`
//! anti-livelock tracking, and post-publish `srp_single_use_helper` checks (`T-43.5` / `FR-18`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use serde::Deserialize;
use serde_json::{Value, json};

use mcp_studio_ast_engine::{AstLanguage, is_test_file_path};
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::srp::{
    SrpFinding, SrpGateConfig, SrpGateMode, SrpRule, SrpSeverity, SrpWaiver, validate_srp_waivers,
};
use mcp_studio_storage::tickets as repo;

use crate::virtual_editor::{
    CachedFileSrp, SrpEvaluationReport, SrpPathFinding, StagedSrpBuffer, evaluate_buffers_srp,
    load_peer_fingerprints,
};

use super::super::{ToolRuntime, can_ticket_create_conn, load_effective_srp_config};

const MAX_TRACKED_REJECT_TICKETS: usize = 1_024;
/// Guided SRP rejections (`1..=3`) stay exempt from `SessionGuardTracker` consecutive-error
/// circuit breaking so agents can fix, split (`FR-18.10`), or escalate (`NFR-4`).
pub(in crate::tools) const SRP_GUARD_EXEMPT_REJECT_LIMIT: u64 = 3;
const SRP_ESCALATION_HINT_THRESHOLD: u32 = 2;

#[derive(Debug, Deserialize)]
struct Phase1SrpRejection {
    blocking: Vec<SrpPathFinding>,
    #[serde(default)]
    warnings: Vec<SrpPathFinding>,
}

pub(super) struct PreparedCommitSrp {
    pub(super) cfg: SrpGateConfig,
    pub(super) peers: Vec<CachedFileSrp>,
    pub(super) waivers: Vec<SrpWaiver>,
    pub(super) lead_approved: bool,
}

fn normalize_rel(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s.trim_start_matches('/').to_string()
}

fn path_finding_json(pf: &SrpPathFinding, is_hint: bool) -> Value {
    let mut obj = json!({
        "rule": pf.finding.rule.as_str(),
        "severity": pf.finding.severity.as_str(),
        "path": pf.path,
        "target": pf.finding.target,
        "message": pf.finding.message,
        "actionable_fix": pf.finding.actionable_fix,
    });
    if !pf.reuse_candidates.is_empty()
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("reuse_candidates".to_string(), json!(pf.reuse_candidates));
    }
    if is_hint && let Some(map) = obj.as_object_mut() {
        map.insert(
            "will_block_commit".to_string(),
            json!(pf.finding.severity.is_blocking()),
        );
    }
    obj
}

fn parse_raw_srp_waivers(args: &Value) -> Result<Vec<SrpWaiver>, ToolFailure> {
    if args
        .get("skip_srp_gate")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Err(ToolFailure::new(
            "srp_waiver_invalid",
            "global skip_srp_gate bypass is forbidden; supply scoped srp_waivers with concrete technical reasons",
        ));
    }
    let Some(raw) = args.get("srp_waivers") else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let arr = raw
        .as_array()
        .ok_or_else(|| ToolFailure::new("srp_waiver_invalid", "srp_waivers must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let waiver: SrpWaiver = serde_json::from_value(item.clone()).map_err(|e| {
            ToolFailure::new(
                "srp_waiver_invalid",
                format!(
                    "invalid srp_waivers entry (expected {{rule, target_symbol, reason}}): {e}"
                ),
            )
        })?;
        out.push(waiver);
    }
    Ok(out)
}

impl ToolRuntime {
    /// Compute non-blocking `srp_hints` for a single patched/mutated buffer without holding
    /// `self.db` and `self.virtual_editor` locks together (`T-43.5`).
    pub(super) fn compute_buffer_srp_hints(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        branch: Option<&str>,
        rel_path: &str,
    ) -> Result<Vec<Value>, ToolFailure> {
        let norm_path = normalize_rel(rel_path);
        if is_test_file_path(&norm_path) || !AstLanguage::is_supported_path(&norm_path) {
            return Ok(Vec::new());
        }

        let (proj_dir, ws_kdir, indexed_files) = {
            let conn = mcp_studio_core::lock(&self.db);
            let Some(ws) =
                mcp_studio_storage::workspaces::get(conn.conn(), workspace_id).map_err(|e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new("db_error", format!("failed to load workspace: {e}"))
                })?
            else {
                return Ok(Vec::new());
            };
            if ws.project_dir.trim().is_empty() {
                return Ok(Vec::new());
            }
            let mtimes =
                mcp_studio_storage::symbol_index::list_indexed_mtimes(conn.conn(), workspace_id)
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new("db_error", format!("failed to list indexed files: {e}"))
                    })?;
            let files: Vec<(String, i64)> = mtimes.into_iter().collect();
            (
                PathBuf::from(&ws.project_dir),
                crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir).to_string(),
                files,
            )
        };

        let cfg = load_effective_srp_config(Some(&proj_dir), &ws_kdir).inspect_err(|_| {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        })?;
        if cfg.mode == SrpGateMode::Off {
            return Ok(Vec::new());
        }

        let (is_new_file, before_text, after_text) = {
            let mut ve = mcp_studio_core::lock(&self.virtual_editor);
            match ve.buffer_before_and_after(workspace_id, ticket_id, branch, &norm_path) {
                Ok(triple) => triple,
                Err(_) => return Ok(Vec::new()),
            }
        };

        let mut exclude = HashSet::new();
        exclude.insert(norm_path.clone());
        let peers = load_peer_fingerprints(
            &self.srp_cache,
            workspace_id,
            &proj_dir,
            &indexed_files,
            &exclude,
        );
        let staged = [StagedSrpBuffer {
            path: &norm_path,
            is_new_file,
            before_text: &before_text,
            after_text: &after_text,
            after_tree: None,
        }];
        let report = evaluate_buffers_srp(&staged, &peers, &[], &cfg);

        let mut hints = Vec::with_capacity(report.blocking.len() + report.warnings.len());
        for pf in &report.blocking {
            hints.push(path_finding_json(pf, true));
        }
        for pf in &report.warnings {
            hints.push(path_finding_json(pf, true));
        }
        Ok(hints)
    }

    /// Load effective SRP config, validate `srp_waivers` (against persistent `audit_log` quota
    /// and `strict`-mode lead approval), and load workspace peer fingerprints outside VE locks.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_commit_srp_state(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        session_id: Option<&str>,
        proj_dir: &Path,
        ws_kdir: &str,
        manifest: &[mcp_studio_core::tickets::FileTarget],
        args: &Value,
        now: i64,
    ) -> Result<Option<PreparedCommitSrp>, ToolFailure> {
        let cfg = load_effective_srp_config(Some(proj_dir), ws_kdir).inspect_err(|_| {
            self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
        })?;
        let raw_waivers = parse_raw_srp_waivers(args)?;
        if cfg.mode == SrpGateMode::Off {
            return Ok(None);
        }

        let (prior_waivers_used, is_lead, indexed_files) = {
            let conn = mcp_studio_core::lock(&self.db);
            let prior = repo::count_ticket_srp_waivers(conn.conn(), workspace_id, ticket_id)
                .map_err(|e| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    ToolFailure::new("db_error", format!("failed to count SRP waivers: {e}"))
                })?;
            let is_lead = if !raw_waivers.is_empty() && cfg.mode == SrpGateMode::Strict {
                can_ticket_create_conn(conn.conn(), workspace_id, session_id, now).inspect_err(
                    |_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    },
                )?
            } else {
                false
            };
            let mtimes =
                mcp_studio_storage::symbol_index::list_indexed_mtimes(conn.conn(), workspace_id)
                    .map_err(|e| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                        ToolFailure::new("db_error", format!("failed to list indexed files: {e}"))
                    })?;
            (prior, is_lead, mtimes.into_iter().collect::<Vec<_>>())
        };

        let validation = validate_srp_waivers(&raw_waivers, prior_waivers_used, &cfg)
            .map_err(|e| ToolFailure::new("srp_waiver_invalid", e.to_string()))?;
        if validation.requires_lead_approval && !is_lead {
            return Err(ToolFailure::new(
                "srp_waiver_requires_lead",
                "in strict srp_gate_mode, SRP waivers require a lead-delegated session or operator approval",
            ));
        }

        // Exclude all files belonging to this ticket's manifest/open buffers from disk peers
        // so moving/splitting symbols across files in one commit never self-collides.
        let mut exclude: HashSet<String> =
            manifest.iter().map(|t| normalize_rel(&t.path)).collect();
        {
            let ve = mcp_studio_core::lock(&self.virtual_editor);
            for p in ve.open_paths_for_ticket(workspace_id, ticket_id) {
                exclude.insert(normalize_rel(&p));
            }
        }
        let peers = load_peer_fingerprints(
            &self.srp_cache,
            workspace_id,
            proj_dir,
            &indexed_files,
            &exclude,
        );

        Ok(Some(PreparedCommitSrp {
            cfg,
            peers,
            waivers: validation.approved,
            lead_approved: validation.requires_lead_approval && is_lead,
        }))
    }

    /// Track per-ticket SRP rejection counts, write `srp.violation` audit records, and return a
    /// structured `srp_gate_rejected` failure with actionable fix & escalation guidance (`NFR-4`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_srp_commit_rejection(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        model_key: Option<&str>,
        mode: SrpGateMode,
        raw_payload: &str,
        now: i64,
    ) -> ToolFailure {
        let parsed: Phase1SrpRejection = match serde_json::from_str(raw_payload) {
            Ok(p) => p,
            Err(e) => {
                return ToolFailure::new(
                    "srp_gate_rejected",
                    format!("SRP gate rejected commit (payload decode error: {e})"),
                );
            }
        };

        let (total_rejects, max_rule_rejects, rule_counts) = {
            let mut map = mcp_studio_core::lock(&self.srp_reject_counts);
            if map.len() >= MAX_TRACKED_REJECT_TICKETS
                && !map.contains_key(&(workspace_id.to_string(), ticket_id.to_string()))
                && let Some(drop_key) = map.keys().next().cloned()
            {
                map.remove(&drop_key);
            }
            let per_rule = map
                .entry((workspace_id.to_string(), ticket_id.to_string()))
                .or_default();
            let mut seen_rules: HashSet<&str> = HashSet::new();
            for pf in &parsed.blocking {
                let rule = pf.finding.rule.as_str();
                if seen_rules.insert(rule) {
                    let c = per_rule.entry(rule.to_string()).or_insert(0);
                    *c = c.saturating_add(1);
                }
            }
            let total_entry = per_rule.entry("_total".to_string()).or_insert(0);
            *total_entry = total_entry.saturating_add(1);
            let total = *total_entry;
            let mut max_rule = 0u32;
            let mut clean_counts: HashMap<String, u32> = HashMap::new();
            for (k, &v) in per_rule.iter() {
                if k != "_total" {
                    max_rule = max_rule.max(v);
                    clean_counts.insert(k.clone(), v);
                }
            }
            (total, max_rule, clean_counts)
        };

        let violation_count = parsed.blocking.len() as u64;
        let model_label = model_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        self.record_ws_metric(workspace_id, |m| {
            m.srp_violations = m.srp_violations.saturating_add(violation_count);
            let entry = m.srp_by_model.entry(model_label).or_default();
            entry.violations = entry.violations.saturating_add(violation_count);
        });

        {
            let conn = mcp_studio_core::lock(&self.db);
            for pf in &parsed.blocking {
                let meta = json!({
                    "rule": pf.finding.rule.as_str(),
                    "severity": pf.finding.severity.as_str(),
                    "path": pf.path,
                    "target": pf.finding.target,
                    "mode": mode.as_str(),
                    "model_key": model_key,
                    "srp_reject_count": total_rejects,
                });
                let meta_str = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
                if repo::audit(
                    conn.conn(),
                    "system",
                    Some(agent_id),
                    "srp.violation",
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
        }

        let findings_json: Vec<Value> = parsed
            .blocking
            .iter()
            .map(|pf| path_finding_json(pf, false))
            .collect();
        let warnings_json: Vec<Value> = parsed
            .warnings
            .iter()
            .map(|pf| path_finding_json(pf, false))
            .collect();

        let summary = parsed
            .blocking
            .first()
            .map(|pf| {
                format!(
                    "{}: {} ({}). Fix: {}",
                    pf.finding.rule.as_str(),
                    pf.finding.message,
                    pf.path,
                    pf.finding.actionable_fix
                )
            })
            .unwrap_or_else(|| "SRP gate rejected commit".to_string());

        let mut data = json!({
            "findings": findings_json,
            "warnings": warnings_json,
            "srp_reject_count": total_rejects,
            "rule_reject_counts": rule_counts,
        });
        if (max_rule_rejects >= SRP_ESCALATION_HINT_THRESHOLD
            || total_rejects >= SRP_ESCALATION_HINT_THRESHOLD)
            && let Some(obj) = data.as_object_mut()
        {
            obj.insert(
                "escalation_hint".to_string(),
                json!(format!(
                    "Repeated SRP rejection ({total_rejects}x) on ticket '{ticket_id}'. Request an emergency SRP split via ticket.request(ticket_type=\"refactor\", urgency=\"emergency\", blocked_ticket_id=\"{ticket_id}\"), supply a scoped technical srp_waivers entry, or call escalate_to_architect."
                )),
            );
        }

        ToolFailure::new("srp_gate_rejected", summary).with_data(data)
    }

    /// Clear tracked SRP rejection counts for `(workspace_id, ticket_id)` after successful commit
    /// or buffer discard.
    pub(super) fn clear_ticket_srp_reject_count(&self, workspace_id: &str, ticket_id: &str) {
        let mut map = mcp_studio_core::lock(&self.srp_reject_counts);
        map.remove(&(workspace_id.to_string(), ticket_id.to_string()));
    }

    /// Post-publish SRP finalization: invalidate committed/deleted paths in `srp_cache`,
    /// run `srp_single_use_helper` against freshly reindexed `workspace_symbol_refs` (`FR-18.7`),
    /// persist `srp.waiver_applied` audit rows (`FR-18.8`), and clear reject counters.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize_commit_srp_post_publish(
        &self,
        workspace_id: &str,
        ticket_id: &str,
        agent_id: &str,
        model_key: Option<&str>,
        prepared: Option<&PreparedCommitSrp>,
        report: &SrpEvaluationReport,
        committed_entries: &[crate::virtual_editor::CommittedFileEntry],
        now: i64,
    ) -> (Vec<Value>, Vec<Value>) {
        // 1. Invalidate modified/deleted files in the LRU fingerprint cache.
        {
            let mut cache = mcp_studio_core::lock(&self.srp_cache);
            for entry in committed_entries {
                match entry {
                    crate::virtual_editor::CommittedFileEntry::Published { path, .. }
                    | crate::virtual_editor::CommittedFileEntry::Deleted { path, .. } => {
                        cache.invalidate_path(workspace_id, path);
                    }
                }
            }
        }
        self.clear_ticket_srp_reject_count(workspace_id, ticket_id);

        let mut warnings_json: Vec<Value> = report
            .warnings
            .iter()
            .map(|pf| path_finding_json(pf, false))
            .collect();
        let mut waivers_applied_json: Vec<Value> = Vec::with_capacity(report.applied_waivers.len());

        let Some(prep) = prepared else {
            return (warnings_json, waivers_applied_json);
        };

        let single_use_sev = prep.cfg.severity_for(SrpRule::SingleUseHelper);
        let conn = mcp_studio_core::lock(&self.db);

        // 2. Non-blocking `srp_single_use_helper` check via `workspace_symbol_refs` (`FR-18.7`).
        if single_use_sev != SrpSeverity::Off && !report.new_helper_candidates.is_empty() {
            for cand in &report.new_helper_candidates {
                let norm_cand = normalize_rel(&cand.path);
                if let Ok(refs) = mcp_studio_storage::symbol_index::find_references(
                    conn.conn(),
                    workspace_id,
                    &cand.name,
                    None,
                ) {
                    let caller_files: BTreeSet<String> = refs
                        .into_iter()
                        .map(|r| normalize_rel(&r.path))
                        .filter(|p| p != &norm_cand && !is_test_file_path(p))
                        .collect();
                    if caller_files.len() <= 1 {
                        let pf = SrpPathFinding {
                            path: norm_cand.clone(),
                            finding: SrpFinding {
                                rule: SrpRule::SingleUseHelper,
                                severity: single_use_sev,
                                target: cand.name.clone(),
                                message: format!(
                                    "new non-public helper '{}' in '{}' is referenced by {} external file(s)",
                                    cand.name,
                                    norm_cand,
                                    caller_files.len()
                                ),
                                actionable_fix:
                                    "keep helper logic local until >= 2 distinct callers share the same invariant"
                                        .to_string(),
                            },
                            reuse_candidates: Vec::new(),
                        };
                        warnings_json.push(path_finding_json(&pf, false));
                    }
                }
            }
        }

        // 3. Persist audited `srp.waiver_applied` rows for every waiver that waived a blocking rule.
        for (waiver, path) in &report.applied_waivers {
            let meta = json!({
                "rule": waiver.rule.trim(),
                "target_symbol": waiver.target_symbol.trim(),
                "reason": waiver.reason.trim(),
                "path": path,
                "mode": prep.cfg.mode.as_str(),
                "model_key": model_key,
                "lead_approved": prep.lead_approved,
            });
            let meta_str = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
            if repo::audit(
                conn.conn(),
                "system",
                Some(agent_id),
                "srp.waiver_applied",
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
            waivers_applied_json.push(meta);
        }

        if !report.applied_waivers.is_empty() {
            let applied_count = report.applied_waivers.len() as u64;
            let model_label = model_key
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            self.record_ws_metric(workspace_id, |m| {
                m.srp_waivers = m.srp_waivers.saturating_add(applied_count);
                let entry = m.srp_by_model.entry(model_label).or_default();
                entry.waivers = entry.waivers.saturating_add(applied_count);
            });
        }

        (warnings_json, waivers_applied_json)
    }
}
