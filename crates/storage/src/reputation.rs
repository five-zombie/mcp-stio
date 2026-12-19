//! SQLite storage for persistent empirical model reputation (`migrations/0073_model_reputation.sql`, F38).
//!
//! All queries are strictly scoped by `workspace_id` (`D21`) and survive ephemeral `mcp_sessions`
//! expiration. Write helpers execute directly on `&Connection` without nested transactions so
//! callers like `tickets::transition_inner` can update reputation atomically alongside state changes.

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::capability::{ModelManifestEntry, ReasoningEffort};
use mcp_studio_core::reputation::{ModelReputationKey, ModelReputationRecord, ReputationOutcome};

use crate::db::{DbError, map_sql_err};
use crate::tickets::audit;

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<ModelReputationRecord> {
    let effort_raw: String = r.get(3)?;
    Ok(ModelReputationRecord {
        key: ModelReputationKey {
            provider: r.get(0)?,
            family: r.get(1)?,
            version: r.get(2)?,
            effort: ReasoningEffort::parse(&effort_raw).unwrap_or_default(),
        },
        tickets_completed: r.get::<_, i64>(4)?.max(0) as u64,
        tickets_rejected: r.get::<_, i64>(5)?.max(0) as u64,
        disputes_lost: r.get::<_, i64>(6)?.max(0) as u64,
        acceptance_rate: r.get::<_, f64>(7)?.clamp(0.0, 1.0),
        measured_at: r.get(8)?,
    })
}

/// Fetch one persistent reputation entry for `(workspace_id, provider, family, version, effort)`.
pub fn get_reputation(
    conn: &Connection,
    workspace_id: &str,
    key: &ModelReputationKey,
) -> Result<Option<ModelReputationRecord>, DbError> {
    let norm = key.normalized();
    let sql = "SELECT provider, family, version, effort,
                      tickets_completed, tickets_rejected, disputes_lost, acceptance_rate, measured_at
               FROM model_reputation
               WHERE workspace_id = ?1 AND provider = ?2 AND family = ?3 AND version = ?4 AND effort = ?5";
    conn.query_row(
        sql,
        params![
            workspace_id,
            norm.provider,
            norm.family,
            norm.version,
            norm.effort.as_str()
        ],
        row_to_record,
    )
    .optional()
    .map_err(|e| map_sql_err(e, sql))
}

/// List all reputation rows recorded for `workspace_id`, most recently measured first.
pub fn list_workspace_reputations(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<ModelReputationRecord>, DbError> {
    let sql = "SELECT provider, family, version, effort,
                      tickets_completed, tickets_rejected, disputes_lost, acceptance_rate, measured_at
               FROM model_reputation
               WHERE workspace_id = ?1
               ORDER BY measured_at DESC, provider ASC, family ASC, version ASC, effort ASC";
    let mut stmt = conn.prepare(sql).map_err(|e| map_sql_err(e, sql))?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_record)
        .map_err(|e| map_sql_err(e, sql))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| map_sql_err(e, sql))?);
    }
    Ok(out)
}

/// Load reputation rows matching any entry in `models` within `workspace_id`.
pub fn list_session_reputations(
    conn: &Connection,
    workspace_id: &str,
    models: &[ModelManifestEntry],
) -> Result<Vec<ModelReputationRecord>, DbError> {
    if models.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(models.len());
    for entry in models {
        let key = ModelReputationKey::from_manifest_entry(entry);
        if let Some(rec) = get_reputation(conn, workspace_id, &key)?
            && !out
                .iter()
                .any(|existing: &ModelReputationRecord| existing.key == rec.key)
        {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Increment counters and recompute `acceptance_rate` atomically on the caller's connection/tx.
pub fn record_reputation_outcome(
    conn: &Connection,
    workspace_id: &str,
    key: &ModelReputationKey,
    outcome: ReputationOutcome,
    now_ms: i64,
) -> Result<ModelReputationRecord, DbError> {
    let norm = key.normalized();
    let mut rec = get_reputation(conn, workspace_id, &norm)?
        .unwrap_or_else(|| ModelReputationRecord::empty(norm.clone()));
    rec.apply_outcome(outcome, now_ms);

    let sql = "INSERT INTO model_reputation (
                   workspace_id, provider, family, version, effort,
                   tickets_completed, tickets_rejected, disputes_lost, acceptance_rate, measured_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
               ON CONFLICT(workspace_id, provider, family, version, effort) DO UPDATE SET
                   tickets_completed = excluded.tickets_completed,
                   tickets_rejected = excluded.tickets_rejected,
                   disputes_lost = excluded.disputes_lost,
                   acceptance_rate = excluded.acceptance_rate,
                   measured_at = excluded.measured_at";
    conn.execute(
        sql,
        params![
            workspace_id,
            rec.key.provider,
            rec.key.family,
            rec.key.version,
            rec.key.effort.as_str(),
            rec.tickets_completed as i64,
            rec.tickets_rejected as i64,
            rec.disputes_lost as i64,
            rec.acceptance_rate,
            rec.measured_at,
        ],
    )
    .map_err(|e| map_sql_err(e, sql))?;
    Ok(rec)
}

/// Resolve a ticket's `model_entry_key` back to `(provider, family, version, effort)`.
///
/// Looks up exact `(workspace_id, session_key, model_entry_key)` in `session_model_manifests`
/// first, then falls back to the latest entry with the same `model_entry_key` in `workspace_id`,
/// and finally tries canonical `provider/family:version@effort` parsing.
pub fn resolve_model_key_for_ticket(
    conn: &Connection,
    workspace_id: &str,
    mcp_session_id: Option<&str>,
    model_entry_key: Option<&str>,
) -> Result<Option<ModelReputationKey>, DbError> {
    let Some(clean_key) = model_entry_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Some(sid) = mcp_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        let sql_exact = "SELECT provider, family, version, effort
                         FROM session_model_manifests
                         WHERE workspace_id = ?1 AND session_key = ?2 AND model_entry_key = ?3";
        if let Some(row) = conn
            .query_row(sql_exact, params![workspace_id, sid, clean_key], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .optional()
            .map_err(|e| map_sql_err(e, sql_exact))?
            && let Ok(effort) = ReasoningEffort::parse(&row.3)
        {
            return Ok(Some(
                ModelReputationKey {
                    provider: row.0,
                    family: row.1,
                    version: row.2,
                    effort,
                }
                .normalized(),
            ));
        }
    }

    let sql_ws = "SELECT provider, family, version, effort
                  FROM session_model_manifests
                  WHERE workspace_id = ?1 AND model_entry_key = ?2
                  ORDER BY updated_at DESC LIMIT 1";
    if let Some(row) = conn
        .query_row(sql_ws, params![workspace_id, clean_key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .optional()
        .map_err(|e| map_sql_err(e, sql_ws))?
        && let Ok(effort) = ReasoningEffort::parse(&row.3)
    {
        return Ok(Some(
            ModelReputationKey {
                provider: row.0,
                family: row.1,
                version: row.2,
                effort,
            }
            .normalized(),
        ));
    }

    Ok(ModelReputationKey::parse_canonical_key(clean_key))
}

/// Resolve model attribution and update persistent `model_reputation` plus `audit_log`.
/// Returns `Ok(None)` when the ticket/edit had no attributed model manifest entry (legacy sessions).
pub fn record_ticket_reputation_outcome(
    conn: &Connection,
    workspace_id: &str,
    ticket_id: &str,
    mcp_session_id: Option<&str>,
    model_entry_key: Option<&str>,
    outcome: ReputationOutcome,
    now_ms: i64,
) -> Result<Option<ModelReputationRecord>, DbError> {
    let Some(key) =
        resolve_model_key_for_ticket(conn, workspace_id, mcp_session_id, model_entry_key)?
    else {
        return Ok(None);
    };
    let rec = record_reputation_outcome(conn, workspace_id, &key, outcome, now_ms)?;
    let outcome_str = match outcome {
        ReputationOutcome::Completed => "completed",
        ReputationOutcome::Rejected => "rejected",
        ReputationOutcome::DisputeLost => "dispute_lost",
    };
    audit(
        conn,
        "system",
        None,
        "reputation.updated",
        Some(workspace_id),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "provider": rec.key.provider,
            "family": rec.key.family,
            "version": rec.key.version,
            "effort": rec.key.effort.as_str(),
            "model_entry_key": model_entry_key,
            "outcome": outcome_str,
            "tickets_completed": rec.tickets_completed,
            "tickets_rejected": rec.tickets_rejected,
            "disputes_lost": rec.disputes_lost,
            "acceptance_rate": rec.acceptance_rate,
        })
        .to_string(),
        now_ms,
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(Some(rec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::set_session_manifest;
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::tickets::{
        DEFAULT_WORKSPACE, TicketError, create_ticket_with_manifest_and_requirements, get_ticket,
        transition, try_claim_with_capability,
    };
    use crate::workspaces::{NewWorkspace, create as create_workspace};
    use mcp_studio_core::capability::{
        ClaimRejectionReason, CostClass, DerivedModelTier, ModelPrivacy, TicketRequirements,
    };
    use mcp_studio_core::reputation::{MS_PER_DAY, ReputationPolicy, compute_effective_reputation};
    use mcp_studio_core::tickets::{Actor, TicketState};

    fn setup() -> (std::path::PathBuf, Db, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-rep-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("rep.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("backups"), 1_797_100_000_000).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db, 1_797_100_000_000)
    }

    fn manifest_entry(key: &str, version: &str, effort: ReasoningEffort) -> ModelManifestEntry {
        ModelManifestEntry {
            model_entry_key: key.to_string(),
            model_name: "neon".to_string(),
            provider: "google".to_string(),
            family: "gemini".to_string(),
            version: version.to_string(),
            effort,
            raw_effort: effort.as_str().to_string(),
            context_window: 200_000,
            cost_class: CostClass::Medium,
            privacy: ModelPrivacy::Cloud,
            endpoint_hint: String::new(),
            credential_tag: String::new(),
            verified_on_prem: false,
        }
    }

    #[test]
    fn reputation_persists_across_sessions_isolates_versions_and_workspaces() {
        let (dir, db, now) = setup();
        let conn = db.conn();
        let ws2 = create_workspace(
            conn,
            &NewWorkspace {
                slug: format!("ws-rep-iso-{}", std::process::id()),
                title: "Rep WS2".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-rep-iso".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "treesitter".into(),
                ignored_paths_json: "[]".into(),
            },
            now,
        )
        .unwrap()
        .id;

        // Session 1 registers v1.0, claims ticket, completes review -> done (1 completed).
        set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-ephemeral-1",
            &[manifest_entry(
                "custom-neon-v1",
                "1.0",
                ReasoningEffort::High,
            )],
            None,
            "oauth",
            Some("a1"),
            now,
        )
        .unwrap();

        let t1 = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "T1",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();
        let c1 = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t1.id,
            "a1",
            Some("sess-ephemeral-1"),
            None,
            now,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            c1.ticket.selected_model_key.as_deref(),
            Some("custom-neon-v1")
        );

        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t1.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("a1"),
            "",
            now + 1,
        )
        .unwrap();
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t1.id,
            TicketState::Review,
            Actor::Agent,
            Some("a1"),
            "",
            now + 2,
        )
        .unwrap();
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t1.id,
            TicketState::Done,
            Actor::Agent,
            Some("a1"),
            "ok",
            now + 3,
        )
        .unwrap();

        // selected_model_key stays on Done ticket so later revert provenance remains attributed.
        assert_eq!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
                .unwrap()
                .unwrap()
                .selected_model_key
                .as_deref(),
            Some("custom-neon-v1")
        );

        // Session 2 (different ephemeral session!) gets rework rejection on T2 -> 1 completed, 1 rejected (0.5).
        set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-ephemeral-2",
            &[manifest_entry(
                "custom-neon-v1",
                "1.0",
                ReasoningEffort::High,
            )],
            None,
            "oauth",
            Some("a2"),
            now + 10,
        )
        .unwrap();
        let t2 = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "T2",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements::default(),
            None,
            now + 10,
        )
        .unwrap();
        try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t2.id,
            "a2",
            Some("sess-ephemeral-2"),
            None,
            now + 10,
            None,
        )
        .unwrap();
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t2.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("a2"),
            "",
            now + 11,
        )
        .unwrap();
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t2.id,
            TicketState::Review,
            Actor::Agent,
            Some("a2"),
            "",
            now + 12,
        )
        .unwrap();
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t2.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("reviewer"),
            "needs rework",
            now + 13,
        )
        .unwrap();

        let key_v1 = ModelReputationKey {
            provider: "google".into(),
            family: "gemini".into(),
            version: "1.0".into(),
            effort: ReasoningEffort::High,
        };
        let key_v2 = ModelReputationKey {
            version: "2.0".into(),
            ..key_v1.clone()
        };
        let rep_v1 = get_reputation(conn, DEFAULT_WORKSPACE, &key_v1)
            .unwrap()
            .unwrap();
        assert_eq!(rep_v1.tickets_completed, 1);
        assert_eq!(rep_v1.tickets_rejected, 1);
        assert!((rep_v1.acceptance_rate - 0.5).abs() < 1e-9);
        assert!(
            get_reputation(conn, DEFAULT_WORKSPACE, &key_v2)
                .unwrap()
                .is_none()
        );
        assert!(list_workspace_reputations(conn, &ws2).unwrap().is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn min_track_record_blocks_cold_start_and_stale_models_then_allows_proven_model() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        let m_v1 = manifest_entry("google/gemini:1@high", "1", ReasoningEffort::High);
        let m_v2 = manifest_entry("google/gemini:2@high", "2", ReasoningEffort::High);
        set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-track",
            std::slice::from_ref(&m_v1),
            None,
            "oauth",
            Some("a1"),
            now,
        )
        .unwrap();

        let t_strict = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "Strict track record ticket",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements {
                min_track_record: 0.75,
                ..TicketRequirements::default()
            },
            None,
            now,
        )
        .unwrap();

        // Cold-start model (0.5 prior) is rejected.
        let err = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_strict.id,
            "a1",
            Some("sess-track"),
            None,
            now,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            TicketError::CapabilityRejected { ref rejections, .. }
                if rejections.iter().any(|r| matches!(r, ClaimRejectionReason::NoMatchingModel { model_reasons, .. }
                    if model_reasons.iter().any(|mr| matches!(mr, ClaimRejectionReason::InsufficientTrackRecord { is_cold_start: true, .. }))))
        ));

        // Earn 5/5 completed reviews -> rate 1.0 -> derived tier Frontier -> claim succeeds.
        let k_v1 = ModelReputationKey::from_manifest_entry(&m_v1);
        for i in 0..5 {
            record_reputation_outcome(
                conn,
                DEFAULT_WORKSPACE,
                &k_v1,
                ReputationOutcome::Completed,
                now + i,
            )
            .unwrap();
        }
        let fresh_claim = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_strict.id,
            "a1",
            Some("sess-track"),
            None,
            now + 10,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(fresh_claim.derived_tier, DerivedModelTier::Frontier);
        assert_eq!(
            fresh_claim.ticket.selected_model_key.as_deref(),
            Some("google/gemini:1@high")
        );

        // Release and fast-forward 61 days (> 30d threshold + 30d half-life -> rate decays below 0.75).
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t_strict.id,
            TicketState::Open,
            Actor::Agent,
            Some("a1"),
            "release",
            now + 20,
        )
        .unwrap();
        let after_decay = now + 61 * MS_PER_DAY;
        let stale_err = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_strict.id,
            "a1",
            Some("sess-track"),
            None,
            after_decay,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            stale_err,
            TicketError::CapabilityRejected { ref rejections, .. }
                if rejections.iter().any(|r| matches!(r, ClaimRejectionReason::NoMatchingModel { model_reasons, .. }
                    if model_reasons.iter().any(|mr| matches!(mr, ClaimRejectionReason::InsufficientTrackRecord { is_stale: true, .. }))))
        ));

        // Version bump (v2) starts fresh at cold-start (cannot inherit v1 reputation).
        let eff_v2 = compute_effective_reputation(
            get_reputation(
                conn,
                DEFAULT_WORKSPACE,
                &ModelReputationKey::from_manifest_entry(&m_v2),
            )
            .unwrap()
            .as_ref(),
            &ReputationPolicy::default(),
            now + 10,
        );
        assert!(eff_v2.is_cold_start);
        assert_eq!(eff_v2.derived_tier, DerivedModelTier::Any);

        std::fs::remove_dir_all(&dir).ok();
    }
}
