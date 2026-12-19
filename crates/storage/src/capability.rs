//! SQLite storage for F37 capability policy, session model manifests, capability profiles,
//! and pre-claim knowledge read tracking (`migrations/0022`, `0037`, `0038`, `0039`).
//!
//! All queries are strictly scoped by `workspace_id` (`D21`). Server-side `verified_on_prem`
//! recomputation runs inside every manifest write so client payloads can never self-verify.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use mcp_studio_core::capability::{
    AvailableWindow, CostClass, MAX_CAPABILITY_FIELD_LEN, MAX_ENV_REQUIREMENTS_PER_TICKET,
    MAX_MANIFEST_ENTRIES_PER_SESSION, ModelManifestEntry, ModelPrivacy, ReasoningEffort,
    SessionCapabilitySnapshot, WorkspaceCapabilityPolicy, normalize_env_key,
    normalize_knowledge_ref_path, normalize_reasoning_effort, parse_thinking_budget,
};

use crate::db::{DbError, map_sql_err};
use crate::tickets::audit;

/// Typed errors for capability storage operations.
#[derive(Debug)]
pub enum CapabilityError {
    Db(DbError),
    Validation(String),
}

impl std::fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapabilityError::Db(e) => write!(f, "{e}"),
            CapabilityError::Validation(msg) => write!(f, "{msg}"),
        }
    }
}

impl From<DbError> for CapabilityError {
    fn from(e: DbError) -> Self {
        CapabilityError::Db(e)
    }
}

/// Stored per-session capability profile (`session_capability_profiles`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionCapabilityProfile {
    pub workspace_id: String,
    pub session_key: String,
    pub available_window: AvailableWindow,
    pub env_report: BTreeMap<String, bool>,
    pub updated_at: i64,
}

/// Recorded knowledge file read for pre-claim `expertise_refs` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKnowledgeRead {
    pub workspace_id: String,
    pub session_key: String,
    pub path: String,
    pub content_sha256: String,
    pub read_at: i64,
}

/// Compute lowercase hex SHA-256 digest of content bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Read the workspace capability policy, returning safe defaults when no override row exists yet.
pub fn get_workspace_policy(
    conn: &Connection,
    workspace_id: &str,
) -> Result<WorkspaceCapabilityPolicy, CapabilityError> {
    let row = conn
        .query_row(
            "SELECT on_prem_providers_json, on_prem_endpoint_prefixes_json, on_prem_credential_tags_json,
                    xs_claim_window_ms, s_claim_window_ms, m_claim_window_ms,
                    m_max_claim_extends, allow_self_claim_effort_l,
                    reputation_decay_days, reputation_cold_start_rate, reputation_min_samples,
                    dispute_voting_window_ms, dispute_quorum_min_voters, disputes_per_wave_cap
             FROM workspace_capability_policy
             WHERE workspace_id = ?1",
            params![workspace_id],
            |r| {
                let prov_j: String = r.get(0)?;
                let ep_j: String = r.get(1)?;
                let cred_j: String = r.get(2)?;
                Ok(WorkspaceCapabilityPolicy {
                    on_prem_providers: parse_json_str_vec(&prov_j),
                    on_prem_endpoint_prefixes: parse_json_str_vec(&ep_j),
                    on_prem_credential_tags: parse_json_str_vec(&cred_j),
                    xs_claim_window_ms: r.get(3)?,
                    s_claim_window_ms: r.get(4)?,
                    m_claim_window_ms: r.get(5)?,
                    m_max_claim_extends: r.get(6)?,
                    allow_self_claim_effort_l: r.get::<_, i64>(7)? != 0,
                    reputation_decay_days: r.get(8)?,
                    reputation_cold_start_rate: r.get(9)?,
                    reputation_min_samples: r.get::<_, i64>(10)?.max(0) as u64,
                    dispute_voting_window_ms: r.get(11)?,
                    dispute_quorum_min_voters: r.get::<_, i64>(12)?.max(1) as u32,
                    disputes_per_wave_cap: r.get::<_, i64>(13)?.max(1) as u32,
                })
            },
        )
        .optional()
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "get_workspace_policy")))?;

    Ok(row.unwrap_or_default())
}

/// Validate and upsert the workspace capability policy with an append-only audit entry.
pub fn set_workspace_policy(
    conn: &Connection,
    workspace_id: &str,
    policy: &WorkspaceCapabilityPolicy,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<WorkspaceCapabilityPolicy, CapabilityError> {
    policy.validate().map_err(CapabilityError::Validation)?;
    let prov_j = serde_json::to_string(&policy.on_prem_providers)
        .map_err(|e| CapabilityError::Validation(e.to_string()))?;
    let ep_j = serde_json::to_string(&policy.on_prem_endpoint_prefixes)
        .map_err(|e| CapabilityError::Validation(e.to_string()))?;
    let cred_j = serde_json::to_string(&policy.on_prem_credential_tags)
        .map_err(|e| CapabilityError::Validation(e.to_string()))?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_workspace_policy.begin")))?;
    let res = (|| -> Result<(), CapabilityError> {
        conn.execute(
            "INSERT INTO workspace_capability_policy (
                workspace_id, on_prem_providers_json, on_prem_endpoint_prefixes_json,
                on_prem_credential_tags_json, xs_claim_window_ms, s_claim_window_ms,
                m_claim_window_ms, m_max_claim_extends, allow_self_claim_effort_l,
                reputation_decay_days, reputation_cold_start_rate, reputation_min_samples,
                dispute_voting_window_ms, dispute_quorum_min_voters, disputes_per_wave_cap,
                updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(workspace_id) DO UPDATE SET
                on_prem_providers_json = excluded.on_prem_providers_json,
                on_prem_endpoint_prefixes_json = excluded.on_prem_endpoint_prefixes_json,
                on_prem_credential_tags_json = excluded.on_prem_credential_tags_json,
                xs_claim_window_ms = excluded.xs_claim_window_ms,
                s_claim_window_ms = excluded.s_claim_window_ms,
                m_claim_window_ms = excluded.m_claim_window_ms,
                m_max_claim_extends = excluded.m_max_claim_extends,
                allow_self_claim_effort_l = excluded.allow_self_claim_effort_l,
                reputation_decay_days = excluded.reputation_decay_days,
                reputation_cold_start_rate = excluded.reputation_cold_start_rate,
                reputation_min_samples = excluded.reputation_min_samples,
                dispute_voting_window_ms = excluded.dispute_voting_window_ms,
                dispute_quorum_min_voters = excluded.dispute_quorum_min_voters,
                disputes_per_wave_cap = excluded.disputes_per_wave_cap,
                updated_at = excluded.updated_at",
            params![
                workspace_id,
                prov_j,
                ep_j,
                cred_j,
                policy.xs_claim_window_ms,
                policy.s_claim_window_ms,
                policy.m_claim_window_ms,
                policy.m_max_claim_extends,
                i64::from(policy.allow_self_claim_effort_l),
                policy.reputation_decay_days,
                policy.reputation_cold_start_rate,
                policy.reputation_min_samples as i64,
                policy.dispute_voting_window_ms,
                i64::from(policy.dispute_quorum_min_voters),
                i64::from(policy.disputes_per_wave_cap),
                now,
            ],
        )
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_workspace_policy.upsert")))?;

        audit(
            conn,
            actor_type,
            actor_id,
            "workspace.capability_policy_update",
            Some(workspace_id),
            Some("workspace"),
            Some(workspace_id),
            &serde_json::json!({
                "on_prem_providers_count": policy.on_prem_providers.len(),
                "on_prem_endpoint_prefixes_count": policy.on_prem_endpoint_prefixes.len(),
                "on_prem_credential_tags_count": policy.on_prem_credential_tags.len(),
                "xs_claim_window_ms": policy.xs_claim_window_ms,
                "s_claim_window_ms": policy.s_claim_window_ms,
                "m_claim_window_ms": policy.m_claim_window_ms,
                "m_max_claim_extends": policy.m_max_claim_extends,
                "allow_self_claim_effort_l": policy.allow_self_claim_effort_l,
                "reputation_decay_days": policy.reputation_decay_days,
                "reputation_cold_start_rate": policy.reputation_cold_start_rate,
                "reputation_min_samples": policy.reputation_min_samples,
                "dispute_voting_window_ms": policy.dispute_voting_window_ms,
                "dispute_quorum_min_voters": policy.dispute_quorum_min_voters,
                "disputes_per_wave_cap": policy.disputes_per_wave_cap,
            })
            .to_string(),
            now,
        )
        .map_err(|e| CapabilityError::Db(DbError::Sql(e.to_string())))?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_workspace_policy.commit")))?;
            Ok(policy.clone())
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

fn parse_catalog_effort(raw: &str, ctx: &str) -> Result<ReasoningEffort, CapabilityError> {
    ReasoningEffort::parse(raw)
        .map_err(|e| CapabilityError::Db(DbError::Sql(format!("invalid {ctx} row: {e}"))))
}

/// Normalize a provider-specific reasoning effort label or thinking budget using the SQLite
/// `model_effort_catalog` table first (exact provider override -> wildcard `'*'` -> numeric
/// budget range), falling back to the pure core rules when no catalog row matches.
pub fn normalize_reasoning_effort_from_catalog(
    conn: &Connection,
    provider: &str,
    raw: &str,
) -> Result<ReasoningEffort, CapabilityError> {
    let clean_provider = provider.trim().to_ascii_lowercase();
    let clean_raw = raw.trim().to_ascii_lowercase();
    if clean_raw.is_empty() {
        return Err(CapabilityError::Validation(
            "reasoning effort must not be empty".to_string(),
        ));
    }

    let sql_exact = "SELECT normalized_effort
                     FROM model_effort_catalog
                     WHERE provider IN (?1, '*') AND raw_label = ?2
                     ORDER BY CASE WHEN provider = ?1 THEN 0 ELSE 1 END
                     LIMIT 1";
    if let Some(effort_raw) = conn
        .query_row(sql_exact, params![clean_provider, clean_raw], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .map_err(|e| CapabilityError::Db(map_sql_err(e, sql_exact)))?
    {
        return parse_catalog_effort(&effort_raw, "model_effort_catalog");
    }

    if let Some(budget) =
        parse_thinking_budget(&clean_provider, raw).map_err(CapabilityError::Validation)?
    {
        let lookup_budget = budget.max(0);
        let input_prefix = ["thinking_budget:", "budget_tokens:", "budget:"]
            .into_iter()
            .find(|p| clean_raw.starts_with(p));
        let sql_budget = "SELECT provider, raw_label, normalized_effort
                          FROM model_effort_catalog
                          WHERE provider IN (?1, '*')
                            AND (budget_min IS NOT NULL OR budget_max IS NOT NULL)
                            AND (budget_min IS NULL OR budget_min <= ?2)
                            AND (budget_max IS NULL OR budget_max >= ?2)
                          ORDER BY
                            CASE WHEN provider = ?1 THEN 0 ELSE 1 END,
                            (COALESCE(budget_max, 9223372036854775807) - COALESCE(budget_min, 0)) ASC,
                            raw_label ASC";
        let mut stmt = conn
            .prepare(sql_budget)
            .map_err(|e| CapabilityError::Db(map_sql_err(e, sql_budget)))?;
        let rows = stmt
            .query_map(params![clean_provider, lookup_budget], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| CapabilityError::Db(map_sql_err(e, sql_budget)))?;
        let mut candidates = Vec::new();
        for item in rows {
            candidates.push(item.map_err(|e| CapabilityError::Db(map_sql_err(e, sql_budget)))?);
        }
        // Prefer an exact provider + budget-prefix match when multiple budget schemes exist.
        let picked = input_prefix
            .and_then(|pfx| {
                candidates
                    .iter()
                    .find(|(p, lbl, _)| p == &clean_provider && lbl.starts_with(pfx))
            })
            .or_else(|| {
                input_prefix
                    .and_then(|pfx| candidates.iter().find(|(_, lbl, _)| lbl.starts_with(pfx)))
            })
            .or_else(|| candidates.first());
        if let Some((_, _, effort_raw)) = picked {
            return parse_catalog_effort(effort_raw, "model_effort_catalog");
        }
    }

    normalize_reasoning_effort(&clean_provider, raw).map_err(CapabilityError::Validation)
}

/// Atomically replace a session's model manifest and recompute `verified_on_prem` from the
/// workspace allowlist. Optionally updates `available_window` on `session_capability_profiles`.
#[allow(clippy::too_many_arguments)]
pub fn set_session_manifest(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    entries: &[ModelManifestEntry],
    available_window: Option<AvailableWindow>,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<(Vec<ModelManifestEntry>, SessionCapabilityProfile), CapabilityError> {
    let clean_sid = validate_session_key(session_key)?;
    if entries.len() > MAX_MANIFEST_ENTRIES_PER_SESSION {
        return Err(CapabilityError::Validation(format!(
            "manifest exceeds maximum of {MAX_MANIFEST_ENTRIES_PER_SESSION} model entries"
        )));
    }
    let policy = get_workspace_policy(conn, workspace_id)?;
    let allowlist = policy.allowlist();
    let mut verified = Vec::with_capacity(entries.len());
    let mut seen_keys = BTreeSet::new();
    for entry in entries {
        let raw_trimmed = entry.raw_effort.trim();
        let prov_trimmed = entry.provider.trim();
        let resolved_effort = if !raw_trimmed.is_empty()
            && !prov_trimmed.is_empty()
            && raw_trimmed.chars().count() <= MAX_CAPABILITY_FIELD_LEN
            && prov_trimmed.chars().count() <= MAX_CAPABILITY_FIELD_LEN
        {
            Some(normalize_reasoning_effort_from_catalog(
                conn,
                prov_trimmed,
                raw_trimmed,
            )?)
        } else {
            None
        };
        let valid = entry
            .validate_and_verify_with_effort(&allowlist, resolved_effort)
            .map_err(CapabilityError::Validation)?;
        if !seen_keys.insert(valid.model_entry_key.clone()) {
            return Err(CapabilityError::Validation(format!(
                "duplicate model_entry_key '{}' in session manifest",
                valid.model_entry_key
            )));
        }
        verified.push(valid);
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_manifest.begin")))?;
    let res = (|| -> Result<SessionCapabilityProfile, CapabilityError> {
        conn.execute(
            "DELETE FROM session_model_manifests WHERE workspace_id = ?1 AND session_key = ?2",
            params![workspace_id, clean_sid],
        )
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_manifest.delete")))?;

        for entry in &verified {
            conn.execute(
                "INSERT INTO session_model_manifests (
                    workspace_id, session_key, model_entry_key, model_name,
                    provider, family, version, effort, raw_effort,
                    context_window, cost_class, privacy, endpoint_hint,
                    credential_tag, verified_on_prem, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    workspace_id,
                    clean_sid,
                    entry.model_entry_key,
                    entry.model_name,
                    entry.provider,
                    entry.family,
                    entry.version,
                    entry.effort.as_str(),
                    entry.raw_effort,
                    entry.context_window as i64,
                    entry.cost_class.as_str(),
                    entry.privacy.as_str(),
                    entry.endpoint_hint,
                    entry.credential_tag,
                    i64::from(entry.verified_on_prem),
                    now,
                ],
            )
            .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_manifest.insert")))?;
        }

        if let Some(win) = available_window {
            conn.execute(
                "INSERT INTO session_capability_profiles (workspace_id, session_key, available_window, env_report_json, updated_at)
                 VALUES (?1, ?2, ?3, '{}', ?4)
                 ON CONFLICT(workspace_id, session_key) DO UPDATE SET
                    available_window = excluded.available_window,
                    updated_at = excluded.updated_at",
                params![workspace_id, clean_sid, win.as_str(), now],
            )
            .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_manifest.window")))?;
        }

        let profile = get_session_profile(conn, workspace_id, clean_sid)?;
        let summary: Vec<serde_json::Value> = verified
            .iter()
            .map(|e| {
                serde_json::json!({
                    "model_entry_key": e.model_entry_key,
                    "provider": e.provider,
                    "family": e.family,
                    "version": e.version,
                    "effort": e.effort.as_str(),
                    "context_window": e.context_window,
                    "cost_class": e.cost_class.as_str(),
                    "privacy": e.privacy.as_str(),
                    "verified_on_prem": e.verified_on_prem,
                })
            })
            .collect();
        audit(
            conn,
            actor_type,
            actor_id,
            "session.set_manifest",
            Some(workspace_id),
            Some("session"),
            Some(clean_sid),
            &serde_json::json!({
                "models_count": verified.len(),
                "available_window": profile.available_window.as_str(),
                "models": summary,
            })
            .to_string(),
            now,
        )
        .map_err(|e| CapabilityError::Db(DbError::Sql(e.to_string())))?;
        Ok(profile)
    })();
    match res {
        Ok(profile) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_manifest.commit")))?;
            Ok((verified, profile))
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Read all model manifest entries registered for a session in `workspace_id`.
pub fn get_session_manifest(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
) -> Result<Vec<ModelManifestEntry>, CapabilityError> {
    let mut stmt = conn
        .prepare(
            "SELECT model_entry_key, model_name, provider, family, version,
                    effort, raw_effort, context_window, cost_class, privacy,
                    endpoint_hint, credential_tag, verified_on_prem
             FROM session_model_manifests
             WHERE workspace_id = ?1 AND session_key = ?2
             ORDER BY model_entry_key ASC",
        )
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "get_session_manifest.prepare")))?;
    let rows = stmt
        .query_map(params![workspace_id, session_key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, i64>(12)? != 0,
            ))
        })
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "get_session_manifest.query")))?;

    let mut out = Vec::new();
    for item in rows {
        let (
            model_entry_key,
            model_name,
            provider,
            family,
            version,
            effort_s,
            raw_effort,
            ctx,
            cost_s,
            privacy_s,
            endpoint_hint,
            credential_tag,
            verified_on_prem,
        ) = item.map_err(|e| CapabilityError::Db(map_sql_err(e, "get_session_manifest.row")))?;
        out.push(ModelManifestEntry {
            model_entry_key,
            model_name,
            provider,
            family,
            version,
            effort: ReasoningEffort::parse(&effort_s).unwrap_or_default(),
            raw_effort,
            context_window: ctx.max(0) as u64,
            cost_class: CostClass::parse(&cost_s).unwrap_or_default(),
            privacy: ModelPrivacy::parse(&privacy_s).unwrap_or_default(),
            endpoint_hint,
            credential_tag,
            verified_on_prem,
        });
    }
    Ok(out)
}

/// Read the session capability profile (returns safe defaults when no row exists yet).
pub fn get_session_profile(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
) -> Result<SessionCapabilityProfile, CapabilityError> {
    let row = conn
        .query_row(
            "SELECT available_window, env_report_json, updated_at
             FROM session_capability_profiles
             WHERE workspace_id = ?1 AND session_key = ?2",
            params![workspace_id, session_key],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "get_session_profile")))?;

    let Some((win_s, env_j, updated_at)) = row else {
        return Ok(SessionCapabilityProfile {
            workspace_id: workspace_id.to_string(),
            session_key: session_key.to_string(),
            ..SessionCapabilityProfile::default()
        });
    };

    let env_report = serde_json::from_str::<BTreeMap<String, bool>>(&env_j).unwrap_or_default();
    Ok(SessionCapabilityProfile {
        workspace_id: workspace_id.to_string(),
        session_key: session_key.to_string(),
        available_window: AvailableWindow::parse(&win_s).unwrap_or_default(),
        env_report,
        updated_at,
    })
}

/// Normalize, validate, and store a session's environment capability report and optional `available_window`.
#[allow(clippy::too_many_arguments)]
pub fn set_session_env_report(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    env_report: &BTreeMap<String, bool>,
    available_window: Option<AvailableWindow>,
    actor_type: &str,
    actor_id: Option<&str>,
    now: i64,
) -> Result<SessionCapabilityProfile, CapabilityError> {
    let clean_sid = validate_session_key(session_key)?;
    if env_report.len() > MAX_ENV_REQUIREMENTS_PER_TICKET {
        return Err(CapabilityError::Validation(format!(
            "env_report exceeds maximum of {MAX_ENV_REQUIREMENTS_PER_TICKET} entries"
        )));
    }
    let mut normalized = BTreeMap::new();
    for (k, v) in env_report {
        let norm_k = normalize_env_key(k).map_err(CapabilityError::Validation)?;
        normalized.insert(norm_k, *v);
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_env_report.begin")))?;
    let res = (|| -> Result<SessionCapabilityProfile, CapabilityError> {
        let existing = get_session_profile(conn, workspace_id, clean_sid)?;
        let eff_window = available_window.unwrap_or(existing.available_window);
        let env_j = serde_json::to_string(&normalized)
            .map_err(|e| CapabilityError::Validation(e.to_string()))?;

        conn.execute(
            "INSERT INTO session_capability_profiles (
                workspace_id, session_key, available_window, env_report_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(workspace_id, session_key) DO UPDATE SET
                available_window = excluded.available_window,
                env_report_json = excluded.env_report_json,
                updated_at = excluded.updated_at",
            params![workspace_id, clean_sid, eff_window.as_str(), env_j, now],
        )
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "set_session_env_report.upsert")))?;

        audit(
            conn,
            actor_type,
            actor_id,
            "session.set_env_report",
            Some(workspace_id),
            Some("session"),
            Some(clean_sid),
            &serde_json::json!({
                "available_window": eff_window.as_str(),
                "env_keys": normalized.keys().collect::<Vec<_>>(),
            })
            .to_string(),
            now,
        )
        .map_err(|e| CapabilityError::Db(DbError::Sql(e.to_string())))?;

        Ok(SessionCapabilityProfile {
            workspace_id: workspace_id.to_string(),
            session_key: clean_sid.to_string(),
            available_window: eff_window,
            env_report: normalized,
            updated_at: now,
        })
    })();
    match res {
        Ok(profile) => {
            conn.execute_batch("COMMIT;").map_err(|e| {
                CapabilityError::Db(map_sql_err(e, "set_session_env_report.commit"))
            })?;
            Ok(profile)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Upsert a knowledge file read record for pre-claim `expertise_refs` verification.
pub fn record_knowledge_read(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
    path: &str,
    content_sha256: &str,
    now: i64,
) -> Result<(), CapabilityError> {
    let clean_sid = validate_session_key(session_key)?;
    let norm_path = normalize_knowledge_ref_path(path).map_err(CapabilityError::Validation)?;
    conn.execute(
        "INSERT INTO session_knowledge_reads (workspace_id, session_key, path, content_sha256, read_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(workspace_id, session_key, path) DO UPDATE SET
            content_sha256 = excluded.content_sha256,
            read_at = excluded.read_at",
        params![workspace_id, clean_sid, norm_path, content_sha256, now],
    )
    .map_err(|e| CapabilityError::Db(map_sql_err(e, "record_knowledge_read")))?;
    Ok(())
}

/// List normalized knowledge paths already read by `session_key` in `workspace_id`.
pub fn list_knowledge_read_paths(
    conn: &Connection,
    workspace_id: &str,
    session_key: &str,
) -> Result<std::collections::BTreeSet<String>, CapabilityError> {
    if session_key.trim().is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT path FROM session_knowledge_reads
             WHERE workspace_id = ?1 AND session_key = ?2",
        )
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "list_knowledge_read_paths.prepare")))?;
    let rows = stmt
        .query_map(params![workspace_id, session_key], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|e| CapabilityError::Db(map_sql_err(e, "list_knowledge_read_paths.query")))?;
    let mut out = std::collections::BTreeSet::new();
    for item in rows {
        out.insert(
            item.map_err(|e| CapabilityError::Db(map_sql_err(e, "list_knowledge_read_paths.row")))?,
        );
    }
    Ok(out)
}

/// Load a complete capability snapshot (`models`, `available_window`, `env_report`) for claim matching.
pub fn load_session_snapshot(
    conn: &Connection,
    workspace_id: &str,
    session_key: Option<&str>,
) -> Result<SessionCapabilitySnapshot, CapabilityError> {
    let Some(sid) = session_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(SessionCapabilitySnapshot::default());
    };
    let models = get_session_manifest(conn, workspace_id, sid)?;
    let profile = get_session_profile(conn, workspace_id, sid)?;
    Ok(SessionCapabilitySnapshot {
        models,
        available_window: profile.available_window,
        env_report: profile.env_report,
    })
}

fn validate_session_key(session_key: &str) -> Result<&str, CapabilityError> {
    let clean = session_key.trim();
    if clean.is_empty() {
        return Err(CapabilityError::Validation(
            "session_key must not be empty".to_string(),
        ));
    }
    if clean.contains('\0') || clean.chars().count() > MAX_CAPABILITY_FIELD_LEN {
        return Err(CapabilityError::Validation(format!(
            "invalid session_key length or control character (max {MAX_CAPABILITY_FIELD_LEN})"
        )));
    }
    Ok(clean)
}

fn parse_json_str_vec(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::tickets::{
        DEFAULT_WORKSPACE, TicketError, create_ticket_with_manifest_and_requirements,
        extend_ticket_claim, get_ticket, janitor_run_with_events, set_ticket_priority_session,
        try_claim_with_capability,
    };
    use crate::workspaces::{NewWorkspace, create as create_workspace};
    use mcp_studio_core::capability::{
        ClaimRejectionReason, ClaimWindowBehavior, DEFAULT_S_CLAIM_WINDOW_MS,
        DEFAULT_XS_CLAIM_WINDOW_MS, EffortEstimate, ProviderPolicy, TicketRequirements,
    };
    use mcp_studio_core::tickets::CLAIM_HOLD_GRACE_MS;

    fn setup() -> (std::path::PathBuf, Db, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("cap.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("backups"), 1_797_000_000_000).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db, 1_797_000_000_000)
    }

    fn make_ws2(conn: &Connection, dir: &std::path::Path, now: i64) -> String {
        create_workspace(
            conn,
            &NewWorkspace {
                slug: format!("ws-cap-iso-{}", std::process::id()),
                title: "Isolated WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-cap-iso".into(),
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
        .id
    }

    #[test]
    fn workspace_policy_defaults_validation_roundtrip_and_audit() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        let defaults = get_workspace_policy(conn, DEFAULT_WORKSPACE).unwrap();
        assert_eq!(defaults, WorkspaceCapabilityPolicy::default());
        assert_eq!(defaults.xs_claim_window_ms, DEFAULT_XS_CLAIM_WINDOW_MS);
        assert_eq!(defaults.s_claim_window_ms, DEFAULT_S_CLAIM_WINDOW_MS);
        assert!(defaults.on_prem_providers.is_empty());

        let mut bad = defaults.clone();
        bad.on_prem_endpoint_prefixes = vec!["ftp://vllm.local".into()];
        assert!(matches!(
            set_workspace_policy(conn, DEFAULT_WORKSPACE, &bad, "user", Some("op"), now),
            Err(CapabilityError::Validation(_))
        ));

        let custom = WorkspaceCapabilityPolicy {
            on_prem_providers: vec!["self-hosted".into()],
            on_prem_endpoint_prefixes: vec!["https://vllm.local".into()],
            on_prem_credential_tags: vec!["corp-vllm".into()],
            xs_claim_window_ms: 120_000,
            s_claim_window_ms: 1_200_000,
            m_claim_window_ms: 1_500_000,
            m_max_claim_extends: 2,
            allow_self_claim_effort_l: false,
            reputation_decay_days: 14,
            reputation_cold_start_rate: 0.45,
            reputation_min_samples: 4,
            dispute_voting_window_ms: 172_800_000,
            dispute_quorum_min_voters: 4,
            disputes_per_wave_cap: 3,
        };
        let saved = set_workspace_policy(
            conn,
            DEFAULT_WORKSPACE,
            &custom,
            "user",
            Some("op"),
            now + 1,
        )
        .unwrap();
        assert_eq!(saved, custom);
        assert_eq!(
            get_workspace_policy(conn, DEFAULT_WORKSPACE).unwrap(),
            custom
        );

        let audit_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND action = 'workspace.capability_policy_update'",
                params![DEFAULT_WORKSPACE],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_cnt, 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn session_manifest_recomputes_on_prem_and_isolates_workspaces() {
        let (dir, db, now) = setup();
        let conn = db.conn();
        let ws2 = make_ws2(conn, &dir, now);

        set_workspace_policy(
            conn,
            DEFAULT_WORKSPACE,
            &WorkspaceCapabilityPolicy {
                on_prem_providers: vec!["self-hosted".into()],
                on_prem_endpoint_prefixes: vec!["https://vllm.local".into()],
                on_prem_credential_tags: vec!["corp-vllm".into()],
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        let entries = vec![
            ModelManifestEntry {
                model_entry_key: "verified-local".into(),
                model_name: "hermes-70b".into(),
                provider: "self-hosted".into(),
                family: "hermes".into(),
                version: "1.0".into(),
                effort: ReasoningEffort::Low,
                raw_effort: "thinking_budget:8192".into(),
                context_window: 128_000,
                cost_class: CostClass::Low,
                privacy: ModelPrivacy::OnPrem,
                endpoint_hint: "https://vllm.local/v1".into(),
                credential_tag: String::new(),
                // Server must upgrade this to true based on allowlist.
                verified_on_prem: false,
            },
            ModelManifestEntry {
                model_entry_key: "spoofed-local".into(),
                model_name: "fake-local".into(),
                provider: "other-cloud".into(),
                family: "fake".into(),
                version: "1".into(),
                effort: ReasoningEffort::High,
                raw_effort: String::new(),
                context_window: 200_000,
                cost_class: CostClass::Free,
                privacy: ModelPrivacy::OnPrem,
                endpoint_hint: "https://vllm.local.spoofed/v1".into(),
                credential_tag: String::new(),
                // Server must override this spoofed claim back to false.
                verified_on_prem: true,
            },
        ];

        let (saved, profile) = set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-a",
            &entries,
            Some(AvailableWindow::FourHours),
            "oauth",
            Some("agent-a"),
            now + 5,
        )
        .unwrap();
        assert_eq!(profile.available_window, AvailableWindow::FourHours);
        assert_eq!(saved.len(), 2);

        let v_ok = saved
            .iter()
            .find(|e| e.model_entry_key == "verified-local")
            .unwrap();
        assert!(v_ok.verified_on_prem);
        assert_eq!(v_ok.effort, ReasoningEffort::High);

        let v_spoof = saved
            .iter()
            .find(|e| e.model_entry_key == "spoofed-local")
            .unwrap();
        assert!(!v_spoof.verified_on_prem);

        // Atomic replace removes previous entries.
        let (replaced, _) = set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-a",
            std::slice::from_ref(v_ok),
            None,
            "oauth",
            Some("agent-a"),
            now + 6,
        )
        .unwrap();
        assert_eq!(replaced.len(), 1);
        assert_eq!(
            get_session_manifest(conn, DEFAULT_WORKSPACE, "sess-a")
                .unwrap()
                .len(),
            1
        );

        // Cross-workspace isolation (D21): ws2 neither sees sess-a nor inherits allowlist.
        assert!(
            get_session_manifest(conn, &ws2, "sess-a")
                .unwrap()
                .is_empty()
        );
        let (ws2_saved, _) = set_session_manifest(
            conn,
            &ws2,
            "sess-a",
            &[ModelManifestEntry {
                verified_on_prem: true,
                ..v_ok.clone()
            }],
            None,
            "oauth",
            Some("agent-a"),
            now + 7,
        )
        .unwrap();
        assert!(!ws2_saved[0].verified_on_prem);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn env_report_knowledge_reads_and_snapshot_isolation() {
        let (dir, db, now) = setup();
        let conn = db.conn();
        let ws2 = make_ws2(conn, &dir, now);

        let mut bad_env = BTreeMap::new();
        bad_env.insert("invalid key!".into(), true);
        assert!(matches!(
            set_session_env_report(
                conn,
                DEFAULT_WORKSPACE,
                "sess-env",
                &bad_env,
                None,
                "oauth",
                Some("a"),
                now
            ),
            Err(CapabilityError::Validation(_))
        ));

        let env = BTreeMap::from([("MLock".into(), true), ("GPU".into(), false)]);
        let prof = set_session_env_report(
            conn,
            DEFAULT_WORKSPACE,
            "sess-env",
            &env,
            Some(AvailableWindow::Wave),
            "oauth",
            Some("a"),
            now + 1,
        )
        .unwrap();
        assert_eq!(prof.available_window, AvailableWindow::Wave);
        assert_eq!(prof.env_report.get("mlock"), Some(&true));
        assert_eq!(prof.env_report.get("gpu"), Some(&false));

        // Knowledge reads normalize slashes and reject traversal.
        assert!(matches!(
            record_knowledge_read(
                conn,
                DEFAULT_WORKSPACE,
                "sess-env",
                "../secret.md",
                "abc",
                now
            ),
            Err(CapabilityError::Validation(_))
        ));
        let h1 = sha256_hex(b"v1");
        let h2 = sha256_hex(b"v2");
        record_knowledge_read(
            conn,
            DEFAULT_WORKSPACE,
            "sess-env",
            ".knowledges//docs/arch.md",
            &h1,
            now + 2,
        )
        .unwrap();
        record_knowledge_read(
            conn,
            DEFAULT_WORKSPACE,
            "sess-env",
            ".knowledges/docs/arch.md",
            &h2,
            now + 3,
        )
        .unwrap();

        let paths = list_knowledge_read_paths(conn, DEFAULT_WORKSPACE, "sess-env").unwrap();
        assert_eq!(paths.len(), 1);
        assert!(paths.contains(".knowledges/docs/arch.md"));
        let stored_hash: String = conn
            .query_row(
                "SELECT content_sha256 FROM session_knowledge_reads
                 WHERE workspace_id = ?1 AND session_key = 'sess-env' AND path = '.knowledges/docs/arch.md'",
                params![DEFAULT_WORKSPACE],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_hash, h2);

        // Snapshot & read isolation across workspaces.
        let snap_ws1 = load_session_snapshot(conn, DEFAULT_WORKSPACE, Some("sess-env")).unwrap();
        assert_eq!(snap_ws1.available_window, AvailableWindow::Wave);
        assert_eq!(snap_ws1.env_report.get("mlock"), Some(&true));

        let snap_ws2 = load_session_snapshot(conn, &ws2, Some("sess-env")).unwrap();
        assert_eq!(snap_ws2.available_window, AvailableWindow::ThirtyMin);
        assert!(snap_ws2.env_report.is_empty());
        assert!(
            list_knowledge_read_paths(conn, &ws2, "sess-env")
                .unwrap()
                .is_empty()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn try_claim_with_capability_enforces_rules_budgeted_extends_and_planner_l() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        set_workspace_policy(
            conn,
            DEFAULT_WORKSPACE,
            &WorkspaceCapabilityPolicy {
                on_prem_providers: vec!["local".into()],
                m_max_claim_extends: 2,
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        let t_xs = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "XS ticket",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements::default(),
            None,
            now,
        )
        .unwrap();
        let t_m = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "M ticket",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements {
                effort_estimate: EffortEstimate::M,
                min_context: 100_000,
                min_reasoning: ReasoningEffort::High,
                provider_policy: ProviderPolicy::OnPremOnly,
                expertise_refs: vec![".knowledges/sec.md".into()],
                env_requirements: vec!["mlock".into()],
                completion_proof: "cargo test".into(),
                min_track_record: 0.0,
                require_probe: false,
                probe_id: None,
            },
            None,
            now,
        )
        .unwrap();
        let t_l = create_ticket_with_manifest_and_requirements(
            conn,
            DEFAULT_WORKSPACE,
            "L ticket",
            "",
            None,
            "[]",
            "[]",
            &TicketRequirements {
                effort_estimate: EffortEstimate::L,
                ..TicketRequirements::default()
            },
            None,
            now,
        )
        .unwrap();

        // 1. Legacy session without manifest claims XS with 3-minute default window.
        let xs_claim = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_xs.id,
            "agent-xs",
            Some("sess-xs"),
            None,
            now,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            xs_claim.window_behavior,
            ClaimWindowBehavior::Fixed {
                window_ms: DEFAULT_XS_CLAIM_WINDOW_MS
            }
        );
        assert_eq!(
            xs_claim.ticket.claim_expires_at,
            Some(now + DEFAULT_XS_CLAIM_WINDOW_MS)
        );

        // 2. Session missing manifest/read/env is rejected on M ticket & persisted outside rollback.
        let err = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_m.id,
            "agent-m",
            Some("sess-m"),
            None,
            now,
            None,
        )
        .unwrap_err();
        match err {
            TicketError::CapabilityRejected { rejections, .. } => {
                assert!(
                    rejections
                        .iter()
                        .any(|r| matches!(r, ClaimRejectionReason::InsufficientWindow { .. }))
                );
                assert!(
                    rejections
                        .iter()
                        .any(|r| matches!(r, ClaimRejectionReason::MissingExpertiseRead { .. }))
                );
                assert!(
                    rejections
                        .iter()
                        .any(|r| matches!(r, ClaimRejectionReason::MissingEnvRequirement { .. }))
                );
                assert!(
                    rejections
                        .iter()
                        .any(|r| matches!(r, ClaimRejectionReason::ManifestRequired { .. }))
                );
            }
            other => panic!("expected CapabilityRejected, got {other:?}"),
        }
        let rej_audit: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim_rejected'",
                params![DEFAULT_WORKSPACE, t_m.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rej_audit, 1);

        // 3. Provision verified manifest + 4h window + env + read -> M claim succeeds with budgeted extends.
        set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-m",
            &[ModelManifestEntry {
                model_entry_key: "local/qwen@high".into(),
                model_name: "qwen".into(),
                provider: "local".into(),
                family: "qwen".into(),
                version: "2.5".into(),
                effort: ReasoningEffort::High,
                raw_effort: String::new(),
                context_window: 128_000,
                cost_class: CostClass::Low,
                privacy: ModelPrivacy::OnPrem,
                endpoint_hint: String::new(),
                credential_tag: String::new(),
                verified_on_prem: false,
            }],
            Some(AvailableWindow::FourHours),
            "oauth",
            Some("agent-m"),
            now + 1,
        )
        .unwrap();
        set_session_env_report(
            conn,
            DEFAULT_WORKSPACE,
            "sess-m",
            &BTreeMap::from([("mlock".into(), true)]),
            None,
            "oauth",
            Some("agent-m"),
            now + 1,
        )
        .unwrap();
        record_knowledge_read(
            conn,
            DEFAULT_WORKSPACE,
            "sess-m",
            ".knowledges/sec.md",
            &sha256_hex(b"sec"),
            now + 1,
        )
        .unwrap();

        let m_claim = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_m.id,
            "agent-m",
            Some("sess-m"),
            None,
            now + 2,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            m_claim.selected_model_key.as_deref(),
            Some("local/qwen@high")
        );
        assert_eq!(
            m_claim.window_behavior,
            ClaimWindowBehavior::HoldAndPause {
                window_ms: 1_800_000,
                max_extends: 2,
            }
        );

        // Extend 1 succeeds; janitor puts M into hold again (count 1 < budget 2); extend 2 succeeds; extend 3 rejected.
        let exp1 = m_claim.ticket.claim_expires_at.unwrap() + 1;
        janitor_run_with_events(conn, exp1).unwrap();
        assert!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t_m.id)
                .unwrap()
                .unwrap()
                .claim_hold_at
                .is_some()
        );
        let ext1 = extend_ticket_claim(
            conn,
            DEFAULT_WORKSPACE,
            &t_m.id,
            "agent-m",
            Some("sess-m"),
            false,
            1_800_000,
            exp1 + 10,
        )
        .unwrap();
        assert_eq!(ext1.claim_extended_count, 1);

        let exp2 = ext1.claim_expires_at.unwrap() + 1;
        janitor_run_with_events(conn, exp2).unwrap();
        let after_hold2 = get_ticket(conn, DEFAULT_WORKSPACE, &t_m.id)
            .unwrap()
            .unwrap();
        assert_eq!(after_hold2.state, "claimed");
        assert!(after_hold2.claim_hold_at.is_some());
        let ext2 = extend_ticket_claim(
            conn,
            DEFAULT_WORKSPACE,
            &t_m.id,
            "agent-m",
            Some("sess-m"),
            false,
            600_000,
            exp2 + 10,
        )
        .unwrap();
        assert_eq!(ext2.claim_extended_count, 2);

        assert!(matches!(
            extend_ticket_claim(
                conn,
                DEFAULT_WORKSPACE,
                &t_m.id,
                "agent-m",
                Some("sess-m"),
                false,
                600_000,
                exp2 + 20
            ),
            Err(TicketError::ClaimExtendExhausted)
        ));

        // After exhausting budget, expiry releases the ticket back to open.
        let exp3 = ext2.claim_expires_at.unwrap() + CLAIM_HOLD_GRACE_MS + 1;
        janitor_run_with_events(conn, exp3).unwrap();
        assert_eq!(
            get_ticket(conn, DEFAULT_WORKSPACE, &t_m.id)
                .unwrap()
                .unwrap()
                .state,
            "open"
        );

        // 4. Effort = L rejects self-claim until planner steers priority_session_id with wave window.
        set_session_env_report(
            conn,
            DEFAULT_WORKSPACE,
            "sess-l",
            &BTreeMap::new(),
            Some(AvailableWindow::Wave),
            "oauth",
            Some("agent-l"),
            now + 1,
        )
        .unwrap();
        let l_err = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_l.id,
            "agent-l",
            Some("sess-l"),
            None,
            now + 5,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            l_err,
            TicketError::CapabilityRejected { ref rejections, .. }
                if rejections.iter().any(|r| matches!(r, ClaimRejectionReason::EffortPlannerAssignedOnly { .. }))
        ));

        set_ticket_priority_session(
            conn,
            DEFAULT_WORKSPACE,
            &t_l.id,
            Some("sess-l"),
            "oauth",
            Some("planner"),
            now + 6,
        )
        .unwrap();
        let l_ok = try_claim_with_capability(
            conn,
            DEFAULT_WORKSPACE,
            &t_l.id,
            "agent-l",
            Some("sess-l"),
            None,
            now + 7,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(l_ok.ticket.state, "claimed");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn model_effort_catalog_overrides_custom_labels_budgets_and_manifest_path() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        conn.execute(
            "INSERT INTO model_effort_catalog (provider, raw_label, normalized_effort, budget_min, budget_max, notes, updated_at)
             VALUES
               ('acme', 'turbo-think', 'xhigh', NULL, NULL, 'Custom provider label', ?1),
               ('acme', 'fast', 'medium', NULL, NULL, 'Provider override over wildcard fast->low', ?1),
               ('*', 'balanced-plus', 'high', NULL, NULL, 'Custom wildcard label', ?1),
               ('acme', 'budget_tokens:custom_mid', 'medium', 1000, 8000, 'Provider custom mid range', ?1),
               ('acme', 'budget_tokens:custom_ultra', 'xhigh', 8001, 20000, 'Provider custom ultra range', ?1)",
            params![now],
        )
        .unwrap();

        // Exact provider label, provider override over wildcard, and custom wildcard label.
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "acme", "turbo-think").unwrap(),
            ReasoningEffort::XHigh
        );
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "acme", "fast").unwrap(),
            ReasoningEffort::Medium
        );
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "other", "fast").unwrap(),
            ReasoningEffort::Low
        );
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "other", "balanced-plus").unwrap(),
            ReasoningEffort::High
        );

        // Provider-specific numeric budget rows override core's 4096 / 16384 thresholds.
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "acme", "budget_tokens:6000").unwrap(),
            ReasoningEffort::Medium
        );
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "acme", "budget_tokens:9000").unwrap(),
            ReasoningEffort::XHigh
        );
        // Existing seeded provider budget row still resolves cleanly.
        assert_eq!(
            normalize_reasoning_effort_from_catalog(conn, "google", "thinking_budget:8192")
                .unwrap(),
            ReasoningEffort::High
        );
        assert!(matches!(
            normalize_reasoning_effort_from_catalog(conn, "google", "hyper_unknown"),
            Err(CapabilityError::Validation(_))
        ));
        assert!(matches!(
            normalize_reasoning_effort_from_catalog(conn, "acme", "   "),
            Err(CapabilityError::Validation(_))
        ));

        // set_session_manifest resolves raw_effort via model_effort_catalog and builds key from resolved effort.
        let (saved, _) = set_session_manifest(
            conn,
            DEFAULT_WORKSPACE,
            "sess-cat",
            &[ModelManifestEntry {
                model_entry_key: String::new(),
                model_name: "acme-reasoner".into(),
                provider: "acme".into(),
                family: "reasoner".into(),
                version: "2".into(),
                effort: ReasoningEffort::Low,
                raw_effort: "turbo-think".into(),
                context_window: 128_000,
                cost_class: CostClass::Medium,
                privacy: ModelPrivacy::Cloud,
                endpoint_hint: String::new(),
                credential_tag: String::new(),
                verified_on_prem: false,
            }],
            None,
            "oauth",
            Some("agent-cat"),
            now,
        )
        .unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].effort, ReasoningEffort::XHigh);
        assert_eq!(saved[0].model_entry_key, "acme/reasoner:2@xhigh");

        std::fs::remove_dir_all(&dir).ok();
    }
}
