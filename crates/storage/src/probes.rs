//! SQLite storage for F40 capability probes, session probe results, and effort calibration
//! (`migrations/0077_capability_probes.sql`, `0078_session_probe_results.sql`).
//!
//! All queries are strictly scoped by `workspace_id` (`D21`). Agents can only trigger probes
//! bound to Dashboard-registered `workspace_commands` entries; they can never pass raw commands.

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::capability::{ModelManifestEntry, ReasoningEffort, TicketRequirements};
use mcp_studio_core::probes::{
    DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES, DEFAULT_PROBE_REPUTATION_BYPASS_RATE,
    EffortCalibrationSample, MAX_CALIBRATION_SAMPLES, MAX_PROBE_DESCRIPTION_LEN,
    MAX_PROBE_OUTPUT_TAIL_CHARS, MAX_PROBE_TTL_MS, ProbeGateStatus, is_reputation_bypass_eligible,
    normalize_probe_key, truncate_output_tail,
};
use mcp_studio_core::reputation::{ModelReputationRecord, ReputationPolicy, lookup_reputation};

use crate::capability::sha256_hex;
use crate::db::{DbError, map_sql_err, rollback_tx};
use crate::tickets::{audit, new_id};

/// Typed errors for capability probe persistence operations.
#[derive(Debug)]
pub enum ProbeError {
    Db(DbError),
    Validation(String),
    NotFound,
    CommandNotFound,
    DuplicateKey,
    Disabled,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "{e}"),
            Self::Validation(msg) => write!(f, "{msg}"),
            Self::NotFound => write!(f, "capability probe not found"),
            Self::CommandNotFound => write!(f, "bound workspace command not found"),
            Self::DuplicateKey => write!(f, "capability probe_key already exists in workspace"),
            Self::Disabled => write!(f, "capability probe is disabled"),
        }
    }
}

fn from_sql(e: rusqlite::Error, ctx: &str) -> ProbeError {
    ProbeError::Db(map_sql_err(e, ctx))
}

/// Persisted capability probe definition (`capability_probes`).
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityProbe {
    pub id: String,
    pub workspace_id: String,
    pub probe_key: String,
    pub command_id: String,
    pub description: String,
    pub min_reasoning: ReasoningEffort,
    pub reputation_bypass_rate: f64,
    pub reputation_bypass_min_samples: u64,
    pub ttl_ms: i64,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Input specification to register a new workspace capability probe.
#[derive(Debug, Clone)]
pub struct NewCapabilityProbe {
    pub probe_key: String,
    pub command_id: String,
    pub description: String,
    pub min_reasoning: ReasoningEffort,
    pub reputation_bypass_rate: f64,
    pub reputation_bypass_min_samples: u64,
    pub ttl_ms: i64,
    pub enabled: bool,
}

/// Partial update payload for an existing workspace capability probe.
#[derive(Debug, Clone, Default)]
pub struct CapabilityProbePatch {
    pub probe_key: Option<String>,
    pub command_id: Option<String>,
    pub description: Option<String>,
    pub min_reasoning: Option<ReasoningEffort>,
    pub reputation_bypass_rate: Option<f64>,
    pub reputation_bypass_min_samples: Option<u64>,
    pub ttl_ms: Option<i64>,
    pub enabled: Option<bool>,
}

/// Historical outcome of one `session.run_probe` execution (`session_probe_results`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProbeResult {
    pub id: String,
    pub workspace_id: String,
    pub probe_id: String,
    pub session_key: String,
    pub model_entry_key: Option<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
    pub elapsed_ms: i64,
    pub output_sha256: String,
    pub output_tail: String,
    pub ran_at: i64,
    pub expires_at: i64,
}

fn row_to_probe(r: &rusqlite::Row<'_>) -> rusqlite::Result<CapabilityProbe> {
    let reas_s: String = r.get(5)?;
    Ok(CapabilityProbe {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        probe_key: r.get(2)?,
        command_id: r.get(3)?,
        description: r.get(4)?,
        min_reasoning: ReasoningEffort::parse(&reas_s).unwrap_or_default(),
        reputation_bypass_rate: r.get::<_, f64>(6)?.clamp(0.0, 1.0),
        reputation_bypass_min_samples: r.get::<_, i64>(7)?.max(0) as u64,
        ttl_ms: r.get(8)?,
        enabled: r.get::<_, i64>(9)? != 0,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn row_to_result(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionProbeResult> {
    Ok(SessionProbeResult {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        probe_id: r.get(2)?,
        session_key: r.get(3)?,
        model_entry_key: r.get(4)?,
        exit_code: r.get(5)?,
        passed: r.get::<_, i64>(6)? != 0,
        elapsed_ms: r.get(7)?,
        output_sha256: r.get(8)?,
        output_tail: r.get(9)?,
        ran_at: r.get(10)?,
        expires_at: r.get(11)?,
    })
}

fn validate_probe_fields(
    raw_key: &str,
    raw_desc: &str,
    reputation_bypass_rate: f64,
    ttl_ms: i64,
) -> Result<(String, String), ProbeError> {
    let probe_key = normalize_probe_key(raw_key).map_err(ProbeError::Validation)?;
    let desc = raw_desc.trim().to_string();
    if desc.contains('\0') || desc.chars().count() > MAX_PROBE_DESCRIPTION_LEN {
        return Err(ProbeError::Validation(format!(
            "description must be <= {MAX_PROBE_DESCRIPTION_LEN} characters and contain no NUL bytes"
        )));
    }
    if !reputation_bypass_rate.is_finite() || !(0.0..=1.0).contains(&reputation_bypass_rate) {
        return Err(ProbeError::Validation(
            "reputation_bypass_rate must be a finite value in 0.0..=1.0".into(),
        ));
    }
    if ttl_ms <= 0 || ttl_ms > MAX_PROBE_TTL_MS {
        return Err(ProbeError::Validation(format!(
            "ttl_ms must be in 1..={MAX_PROBE_TTL_MS}"
        )));
    }
    Ok((probe_key, desc))
}

fn ensure_command_in_workspace(
    conn: &Connection,
    workspace_id: &str,
    command_id: &str,
) -> Result<String, ProbeError> {
    let clean_cmd_id = command_id.trim();
    let cmd_exists = crate::commands::get_by_id(conn, workspace_id, clean_cmd_id)
        .map_err(|e| ProbeError::Db(DbError::Sql(e.to_string())))?
        .is_some();
    if !cmd_exists {
        return Err(ProbeError::CommandNotFound);
    }
    Ok(clean_cmd_id.to_string())
}

fn map_constraint_err(e: rusqlite::Error, sql: &str) -> ProbeError {
    match e {
        rusqlite::Error::SqliteFailure(ef, _)
            if ef.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            ProbeError::DuplicateKey
        }
        other => from_sql(other, sql),
    }
}

fn commit_or_rollback_probe<T>(
    conn: &Connection,
    res: Result<T, ProbeError>,
) -> Result<T, ProbeError> {
    match res {
        Ok(v) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| from_sql(e, "probe.commit"))?;
            Ok(v)
        }
        Err(e) => {
            rollback_tx(conn);
            Err(e)
        }
    }
}

/// Register a workspace-scoped capability probe bound to an existing `workspace_commands` row.
pub fn create_probe(
    conn: &Connection,
    workspace_id: &str,
    spec: &NewCapabilityProbe,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<CapabilityProbe, ProbeError> {
    let (probe_key, desc) = validate_probe_fields(
        &spec.probe_key,
        &spec.description,
        spec.reputation_bypass_rate,
        spec.ttl_ms,
    )?;
    // Ensure command belongs strictly to the same workspace (D21).
    let clean_cmd_id = ensure_command_in_workspace(conn, workspace_id, &spec.command_id)?;

    let id = new_id("probe");
    let sql = "INSERT INTO capability_probes (
                   id, workspace_id, probe_key, command_id, description, min_reasoning,
                   reputation_bypass_rate, reputation_bypass_min_samples, ttl_ms, enabled,
                   created_at, updated_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)";
    conn.execute(
        sql,
        params![
            id,
            workspace_id,
            probe_key,
            clean_cmd_id,
            desc,
            spec.min_reasoning.as_str(),
            spec.reputation_bypass_rate,
            spec.reputation_bypass_min_samples as i64,
            spec.ttl_ms,
            i64::from(spec.enabled),
            now_ms,
        ],
    )
    .map_err(|e| map_constraint_err(e, sql))?;

    audit(
        conn,
        actor_type,
        actor_id,
        "probe.create",
        Some(workspace_id),
        Some("probe"),
        Some(&id),
        &serde_json::json!({
            "probe_key": probe_key,
            "command_id": clean_cmd_id,
            "ttl_ms": spec.ttl_ms,
            "reputation_bypass_rate": spec.reputation_bypass_rate,
            "reputation_bypass_min_samples": spec.reputation_bypass_min_samples,
            "enabled": spec.enabled,
        })
        .to_string(),
        now_ms,
    )
    .map_err(|e| ProbeError::Db(DbError::Sql(e.to_string())))?;

    get_probe(conn, workspace_id, &id)?.ok_or(ProbeError::NotFound)
}

/// Atomically update a workspace-scoped capability probe and append an audit trail entry.
pub fn update_probe(
    conn: &Connection,
    workspace_id: &str,
    probe_id: &str,
    patch: &CapabilityProbePatch,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<CapabilityProbe, ProbeError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_sql(e, "update_probe.begin"))?;
    let res = (|| -> Result<CapabilityProbe, ProbeError> {
        let existing = get_probe(conn, workspace_id, probe_id)?.ok_or(ProbeError::NotFound)?;
        let raw_key = patch.probe_key.as_deref().unwrap_or(&existing.probe_key);
        let raw_desc = patch
            .description
            .as_deref()
            .unwrap_or(&existing.description);
        let next_rate = patch
            .reputation_bypass_rate
            .unwrap_or(existing.reputation_bypass_rate);
        let next_ttl = patch.ttl_ms.unwrap_or(existing.ttl_ms);
        let (next_key, next_desc) = validate_probe_fields(raw_key, raw_desc, next_rate, next_ttl)?;

        let next_cmd_id = match patch.command_id.as_deref() {
            Some(cid) => ensure_command_in_workspace(conn, workspace_id, cid)?,
            None => existing.command_id.clone(),
        };
        let next_reasoning = patch.min_reasoning.unwrap_or(existing.min_reasoning);
        let next_min_samples = patch
            .reputation_bypass_min_samples
            .unwrap_or(existing.reputation_bypass_min_samples);
        let next_enabled = patch.enabled.unwrap_or(existing.enabled);

        let sql = "UPDATE capability_probes
                   SET probe_key = ?1,
                       command_id = ?2,
                       description = ?3,
                       min_reasoning = ?4,
                       reputation_bypass_rate = ?5,
                       reputation_bypass_min_samples = ?6,
                       ttl_ms = ?7,
                       enabled = ?8,
                       updated_at = ?9
                   WHERE workspace_id = ?10 AND id = ?11";
        conn.execute(
            sql,
            params![
                next_key,
                next_cmd_id,
                next_desc,
                next_reasoning.as_str(),
                next_rate,
                next_min_samples as i64,
                next_ttl,
                i64::from(next_enabled),
                now_ms,
                workspace_id,
                probe_id,
            ],
        )
        .map_err(|e| map_constraint_err(e, sql))?;

        audit(
            conn,
            actor_type,
            actor_id,
            "probe.update",
            Some(workspace_id),
            Some("probe"),
            Some(probe_id),
            &serde_json::json!({
                "probe_key": next_key,
                "command_id": next_cmd_id,
                "min_reasoning": next_reasoning.as_str(),
                "ttl_ms": next_ttl,
                "reputation_bypass_rate": next_rate,
                "reputation_bypass_min_samples": next_min_samples,
                "enabled": next_enabled,
            })
            .to_string(),
            now_ms,
        )
        .map_err(|e| ProbeError::Db(DbError::Sql(e.to_string())))?;

        get_probe(conn, workspace_id, probe_id)?.ok_or(ProbeError::NotFound)
    })();
    commit_or_rollback_probe(conn, res)
}

/// Delete a workspace-scoped capability probe (cascading its `session_probe_results`) with audit.
pub fn delete_probe(
    conn: &Connection,
    workspace_id: &str,
    probe_id: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    now_ms: i64,
) -> Result<CapabilityProbe, ProbeError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_sql(e, "delete_probe.begin"))?;
    let res = (|| -> Result<CapabilityProbe, ProbeError> {
        let existing = get_probe(conn, workspace_id, probe_id)?.ok_or(ProbeError::NotFound)?;
        let sql = "DELETE FROM capability_probes WHERE workspace_id = ?1 AND id = ?2";
        conn.execute(sql, params![workspace_id, probe_id])
            .map_err(|e| from_sql(e, sql))?;
        audit(
            conn,
            actor_type,
            actor_id,
            "probe.delete",
            Some(workspace_id),
            Some("probe"),
            Some(probe_id),
            &serde_json::json!({
                "probe_key": existing.probe_key,
                "command_id": existing.command_id,
            })
            .to_string(),
            now_ms,
        )
        .map_err(|e| ProbeError::Db(DbError::Sql(e.to_string())))?;
        Ok(existing)
    })();
    commit_or_rollback_probe(conn, res)
}

/// Fetch one probe by `id` strictly within `workspace_id`.
pub fn get_probe(
    conn: &Connection,
    workspace_id: &str,
    probe_id: &str,
) -> Result<Option<CapabilityProbe>, ProbeError> {
    let sql = "SELECT id, workspace_id, probe_key, command_id, description, min_reasoning,
                      reputation_bypass_rate, reputation_bypass_min_samples, ttl_ms, enabled,
                      created_at, updated_at
               FROM capability_probes
               WHERE workspace_id = ?1 AND id = ?2";
    conn.query_row(sql, params![workspace_id, probe_id], row_to_probe)
        .optional()
        .map_err(|e| from_sql(e, sql))
}

/// Fetch one probe by `probe_key` strictly within `workspace_id`.
pub fn get_probe_by_key(
    conn: &Connection,
    workspace_id: &str,
    probe_key: &str,
) -> Result<Option<CapabilityProbe>, ProbeError> {
    let norm = probe_key.trim().to_ascii_lowercase();
    let sql = "SELECT id, workspace_id, probe_key, command_id, description, min_reasoning,
                      reputation_bypass_rate, reputation_bypass_min_samples, ttl_ms, enabled,
                      created_at, updated_at
               FROM capability_probes
               WHERE workspace_id = ?1 AND probe_key = ?2";
    conn.query_row(sql, params![workspace_id, norm], row_to_probe)
        .optional()
        .map_err(|e| from_sql(e, sql))
}

/// List workspace probes ordered by `probe_key`.
pub fn list_probes(
    conn: &Connection,
    workspace_id: &str,
    enabled_only: bool,
) -> Result<Vec<CapabilityProbe>, ProbeError> {
    let sql = "SELECT id, workspace_id, probe_key, command_id, description, min_reasoning,
                      reputation_bypass_rate, reputation_bypass_min_samples, ttl_ms, enabled,
                      created_at, updated_at
               FROM capability_probes
               WHERE workspace_id = ?1 AND (?2 = 0 OR enabled = 1)
               ORDER BY probe_key ASC";
    let mut stmt = conn.prepare(sql).map_err(|e| from_sql(e, sql))?;
    let rows = stmt
        .query_map(params![workspace_id, i64::from(enabled_only)], row_to_probe)
        .map_err(|e| from_sql(e, sql))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| from_sql(e, sql))?);
    }
    Ok(out)
}

/// Persist the outcome of a bounded capability probe run with SHA-256 digest and bounded output tail.
#[allow(clippy::too_many_arguments)]
pub fn record_probe_result(
    conn: &Connection,
    workspace_id: &str,
    probe: &CapabilityProbe,
    session_key: &str,
    model_entry_key: Option<&str>,
    exit_code: Option<i32>,
    passed: bool,
    elapsed_ms: i64,
    raw_output: &str,
    ran_at: i64,
    actor_id: Option<&str>,
) -> Result<SessionProbeResult, ProbeError> {
    let clean_sid = session_key.trim();
    if clean_sid.is_empty() {
        return Err(ProbeError::Validation(
            "session_key must not be empty".into(),
        ));
    }
    let clean_model = model_entry_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let output_sha256 = sha256_hex(raw_output.as_bytes());
    let output_tail = truncate_output_tail(raw_output, MAX_PROBE_OUTPUT_TAIL_CHARS);
    let expires_at = ran_at.saturating_add(probe.ttl_ms.max(1));
    let id = new_id("pr");

    let sql = "INSERT INTO session_probe_results (
                   id, workspace_id, probe_id, session_key, model_entry_key,
                   exit_code, passed, elapsed_ms, output_sha256, output_tail, ran_at, expires_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";
    conn.execute(
        sql,
        params![
            id,
            workspace_id,
            probe.id,
            clean_sid,
            clean_model,
            exit_code,
            i64::from(passed),
            elapsed_ms.max(0),
            output_sha256,
            output_tail,
            ran_at,
            expires_at,
        ],
    )
    .map_err(|e| from_sql(e, sql))?;

    audit(
        conn,
        "oauth",
        actor_id,
        "probe.run",
        Some(workspace_id),
        Some("probe"),
        Some(&probe.id),
        &serde_json::json!({
            "result_id": id,
            "probe_key": probe.probe_key,
            "session_key": clean_sid,
            "model_entry_key": clean_model,
            "exit_code": exit_code,
            "passed": passed,
            "elapsed_ms": elapsed_ms.max(0),
            "output_sha256": output_sha256,
            "expires_at": expires_at,
        })
        .to_string(),
        ran_at,
    )
    .map_err(|e| ProbeError::Db(DbError::Sql(e.to_string())))?;

    Ok(SessionProbeResult {
        id,
        workspace_id: workspace_id.to_string(),
        probe_id: probe.id.clone(),
        session_key: clean_sid.to_string(),
        model_entry_key: clean_model,
        exit_code,
        passed,
        elapsed_ms: elapsed_ms.max(0),
        output_sha256,
        output_tail,
        ran_at,
        expires_at,
    })
}

/// Returns `true` when `session_key` holds a valid, non-expired passing result for `probe_id`
/// (or for any enabled workspace probe when `probe_id` is `None`).
pub fn has_valid_probe_pass(
    conn: &Connection,
    workspace_id: &str,
    session_key: Option<&str>,
    probe_id: Option<&str>,
    now_ms: i64,
) -> Result<bool, ProbeError> {
    let Some(sid) = session_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    let found = if let Some(pid) = probe_id.map(str::trim).filter(|s| !s.is_empty()) {
        let sql = "SELECT 1 FROM session_probe_results
                   WHERE workspace_id = ?1 AND session_key = ?2 AND probe_id = ?3
                     AND passed = 1 AND expires_at > ?4
                   LIMIT 1";
        conn.query_row(sql, params![workspace_id, sid, pid, now_ms], |_| Ok(1i64))
            .optional()
            .map_err(|e| from_sql(e, sql))?
            .is_some()
    } else {
        let sql = "SELECT 1 FROM session_probe_results r
                   JOIN capability_probes p
                     ON p.workspace_id = r.workspace_id AND p.id = r.probe_id
                   WHERE r.workspace_id = ?1 AND r.session_key = ?2
                     AND p.enabled = 1 AND r.passed = 1 AND r.expires_at > ?3
                   LIMIT 1";
        conn.query_row(sql, params![workspace_id, sid, now_ms], |_| Ok(1i64))
            .optional()
            .map_err(|e| from_sql(e, sql))?
            .is_some()
    };
    Ok(found)
}

/// Evaluates a ticket's `require_probe` gate combining valid passing probe results and the
/// reputation bypass threshold (checking `model_override` exclusively when supplied).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_probe_gate(
    conn: &Connection,
    workspace_id: &str,
    session_key: Option<&str>,
    req: &TicketRequirements,
    models: &[ModelManifestEntry],
    reputations: &[ModelReputationRecord],
    rep_policy: &ReputationPolicy,
    model_override: Option<&str>,
    now_ms: i64,
) -> Result<Option<ProbeGateStatus>, ProbeError> {
    if !req.require_probe {
        return Ok(None);
    }
    let (bypass_rate, bypass_min_samples) = match req
        .probe_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pid) => match get_probe(conn, workspace_id, pid)? {
            Some(p) => (p.reputation_bypass_rate, p.reputation_bypass_min_samples),
            None => (
                DEFAULT_PROBE_REPUTATION_BYPASS_RATE,
                DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES,
            ),
        },
        None => (
            DEFAULT_PROBE_REPUTATION_BYPASS_RATE,
            DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES,
        ),
    };

    let probe_passed = has_valid_probe_pass(
        conn,
        workspace_id,
        session_key,
        req.probe_id.as_deref(),
        now_ms,
    )?;

    let clean_override = model_override.map(str::trim).filter(|s| !s.is_empty());
    let reputation_bypass_applied = if let Some(target) = clean_override {
        models
            .iter()
            .find(|m| m.model_entry_key == target)
            .is_some_and(|m| {
                let rec = lookup_reputation(reputations, m);
                is_reputation_bypass_eligible(
                    rec,
                    rep_policy,
                    bypass_rate,
                    bypass_min_samples,
                    now_ms,
                )
            })
    } else {
        models.iter().any(|m| {
            let rec = lookup_reputation(reputations, m);
            is_reputation_bypass_eligible(rec, rep_policy, bypass_rate, bypass_min_samples, now_ms)
        })
    };

    Ok(Some(ProbeGateStatus {
        probe_id: req.probe_id.clone(),
        probe_passed,
        reputation_bypass_applied,
        required_bypass_rate: bypass_rate,
        required_bypass_min_samples: bypass_min_samples,
    }))
}

/// List recent probe run results in `workspace_id`.
pub fn list_probe_results(
    conn: &Connection,
    workspace_id: &str,
    session_key: Option<&str>,
    probe_id: Option<&str>,
    limit: usize,
) -> Result<Vec<SessionProbeResult>, ProbeError> {
    let bounded = limit.clamp(1, 200) as i64;
    let sql = "SELECT id, workspace_id, probe_id, session_key, model_entry_key,
                      exit_code, passed, elapsed_ms, output_sha256, output_tail, ran_at, expires_at
               FROM session_probe_results
               WHERE workspace_id = ?1
                 AND (?2 IS NULL OR session_key = ?2)
                 AND (?3 IS NULL OR probe_id = ?3)
               ORDER BY ran_at DESC, id DESC
               LIMIT ?4";
    let mut stmt = conn.prepare(sql).map_err(|e| from_sql(e, sql))?;
    let rows = stmt
        .query_map(
            params![workspace_id, session_key, probe_id, bounded],
            row_to_result,
        )
        .map_err(|e| from_sql(e, sql))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| from_sql(e, sql))?);
    }
    Ok(out)
}

/// Loads bounded completed-ticket duration samples using the partial calibration index.
/// Called strictly on planner `workflow.status` views — zero hot-path overhead elsewhere.
pub fn list_calibration_samples(
    conn: &Connection,
    workspace_id: &str,
    limit: usize,
) -> Result<Vec<EffortCalibrationSample>, ProbeError> {
    let bounded = limit.clamp(1, MAX_CALIBRATION_SAMPLES) as i64;
    let sql = "SELECT effort_estimate, actual_duration_ms
               FROM tickets
               WHERE workspace_id = ?1
                 AND state = 'done'
                 AND actual_duration_ms IS NOT NULL
               ORDER BY completed_at DESC, updated_at DESC
               LIMIT ?2";
    let mut stmt = conn.prepare(sql).map_err(|e| from_sql(e, sql))?;
    let rows = stmt
        .query_map(params![workspace_id, bounded], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|e| from_sql(e, sql))?;
    let mut out = Vec::new();
    for item in rows {
        let (eff_s, dur_ms) = item.map_err(|e| from_sql(e, sql))?;
        if let Ok(effort) = mcp_studio_core::capability::EffortEstimate::parse(&eff_s) {
            out.push(EffortCalibrationSample {
                effort,
                actual_duration_ms: dur_ms,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{NewWorkspaceCommand, create as create_cmd};
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::tickets::DEFAULT_WORKSPACE;
    use crate::workspaces::{NewWorkspace, create as create_ws};
    use mcp_studio_core::probes::DEFAULT_PROBE_TTL_MS;

    fn setup() -> (std::path::PathBuf, Db, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-probes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("probes.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("backups"), 1_797_300_000_000).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db, 1_797_300_000_000)
    }

    #[test]
    fn probe_crud_result_ttl_and_d21_workspace_isolation() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        let ws2 = create_ws(
            conn,
            &NewWorkspace {
                slug: format!("ws-probe-iso-{}", std::process::id()),
                title: "Probe Isolated WS2".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-probe-iso".into(),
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

        let cmd = create_cmd(
            conn,
            DEFAULT_WORKSPACE,
            &NewWorkspaceCommand {
                alias: "probe-check".into(),
                command: "echo ok".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: "bounded test puzzle".into(),
                require_for_ticket_done: false,
            },
            now,
        )
        .unwrap();

        // Cross-workspace command binding rejected (D21).
        assert!(matches!(
            create_probe(
                conn,
                &ws2,
                &NewCapabilityProbe {
                    probe_key: "cross-ws".into(),
                    command_id: cmd.id.clone(),
                    description: String::new(),
                    min_reasoning: ReasoningEffort::High,
                    reputation_bypass_rate: 0.8,
                    reputation_bypass_min_samples: 5,
                    ttl_ms: DEFAULT_PROBE_TTL_MS,
                    enabled: true,
                },
                "user",
                Some("op"),
                now,
            ),
            Err(ProbeError::CommandNotFound)
        ));

        let probe = create_probe(
            conn,
            DEFAULT_WORKSPACE,
            &NewCapabilityProbe {
                probe_key: "rust-puzzle".into(),
                command_id: cmd.id,
                description: "fix bounded Rust test".into(),
                min_reasoning: ReasoningEffort::High,
                reputation_bypass_rate: 0.8,
                reputation_bypass_min_samples: 5,
                ttl_ms: 10_000,
                enabled: true,
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        assert!(
            !has_valid_probe_pass(conn, DEFAULT_WORKSPACE, Some("s-1"), Some(&probe.id), now)
                .unwrap()
        );
        // Record failing run -> still not passed.
        record_probe_result(
            conn,
            DEFAULT_WORKSPACE,
            &probe,
            "s-1",
            None,
            Some(1),
            false,
            250,
            "test failed",
            now + 1,
            Some("s-1"),
        )
        .unwrap();
        assert!(
            !has_valid_probe_pass(
                conn,
                DEFAULT_WORKSPACE,
                Some("s-1"),
                Some(&probe.id),
                now + 2
            )
            .unwrap()
        );

        // Record passing run -> valid until expires_at.
        let passed = record_probe_result(
            conn,
            DEFAULT_WORKSPACE,
            &probe,
            "s-1",
            Some("google/gemini:4@high"),
            Some(0),
            true,
            180,
            "all ok",
            now + 10,
            Some("s-1"),
        )
        .unwrap();
        assert!(passed.passed);
        assert!(
            has_valid_probe_pass(
                conn,
                DEFAULT_WORKSPACE,
                Some("s-1"),
                Some(&probe.id),
                now + 5_000
            )
            .unwrap()
        );
        assert!(
            has_valid_probe_pass(conn, DEFAULT_WORKSPACE, Some("s-1"), None, now + 5_000).unwrap()
        );
        // Expired after TTL.
        assert!(
            !has_valid_probe_pass(
                conn,
                DEFAULT_WORKSPACE,
                Some("s-1"),
                Some(&probe.id),
                now + 10_010
            )
            .unwrap()
        );
        // Isolated from ws2.
        assert!(
            !has_valid_probe_pass(conn, &ws2, Some("s-1"), Some(&probe.id), now + 5_000).unwrap()
        );
        assert!(get_probe(conn, &ws2, &probe.id).unwrap().is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn probe_update_delete_validation_and_d21_isolation() {
        let (dir, db, now) = setup();
        let conn = db.conn();

        let ws2 = create_ws(
            conn,
            &NewWorkspace {
                slug: format!("ws-probe-upd-iso-{}", std::process::id()),
                title: "Probe Update Isolated WS2".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-probe-upd-iso".into(),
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

        let cmd1 = create_cmd(
            conn,
            DEFAULT_WORKSPACE,
            &NewWorkspaceCommand {
                alias: "probe-one".into(),
                command: "echo one".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: String::new(),
                require_for_ticket_done: false,
            },
            now,
        )
        .unwrap();
        let cmd2 = create_cmd(
            conn,
            DEFAULT_WORKSPACE,
            &NewWorkspaceCommand {
                alias: "probe-two".into(),
                command: "echo two".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: String::new(),
                require_for_ticket_done: false,
            },
            now,
        )
        .unwrap();
        let ws2_cmd = create_cmd(
            conn,
            &ws2,
            &NewWorkspaceCommand {
                alias: "probe-ws2".into(),
                command: "echo ws2".into(),
                cwd_rel: String::new(),
                mode: "oneshot".into(),
                auto_start: false,
                enabled: true,
                timeout_ms: Some(10_000),
                description: String::new(),
                require_for_ticket_done: false,
            },
            now,
        )
        .unwrap();

        let p1 = create_probe(
            conn,
            DEFAULT_WORKSPACE,
            &NewCapabilityProbe {
                probe_key: "alpha".into(),
                command_id: cmd1.id.clone(),
                description: "first".into(),
                min_reasoning: ReasoningEffort::Low,
                reputation_bypass_rate: 0.8,
                reputation_bypass_min_samples: 5,
                ttl_ms: DEFAULT_PROBE_TTL_MS,
                enabled: true,
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();
        let p2 = create_probe(
            conn,
            DEFAULT_WORKSPACE,
            &NewCapabilityProbe {
                probe_key: "beta".into(),
                command_id: cmd2.id.clone(),
                description: "second".into(),
                min_reasoning: ReasoningEffort::Medium,
                reputation_bypass_rate: 0.9,
                reputation_bypass_min_samples: 3,
                ttl_ms: 60_000,
                enabled: true,
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();

        // Cross-workspace command binding and duplicate key are rejected.
        assert!(matches!(
            update_probe(
                conn,
                DEFAULT_WORKSPACE,
                &p1.id,
                &CapabilityProbePatch {
                    command_id: Some(ws2_cmd.id.clone()),
                    ..CapabilityProbePatch::default()
                },
                "user",
                Some("op"),
                now + 1,
            ),
            Err(ProbeError::CommandNotFound)
        ));
        assert!(matches!(
            update_probe(
                conn,
                DEFAULT_WORKSPACE,
                &p1.id,
                &CapabilityProbePatch {
                    probe_key: Some("beta".into()),
                    ..CapabilityProbePatch::default()
                },
                "user",
                Some("op"),
                now + 2,
            ),
            Err(ProbeError::DuplicateKey)
        ));
        assert!(matches!(
            update_probe(
                conn,
                DEFAULT_WORKSPACE,
                &p1.id,
                &CapabilityProbePatch {
                    ttl_ms: Some(0),
                    ..CapabilityProbePatch::default()
                },
                "user",
                Some("op"),
                now + 3,
            ),
            Err(ProbeError::Validation(_))
        ));
        // D21 isolation: ws2 cannot update or delete ws1 probe.
        assert!(matches!(
            update_probe(
                conn,
                &ws2,
                &p1.id,
                &CapabilityProbePatch {
                    enabled: Some(false),
                    ..CapabilityProbePatch::default()
                },
                "user",
                Some("op"),
                now + 4,
            ),
            Err(ProbeError::NotFound)
        ));
        assert!(matches!(
            delete_probe(conn, &ws2, &p1.id, "user", Some("op"), now + 5),
            Err(ProbeError::NotFound)
        ));

        let updated = update_probe(
            conn,
            DEFAULT_WORKSPACE,
            &p1.id,
            &CapabilityProbePatch {
                probe_key: Some("alpha-v2".into()),
                command_id: Some(cmd2.id.clone()),
                description: Some("updated desc".into()),
                min_reasoning: Some(ReasoningEffort::High),
                reputation_bypass_rate: Some(0.95),
                reputation_bypass_min_samples: Some(8),
                ttl_ms: Some(120_000),
                enabled: Some(false),
            },
            "user",
            Some("op"),
            now + 10,
        )
        .unwrap();
        assert_eq!(updated.probe_key, "alpha-v2");
        assert_eq!(updated.command_id, cmd2.id);
        assert_eq!(updated.description, "updated desc");
        assert_eq!(updated.min_reasoning, ReasoningEffort::High);
        assert!((updated.reputation_bypass_rate - 0.95).abs() < 1e-9);
        assert_eq!(updated.reputation_bypass_min_samples, 8);
        assert_eq!(updated.ttl_ms, 120_000);
        assert!(!updated.enabled);
        assert_eq!(updated.updated_at, now + 10);

        record_probe_result(
            conn,
            DEFAULT_WORKSPACE,
            &updated,
            "s-del",
            None,
            Some(0),
            true,
            12,
            "ok",
            now + 11,
            Some("agent"),
        )
        .unwrap();
        assert_eq!(
            list_probe_results(conn, DEFAULT_WORKSPACE, None, Some(&updated.id), 10)
                .unwrap()
                .len(),
            1
        );

        let deleted = delete_probe(
            conn,
            DEFAULT_WORKSPACE,
            &p1.id,
            "user",
            Some("op"),
            now + 12,
        )
        .unwrap();
        assert_eq!(deleted.probe_key, "alpha-v2");
        assert!(
            get_probe(conn, DEFAULT_WORKSPACE, &p1.id)
                .unwrap()
                .is_none()
        );
        assert!(
            list_probe_results(conn, DEFAULT_WORKSPACE, None, Some(&p1.id), 10)
                .unwrap()
                .is_empty()
        );
        // p2 stays untouched.
        assert!(
            get_probe(conn, DEFAULT_WORKSPACE, &p2.id)
                .unwrap()
                .is_some()
        );

        let audit_upd: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'probe.update'",
                params![DEFAULT_WORKSPACE, p1.id],
                |r| r.get(0),
            )
            .unwrap();
        let audit_del: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'probe.delete'",
                params![DEFAULT_WORKSPACE, p1.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_upd, 1);
        assert_eq!(audit_del, 1);

        std::fs::remove_dir_all(&dir).ok();
    }
}
