//! Session identity, manifest, environment report, and reputation tool handlers (`session.*`).

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::{ToolDispatchCtx, ToolRuntime};

impl ToolRuntime {
    pub(super) fn dispatch_session_tool(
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
            "session.alias" => {
                let sid = session_id.ok_or_else(|| {
                    ToolFailure::new(
                        "session_required",
                        "an active MCP session or body session-id is required to set a session alias",
                    )
                })?;
                let raw_alias = arg("alias")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "alias is required"))?;
                let alias = mcp_studio_storage::mcp_sessions::normalize_alias(&raw_alias)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?;
                let rec = mcp_studio_storage::mcp_sessions::set_alias(
                    conn,
                    workspace_id,
                    sid,
                    &alias,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::new("session_not_found", "active session not found or expired")
                })?;
                Ok(json!({
                    "session_id": rec.session_key,
                    "session_source": rec.session_source,
                    "alias": rec.alias,
                    "idle_ttl_ms": rec.idle_ttl_ms,
                    "expires_at": rec.expires_at,
                }))
            }
            "session.set_manifest" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to set a model manifest",
                        )
                    })?;
                let models_arr =
                    args.get("models")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                "models must be an array of model entries",
                            )
                        })?;
                let mut entries = Vec::with_capacity(models_arr.len());
                for (idx, item) in models_arr.iter().enumerate() {
                    let obj = item.as_object().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("models[{idx}] must be an object"),
                        )
                    })?;
                    let req_str = |k: &str| -> Result<String, ToolFailure> {
                        obj.get(k)
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                ToolFailure::new(
                                    "invalid_params",
                                    format!("models[{idx}].{k} is required"),
                                )
                            })
                    };
                    let opt_str = |k: &str| {
                        obj.get(k)
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default()
                    };
                    let model_name = req_str("model_name")?;
                    let provider = req_str("provider")?;
                    let family = req_str("family")?;
                    let raw_effort = opt_str("raw_effort");
                    let effort = match obj.get("effort").and_then(|v| v.as_str()) {
                        Some(raw) if !raw.trim().is_empty() => {
                            mcp_studio_core::capability::ReasoningEffort::parse(raw)
                                .map_err(|e| ToolFailure::new("invalid_params", e))?
                        }
                        _ if !raw_effort.is_empty() => {
                            mcp_studio_storage::capability::normalize_reasoning_effort_from_catalog(
                                conn,
                                &provider,
                                &raw_effort,
                            )
                            .map_err(|e| match e {
                                mcp_studio_storage::capability::CapabilityError::Validation(
                                    msg,
                                ) => ToolFailure::new("invalid_params", msg),
                                mcp_studio_storage::capability::CapabilityError::Db(db) => {
                                    ToolFailure::new("db_error", db.to_string())
                                }
                            })?
                        }
                        _ => mcp_studio_core::capability::ReasoningEffort::Medium,
                    };
                    let context_window = match obj.get("context_window") {
                        None | Some(Value::Null) => 0,
                        Some(v) => v.as_u64().ok_or_else(|| {
                            ToolFailure::new(
                                "invalid_params",
                                format!(
                                    "models[{idx}].context_window must be a non-negative integer"
                                ),
                            )
                        })?,
                    };
                    let cost_class = match obj.get("cost_class").and_then(|v| v.as_str()) {
                        None => mcp_studio_core::capability::CostClass::Medium,
                        Some(raw) => mcp_studio_core::capability::CostClass::parse(raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    };
                    let privacy = match obj.get("privacy").and_then(|v| v.as_str()) {
                        None => mcp_studio_core::capability::ModelPrivacy::Cloud,
                        Some(raw) => mcp_studio_core::capability::ModelPrivacy::parse(raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    };
                    entries.push(mcp_studio_core::capability::ModelManifestEntry {
                        model_entry_key: opt_str("model_entry_key"),
                        model_name,
                        provider,
                        family,
                        version: opt_str("version"),
                        effort,
                        raw_effort,
                        context_window,
                        cost_class,
                        privacy,
                        endpoint_hint: opt_str("endpoint_hint"),
                        credential_tag: opt_str("credential_tag"),
                        // Never trust client-supplied verified_on_prem; storage recomputes from allowlist.
                        verified_on_prem: false,
                    });
                }
                let available_window = match arg("available_window") {
                    None => None,
                    Some(raw) => Some(
                        mcp_studio_core::capability::AvailableWindow::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                };
                let (saved, profile) = mcp_studio_storage::capability::set_session_manifest(
                    conn,
                    workspace_id,
                    sid,
                    &entries,
                    available_window,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(|e| match e {
                    mcp_studio_storage::capability::CapabilityError::Validation(msg) => {
                        ToolFailure::new("invalid_params", msg)
                    }
                    mcp_studio_storage::capability::CapabilityError::Db(db) => {
                        ToolFailure::new("db_error", db.to_string())
                    }
                })?;
                let cap_policy =
                    mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                        .unwrap_or_default();
                let reputations = mcp_studio_storage::reputation::list_session_reputations(
                    conn,
                    workspace_id,
                    &saved,
                )
                .unwrap_or_default();
                let derived_tier = mcp_studio_core::reputation::derive_session_tier(
                    &saved,
                    &reputations,
                    &cap_policy.reputation_policy(),
                    now,
                );
                Ok(json!({
                    "session_id": sid,
                    "available_window": profile.available_window.as_str(),
                    "derived_tier": derived_tier.as_str(),
                    "models": saved,
                }))
            }
            "session.set_env_report" => {
                let sid = session_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required to set an env report",
                        )
                    })?;
                let env_obj = args
                    .get("env_report")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            "env_report must be an object of booleans",
                        )
                    })?;
                let mut env_report = std::collections::BTreeMap::new();
                for (k, v) in env_obj {
                    let b = v.as_bool().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("env_report.{k} must be a boolean"),
                        )
                    })?;
                    env_report.insert(k.clone(), b);
                }
                let available_window = match arg("available_window") {
                    None => None,
                    Some(raw) => Some(
                        mcp_studio_core::capability::AvailableWindow::parse(&raw)
                            .map_err(|e| ToolFailure::new("invalid_params", e))?,
                    ),
                };
                let profile = mcp_studio_storage::capability::set_session_env_report(
                    conn,
                    workspace_id,
                    sid,
                    &env_report,
                    available_window,
                    "oauth",
                    Some(agent_id),
                    now,
                )
                .map_err(|e| match e {
                    mcp_studio_storage::capability::CapabilityError::Validation(msg) => {
                        ToolFailure::new("invalid_params", msg)
                    }
                    mcp_studio_storage::capability::CapabilityError::Db(db) => {
                        ToolFailure::new("db_error", db.to_string())
                    }
                })?;
                Ok(json!({
                    "session_id": sid,
                    "available_window": profile.available_window.as_str(),
                    "env_report": profile.env_report,
                    "updated_at": profile.updated_at,
                }))
            }
            "session.reputation" => {
                let cap_policy =
                    mcp_studio_storage::capability::get_workspace_policy(conn, workspace_id)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rep_policy = cap_policy.reputation_policy();
                let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
                let scope = match arg("scope")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) if raw == "session" || raw == "workspace" => raw,
                    Some(other) => {
                        return Err(ToolFailure::new(
                            "invalid_params",
                            format!("invalid scope '{other}': expected 'session' or 'workspace'"),
                        ));
                    }
                    None => {
                        if clean_sid.is_some() {
                            "session".to_string()
                        } else {
                            "workspace".to_string()
                        }
                    }
                };

                if scope == "session" {
                    let sid = clean_sid.ok_or_else(|| {
                        ToolFailure::new(
                            "session_required",
                            "an active MCP session or body session-id is required for scope='session'",
                        )
                    })?;
                    let manifest = mcp_studio_storage::capability::get_session_manifest(
                        conn,
                        workspace_id,
                        sid,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let reps = mcp_studio_storage::reputation::list_session_reputations(
                        conn,
                        workspace_id,
                        &manifest,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let derived_tier = mcp_studio_core::reputation::derive_session_tier(
                        &manifest,
                        &reps,
                        &rep_policy,
                        now,
                    );
                    let mut entries = Vec::with_capacity(manifest.len());
                    for m in &manifest {
                        let rec = mcp_studio_core::reputation::lookup_reputation(&reps, m);
                        let eff = mcp_studio_core::reputation::compute_effective_reputation(
                            rec,
                            &rep_policy,
                            now,
                        );
                        entries.push(json!({
                            "model_entry_key": m.model_entry_key,
                            "model_name": m.model_name,
                            "provider": m.provider,
                            "family": m.family,
                            "version": m.version,
                            "effort": m.effort.as_str(),
                            "tickets_completed": rec.map_or(0, |r| r.tickets_completed),
                            "tickets_rejected": rec.map_or(0, |r| r.tickets_rejected),
                            "disputes_lost": rec.map_or(0, |r| r.disputes_lost),
                            "acceptance_rate": eff.raw_rate,
                            "effective_rate": eff.effective_rate,
                            "total_observations": eff.total_observations,
                            "is_cold_start": eff.is_cold_start,
                            "is_stale": eff.is_stale,
                            "decay_factor": eff.decay_factor,
                            "derived_tier": eff.derived_tier.as_str(),
                            "measured_at": rec.map_or(0, |r| r.measured_at),
                        }));
                    }
                    Ok(json!({
                        "workspace_id": workspace_id,
                        "session_id": sid,
                        "scope": scope,
                        "derived_tier": derived_tier.as_str(),
                        "policy": {
                            "decay_days": rep_policy.decay_days,
                            "cold_start_rate": rep_policy.cold_start_rate,
                            "min_samples": rep_policy.min_samples,
                        },
                        "entries": entries,
                    }))
                } else {
                    let reps = mcp_studio_storage::reputation::list_workspace_reputations(
                        conn,
                        workspace_id,
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                    let mut entries = Vec::with_capacity(reps.len());
                    for rec in &reps {
                        let eff = mcp_studio_core::reputation::compute_effective_reputation(
                            Some(rec),
                            &rep_policy,
                            now,
                        );
                        let key =
                            mcp_studio_core::capability::ModelManifestEntry::canonical_entry_key(
                                &rec.key.provider,
                                &rec.key.family,
                                &rec.key.version,
                                &rec.key.family,
                                rec.key.effort,
                            );
                        entries.push(json!({
                            "model_entry_key": key,
                            "provider": rec.key.provider,
                            "family": rec.key.family,
                            "version": rec.key.version,
                            "effort": rec.key.effort.as_str(),
                            "tickets_completed": rec.tickets_completed,
                            "tickets_rejected": rec.tickets_rejected,
                            "disputes_lost": rec.disputes_lost,
                            "acceptance_rate": eff.raw_rate,
                            "effective_rate": eff.effective_rate,
                            "total_observations": eff.total_observations,
                            "is_cold_start": eff.is_cold_start,
                            "is_stale": eff.is_stale,
                            "decay_factor": eff.decay_factor,
                            "derived_tier": eff.derived_tier.as_str(),
                            "measured_at": rec.measured_at,
                        }));
                    }
                    Ok(json!({
                        "workspace_id": workspace_id,
                        "session_id": clean_sid,
                        "scope": scope,
                        "derived_tier": Value::Null,
                        "policy": {
                            "decay_days": rep_policy.decay_days,
                            "cold_start_rate": rep_policy.cold_start_rate,
                            "min_samples": rep_policy.min_samples,
                        },
                        "entries": entries,
                    }))
                }
            }
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' is not registered"),
            )),
        }
    }
}
