//! Proxy / Gateway runtime engine (F6: T-6.1–T-6.6, T-6.9):
//! - Upstream manager & HTTP/streamable + HTTP+SSE protocol bridge
//! - SSRF guard at runtime (URL validation, resolved DNS IP, manual redirect
//!   max 3 hops, and credential stripping across origins)
//! - `tools/list` aggregation with the `<upstream>.<tool>` namespace
//! - Routing, circuit breaker, safe retry (read-only / idempotency_key),
//!   failover between upstreams, read-only cache, secret redaction, and metrics.
use crate::logging::field;

use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::http::SharedState;
use crate::observability::redact_json_value;
use mcp_studio_core::proxy::{
    CacheStats, CircuitBreaker, MAX_REDIRECTS, ReadCache, SsrfPolicy, check_ip_allowed,
    is_retryable_call, namespace_tool, parse_sse_jsonrpc, should_forward_credentials,
    split_namespaced_tool, validate_upstream_url,
};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::upstreams::{self, UpstreamConnection, UpstreamRuntime};

pub const SECRET_HEADER_PREFIX: &str = "header:";
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct UpstreamToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UpstreamMetrics {
    pub calls: u64,
    pub errors: u64,
    pub retries: u64,
    pub failovers: u64,
    pub total_latency_ms: u64,
}

#[derive(Default)]
struct UpstreamSlot {
    breaker: CircuitBreaker,
    metrics: UpstreamMetrics,
    tools: Vec<UpstreamToolDef>,
}

pub struct ProxyManager {
    slots: Mutex<HashMap<String, UpstreamSlot>>,
    cache: Mutex<ReadCache>,
    policy: Mutex<SsrfPolicy>,
}

impl Default for ProxyManager {
    fn default() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            cache: Mutex::new(ReadCache::default()),
            policy: Mutex::new(SsrfPolicy::default()),
        }
    }
}

#[derive(Debug)]
pub struct ProxyError {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
}

impl ProxyError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            status,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionTestResult {
    pub connection_id: String,
    pub target_url: String,
    pub status: String,
    pub latency_ms: i64,
    pub protocol_version: Option<String>,
    pub tool_count: usize,
    pub tools: Vec<String>,
}

impl ProxyManager {
    pub fn ssrf_policy(&self) -> SsrfPolicy {
        *mcp_studio_core::lock(&self.policy)
    }

    #[cfg(test)]
    pub fn set_allow_private_dev(&self, allow: bool) {
        mcp_studio_core::lock(&self.policy).allow_private_dev = allow;
    }

    pub fn invalidate_upstream(&self, connection_id: &str) {
        mcp_studio_core::lock(&self.cache).invalidate_upstream(connection_id);
        mcp_studio_core::lock(&self.slots).remove(connection_id);
    }

    pub fn cache_stats(&self) -> CacheStats {
        mcp_studio_core::lock(&self.cache).stats()
    }

    /// Reclaim entries from the read-only upstream cache under memory pressure (`D48`).
    pub fn reclaim_cache(
        &self,
        level: mcp_studio_core::resources::PressureLevel,
        now_ms: i64,
        allow_shrink: bool,
    ) -> usize {
        mcp_studio_core::lock(&self.cache).reclaim(level, now_ms, allow_shrink)
    }

    /// Metrics & circuit breaker snapshot for observability & the connection API.
    pub fn snapshot_upstream(&self, connection_id: &str) -> Value {
        let slots = mcp_studio_core::lock(&self.slots);
        if let Some(s) = slots.get(connection_id) {
            let avg_ms = s
                .metrics
                .total_latency_ms
                .checked_div(s.metrics.calls)
                .unwrap_or(0);
            json!({
                "circuit_state": s.breaker.status_label(),
                "circuit_opens": s.breaker.open_count,
                "calls": s.metrics.calls,
                "errors": s.metrics.errors,
                "retries": s.metrics.retries,
                "failovers": s.metrics.failovers,
                "avg_latency_ms": avg_ms,
                "cached_tools": s.tools.len(),
            })
        } else {
            json!({
                "circuit_state": "closed",
                "circuit_opens": 0,
                "calls": 0,
                "errors": 0,
                "retries": 0,
                "failovers": 0,
                "avg_latency_ms": 0,
                "cached_tools": 0,
            })
        }
    }

    /// Snapshot of all upstreams in the workspace for `workspace_metrics`.
    pub fn workspace_metrics_json(&self, state: &SharedState, workspace_id: &str) -> Value {
        let conns = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            match upstreams::list_by_workspace(db.conn(), workspace_id) {
                Ok(list) => list,
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to list proxy upstreams for metrics",
                        &[
                            field("workspace_id", workspace_id),
                            field("error", &e.to_string()),
                        ],
                    );
                    Vec::new()
                }
            }
        };
        let items: Vec<Value> = conns
            .iter()
            .map(|c| {
                let mut m = self.snapshot_upstream(&c.id);
                if let Some(obj) = m.as_object_mut() {
                    obj.insert("id".into(), Value::String(c.id.clone()));
                    obj.insert("name".into(), Value::String(c.name.clone()));
                    obj.insert("enabled".into(), Value::Bool(c.enabled));
                }
                m
            })
            .collect();
        let cs = self.cache_stats();
        json!({
            "upstreams": items,
            "cache": {
                "hits": cs.hits,
                "misses": cs.misses,
                "invalidations": cs.invalidations,
                "entries": cs.entries,
            }
        })
    }

    /// List of namespaced `<upstream>.<tool>` tools discovered in the workspace.
    /// Async read-pool-backed variant of [`Self::aggregated_tools_json`] (`T-PERF.3.2`).
    pub async fn aggregated_tools_json_async(
        &self,
        state: &SharedState,
        workspace_id: &str,
        scopes: &[String],
    ) -> Vec<Value> {
        let st_bg = state.clone();
        let ws_bg = workspace_id.to_string();
        let conns = tokio::task::spawn_blocking(move || {
            st_bg
                .runtime
                .with_reader(|db| upstreams::list_by_workspace(db.conn(), &ws_bg))
        })
        .await;
        let conns = match conns {
            Ok(Ok(list)) => list,
            Ok(Err(e)) => {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to list proxy upstreams for aggregated tools",
                    &[
                        field("workspace_id", workspace_id),
                        field("error", &e.to_string()),
                    ],
                );
                return Vec::new();
            }
            Err(e) => {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "proxy upstream listing task failed",
                    &[
                        field("workspace_id", workspace_id),
                        field("error", &e.to_string()),
                    ],
                );
                return Vec::new();
            }
        };
        let slots = mcp_studio_core::lock(&self.slots);
        let mut out = Vec::new();
        for c in conns.into_iter().filter(|c| c.enabled) {
            let Some(slot) = slots.get(&c.id) else {
                continue;
            };
            for t in &slot.tools {
                let full_name = namespace_tool(&c.name, &t.name);
                let needed_scope = if t.read_only {
                    "tools:read"
                } else {
                    "proxy:write"
                };
                if !state.runtime.is_tool_allowed(workspace_id, &full_name) {
                    continue;
                }
                if !mcp_studio_storage::auth::has_scope(scopes, needed_scope) {
                    continue;
                }
                let mut schema = if t.input_schema.is_object() {
                    t.input_schema.clone()
                } else {
                    json!({ "type": "object" })
                };
                if let Some(obj) = schema.as_object_mut() {
                    let props = obj.entry("properties").or_insert_with(|| json!({}));
                    if let Some(p_obj) = props.as_object_mut() {
                        p_obj.insert(
                            "session_id".to_string(),
                            crate::tools::session_id_property_schema(),
                        );
                    }
                    let req = obj.entry("required").or_insert_with(|| json!([]));
                    if let Some(r_arr) = req.as_array_mut()
                        && !r_arr.iter().any(|v| v.as_str() == Some("session_id"))
                    {
                        r_arr.push(Value::String("session_id".into()));
                    }
                }
                out.push(json!({
                    "name": full_name,
                    "description": t.description,
                    "inputSchema": schema,
                }));
            }
        }
        out
    }

    pub fn aggregated_tools_json(
        &self,
        state: &SharedState,
        workspace_id: &str,
        scopes: &[String],
    ) -> Vec<Value> {
        let conns = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            match upstreams::list_by_workspace(db.conn(), workspace_id) {
                Ok(list) => list,
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to list proxy upstreams for aggregated tools",
                        &[
                            field("workspace_id", workspace_id),
                            field("error", &e.to_string()),
                        ],
                    );
                    Vec::new()
                }
            }
        };
        let slots = mcp_studio_core::lock(&self.slots);
        let mut out = Vec::new();
        for c in conns.into_iter().filter(|c| c.enabled) {
            let Some(slot) = slots.get(&c.id) else {
                continue;
            };
            for t in &slot.tools {
                let full_name = namespace_tool(&c.name, &t.name);
                let needed_scope = if t.read_only {
                    "tools:read"
                } else {
                    "proxy:write"
                };
                if !state.runtime.is_tool_allowed(workspace_id, &full_name) {
                    continue;
                }
                if !mcp_studio_storage::auth::has_scope(scopes, needed_scope) {
                    continue;
                }
                let mut schema = if t.input_schema.is_object() {
                    t.input_schema.clone()
                } else {
                    json!({ "type": "object" })
                };
                if let Some(obj) = schema.as_object_mut() {
                    let props = obj.entry("properties").or_insert_with(|| json!({}));
                    if let Some(p_obj) = props.as_object_mut() {
                        p_obj.insert(
                            "session_id".to_string(),
                            crate::tools::session_id_property_schema(),
                        );
                    }
                    let req = obj.entry("required").or_insert_with(|| json!([]));
                    if let Some(r_arr) = req.as_array_mut()
                        && !r_arr.iter().any(|v| v.as_str() == Some("session_id"))
                    {
                        r_arr.push(Value::String("session_id".to_string()));
                    }
                }
                out.push(json!({
                    "name": full_name,
                    "description": t.description,
                    "inputSchema": schema,
                    "annotations": {
                        "readOnlyHint": t.read_only,
                        "upstream": c.name,
                    }
                }));
            }
        }
        out
    }

    /// Does `full_tool_name` refer to an upstream registered in this workspace?
    pub fn is_upstream_tool(
        &self,
        state: &SharedState,
        workspace_id: &str,
        full_name: &str,
    ) -> Result<bool, ProxyError> {
        let Some((prefix, _)) = split_namespaced_tool(full_name) else {
            return Ok(false);
        };
        if prefix == "ticket" {
            return Ok(false);
        }
        let db = mcp_studio_core::lock(&state.runtime.db);
        upstreams::get_by_name(db.conn(), workspace_id, prefix)
            .map(|opt| opt.is_some())
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to lookup upstream connection for tool routing",
                    &[
                        crate::logging::field("workspace_id", workspace_id),
                        crate::logging::field("prefix", prefix),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ProxyError::new(
                    500,
                    "db_error",
                    format!("failed to lookup upstream '{prefix}': {e}"),
                )
            })
    }

    /// Is this upstream tool marked `readOnlyHint`?
    pub fn is_upstream_tool_read_only(
        &self,
        state: &SharedState,
        workspace_id: &str,
        full_name: &str,
    ) -> Result<bool, ProxyError> {
        let Some((prefix, raw_tool)) = split_namespaced_tool(full_name) else {
            return Ok(false);
        };
        let conn_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            upstreams::get_by_name(db.conn(), workspace_id, prefix)
                .map_err(|e| {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to lookup upstream connection for readOnlyHint check",
                        &[
                            crate::logging::field("workspace_id", workspace_id),
                            crate::logging::field("prefix", prefix),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                    ProxyError::new(
                        500,
                        "db_error",
                        format!("failed to lookup upstream '{prefix}': {e}"),
                    )
                })?
                .map(|c| c.id)
        };
        let Some(id) = conn_id else {
            return Ok(false);
        };
        let slots = mcp_studio_core::lock(&self.slots);
        Ok(slots
            .get(&id)
            .and_then(|s| s.tools.iter().find(|t| t.name == raw_tool))
            .is_some_and(|t| t.read_only))
    }

    /// Test the upstream connection: `initialize` + `tools/list` (T-6.8 / T-6.5 / T-6.9).
    pub fn test_connection(
        &self,
        state: &SharedState,
        connection_id: &str,
        now_ms: i64,
    ) -> Result<ConnectionTestResult, ProxyError> {
        let (conn, secret_headers) = load_connection_with_secrets(state, connection_id)?;
        let policy = self.ssrf_policy();
        let started = Instant::now();

        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": { "name": "mcp-studio-proxy", "version": crate::VERSION },
                "capabilities": {}
            }
        });
        let init_resp = send_jsonrpc_with_ssrf(&conn, &secret_headers, None, &init_payload, policy);
        let (init_json, session_id) = match init_resp {
            Ok(v) => v,
            Err(e) => {
                let latency_ms = started.elapsed().as_millis() as i64;
                persist_runtime(
                    state,
                    &conn.id,
                    "down",
                    Some(latency_ms),
                    Some(&e.message),
                    now_ms,
                );
                return Err(e);
            }
        };

        let protocol_version = init_json
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let list_payload = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        let list_resp = send_jsonrpc_with_ssrf(
            &conn,
            &secret_headers,
            session_id.as_deref(),
            &list_payload,
            policy,
        );
        let latency_ms = started.elapsed().as_millis() as i64;

        let (list_json, _) = match list_resp {
            Ok(v) => v,
            Err(e) => {
                persist_runtime(
                    state,
                    &conn.id,
                    "degraded",
                    Some(latency_ms),
                    Some(&e.message),
                    now_ms,
                );
                return Err(e);
            }
        };

        let defs = extract_tool_defs(&list_json);
        let tool_names: Vec<String> = defs
            .iter()
            .map(|t| namespace_tool(&conn.name, &t.name))
            .collect();
        let tool_count = defs.len();

        {
            let mut slots = mcp_studio_core::lock(&self.slots);
            let slot = slots.entry(conn.id.clone()).or_default();
            slot.tools = defs;
            slot.breaker.record_success();
        }
        persist_runtime(state, &conn.id, "healthy", Some(latency_ms), None, now_ms);

        Ok(ConnectionTestResult {
            connection_id: conn.id,
            target_url: conn.url,
            status: "healthy".to_string(),
            latency_ms,
            protocol_version,
            tool_count,
            tools: tool_names,
        })
    }

    /// Call a tool on an upstream with a circuit breaker, safe retry, read-only cache,
    /// failover to another healthy upstream exposing the same tool, and secret redaction.
    pub fn call_upstream_tool(
        &self,
        state: &SharedState,
        workspace_id: &str,
        full_tool_name: &str,
        arguments: &Value,
        idempotency_key: Option<&str>,
        now_ms: i64,
    ) -> Result<Value, ProxyError> {
        let Some((upstream_name, raw_tool)) = split_namespaced_tool(full_tool_name) else {
            return Err(ProxyError::new(
                400,
                "invalid_tool_name",
                "upstream tool name must be in the form <upstream>.<tool>",
            ));
        };

        let primary = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            upstreams::get_by_name(db.conn(), workspace_id, upstream_name)
                .map_err(|e| ProxyError::new(500, "db_error", e.to_string()))?
                .ok_or_else(|| {
                    ProxyError::new(403, "upstream_denied", "upstream is not registered")
                })?
        };
        if !primary.enabled {
            return Err(ProxyError::new(
                503,
                "upstream_disabled",
                "upstream connection is disabled",
            ));
        }

        let is_read_only = self.is_upstream_tool_read_only(state, workspace_id, full_tool_name)?;

        // T-6.6: check the read-only cache before touching the upstream.
        let cache_key = if is_read_only {
            let key = ReadCache::make_key(workspace_id, &primary.id, raw_tool, arguments);
            if let Some(hit) = mcp_studio_core::lock(&self.cache).get(&key, now_ms) {
                return Ok(hit);
            }
            Some(key)
        } else {
            None
        };

        // Prepare failover candidates: primary first, then other healthy upstreams in the workspace
        // that expose the same `raw_tool`.
        let mut candidates = vec![primary.id.clone()];
        {
            let all = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                match upstreams::list_by_workspace(db.conn(), workspace_id) {
                    Ok(list) => list,
                    Err(e) => {
                        state
                            .runtime
                            .metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        state.control.logger.warn(
                            "failed to list proxy upstreams for failover candidates",
                            &[
                                field("workspace_id", workspace_id),
                                field("error", &e.to_string()),
                            ],
                        );
                        Vec::new()
                    }
                }
            };
            let slots = mcp_studio_core::lock(&self.slots);
            for other in all {
                if other.id == primary.id || !other.enabled {
                    continue;
                }
                if slots
                    .get(&other.id)
                    .is_some_and(|s| s.tools.iter().any(|t| t.name == raw_tool))
                {
                    candidates.push(other.id);
                }
            }
        }

        let can_retry = is_retryable_call(is_read_only, idempotency_key);
        let policy = self.ssrf_policy();
        let mut last_err: Option<ProxyError> = None;

        for (idx, conn_id) in candidates.iter().enumerate() {
            // Check the circuit breaker
            let allowed = {
                let mut slots = mcp_studio_core::lock(&self.slots);
                slots
                    .entry(conn_id.clone())
                    .or_default()
                    .breaker
                    .allow(now_ms)
            };
            if !allowed {
                last_err = Some(ProxyError::new(
                    503,
                    "circuit_open",
                    "the upstream circuit breaker is open",
                ));
                continue;
            }

            if idx > 0 {
                let mut slots = mcp_studio_core::lock(&self.slots);
                let slot = slots.entry(primary.id.clone()).or_default();
                slot.metrics.failovers = slot.metrics.failovers.saturating_add(1);
            }

            let (conn, secret_headers) = match load_connection_with_secrets(state, conn_id) {
                Ok(pair) => pair,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            let max_attempts = if can_retry { 2 } else { 1 };
            let mut attempt = 0;
            while attempt < max_attempts {
                if attempt > 0 {
                    // Never retry into a circuit breaker that just opened on the previous attempt (AUD-T5-03).
                    let still_allowed = {
                        let mut slots = mcp_studio_core::lock(&self.slots);
                        slots
                            .entry(conn.id.clone())
                            .or_default()
                            .breaker
                            .allow(now_ms)
                    };
                    if !still_allowed {
                        break;
                    }
                }
                attempt += 1;
                let started = Instant::now();
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": raw_tool,
                        "arguments": arguments,
                    }
                });
                match send_jsonrpc_with_ssrf(&conn, &secret_headers, None, &payload, policy) {
                    Ok((resp_json, _)) => {
                        let elapsed = started.elapsed().as_millis() as u64;
                        {
                            let mut slots = mcp_studio_core::lock(&self.slots);
                            let slot = slots.entry(conn.id.clone()).or_default();
                            slot.breaker.record_success();
                            slot.metrics.calls = slot.metrics.calls.saturating_add(1);
                            slot.metrics.total_latency_ms =
                                slot.metrics.total_latency_ms.saturating_add(elapsed);
                        }
                        persist_runtime(
                            state,
                            &conn.id,
                            "healthy",
                            Some(elapsed as i64),
                            None,
                            now_ms,
                        );
                        let mut redacted = resp_json
                            .get("result")
                            .cloned()
                            .unwrap_or_else(|| json!({ "raw": resp_json }));
                        redact_json_value(&mut redacted);
                        if let Some(key) = cache_key {
                            mcp_studio_core::lock(&self.cache).put(
                                key,
                                workspace_id,
                                &primary.id,
                                redacted.clone(),
                                now_ms,
                            );
                        }
                        return Ok(redacted);
                    }
                    Err(e) => {
                        let elapsed = started.elapsed().as_millis() as u64;
                        let transient = is_transient_proxy_error(&e);
                        let will_retry = transient && attempt < max_attempts;
                        {
                            let mut slots = mcp_studio_core::lock(&self.slots);
                            let slot = slots.entry(conn.id.clone()).or_default();
                            slot.metrics.calls = slot.metrics.calls.saturating_add(1);
                            slot.metrics.errors = slot.metrics.errors.saturating_add(1);
                            slot.metrics.total_latency_ms =
                                slot.metrics.total_latency_ms.saturating_add(elapsed);
                            if will_retry {
                                slot.metrics.retries = slot.metrics.retries.saturating_add(1);
                            }
                            if transient {
                                slot.breaker.record_failure(now_ms);
                            }
                        }
                        if transient {
                            persist_runtime(
                                state,
                                &conn.id,
                                "down",
                                Some(elapsed as i64),
                                Some(&e.message),
                                now_ms,
                            );
                        }
                        last_err = Some(e);
                        if !transient {
                            // Deterministic error (4xx client error / SSRF guard): do not retry or fail over.
                            return Err(last_err.unwrap_or_else(|| {
                                ProxyError::new(
                                    502,
                                    "upstream_unreachable",
                                    "upstream rejected request",
                                )
                            }));
                        }
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ProxyError::new(
                502,
                "upstream_unreachable",
                "all upstreams failed to respond",
            )
        }))
    }
}

/// Returns `true` only for transient dependency failures that warrant bounded retry
/// and circuit-breaker failure counting (never deterministic 4xx client/SSRF errors, AUD-T5-03).
fn is_transient_proxy_error(err: &ProxyError) -> bool {
    if matches!(
        err.code,
        "unsafe_upstream" | "upstream_client_error" | "serialize_error"
    ) {
        return false;
    }
    err.status >= 500 || matches!(err.status, 408 | 429)
}

fn load_connection_with_secrets(
    state: &SharedState,
    connection_id: &str,
) -> Result<(UpstreamConnection, Vec<(String, String)>), ProxyError> {
    let db = mcp_studio_core::lock(&state.runtime.db);
    let conn = upstreams::get(db.conn(), connection_id)
        .map_err(|e| ProxyError::new(500, "db_error", e.to_string()))?
        .ok_or_else(|| ProxyError::new(404, "not_found", "upstream connection not found"))?;
    let meta = secrets::list_secret_meta(
        db.conn(),
        SecretOwnerType::UpstreamConnection,
        connection_id,
    )
    .map_err(|e| ProxyError::new(500, "secret_error", e.to_string()))?;

    let mut secret_headers = Vec::new();
    for m in meta {
        if let Some(header_name) = m.name.strip_prefix(SECRET_HEADER_PREFIX) {
            let Some(z) = secrets::get_secret(
                db.conn(),
                &state.runtime.master_key.key,
                SecretOwnerType::UpstreamConnection,
                connection_id,
                &m.name,
            )
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to read upstream secret header",
                    &[
                        crate::logging::field("connection_id", connection_id),
                        crate::logging::field("header_name", header_name),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                ProxyError::new(
                    500,
                    "secret_error",
                    format!("failed to read secret header '{header_name}': {e}"),
                )
            })?
            else {
                continue;
            };
            let val = String::from_utf8(z.to_vec()).map_err(|_| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "stored upstream secret header is not valid UTF-8",
                    &[
                        crate::logging::field("connection_id", connection_id),
                        crate::logging::field("header_name", header_name),
                    ],
                );
                ProxyError::new(
                    500,
                    "secret_error",
                    format!("stored secret header '{header_name}' is not valid UTF-8"),
                )
            })?;
            secret_headers.push((header_name.to_string(), val));
        }
    }
    Ok((conn, secret_headers))
}

fn persist_runtime(
    state: &SharedState,
    connection_id: &str,
    status: &str,
    latency_ms: Option<i64>,
    last_error: Option<&str>,
    now_ms: i64,
) {
    let db = mcp_studio_core::lock(&state.runtime.db);
    if let Err(err) = upstreams::upsert_runtime(
        db.conn(),
        &UpstreamRuntime {
            connection_id: connection_id.to_string(),
            status: status.to_string(),
            latency_ms,
            last_checked_at: Some(now_ms),
            last_error: last_error.map(|s| s.chars().take(256).collect()),
            updated_at: now_ms,
        },
    ) {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.error(
            "failed to persist upstream runtime status",
            &[
                crate::logging::field("connection_id", connection_id),
                crate::logging::field("status", status),
                crate::logging::field("error", &err.to_string()),
            ],
        );
    }
}

/// Send a JSON-RPC request to the upstream with full SSRF enforcement (T-6.9):
/// - URL validation + DNS resolved IP before connecting
/// - `redirects(0)` + a manual loop of at most `MAX_REDIRECTS` re-validating each hop
/// - credentials stripped when redirecting to a different origin
/// - supports `application/json` (streamable) and `text/event-stream` (SSE) responses.
fn send_jsonrpc_with_ssrf(
    conn: &UpstreamConnection,
    secret_headers: &[(String, String)],
    session_id: Option<&str>,
    payload: &Value,
    policy: SsrfPolicy,
) -> Result<(Value, Option<String>), ProxyError> {
    let initial_parsed = validate_upstream_url(&conn.url, policy)
        .map_err(|e| ProxyError::new(422, "unsafe_upstream", e.to_string()))?;
    let mut current_url = conn.url.clone();
    let mut current_parsed = initial_parsed.clone();
    let mut forward_creds = true;

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(
            conn.timeout_ms.clamp(1000, 600_000) as u64
        ))
        .redirects(0)
        .build();

    let body_bytes = serde_json::to_vec(payload)
        .map_err(|e| ProxyError::new(500, "serialize_error", e.to_string()))?;

    for _hop in 0..=MAX_REDIRECTS {
        // Check the DNS resolved IP on every hop (anti DNS-rebinding)
        verify_resolved_ips(&current_parsed.host, current_parsed.port, policy)?;

        let mut req = agent
            .post(&current_url)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json, text/event-stream");
        if let Some(sid) = session_id {
            req = req.set("Mcp-Session-Id", sid);
        }
        for (k, v) in &conn.headers {
            req = req.set(k, v);
        }
        if forward_creds {
            for (k, v) in secret_headers {
                req = req.set(k, v);
            }
        }

        let resp = match req.send_bytes(&body_bytes) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                if (400..500).contains(&code) && !matches!(code, 408 | 429) {
                    return Err(ProxyError::new(
                        code,
                        "upstream_client_error",
                        format!("upstream rejected request with HTTP {code}"),
                    ));
                }
                return Err(ProxyError::new(
                    502,
                    "upstream_unreachable",
                    format!("upstream returned HTTP {code}"),
                ));
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(ProxyError::new(
                    502,
                    "upstream_unreachable",
                    format!("failed to reach upstream: {t}"),
                ));
            }
        };

        let status = resp.status();
        if (300..400).contains(&status) {
            let Some(loc) = resp.header("location") else {
                return Err(ProxyError::new(
                    502,
                    "upstream_unreachable",
                    format!("redirect {status} without a Location header"),
                ));
            };
            let next_parsed = validate_upstream_url(loc, policy)
                .map_err(|e| ProxyError::new(422, "unsafe_upstream", e.to_string()))?;
            if !should_forward_credentials(&initial_parsed, &next_parsed) {
                forward_creds = false;
            }
            current_url = loc.to_string();
            current_parsed = next_parsed;
            continue;
        }

        let resp_sid = resp.header("mcp-session-id").map(|s| s.to_string());
        let content_type = resp.content_type().to_ascii_lowercase();
        let mut reader = resp.into_reader();
        let mut buf = Vec::new();
        let mut limited =
            std::io::Read::take(&mut reader, (MAX_UPSTREAM_RESPONSE_BYTES + 1) as u64);
        std::io::Read::read_to_end(&mut limited, &mut buf).map_err(|e| {
            ProxyError::new(
                502,
                "upstream_unreachable",
                format!("failed to read response: {e}"),
            )
        })?;
        if buf.len() > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(ProxyError::new(
                502,
                "upstream_response_too_large",
                "upstream response exceeds the size limit",
            ));
        }
        let text = String::from_utf8(buf).map_err(|_| {
            ProxyError::new(
                502,
                "upstream_invalid_response",
                "response is not valid UTF-8",
            )
        })?;

        let parsed_json = if content_type.contains("text/event-stream") || conn.transport == "sse" {
            parse_sse_jsonrpc(&text)
                .or_else(|| serde_json::from_str::<Value>(&text).ok())
                .ok_or_else(|| {
                    ProxyError::new(
                        502,
                        "upstream_invalid_response",
                        "upstream SSE response does not contain valid JSON-RPC",
                    )
                })?
        } else {
            serde_json::from_str::<Value>(&text).map_err(|_| {
                ProxyError::new(
                    502,
                    "upstream_invalid_response",
                    "upstream response is not valid JSON",
                )
            })?
        };
        return Ok((parsed_json, resp_sid));
    }

    Err(ProxyError::new(
        502,
        "upstream_too_many_redirects",
        "too many redirects from upstream",
    ))
}

fn verify_resolved_ips(host: &str, port: u16, policy: SsrfPolicy) -> Result<(), ProxyError> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| ProxyError::new(502, "upstream_unreachable", format!("DNS failed: {e}")))?;
    for addr in addrs {
        check_ip_allowed(addr.ip(), policy)
            .map_err(|e| ProxyError::new(422, "unsafe_upstream", e.to_string()))?;
    }
    Ok(())
}

fn extract_tool_defs(list_json: &Value) -> Vec<UpstreamToolDef> {
    let Some(arr) = list_json
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let description = item
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let input_schema = item
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
        let read_only = item
            .get("annotations")
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        out.push(UpstreamToolDef {
            name: name.to_string(),
            description,
            input_schema,
            read_only,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aud_t5_03_transient_vs_deterministic_error_classification() {
        // Deterministic errors must NEVER be retried or trip circuit breaker.
        assert!(!is_transient_proxy_error(&ProxyError::new(
            400,
            "upstream_client_error",
            "bad request"
        )));
        assert!(!is_transient_proxy_error(&ProxyError::new(
            403,
            "upstream_client_error",
            "forbidden"
        )));
        assert!(!is_transient_proxy_error(&ProxyError::new(
            422,
            "unsafe_upstream",
            "SSRF blocked"
        )));
        assert!(!is_transient_proxy_error(&ProxyError::new(
            500,
            "serialize_error",
            "local serialize"
        )));

        // Transient transport/5xx/rate-limit errors are eligible for bounded retry & breaker tracking.
        assert!(is_transient_proxy_error(&ProxyError::new(
            502,
            "upstream_unreachable",
            "connection reset"
        )));
        assert!(is_transient_proxy_error(&ProxyError::new(
            503,
            "upstream_unreachable",
            "service unavailable"
        )));
        assert!(is_transient_proxy_error(&ProxyError::new(
            429,
            "upstream_unreachable",
            "rate limited"
        )));
        assert!(is_transient_proxy_error(&ProxyError::new(
            408,
            "upstream_unreachable",
            "request timeout"
        )));
    }

    #[test]
    fn t_debt_4_upstream_list_db_errors_count_persist_errors() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-proxy-tdebt4-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let ws_id = {
            let conn = db.conn();
            let ws = mcp_studio_storage::workspaces::create(
                conn,
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "proxy-tdebt4".into(),
                    title: "Proxy TDEBT4".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-proxy-tdebt4".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                10,
            )
            .unwrap();
            let headers = BTreeMap::new();
            let dev_policy = SsrfPolicy {
                allow_private_dev: true,
            };
            let mock_url = format!("{}://127.0.0.1:{}/mcp", "http", 1);
            let other_url = format!("{}://127.0.0.1:{}/mcp", "http", 2);
            upstreams::create(
                conn,
                &upstreams::NewUpstream {
                    id: "up-mock",
                    workspace_id: &ws.id,
                    name: "mock",
                    url: &mock_url,
                    transport: "streamable",
                    auth_mode: "none",
                    headers: &headers,
                    timeout_ms: 10_000,
                    health_path: "/health",
                    enabled: true,
                    now: 11,
                },
                dev_policy,
            )
            .unwrap();
            upstreams::create(
                conn,
                &upstreams::NewUpstream {
                    id: "up-other",
                    workspace_id: &ws.id,
                    name: "other",
                    url: &other_url,
                    transport: "streamable",
                    auth_mode: "none",
                    headers: &headers,
                    timeout_ms: 10_000,
                    health_path: "/health",
                    enabled: true,
                    now: 12,
                },
                dev_policy,
            )
            .unwrap();
            // Corrupt the secondary row so `get_by_name("mock")` succeeds while
            // `list_by_workspace()` fails decoding `created_at` as i64.
            conn.execute(
                "UPDATE upstream_connections SET created_at = 'not-an-int' WHERE id = 'up-other'",
                [],
            )
            .unwrap();
            ws.id
        };

        let rt = crate::tools::ToolRuntime::new(db, 60_000);
        let state = crate::http::build_state(
            &crate::config::Config::default(),
            &dir.to_string_lossy(),
            rt,
            Some("tok-px"),
            Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
        );
        let pm = ProxyManager::default();

        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            0
        );

        let metrics = pm.workspace_metrics_json(&state, &ws_id);
        assert_eq!(metrics["upstreams"].as_array().map(Vec::len), Some(0));
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );

        let tools = pm.aggregated_tools_json(&state, &ws_id, &[]);
        assert!(tools.is_empty());
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            2
        );

        // `allow_private_dev` stays false on `pm`, so primary call fails deterministically
        // with SSRF validation (zero network I/O) after failover `list_by_workspace` fails.
        let call_err = pm
            .call_upstream_tool(&state, &ws_id, "mock.ping", &json!({}), None, 1_000)
            .unwrap_err();
        assert_eq!(call_err.code, "unsafe_upstream");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            3
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_sh_11_upstream_helpers_and_secret_headers_fail_closed() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-proxy-tsh11-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = crate::tools::ToolRuntime::new(db, 60_000);
        let cfg = crate::config::Config::default();
        let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
        let state = crate::http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok"), logger);
        let ws_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::workspaces::create(
                db.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "ws-tsh11-proxy".into(),
                    title: "WS TSH11".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-tsh11".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                1,
            )
            .unwrap()
            .id
        };
        let pm = ProxyManager::default();
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let headers = std::collections::BTreeMap::new();
            upstreams::create(
                db.conn(),
                &upstreams::NewUpstream {
                    id: "up-sh11",
                    workspace_id: &ws_id,
                    name: "ext",
                    url: "https://example.com/mcp",
                    transport: "streamable",
                    auth_mode: "none",
                    headers: &headers,
                    timeout_ms: 1_000,
                    health_path: "/health",
                    enabled: true,
                    now: 1,
                },
                SsrfPolicy::default(),
            )
            .unwrap();
            secrets::put_secret(
                db.conn(),
                &state.runtime.master_key.key,
                1,
                SecretOwnerType::UpstreamConnection,
                "up-sh11",
                &format!("{SECRET_HEADER_PREFIX}Authorization"),
                b"Bearer s",
                1,
            )
            .unwrap();
            // Corrupt ciphertext bytes so get_secret fails closed instead of silently skipping header.
            db.conn()
                .execute(
                    "UPDATE secrets SET ciphertext = X'deadbeef' WHERE owner_id = 'up-sh11'",
                    [],
                )
                .unwrap();
        }
        let sec_err = load_connection_with_secrets(&state, "up-sh11").unwrap_err();
        assert_eq!(sec_err.status, 500);
        assert_eq!(sec_err.code, "secret_error");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );

        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute("DROP TABLE upstream_connections", [])
                .unwrap();
        }
        let u_err = pm.is_upstream_tool(&state, &ws_id, "ext.ping").unwrap_err();
        assert_eq!(u_err.code, "db_error");
        let ro_err = pm
            .is_upstream_tool_read_only(&state, &ws_id, "ext.ping")
            .unwrap_err();
        assert_eq!(ro_err.code, "db_error");
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            3
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
