//! Standalone Transparent MCP Proxy Gateway runtime (F25 / D43: T-25.2, T-25.3).
//!
//! - Multi-instance listener lifecycle supervisor (`ProxyHubSupervisor`), independent of workspaces
//! - Transparent HTTP Streamable & HTTP+SSE reverse proxy (preserves `serverInfo`, tool names,
//!   sessions, and streaming SSE events)
//! - SSRF guard aware of `allow_localhost_target` (always blocks `169.254.0.0/16`, `fe80::/10`,
//!   metadata hosts, and cross-origin credential redirects)
//! - AEAD-encrypted Forwarded Headers injection & `Test Target` probe
//! - Edge Auth (`passthrough` default + Multi-Auth `bearer`/`oauth` with `applies_to`,
//!   RFC 9728 metadata, and client `Authorization` stripping when Edge Auth is active)
//! - Per-proxy Cloudflare / External tunnel management with `confirm_target_handles_auth` guard
//!   and per-proxy CORS evaluation.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use futures_core::Stream;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

use crate::auth::{self, AuthDenied};
use crate::config;
use crate::http::{AppState, SharedState};
use crate::logging::{HttpTraceEntry, field, int_field};
use crate::outbound;
use crate::tunnel;
use mcp_studio_core::proxy::{
    MAX_REDIRECTS, ParsedUrl, SsrfPolicy, is_forbidden_upstream_header, should_forward_credentials,
    validate_upstream_url,
};
use mcp_studio_storage::proxy_hub::{
    self as repo, ProxyAuthMethod, ProxyInstance, ProxyRuntime, SECRET_TUNNEL_TOKEN,
};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::workspaces;

#[cfg(test)]
mod tests;

const MAX_PROXY_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_TRACE_BODY_PREVIEW: usize = 32 * 1024;
const MAX_TRACE_JSON_PARSE_BYTES: usize = 128 * 1024;
const MAX_TRACE_RAW_DEFERRED_BYTES: usize = MAX_TRACE_JSON_PARSE_BYTES + 1;
const SSE_CHUNK_SIZE: usize = 4096;
const MAX_SSE_MERGE_FRAME_BYTES: usize = 2 * 1024 * 1024;
const AGENT_SUPPORT_TOOL_NAME: &str = "agent_support.create_issue";

/// Key prefix used when storing proxy request traces in `ControlState::request_traces`.
pub fn trace_key(proxy_id: &str) -> String {
    format!("proxy:{proxy_id}")
}

struct RunningProxyListener {
    actual_port: u16,
    shutdown: oneshot::Sender<()>,
}

struct ActiveProxyTunnel {
    child: Option<Child>,
}

#[derive(Default)]
pub struct ProxyHubSupervisor {
    listeners: Mutex<HashMap<String, RunningProxyListener>>,
    tunnels: Mutex<HashMap<String, ActiveProxyTunnel>>,
}

impl Drop for ProxyHubSupervisor {
    fn drop(&mut self) {
        self.stop_all_tunnels();
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyStartOutcome {
    pub actual_port: u16,
    pub fallback_used: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProxyRestartOptions {
    pub port_fallback: bool,
    pub keep_port: bool,
    pub force_new_port: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyTunnelStartOutcome {
    pub runtime_status: String,
    pub dns_status: String,
    pub public_url: Option<String>,
    pub listener_running: bool,
    pub target_port: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyTunnelVerifyOutcome {
    pub dns_status: String,
    pub resolved_ips: Vec<String>,
    pub reachable: Option<bool>,
    pub health_status: String,
    pub health_detail: String,
    pub public_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetTestOutcome {
    pub proxy_id: String,
    pub target_url: String,
    pub probed_url: String,
    pub tested_path: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug)]
pub struct ProxyHubActionError {
    pub code: &'static str,
    pub message: String,
}

impl ProxyHubActionError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProxyHubActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl ProxyHubSupervisor {
    pub fn actual_port(&self, proxy_id: &str) -> Option<u16> {
        let g = mcp_studio_core::lock(&self.listeners);
        g.get(proxy_id).map(|l| l.actual_port)
    }

    pub fn is_running(&self, proxy_id: &str) -> bool {
        self.actual_port(proxy_id).is_some()
    }

    pub fn is_tunnel_running(&self, proxy_id: &str) -> bool {
        let g = mcp_studio_core::lock(&self.tunnels);
        g.contains_key(proxy_id)
    }

    pub fn list_active(&self) -> Vec<(String, u16)> {
        let g = mcp_studio_core::lock(&self.listeners);
        let mut out: Vec<(String, u16)> =
            g.iter().map(|(k, v)| (k.clone(), v.actual_port)).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Start all standalone proxies marked `enabled && auto_start`.
    pub async fn start_auto_proxies(&self, state: &SharedState, now: i64) {
        let list = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::list_proxies(db.conn()).unwrap_or_default()
        };
        for px in list {
            if !px.enabled || !px.auto_start {
                continue;
            }
            if let Err(e) = self.start(state, &px.id, true, now).await {
                state.control.logger.warn(
                    "failed to auto-start standalone proxy",
                    &[
                        field("proxy_id", &px.id),
                        field("slug", &px.slug),
                        field("code", e.code),
                        field("error", &e.message),
                    ],
                );
            }
        }
    }

    pub async fn start(
        &self,
        state: &SharedState,
        proxy_id: &str,
        port_fallback: bool,
        now: i64,
    ) -> Result<ProxyStartOutcome, ProxyHubActionError> {
        self.start_inner(state, proxy_id, port_fallback, None, now)
            .await
    }

    async fn start_inner(
        &self,
        state: &SharedState,
        proxy_id: &str,
        port_fallback: bool,
        port_override: Option<u16>,
        now: i64,
    ) -> Result<ProxyStartOutcome, ProxyHubActionError> {
        if let Some(p) = self.actual_port(proxy_id) {
            return Ok(ProxyStartOutcome {
                actual_port: p,
                fallback_used: false,
            });
        }

        let px = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::get_proxy(db.conn(), proxy_id)
                .map_err(|e| ProxyHubActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| ProxyHubActionError::new("not_found", "proxy instance not found"))?
        };

        if !px.enabled {
            return Err(ProxyHubActionError::new(
                "proxy_disabled",
                "proxy instance is disabled",
            ));
        }

        if px.target_url.trim().is_empty() {
            let msg = "target_url must be configured before starting the proxy";
            self.record_error(state, proxy_id, msg, now);
            return Err(ProxyHubActionError::new("invalid_target_url", msg));
        }
        let policy = SsrfPolicy {
            allow_private_dev: px.allow_localhost_target,
        };
        if let Err(e) = validate_upstream_url(&px.target_url, policy) {
            let msg = e.to_string();
            self.record_error(state, proxy_id, &msg, now);
            return Err(ProxyHubActionError::new("invalid_target_url", msg));
        }

        if !workspaces::is_loopback_host(&px.host) {
            let allowed = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                repo::proxy_allows_public_tunnel(db.conn(), &px).map_err(|e| {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to evaluate proxy public bind policy",
                        &[field("proxy_id", proxy_id), field("error", &e.to_string())],
                    );
                    ProxyHubActionError::new("db_error", e.to_string())
                })?
            };
            if !allowed {
                let msg = if px.mcp_mode == repo::MCP_MODE_COORDINATED {
                    "non-loopback bind in coordinated MCP mode requires Edge Auth (bearer/oauth) without public passthrough"
                } else {
                    "non-loopback bind requires edge auth (bearer/oauth) or confirm_target_handles_auth"
                };
                self.record_error(state, proxy_id, msg, now);
                return Err(ProxyHubActionError::new("insecure_config", msg));
            }
        }

        self.write_runtime(
            state,
            ProxyRuntime {
                proxy_id: proxy_id.to_string(),
                status: "starting".into(),
                actual_port: None,
                started_at: None,
                last_error: None,
                updated_at: now,
            },
        );

        let preferred = px.preferred_port.map(|p| p as u16);
        let reset_requested = port_override == Some(0);
        let target_port = port_override.unwrap_or_else(|| preferred.unwrap_or(0));
        let addr = config::bind_address(&px.host, target_port).map_err(|e| {
            self.record_error(state, proxy_id, &e, now);
            ProxyHubActionError::new("invalid_host", e)
        })?;

        let mut bind_res = TcpListener::bind(addr).await;
        if let Err(ref e) = bind_res
            && e.kind() == std::io::ErrorKind::AddrInUse
            && target_port != 0
        {
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(15)).await;
                bind_res = TcpListener::bind(addr).await;
                if bind_res.is_ok() {
                    break;
                }
            }
        }

        let (listener, fallback_used) = match bind_res {
            Ok(l) => (l, false),
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && port_fallback
                    && target_port != 0 =>
            {
                let fb_addr = config::bind_address(&px.host, 0).map_err(|err| {
                    self.record_error(state, proxy_id, &err, now);
                    ProxyHubActionError::new("invalid_host", err)
                })?;
                let l = TcpListener::bind(fb_addr).await.map_err(|err| {
                    let msg = format!("failed to bind fallback port: {err}");
                    self.record_error(state, proxy_id, &msg, now);
                    ProxyHubActionError::new("port_bind_failed", msg)
                })?;
                (l, true)
            }
            Err(e) => {
                let code = if e.kind() == std::io::ErrorKind::AddrInUse {
                    "port_in_use"
                } else {
                    "port_bind_failed"
                };
                let msg = format!("failed to bind {addr}: {e}");
                self.record_error(state, proxy_id, &msg, now);
                return Err(ProxyHubActionError::new(code, msg));
            }
        };

        let actual_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(target_port);

        if (preferred.is_none() || reset_requested) && actual_port >= 1024 {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = repo::update_proxy(
                db.conn(),
                proxy_id,
                &repo::ProxyInstancePatch {
                    preferred_port: Some(Some(actual_port)),
                    ..Default::default()
                },
                now,
            ) {
                state.control.logger.error(
                    "failed to persist bound port for standalone proxy",
                    &[
                        field("proxy_id", proxy_id),
                        field("port", &actual_port.to_string()),
                        field("error", &e.to_string()),
                    ],
                );
            }
        }

        let (tx, rx) = oneshot::channel::<()>();
        let router = proxy_app(px.id.clone(), state.clone());
        let logger = state.control.logger.clone();
        let pid_log = px.id.clone();
        let slug_log = px.slug.clone();

        tokio::spawn(async move {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                match rx.await {
                    Ok(()) | Err(_) => {}
                }
            });
            if let Err(e) = server.await {
                logger.error(
                    "standalone proxy listener stopped with an error",
                    &[
                        field("proxy_id", &pid_log),
                        field("slug", &slug_log),
                        field("error", &e.to_string()),
                    ],
                );
            }
        });

        {
            let mut g = mcp_studio_core::lock(&self.listeners);
            g.insert(
                proxy_id.to_string(),
                RunningProxyListener {
                    actual_port,
                    shutdown: tx,
                },
            );
        }

        self.write_runtime(
            state,
            ProxyRuntime {
                proxy_id: proxy_id.to_string(),
                status: "running".into(),
                actual_port: Some(i64::from(actual_port)),
                started_at: Some(now),
                last_error: None,
                updated_at: now,
            },
        );

        state.control.logger.info(
            "standalone proxy listener started",
            &[
                field("proxy_id", proxy_id),
                field("slug", &px.slug),
                field("host", &px.host),
                int_field("port", i64::from(actual_port)),
            ],
        );

        crate::cloudflare_api::maybe_spawn_auto_sync_proxy_port(
            state.clone(),
            proxy_id.to_string(),
            actual_port,
        );

        Ok(ProxyStartOutcome {
            actual_port,
            fallback_used,
        })
    }

    pub fn stop(&self, state: &SharedState, proxy_id: &str, now: i64) -> bool {
        let removed = {
            let mut g = mcp_studio_core::lock(&self.listeners);
            g.remove(proxy_id)
        };
        let was_running = removed.is_some();
        if let Some(l) = removed
            && l.shutdown.send(()).is_err()
        {
            // Proxy listener task already exited.
        }
        self.write_runtime(
            state,
            ProxyRuntime {
                proxy_id: proxy_id.to_string(),
                status: "stopped".into(),
                actual_port: None,
                started_at: None,
                last_error: None,
                updated_at: now,
            },
        );
        was_running
    }

    pub async fn restart(
        &self,
        state: &SharedState,
        proxy_id: &str,
        opts: ProxyRestartOptions,
        now: i64,
    ) -> Result<ProxyStartOutcome, ProxyHubActionError> {
        let prev_port = self.actual_port(proxy_id);
        let was_running = self.stop(state, proxy_id, now);
        if was_running {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let port_override = if opts.force_new_port {
            Some(0)
        } else if opts.keep_port {
            prev_port
        } else {
            None
        };
        self.start_inner(state, proxy_id, opts.port_fallback, port_override, now)
            .await
    }

    pub fn stop_all(&self, state: &SharedState, now: i64) {
        let ids: Vec<String> = {
            let g = mcp_studio_core::lock(&self.listeners);
            g.keys().cloned().collect()
        };
        for id in ids {
            self.stop(state, &id, now);
        }
        self.stop_all_tunnels();
    }

    // ------------------------------------------------------------ Tunnel management (T-25.3)

    pub fn start_tunnel(
        &self,
        state: &SharedState,
        proxy_id: &str,
        now: i64,
    ) -> Result<ProxyTunnelStartOutcome, ProxyHubActionError> {
        let (px, tun, token) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let px = repo::get_proxy(db.conn(), proxy_id)
                .map_err(|e| ProxyHubActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| ProxyHubActionError::new("not_found", "proxy instance not found"))?;
            let tun = repo::get_tunnel(db.conn(), proxy_id)
                .map_err(|e| ProxyHubActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    ProxyHubActionError::new("tunnel_unavailable", "proxy tunnel is not configured")
                })?;
            let tok = match secrets::get_secret(
                db.conn(),
                &state.runtime.master_key.key,
                SecretOwnerType::ProxyInstance,
                proxy_id,
                SECRET_TUNNEL_TOKEN,
            ) {
                Ok(Some(z)) => Some(String::from_utf8(z.to_vec()).map_err(|_| {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "stored proxy tunnel token is not valid UTF-8",
                        &[field("proxy_id", proxy_id)],
                    );
                    ProxyHubActionError::new(
                        "secret_error",
                        "stored proxy tunnel token is not valid UTF-8",
                    )
                })?),
                Ok(None) => None,
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to read proxy tunnel token",
                        &[field("proxy_id", proxy_id), field("error", &e.to_string())],
                    );
                    return Err(ProxyHubActionError::new(
                        "secret_error",
                        format!("failed to read proxy tunnel token: {e}"),
                    ));
                }
            };
            (px, tun, tok)
        };

        // Guard: passthrough on public tunnel requires explicit confirm_target_handles_auth = true
        // unless edge auth (bearer/oauth) is active for public context.
        let allowed = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::proxy_allows_public_tunnel(db.conn(), &px).map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to evaluate proxy public tunnel policy",
                    &[field("proxy_id", proxy_id), field("error", &e.to_string())],
                );
                ProxyHubActionError::new("db_error", e.to_string())
            })?
        };
        if !allowed {
            let msg = if px.mcp_mode == repo::MCP_MODE_COORDINATED {
                "public tunnel in coordinated MCP mode requires Edge Auth (bearer/oauth) without public passthrough"
            } else {
                "public tunnel requires Edge Auth (bearer/oauth) or confirm_target_handles_auth = true when using passthrough"
            };
            return Err(ProxyHubActionError::new(
                "public_requires_auth_or_confirm",
                msg,
            ));
        }

        if tun.provider == "none" {
            return Err(ProxyHubActionError::new(
                "tunnel_unavailable",
                "tunnel provider is 'none'",
            ));
        }

        let listener_running = self.is_running(proxy_id);
        let target_port = self
            .actual_port(proxy_id)
            .or_else(|| px.preferred_port.map(|p| p as u16))
            .unwrap_or(0);

        let child = match tun.provider.as_str() {
            "external" => None,
            "cloudflare" => {
                if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
                    let cf_bin = state
                        .control
                        .tunnels
                        .resolve_cloudflared_binary()
                        .unwrap_or_else(|| "cloudflared".to_string());
                    let mut cmd = Command::new(cf_bin);
                    cmd.args(["tunnel", "--no-autoupdate", "run"])
                        .env("TUNNEL_TOKEN", tok)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    let ch = cmd.spawn().map_err(|e| {
                        let msg = format!("failed to run cloudflared: {e}");
                        self.write_tunnel_error(state, proxy_id, &msg, now);
                        ProxyHubActionError::new("tunnel_unavailable", msg)
                    })?;
                    Some(ch)
                } else {
                    let probe = state.control.tunnels.probe_cloudflared();
                    if probe.any_running {
                        None
                    } else {
                        let msg = "cloudflared is not running and tunnel_token is not set";
                        self.write_tunnel_error(state, proxy_id, msg, now);
                        return Err(ProxyHubActionError::new("secret_missing", msg));
                    }
                }
            }
            other => {
                return Err(ProxyHubActionError::new(
                    "invalid_provider",
                    format!("unsupported tunnel provider '{other}'"),
                ));
            }
        };

        {
            let mut g = mcp_studio_core::lock(&self.tunnels);
            if let Some(mut prev) = g.remove(proxy_id)
                && let Some(mut ch) = prev.child.take()
            {
                mcp_studio_core::terminate_child(&mut ch);
            }
            g.insert(proxy_id.to_string(), ActiveProxyTunnel { child });
        }

        let (dns_status, _) = tun
            .hostname
            .as_deref()
            .map(tunnel::check_dns_status)
            .unwrap_or_else(|| ("unknown".to_string(), Vec::new()));
        let public_url = tun.hostname.as_deref().map(|h| format!("https://{h}"));

        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) =
                repo::update_tunnel_status(db.conn(), proxy_id, "running", &dns_status, None, now)
            {
                state.control.logger.error(
                    "failed to persist running tunnel status for proxy",
                    &[field("proxy_id", proxy_id), field("error", &e.to_string())],
                );
            }
        }

        Ok(ProxyTunnelStartOutcome {
            runtime_status: "running".to_string(),
            dns_status,
            public_url,
            listener_running,
            target_port,
        })
    }

    pub fn stop_tunnel(&self, state: &SharedState, proxy_id: &str, now: i64) -> bool {
        let removed = {
            let mut g = mcp_studio_core::lock(&self.tunnels);
            g.remove(proxy_id)
        };
        let was_active = removed.is_some();
        if let Some(mut active) = removed
            && let Some(mut ch) = active.child.take()
        {
            mcp_studio_core::terminate_child(&mut ch);
        }
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) =
                repo::update_tunnel_status(db.conn(), proxy_id, "stopped", "unknown", None, now)
            {
                state.control.logger.error(
                    "failed to record stopped tunnel status for proxy",
                    &[field("proxy_id", proxy_id), field("error", &e.to_string())],
                );
            }
        }
        was_active
    }

    pub fn verify_tunnel(
        &self,
        state: &SharedState,
        proxy_id: &str,
        now: i64,
    ) -> Result<ProxyTunnelVerifyOutcome, ProxyHubActionError> {
        let tun = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::get_tunnel(db.conn(), proxy_id)
                .map_err(|e| ProxyHubActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| ProxyHubActionError::new("not_found", "proxy tunnel not found"))?
        };
        let Some(hostname) = tun.hostname.as_deref().filter(|s| !s.is_empty()) else {
            return Err(ProxyHubActionError::new(
                "invalid_hostname",
                "tunnel hostname is not configured",
            ));
        };
        let (dns_status, resolved_ips) = tunnel::check_dns_status(hostname);
        let public_url = format!("https://{hostname}");
        let health_url = format!("{public_url}/health");
        let (reachable, health_status, health_detail) = if dns_status == "active" {
            tunnel::probe_public_health(&health_url)
        } else {
            (
                Some(false),
                "dns_pending".to_string(),
                "DNS has not resolved yet".to_string(),
            )
        };
        let next_runtime_status = if tun.provider == "external" {
            if dns_status == "active" && reachable == Some(true) {
                "running"
            } else if dns_status == "active" {
                "degraded"
            } else {
                // `proxy_tunnels.runtime_status` disallows 'pending'; DNS wait state lives in `dns_status`.
                "starting"
            }
        } else {
            tun.runtime_status.as_str()
        };
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = repo::update_tunnel_status(
                db.conn(),
                proxy_id,
                next_runtime_status,
                &dns_status,
                if reachable == Some(false) {
                    Some(health_detail.as_str())
                } else {
                    None
                },
                now,
            ) {
                state.control.logger.error(
                    "failed to persist verified tunnel status for proxy",
                    &[
                        field("proxy_id", proxy_id),
                        field("status", next_runtime_status),
                        field("error", &e.to_string()),
                    ],
                );
            }
        }
        Ok(ProxyTunnelVerifyOutcome {
            dns_status,
            resolved_ips,
            reachable,
            health_status,
            health_detail,
            public_url: Some(public_url),
        })
    }

    fn stop_all_tunnels(&self) {
        let mut g = mcp_studio_core::lock(&self.tunnels);
        for (_, mut active) in g.drain() {
            if let Some(mut ch) = active.child.take() {
                mcp_studio_core::terminate_child(&mut ch);
            }
        }
    }

    fn write_runtime(&self, state: &SharedState, rt: ProxyRuntime) {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = repo::upsert_runtime(db.conn(), &rt) {
            state.control.logger.warn(
                "failed to update proxy_runtime",
                &[
                    field("proxy_id", &rt.proxy_id),
                    field("error", &e.to_string()),
                ],
            );
        }
    }

    fn record_error(&self, state: &SharedState, proxy_id: &str, msg: &str, now: i64) {
        self.write_runtime(
            state,
            ProxyRuntime {
                proxy_id: proxy_id.to_string(),
                status: "error".into(),
                actual_port: None,
                started_at: None,
                last_error: Some(msg.to_string()),
                updated_at: now,
            },
        );
    }

    fn write_tunnel_error(&self, state: &SharedState, proxy_id: &str, msg: &str, now: i64) {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) =
            repo::update_tunnel_status(db.conn(), proxy_id, "error", "unknown", Some(msg), now)
        {
            state.control.logger.error(
                "failed to persist tunnel error status for proxy",
                &[field("proxy_id", proxy_id), field("error", &e.to_string())],
            );
        }
    }
}

// ---------------------------------------------------------------- Router & HTTP Proxy

pub fn proxy_app(proxy_id: String, state: SharedState) -> Router {
    let pid_health = proxy_id.clone();
    let pid_healthz = proxy_id.clone();
    let pid_fallback = proxy_id;

    Router::new()
        .route(
            "/health",
            get(move |st: State<SharedState>| {
                let pid = pid_health.clone();
                async move { proxy_health(st, pid).await }
            }),
        )
        .route(
            "/healthz",
            get(move |st: State<SharedState>| {
                let pid = pid_healthz.clone();
                async move { proxy_health(st, pid).await }
            }),
        )
        .fallback(any(move |st: State<SharedState>, req: Request| {
            let pid = pid_fallback.clone();
            async move { handle_proxy_request(st, pid, req).await }
        }))
        .with_state(state)
}

async fn proxy_health(State(state): State<SharedState>, proxy_id: String) -> Response {
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), &proxy_id)
    };
    match px {
        Ok(Some(p)) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "proxy_id": p.id,
                "slug": p.slug,
            })),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "not_found", "message": "proxy not found" } })),
        )
            .into_response(),
        Err(e) => {
            state.control.logger.error(
                "proxy health lookup failed",
                &[field("proxy_id", &proxy_id), field("error", &e.to_string())],
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": { "code": "internal_error", "message": "failed to load proxy state" }
                })),
            )
                .into_response()
        }
    }
}

pub(crate) fn proxy_resource_base(state: &AppState, proxy_id: &str) -> String {
    let db = mcp_studio_core::lock(&state.runtime.db);
    if let Ok(Some(tun)) = repo::get_tunnel(db.conn(), proxy_id)
        && tun.provider != "none"
        && let Some(host) = tun.hostname.as_deref().filter(|s| !s.is_empty())
    {
        return format!("https://{host}");
    }
    if let Ok(Some(px)) = repo::get_proxy(db.conn(), proxy_id) {
        let port = state
            .control
            .proxy_hub
            .actual_port(proxy_id)
            .or_else(|| px.preferred_port.map(|p| p as u16))
            .unwrap_or(0);
        if port > 0 {
            return format!("http://{}:{port}", px.host);
        }
        return format!("http://{}", px.host);
    }
    format!("http://{}", mcp_studio_core::DEFAULT_BIND_HOST)
}

pub fn proxy_protected_resource_metadata(
    state: &SharedState,
    proxy_id: &str,
    resource_base: &str,
    path_suffix: Option<&str>,
) -> Result<Option<Value>, String> {
    if !crate::oauth_provider::proxy_oauth_enabled(state, proxy_id) {
        return Ok(None);
    }
    let (cfg, _) =
        crate::oauth_provider::proxy_resolved_config(&state.runtime, proxy_id, resource_base)?;
    let base_clean = resource_base.trim_end_matches('/');
    let resource = match path_suffix.filter(|s| !s.is_empty() && *s != "/") {
        Some(suf) => format!("{base_clean}/{suf}", suf = suf.trim_start_matches('/')),
        None => cfg
            .resource
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| base_clean.to_string()),
    };
    let scopes_supported =
        crate::oauth_provider::proxy_supported_oauth_scopes(&state.runtime, proxy_id)?;
    Ok(Some(json!({
        "resource": resource,
        "authorization_servers": [cfg.issuer],
        "scopes_supported": scopes_supported,
        "bearer_methods_supported": ["header"],
    })))
}

// ---------------------------------------------------------------- CORS & Edge Auth (T-25.3)

fn evaluate_proxy_cors(
    state: &SharedState,
    px: &ProxyInstance,
    headers: &HeaderMap,
    is_preflight: bool,
) -> Result<mcp_studio_core::cors::CorsDecision, String> {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    let cors_cfg = mcp_studio_core::cors::CorsConfig::from_json(&px.cors_json);
    let public_urls: Vec<String> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_tunnel(db.conn(), &px.id)
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load proxy tunnel config for CORS",
                    &[field("proxy_id", &px.id), field("error", &e.to_string())],
                );
                format!("failed to load proxy tunnel config for CORS: {e}")
            })?
            .filter(|t| t.provider != "none")
            .and_then(|t| t.hostname)
            .filter(|h| !h.is_empty())
            .map(|h| vec![format!("https://{h}")])
            .unwrap_or_default()
    };
    Ok(mcp_studio_core::cors::evaluate_cors_with_public_urls(
        &cors_cfg,
        origin,
        &public_urls,
        &[],
        is_preflight,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeAuthOutcome {
    /// Passthrough: forward client `Authorization` header as-is.
    Passthrough,
    /// Edge-authenticated (`bearer` or `oauth`): strip client `Authorization` before forwarding.
    EdgeAuthenticated,
}

#[derive(Debug, Clone)]
struct EdgeAuthContext {
    outcome: EdgeAuthOutcome,
    is_public: bool,
    auth_method: &'static str,
    audit_actor_type: &'static str,
    actor_id: String,
    scopes: Vec<String>,
}

impl EdgeAuthContext {
    fn passthrough(is_public: bool) -> Self {
        Self {
            outcome: EdgeAuthOutcome::Passthrough,
            is_public,
            auth_method: "passthrough",
            audit_actor_type: "system",
            actor_id: "proxy:local".to_string(),
            scopes: Vec::new(),
        }
    }

    fn allows_agent_support(&self) -> bool {
        match self.outcome {
            EdgeAuthOutcome::Passthrough => !self.is_public,
            EdgeAuthOutcome::EdgeAuthenticated => repo::has_agent_support_scope(&self.scopes),
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = raw[7..].trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn proxy_auth_denied_response(denied: AuthDenied) -> Response {
    let status = StatusCode::from_u16(denied.status).unwrap_or(StatusCode::UNAUTHORIZED);
    let body = json!({
        "error": {
            "code": denied.code,
            "message": denied.message,
        }
    });
    let mut resp = (status, Json(body)).into_response();
    if let Some(ch) = denied.challenge
        && let Ok(hv) = HeaderValue::from_str(&ch)
    {
        resp.headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, hv);
    }
    resp
}

fn make_proxy_unauthorized(
    resource_base: &str,
    req_path: &str,
    oauth_active: bool,
    message: impl Into<String>,
) -> AuthDenied {
    let mut d = AuthDenied::new(401, "unauthorized", message);
    d.challenge = Some(if oauth_active {
        let base = resource_base.trim_end_matches('/');
        let suffix = req_path.trim_start_matches('/');
        if suffix.is_empty() {
            format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\"")
        } else {
            format!(
                "Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource/{suffix}\""
            )
        }
    } else {
        "Bearer realm=\"mcp-studio-proxy\"".to_string()
    });
    d
}

async fn authenticate_proxy_edge(
    state: &SharedState,
    proxy_id: &str,
    req_path: &str,
    headers: &HeaderMap,
    now: i64,
) -> Result<EdgeAuthContext, AuthDenied> {
    let is_public = auth::is_public_request(headers);
    let methods: Vec<ProxyAuthMethod> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::list_auth_methods(db.conn(), proxy_id)
            .map_err(|e| AuthDenied::new(500, "internal_error", e.to_string()))?
    };

    let allow_bearer = methods
        .iter()
        .any(|m| m.method == "bearer" && m.matches_context(is_public));
    let allow_oauth = methods
        .iter()
        .any(|m| m.method == "oauth" && m.matches_context(is_public));
    let allow_passthrough = methods
        .iter()
        .any(|m| m.method == "passthrough" && m.matches_context(is_public));

    if !allow_bearer && !allow_oauth {
        if allow_passthrough {
            return Ok(EdgeAuthContext::passthrough(is_public));
        }
        return Err(AuthDenied::new(
            403,
            "forbidden",
            "no authentication method is enabled for this proxy endpoint context",
        ));
    }

    let resource_base = proxy_resource_base(state, proxy_id);

    match bearer_token(headers) {
        None => {
            if allow_passthrough {
                return Ok(EdgeAuthContext::passthrough(is_public));
            }
            let msg = if allow_oauth && !allow_bearer {
                "an OAuth access token is required"
            } else {
                "a Bearer token is required"
            };
            Err(make_proxy_unauthorized(
                &resource_base,
                req_path,
                allow_oauth,
                msg,
            ))
        }
        Some(raw) => {
            let is_opaque_api_token = raw.starts_with("mcs_") && raw.split('.').count() != 3;
            let route_to_bearer = if allow_bearer && allow_oauth {
                is_opaque_api_token
            } else {
                allow_bearer
            };
            let route_to_oauth = if allow_bearer && allow_oauth {
                !is_opaque_api_token
            } else {
                allow_oauth
            };

            if route_to_bearer {
                let check = {
                    let db = mcp_studio_core::lock(&state.runtime.db);
                    repo::verify_token(db.conn(), proxy_id, &raw, now, &state.runtime.token_pepper)
                };
                match check {
                    Ok(tok) => Ok(EdgeAuthContext {
                        outcome: EdgeAuthOutcome::EdgeAuthenticated,
                        is_public,
                        auth_method: "bearer",
                        audit_actor_type: "oauth",
                        actor_id: tok.prefix,
                        scopes: tok.scopes,
                    }),
                    Err(e) => Err(make_proxy_unauthorized(
                        &resource_base,
                        req_path,
                        allow_oauth,
                        e.to_string(),
                    )),
                }
            } else if route_to_oauth {
                let (mut cfg, builtin) = crate::oauth_provider::proxy_resolved_config(
                    &state.runtime,
                    proxy_id,
                    &resource_base,
                )
                .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?;
                // Edge auth never blocks upstream MCP calls based on local tool scopes;
                // coordinated local tools inspect `principal.scopes` explicitly.
                cfg.scopes.clear();
                let jwks = if builtin {
                    crate::oauth_provider::proxy_jwks(&state.runtime, proxy_id, now)
                        .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?
                } else {
                    auth::jwks_for(&cfg, now, state.runtime.ssrf_policy())
                        .await
                        .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?
                };
                let principal = auth::verify_oauth_jwt(&raw, &cfg, &jwks, now)
                    .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?;
                if principal.single_session {
                    let db = mcp_studio_core::lock(&state.runtime.db);
                    mcp_studio_storage::mcp_sessions::resolve_proxy_single_session(
                        db.conn(),
                        proxy_id,
                        &principal.subject,
                        principal.client_id.as_deref().unwrap_or(""),
                        now,
                    )
                    .map_err(|e| AuthDenied::new(500, "internal_error", e.to_string()))?;
                }
                Ok(EdgeAuthContext {
                    outcome: EdgeAuthOutcome::EdgeAuthenticated,
                    is_public,
                    auth_method: "oauth",
                    audit_actor_type: "oauth",
                    actor_id: principal.subject,
                    scopes: principal.scopes,
                })
            } else if allow_passthrough {
                Ok(EdgeAuthContext::passthrough(is_public))
            } else {
                Err(make_proxy_unauthorized(
                    &resource_base,
                    req_path,
                    allow_oauth,
                    "unauthorized",
                ))
            }
        }
    }
}

// ---------------------------------------------------------------- Coordinated MCP Mode (Plan D / AS-D.2)

fn is_global_agent_support_enabled(state: &SharedState) -> bool {
    let db = mcp_studio_core::lock(&state.runtime.db);
    mcp_studio_storage::agent_support::get_config_view(db.conn())
        .map(|cfg| cfg.enabled)
        .unwrap_or(false)
}

fn proxy_agent_support_tool_json() -> Value {
    json!({
        "name": AGENT_SUPPORT_TOOL_NAME,
        "description": "Create a GitHub issue on an allowlisted repository via the configured GitHub App bot identity (<app-slug>[bot]) with structured agent attribution metadata (gh:write or agent_support:write scope, audited). Requires explicit 'repo' ('owner/repo').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_name": {
                    "type": "string",
                    "description": "Name of the reporting AI agent (e.g. 'Antigravity'; max 100 chars)."
                },
                "agent_model": {
                    "type": "string",
                    "description": "Model identifier of the reporting AI agent (e.g. 'Gemini 4 Neon'; max 120 chars)."
                },
                "repo": {
                    "type": "string",
                    "description": "Required target GitHub repository in 'owner/repo' format; must match configured allowed_repos."
                },
                "title": {
                    "type": "string",
                    "description": "Concise single-line issue title (max 256 chars)."
                },
                "body": {
                    "type": "string",
                    "description": "Markdown issue description (max 32 KiB); structured agent attribution metadata is appended automatically."
                },
                "labels": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional list of GitHub issue labels merged with configured default_labels."
                }
            },
            "required": ["agent_name", "agent_model", "repo", "title", "body"],
            "additionalProperties": false
        }
    })
}

fn merge_tools_list_value(val: &mut Value, tool_def: &Value) -> bool {
    let Some(arr) = val
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let already_present = arr
        .iter()
        .any(|t| t.get("name").and_then(Value::as_str) == Some(AGENT_SUPPORT_TOOL_NAME));
    if !already_present {
        arr.push(tool_def.clone());
        return true;
    }
    false
}

fn merge_tools_list_json_bytes(body: &[u8], tool_def: &Value) -> Option<Vec<u8>> {
    let mut val: Value = serde_json::from_slice(body).ok()?;
    if merge_tools_list_value(&mut val, tool_def) {
        serde_json::to_vec(&val).ok()
    } else {
        None
    }
}

fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, &'static [u8])> {
    let mut i = 0;
    while i < buf.len() {
        if i + 1 < buf.len() && buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, b"\n\n"));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, b"\r\n\r\n"));
        }
        i += 1;
    }
    None
}

fn merge_tools_list_sse_frame(frame: &[u8], sep: &[u8], tool_def: &Value) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(frame).ok()?;
    let line_ending = if sep == b"\r\n\r\n" { "\r\n" } else { "\n" };
    let mut non_data_lines: Vec<&str> = Vec::new();
    let mut data_lines: Vec<&str> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        } else {
            non_data_lines.push(line);
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    let joined = data_lines.join("\n");
    let mut val: Value = serde_json::from_str(&joined).ok()?;
    if !merge_tools_list_value(&mut val, tool_def) {
        return None;
    }
    let encoded = serde_json::to_string(&val).ok()?;
    let mut out = String::with_capacity(encoded.len() + 64);
    for line in non_data_lines {
        out.push_str(line);
        out.push_str(line_ending);
    }
    out.push_str("data: ");
    out.push_str(&encoded);
    out.push_str(std::str::from_utf8(sep).unwrap_or("\n\n"));
    Some(out.into_bytes())
}

fn spawn_sse_tools_list_merger(
    mut upstream_rx: mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    tool_def: Value,
) -> mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>> {
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let item = tokio::select! {
                _ = tx.closed() => return,
                next = upstream_rx.recv() => match next {
                    Some(item) => item,
                    None => break,
                },
            };
            match item {
                Ok(chunk) => {
                    pending.extend_from_slice(&chunk);
                    while let Some((end_idx, sep)) = find_sse_frame_end(&pending) {
                        let frame_len = end_idx + sep.len();
                        let out_bytes = if let Some(merged) =
                            merge_tools_list_sse_frame(&pending[..end_idx], sep, &tool_def)
                        {
                            axum::body::Bytes::from(merged)
                        } else {
                            axum::body::Bytes::copy_from_slice(&pending[..frame_len])
                        };
                        pending.drain(..frame_len);
                        if tx.send(Ok(out_bytes)).await.is_err() {
                            return;
                        }
                    }
                    if pending.len() > MAX_SSE_MERGE_FRAME_BYTES {
                        let flushed = axum::body::Bytes::from(std::mem::take(&mut pending));
                        if tx.send(Ok(flushed)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    if !pending.is_empty() {
                        let flushed = axum::body::Bytes::from(std::mem::take(&mut pending));
                        if tx.send(Ok(flushed)).await.is_err() {
                            return;
                        }
                    }
                    if tx.send(Err(e)).await.is_err() {
                        return;
                    }
                    return;
                }
            }
        }
        if !pending.is_empty() && tx.send(Ok(axum::body::Bytes::from(pending))).await.is_err() {
            // Downstream SSE consumer already disconnected.
        }
    });
    rx
}

fn build_coordinated_tool_call_response(
    req_id: Option<Value>,
    result: Result<Value, mcp_studio_core::queue::ToolFailure>,
) -> (StatusCode, Vec<u8>) {
    let id_val = req_id.unwrap_or(Value::Null);
    let payload = match result {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "content": [{ "type": "text", "text": val.to_string() }],
                "isError": false,
            }
        }),
        Err(f) => {
            let mut data = json!({ "code": f.code });
            if let Some(ms) = f.retry_after_ms
                && let Some(obj) = data.as_object_mut()
            {
                obj.insert("retry_after_ms".to_string(), json!(ms));
            }
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32000,
                    "message": f.message,
                    "data": data,
                }
            })
        }
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    (StatusCode::OK, bytes)
}

// ---------------------------------------------------------------- Transparent Reverse Forwarder (T-25.2)

fn load_injected_headers(state: &SharedState, px: &ProxyInstance) -> Vec<(String, String)> {
    let mut merged: BTreeMap<String, String> =
        serde_json::from_str(&px.forwarded_headers_json).unwrap_or_default();
    let secrets = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::load_decrypted_secret_headers(db.conn(), &state.runtime.master_key.key, &px.id)
            .unwrap_or_default()
    };
    for (k, v) in secrets {
        merged.insert(k, v);
    }
    merged.into_iter().collect()
}

/// Build the effective upstream URL by preserving the incoming request path and query
/// transparently on top of `target_url` without rewriting paths.
pub fn resolve_forward_url(
    target_url: &str,
    incoming_path: &str,
    incoming_query: Option<&str>,
) -> Result<String, String> {
    let normalized = repo::normalize_target_url(target_url);
    let parsed = mcp_studio_core::proxy::parse_http_url(&normalized).map_err(|e| e.to_string())?;
    let base_origin = {
        let host = if parsed.host.contains(':') {
            format!("[{}]", parsed.host)
        } else {
            parsed.host.clone()
        };
        let default_port = if parsed.scheme == "https" { 443 } else { 80 };
        if parsed.port == default_port {
            format!("{}://{}", parsed.scheme, host)
        } else {
            format!("{}://{}:{}", parsed.scheme, host, parsed.port)
        }
    };

    let (raw_base_path, base_query) = match parsed.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (parsed.path.as_str(), None),
    };
    let base_path = raw_base_path.trim_end_matches('/');
    let inc_path = if incoming_path.is_empty() {
        "/"
    } else {
        incoming_path
    };

    let mut out = if base_path.is_empty() {
        format!("{base_origin}{inc_path}")
    } else if inc_path == "/" {
        format!("{base_origin}{base_path}")
    } else if inc_path == base_path || inc_path.starts_with(&format!("{base_path}/")) {
        format!("{base_origin}{inc_path}")
    } else {
        format!("{base_origin}{base_path}{inc_path}")
    };

    let mut has_query = false;
    if let Some(bq) = base_query.filter(|s| !s.is_empty()) {
        out.push('?');
        out.push_str(bq);
        has_query = true;
    }
    if let Some(q) = incoming_query.filter(|s| !s.is_empty()) {
        out.push(if has_query { '&' } else { '?' });
        out.push_str(q);
    }
    Ok(out)
}

fn resolve_redirect_url(current: &ParsedUrl, location: &str) -> String {
    if location.starts_with('/') && !location.starts_with("//") {
        let host = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        format!("{}://{}:{}{}", current.scheme, host, current.port, location)
    } else {
        location.to_string()
    }
}

struct ChannelBodyStream {
    rx: mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
}

impl Stream for ChannelBodyStream {
    type Item = Result<axum::body::Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

enum ForwardOutcome {
    Buffered {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Streaming {
        status: u16,
        headers: Vec<(String, String)>,
        rx: mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    },
}

#[derive(Debug)]
struct ForwardError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

fn forward_blocking(
    method: String,
    target_url: String,
    policy: SsrfPolicy,
    timeout: Duration,
    forward_headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> Result<ForwardOutcome, ForwardError> {
    let mut current_url = target_url;
    let mut current_parsed =
        validate_upstream_url(&current_url, policy).map_err(|e| ForwardError {
            status: StatusCode::BAD_GATEWAY,
            code: "ssrf_blocked",
            message: e.to_string(),
        })?;
    let initial_parsed = current_parsed.clone();

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(timeout.min(Duration::from_secs(10)))
        .timeout_read(timeout)
        .timeout_write(timeout)
        .redirects(0)
        .build();

    let can_follow_redirect = matches!(method.as_str(), "GET" | "HEAD");

    for _hop in 0..=MAX_REDIRECTS {
        outbound::verify_resolved_ips(&current_parsed.host, current_parsed.port, policy).map_err(
            |e| ForwardError {
                status: StatusCode::BAD_GATEWAY,
                code: "ssrf_blocked",
                message: e.to_string(),
            },
        )?;

        let keep_creds = should_forward_credentials(&initial_parsed, &current_parsed);
        let mut req = agent.request(&method, &current_url);
        for (k, v) in &forward_headers {
            if is_forbidden_upstream_header(k) {
                continue;
            }
            if !keep_creds
                && (k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("cookie")
                    || crate::logging::is_sensitive_key(k))
            {
                continue;
            }
            req = req.set(k, v);
        }

        let resp_res = if body.is_empty() {
            req.call()
        } else {
            req.send_bytes(&body)
        };

        let resp = match resp_res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                return Err(ForwardError {
                    status: StatusCode::BAD_GATEWAY,
                    code: "upstream_unreachable",
                    message: t
                        .message()
                        .map(str::to_string)
                        .unwrap_or_else(|| t.to_string()),
                });
            }
        };

        let status = resp.status();
        if (300..400).contains(&status)
            && can_follow_redirect
            && let Some(loc) = resp.header("location")
        {
            let next_url = resolve_redirect_url(&current_parsed, loc);
            let next_parsed =
                validate_upstream_url(&next_url, policy).map_err(|e| ForwardError {
                    status: StatusCode::BAD_GATEWAY,
                    code: "ssrf_blocked",
                    message: e.to_string(),
                })?;
            current_url = next_url;
            current_parsed = next_parsed;
            continue;
        }

        let mut resp_headers = Vec::new();
        for name in resp.headers_names() {
            if is_forbidden_upstream_header(&name) {
                continue;
            }
            for val in resp.all(&name) {
                resp_headers.push((name.clone(), val.to_string()));
            }
        }

        let is_sse = resp
            .header("content-type")
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);

        if is_sse {
            let (tx, rx) = mpsc::channel(32);
            let mut reader = resp.into_reader();
            std::thread::spawn(move || {
                let mut buf = [0u8; SSE_CHUNK_SIZE];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = axum::body::Bytes::copy_from_slice(&buf[..n]);
                            if tx.blocking_send(Ok(chunk)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            if tx.blocking_send(Err(e)).is_err() { /* SSE consumer dropped */ }
                            break;
                        }
                    }
                }
            });
            return Ok(ForwardOutcome::Streaming {
                status,
                headers: resp_headers,
                rx,
            });
        }

        let mut out = Vec::new();
        let mut reader = resp
            .into_reader()
            .take((MAX_PROXY_RESPONSE_BYTES + 1) as u64);
        reader.read_to_end(&mut out).map_err(|e| ForwardError {
            status: StatusCode::BAD_GATEWAY,
            code: "upstream_read_failed",
            message: e.to_string(),
        })?;
        if out.len() > MAX_PROXY_RESPONSE_BYTES {
            return Err(ForwardError {
                status: StatusCode::BAD_GATEWAY,
                code: "response_too_large",
                message: "upstream response exceeded maximum allowed size".to_string(),
            });
        }

        return Ok(ForwardOutcome::Buffered {
            status,
            headers: resp_headers,
            body: out,
        });
    }

    Err(ForwardError {
        status: StatusCode::BAD_GATEWAY,
        code: "too_many_redirects",
        message: "upstream exceeded redirect limit".to_string(),
    })
}

async fn handle_proxy_request(
    State(state): State<SharedState>,
    proxy_id: String,
    req: Request,
) -> Response {
    let started = Instant::now();
    let ts_ms = now_ms();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let req_headers = req.headers().clone();

    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), &proxy_id)
    };
    let px = match px {
        Ok(Some(px)) => px,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": { "code": "not_found", "message": "proxy not found" } })),
            )
                .into_response();
        }
        Err(e) => {
            state.control.logger.error(
                "proxy lookup failed",
                &[field("proxy_id", &proxy_id), field("error", &e.to_string())],
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": { "code": "internal_error", "message": "failed to load proxy configuration" }
                })),
            )
                .into_response();
        }
    };

    // 1. CORS preflight (no auth required)
    if method == Method::OPTIONS {
        let decision = match evaluate_proxy_cors(&state, &px, &req_headers, true) {
            Ok(d) => d,
            Err(_) => {
                let resp = (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "error": { "code": "db_error", "message": "failed to evaluate proxy CORS policy" }
                    })),
                )
                    .into_response();
                return apply_cors_headers(resp, &[("Vary".into(), "Origin".into())]);
            }
        };
        let status = if decision.allowed {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::FORBIDDEN
        };
        let resp = Response::builder()
            .status(status)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        return apply_cors_headers(resp, &decision.headers);
    }

    // 2. CORS check on browser requests with Origin header
    let cors_decision = match evaluate_proxy_cors(&state, &px, &req_headers, false) {
        Ok(d) => d,
        Err(_) => {
            let resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": { "code": "db_error", "message": "failed to evaluate proxy CORS policy" }
                })),
            )
                .into_response();
            return apply_cors_headers(resp, &[("Vary".into(), "Origin".into())]);
        }
    };
    if req_headers.contains_key("origin") && !cors_decision.allowed {
        let resp = (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": { "code": "cors_denied", "message": "origin not allowed by proxy CORS policy" }
            })),
        )
            .into_response();
        return apply_cors_headers(resp, &cors_decision.headers);
    }

    // 2b. Built-in / RFC 9728 Edge OAuth endpoints (ONLY intercepted when Edge OAuth is enabled;
    //     otherwise forwarded transparently to upstream target).
    if crate::oauth_provider::proxy_oauth_enabled(&state, &proxy_id) {
        if method == Method::GET
            && (path == "/.well-known/oauth-protected-resource"
                || path.starts_with("/.well-known/oauth-protected-resource/"))
        {
            let suffix = path.strip_prefix("/.well-known/oauth-protected-resource");
            let base = proxy_resource_base(&state, &proxy_id);
            let resp = match proxy_protected_resource_metadata(&state, &proxy_id, &base, suffix) {
                Ok(Some(v)) => (StatusCode::OK, Json(v)).into_response(),
                Ok(None) => (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": { "code": "not_found", "message": "proxy OAuth is not configured" } })),
                )
                    .into_response(),
                Err(e) => {
                    state.control.logger.warn(
                        "failed to load proxy protected resource metadata",
                        &[
                            crate::logging::field("proxy_id", &proxy_id),
                            crate::logging::field("error", &e),
                        ],
                    );
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": { "code": "server_error", "message": "database error" } })),
                    )
                        .into_response()
                }
            };
            return apply_cors_headers(resp, &cors_decision.headers);
        }
        if crate::oauth_provider::proxy_builtin_oauth_enabled(&state, &proxy_id) {
            if method == Method::GET
                && (path == "/.well-known/oauth-authorization-server"
                    || path.starts_with("/.well-known/oauth-authorization-server/")
                    || path == "/.well-known/openid-configuration")
            {
                let resp = crate::oauth_provider::proxy_authorization_server_metadata(
                    State(state.clone()),
                    proxy_id,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::GET && path == "/.well-known/jwks.json" {
                let resp =
                    crate::oauth_provider::proxy_jwks_endpoint(State(state.clone()), proxy_id)
                        .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::POST && path == "/oauth/register" {
                let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_register_client(
                    State(state.clone()),
                    proxy_id,
                    body,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::GET && path == "/oauth/authorize" {
                let q: crate::oauth_provider::AuthorizeQuery =
                    Query::<crate::oauth_provider::AuthorizeQuery>::try_from_uri(req.uri())
                        .map(|q| q.0)
                        .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_authorize_get(
                    State(state.clone()),
                    proxy_id,
                    Query(q),
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::POST && path == "/oauth/token" {
                let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_token_endpoint(
                    State(state.clone()),
                    proxy_id,
                    req_headers,
                    body,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::POST && path == "/oauth/revoke" {
                let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_revoke_endpoint(
                    State(state.clone()),
                    proxy_id,
                    body,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
        }
    }

    // 3. Edge Auth (passthrough default vs bearer / oauth)
    let auth_ctx = match authenticate_proxy_edge(&state, &proxy_id, &path, &req_headers, ts_ms)
        .await
    {
        Ok(o) => o,
        Err(d) => {
            let status = d.status;
            let resp = apply_cors_headers(proxy_auth_denied_response(d), &cors_decision.headers);
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: None,
                    req_headers: &req_headers,
                    req_body: &[],
                    status,
                    resp_headers: &[],
                    resp_body: b"",
                    duration_ms: started.elapsed().as_millis() as u64,
                },
            );
            return resp;
        }
    };

    // 3b. Fail-closed guard: Coordinated MCP mode forbids public passthrough without Edge Auth.
    let is_coordinated = px.mcp_mode == repo::MCP_MODE_COORDINATED;
    if is_coordinated && auth_ctx.is_public && auth_ctx.outcome == EdgeAuthOutcome::Passthrough {
        let denied = AuthDenied::new(
            403,
            "coordinated_requires_edge_auth",
            "Coordinated MCP mode does not allow public passthrough; enable Edge Auth (bearer or oauth) without public passthrough",
        );
        let resp = apply_cors_headers(proxy_auth_denied_response(denied), &cors_decision.headers);
        record_proxy_trace(
            &state,
            &proxy_id,
            ts_ms,
            ProxyTraceRecord {
                method: method.as_str(),
                path: &path,
                query: query.as_deref(),
                rpc_method: None,
                req_headers: &req_headers,
                req_body: &[],
                status: 403,
                resp_headers: &[],
                resp_body: b"",
                duration_ms: started.elapsed().as_millis() as u64,
            },
        );
        return resp;
    }

    // 4. Read request body (bounded)
    let max_read = state.max_body.saturating_add(2);
    let body_bytes = match axum::body::to_bytes(req.into_body(), max_read).await {
        Ok(b) if b.len() <= state.max_body => b,
        _ => {
            let resp = (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": { "code": "payload_too_large", "message": "request body too large" } })),
            )
                .into_response();
            return apply_cors_headers(resp, &cors_decision.headers);
        }
    };

    // 4b. Coordinated MCP JSON-RPC inspection on POST requests (`AS-D.2`).
    let mut rpc_method_trace: Option<String> = None;
    let mut should_merge_tools_list = false;
    if is_coordinated
        && method == Method::POST
        && !body_bytes.is_empty()
        && let Ok(rpc_root) = serde_json::from_slice::<Value>(&body_bytes)
        && let Some(rpc_method) = rpc_root.get("method").and_then(Value::as_str)
    {
        rpc_method_trace = Some(rpc_method.to_string());
        if rpc_method == "tools/call"
            && rpc_root
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                == Some(AGENT_SUPPORT_TOOL_NAME)
        {
            if !auth_ctx.allows_agent_support() {
                let denied = AuthDenied::new(
                    403,
                    "insufficient_scope",
                    "required scope: gh:write or agent_support:write",
                );
                let resp =
                    apply_cors_headers(proxy_auth_denied_response(denied), &cors_decision.headers);
                record_proxy_trace(
                    &state,
                    &proxy_id,
                    ts_ms,
                    ProxyTraceRecord {
                        method: method.as_str(),
                        path: &path,
                        query: query.as_deref(),
                        rpc_method: rpc_method_trace.as_deref(),
                        req_headers: &req_headers,
                        req_body: &body_bytes,
                        status: 403,
                        resp_headers: &[],
                        resp_body: b"insufficient_scope",
                        duration_ms: started.elapsed().as_millis() as u64,
                    },
                );
                return resp;
            }
            let req_id = rpc_root.get("id").cloned();
            let args = rpc_root
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let exec_res = state
                .runtime
                .handle_proxy_agent_support_create_issue_async(
                    &px.id,
                    &px.title,
                    &px.slug,
                    auth_ctx.audit_actor_type,
                    &auth_ctx.actor_id,
                    auth_ctx.auth_method,
                    &args,
                )
                .await;
            let (st, resp_bytes) = build_coordinated_tool_call_response(req_id, exec_res);
            let resp_headers = vec![("content-type".to_string(), "application/json".to_string())];
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status: st.as_u16(),
                    resp_headers: &resp_headers,
                    resp_body: &resp_bytes,
                    duration_ms: started.elapsed().as_millis() as u64,
                },
            );
            let resp = Response::builder()
                .status(st)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(resp_bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            return apply_cors_headers(resp, &cors_decision.headers);
        }
        if rpc_method == "tools/list"
            && auth_ctx.allows_agent_support()
            && is_global_agent_support_enabled(&state)
        {
            should_merge_tools_list = true;
        }
    }

    // 5. Resolve target URL & assemble forwarded headers
    let target_url = match resolve_forward_url(&px.target_url, &path, query.as_deref()) {
        Ok(u) => u,
        Err(e) => {
            let resp = (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": { "code": "invalid_target_url", "message": e } })),
            )
                .into_response();
            return apply_cors_headers(resp, &cors_decision.headers);
        }
    };

    let injected = load_injected_headers(&state, &px);
    let injected_lower: std::collections::HashSet<String> = injected
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();

    let mut forward_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &req_headers {
        let name = k.as_str();
        let lower = name.to_ascii_lowercase();
        if is_forbidden_upstream_header(&lower) {
            continue;
        }
        // Strip client Authorization when Edge Auth validated the request.
        if lower == "authorization" && auth_ctx.outcome == EdgeAuthOutcome::EdgeAuthenticated {
            continue;
        }
        // Injected headers override incoming headers of the same name.
        if injected_lower.contains(&lower) {
            continue;
        }
        if let Ok(val) = v.to_str() {
            forward_headers.push((name.to_string(), val.to_string()));
        }
    }
    for (k, v) in injected {
        if !is_forbidden_upstream_header(&k) {
            forward_headers.push((k, v));
        }
    }

    let policy = SsrfPolicy {
        allow_private_dev: px.allow_localhost_target,
    };
    let timeout = Duration::from_millis(px.timeout_ms.max(1000) as u64);
    let req_body_vec = body_bytes.to_vec();
    let method_str = method.as_str().to_string();

    let fwd_res = tokio::task::spawn_blocking(move || {
        forward_blocking(
            method_str,
            target_url,
            policy,
            timeout,
            forward_headers,
            req_body_vec,
        )
    })
    .await;

    let elapsed_ms = started.elapsed().as_millis() as u64;
    match fwd_res {
        Ok(Ok(ForwardOutcome::Buffered {
            status,
            mut headers,
            mut body,
        })) => {
            if should_merge_tools_list
                && status == 200
                && let Some(merged) =
                    merge_tools_list_json_bytes(&body, &proxy_agent_support_tool_json())
            {
                body = merged;
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
            }
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status,
                    resp_headers: &headers,
                    resp_body: &body,
                    duration_ms: elapsed_ms,
                },
            );
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(st);
            for (k, v) in headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            let resp = builder
                .body(Body::from(body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            apply_cors_headers(resp, &cors_decision.headers)
        }
        Ok(Ok(ForwardOutcome::Streaming {
            status,
            headers,
            rx,
        })) => {
            let final_rx = if should_merge_tools_list && status == 200 {
                spawn_sse_tools_list_merger(rx, proxy_agent_support_tool_json())
            } else {
                rx
            };
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status,
                    resp_headers: &headers,
                    resp_body: b"[SSE stream]",
                    duration_ms: elapsed_ms,
                },
            );
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            let mut builder = Response::builder().status(st);
            for (k, v) in headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            let stream = ChannelBodyStream { rx: final_rx };
            let resp = builder
                .body(Body::from_stream(stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            apply_cors_headers(resp, &cors_decision.headers)
        }
        Ok(Err(e)) => {
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status: e.status.as_u16(),
                    resp_headers: &[],
                    resp_body: e.message.as_bytes(),
                    duration_ms: elapsed_ms,
                },
            );
            let resp = (
                e.status,
                Json(json!({ "error": { "code": e.code, "message": e.message } })),
            )
                .into_response();
            apply_cors_headers(resp, &cors_decision.headers)
        }
        Err(_) => {
            let resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "internal_error", "message": "proxy worker task failed" } })),
            )
                .into_response();
            apply_cors_headers(resp, &cors_decision.headers)
        }
    }
}

/// Probe the configured upstream target. If `target_url` is only `host:port` and no
/// `test_path` override is supplied, `/mcp` is assumed first; if that fails, the caller
/// can supply the target's actual path (e.g. `/sse` or `/api/mcp`) and re-test.
pub async fn test_target(
    state: &SharedState,
    proxy_id: &str,
    test_path: Option<&str>,
) -> Result<TargetTestOutcome, ProxyHubActionError> {
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), proxy_id)
            .map_err(|e| ProxyHubActionError::new("db_error", e.to_string()))?
            .ok_or_else(|| ProxyHubActionError::new("not_found", "proxy instance not found"))?
    };
    let normalized_target = repo::normalize_target_url(&px.target_url);
    if normalized_target.is_empty() {
        return Err(ProxyHubActionError::new(
            "invalid_target_url",
            "target_url is empty",
        ));
    }

    let parsed = mcp_studio_core::proxy::parse_http_url(&normalized_target)
        .map_err(|e| ProxyHubActionError::new("invalid_target_url", e.to_string()))?;

    let custom_path = test_path.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
        if s.starts_with('/') {
            s.to_string()
        } else {
            format!("/{s}")
        }
    });

    let (probed_url, tested_path) = if let Some(ref cp) = custom_path {
        let u = resolve_forward_url(&normalized_target, cp, None)
            .map_err(|e| ProxyHubActionError::new("invalid_target_url", e))?;
        (u, cp.clone())
    } else if parsed.path != "/" && !parsed.path.is_empty() && !parsed.path.starts_with('?') {
        (normalized_target.clone(), parsed.path.clone())
    } else {
        let u = resolve_forward_url(&normalized_target, "/mcp", None)
            .map_err(|e| ProxyHubActionError::new("invalid_target_url", e))?;
        (u, "/mcp".to_string())
    };

    let policy = SsrfPolicy {
        allow_private_dev: px.allow_localhost_target,
    };
    let injected = load_injected_headers(state, &px);
    let probe_url_bg = probed_url.clone();
    let tested_path_bg = tested_path.clone();
    let timeout = Duration::from_millis(px.timeout_ms.clamp(1000, 15_000) as u64);
    let started = Instant::now();

    let (reachable, status_code, detail) = tokio::task::spawn_blocking(move || {
        let init_payload = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": "mcp-studio-probe-1",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-studio-proxy-probe", "version": crate::VERSION }
            }
        }))
        .unwrap_or_default();

        let mut hdrs = injected.clone();
        hdrs.push(("content-type".to_string(), "application/json".to_string()));
        hdrs.push((
            "accept".to_string(),
            "application/json, text/event-stream".to_string(),
        ));

        let post_res = forward_blocking(
            "POST".to_string(),
            probe_url_bg.clone(),
            policy,
            timeout,
            hdrs,
            init_payload,
        );
        match post_res {
            Ok(ForwardOutcome::Buffered { status, .. })
            | Ok(ForwardOutcome::Streaming { status, .. })
                if (200..300).contains(&status) =>
            {
                (
                    true,
                    Some(status),
                    format!("Reachable at {tested_path_bg} (HTTP {status})"),
                )
            }
            Ok(ForwardOutcome::Buffered {
                status: 400 | 404 | 405 | 415 | 422,
                ..
            }) => match forward_blocking(
                "GET".to_string(),
                probe_url_bg,
                policy,
                timeout,
                injected,
                Vec::new(),
            ) {
                Ok(ForwardOutcome::Buffered { status: gs, .. })
                | Ok(ForwardOutcome::Streaming { status: gs, .. }) => {
                    let ok = (200..400).contains(&gs);
                    let msg = if ok {
                        format!("Reachable at {tested_path_bg} (HTTP {gs})")
                    } else {
                        format!(
                            "Path {tested_path_bg} returned HTTP {gs} — type the correct path below"
                        )
                    };
                    (ok, Some(gs), msg)
                }
                Err(e) => (false, None, e.message),
            },
            Ok(ForwardOutcome::Buffered { status, .. })
            | Ok(ForwardOutcome::Streaming { status, .. }) => (
                false,
                Some(status),
                format!(
                    "Path {tested_path_bg} returned HTTP {status} — type the correct path below"
                ),
            ),
            Err(e) => (false, None, e.message),
        }
    })
    .await
    .map_err(|_| ProxyHubActionError::new("internal_error", "target probe task failed"))?;

    Ok(TargetTestOutcome {
        proxy_id: proxy_id.to_string(),
        target_url: normalized_target,
        probed_url,
        tested_path,
        reachable,
        status_code,
        latency_ms: started.elapsed().as_millis() as u64,
        detail,
    })
}

// ---------------------------------------------------------------- Helpers

fn apply_cors_headers(mut resp: Response, extra: &[(String, String)]) -> Response {
    for (k, v) in extra {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(hn, hv);
        }
    }
    resp
}

fn mask_header_value(name: &str, raw: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower == "authorization" || lower == "proxy-authorization" {
        if let Some((scheme, _)) = raw.trim().split_once(' ') {
            return format!("{scheme} [REDACTED]");
        }
        return "[REDACTED]".to_string();
    }
    if lower == "cookie" || lower == "set-cookie" || crate::logging::is_sensitive_key(&lower) {
        return "[REDACTED]".to_string();
    }
    raw.to_string()
}

fn preview_body(bytes: &[u8]) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    if bytes.len() > MAX_TRACE_JSON_PARSE_BYTES {
        let prefix =
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TRACE_BODY_PREVIEW + 64)]);
        let mut end = prefix.len().min(MAX_TRACE_BODY_PREVIEW);
        while end > 0 && !prefix.is_char_boundary(end) {
            end -= 1;
        }
        return (crate::http::redact_large_json_preview(&prefix[..end]), true);
    }
    let rendered = if let Ok(mut v) = serde_json::from_slice::<Value>(bytes) {
        crate::observability::redact_json_value(&mut v);
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    if rendered.len() > MAX_TRACE_BODY_PREVIEW {
        let mut end = MAX_TRACE_BODY_PREVIEW;
        while end > 0 && !rendered.is_char_boundary(end) {
            end -= 1;
        }
        (rendered[..end].to_string(), true)
    } else {
        (rendered, false)
    }
}

struct ProxyTraceRecord<'a> {
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    rpc_method: Option<&'a str>,
    req_headers: &'a HeaderMap,
    req_body: &'a [u8],
    status: u16,
    resp_headers: &'a [(String, String)],
    resp_body: &'a [u8],
    duration_ms: u64,
}

fn record_proxy_trace(state: &SharedState, proxy_id: &str, ts_ms: i64, rec: ProxyTraceRecord<'_>) {
    let ProxyTraceRecord {
        method,
        path,
        query,
        rpc_method,
        req_headers,
        req_body,
        status,
        resp_headers,
        resp_body,
        duration_ms,
    } = rec;
    let masked_req: Vec<(String, String)> = req_headers
        .iter()
        .map(|(k, v)| {
            let name = k.as_str().to_string();
            let val = mask_header_value(&name, v.to_str().unwrap_or("<non-utf8>"));
            (name, val)
        })
        .collect();
    let masked_resp: Vec<(String, String)> = resp_headers
        .iter()
        .map(|(k, v)| (k.clone(), mask_header_value(k, v)))
        .collect();
    let id = state.control.request_traces.next_id();
    let key = trace_key(proxy_id);
    let key_for_build = key.clone();
    let method_owned = method.to_string();
    let path_owned = path.to_string();
    let query_owned = query.map(str::to_string);
    let rpc_method_owned = rpc_method.map(str::to_string);
    let req_body_bytes = req_body.len();
    let resp_body_bytes = resp_body.len();
    let req_raw = req_body[..req_body.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)].to_vec();
    let resp_raw = resp_body[..resp_body.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)].to_vec();

    state.control.request_traces.record_deferred(key, move || {
        let (request_body, req_cut) = preview_body(&req_raw);
        let (response_body, resp_cut) = preview_body(&resp_raw);
        HttpTraceEntry {
            id,
            ts: ts_ms.to_string(),
            ts_ms,
            workspace_id: key_for_build,
            method: method_owned,
            path: path_owned,
            query: query_owned,
            rpc_method: rpc_method_owned,
            status,
            duration_ms,
            request_headers: masked_req,
            request_body,
            request_body_bytes: req_body_bytes,
            request_body_truncated: req_cut || req_body_bytes > req_raw.len(),
            response_headers: masked_resp,
            response_body,
            response_body_bytes: resp_body_bytes,
            response_body_truncated: resp_cut || resp_body_bytes > resp_raw.len(),
        }
    });
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
