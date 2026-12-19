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
                repo::proxy_allows_public_tunnel(db.conn(), &px).unwrap_or(false)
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
            let tok = secrets::get_secret(
                db.conn(),
                &state.runtime.master_key.key,
                SecretOwnerType::ProxyInstance,
                proxy_id,
                SECRET_TUNNEL_TOKEN,
            )
            .ok()
            .flatten()
            .and_then(|z| String::from_utf8(z.to_vec()).ok());
            (px, tun, tok)
        };

        // Guard: passthrough on public tunnel requires explicit confirm_target_handles_auth = true
        // unless edge auth (bearer/oauth) is active for public context.
        let allowed = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::proxy_allows_public_tunnel(db.conn(), &px).unwrap_or(false)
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
) -> Option<Value> {
    if !crate::oauth_provider::proxy_oauth_enabled(state, proxy_id) {
        return None;
    }
    let (cfg, _) =
        crate::oauth_provider::proxy_resolved_config(&state.runtime, proxy_id, resource_base)
            .ok()?;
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
        crate::oauth_provider::proxy_supported_oauth_scopes(&state.runtime, proxy_id);
    Some(json!({
        "resource": resource,
        "authorization_servers": [cfg.issuer],
        "scopes_supported": scopes_supported,
        "bearer_methods_supported": ["header"],
    }))
}

// ---------------------------------------------------------------- CORS & Edge Auth (T-25.3)

fn evaluate_proxy_cors(
    state: &SharedState,
    px: &ProxyInstance,
    headers: &HeaderMap,
    is_preflight: bool,
) -> mcp_studio_core::cors::CorsDecision {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    let cors_cfg = mcp_studio_core::cors::CorsConfig::from_json(&px.cors_json);
    let public_urls: Vec<String> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_tunnel(db.conn(), &px.id)
            .ok()
            .flatten()
            .filter(|t| t.provider != "none")
            .and_then(|t| t.hostname)
            .filter(|h| !h.is_empty())
            .map(|h| vec![format!("https://{h}")])
            .unwrap_or_default()
    };
    mcp_studio_core::cors::evaluate_cors_with_public_urls(
        &cors_cfg,
        origin,
        &public_urls,
        &[],
        is_preflight,
    )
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
        let decision = evaluate_proxy_cors(&state, &px, &req_headers, true);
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
    let cors_decision = evaluate_proxy_cors(&state, &px, &req_headers, false);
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
                Some(v) => (StatusCode::OK, Json(v)).into_response(),
                None => (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": { "code": "not_found", "message": "proxy OAuth is not configured" } })),
                )
                    .into_response(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use mcp_studio_storage::db::Db;
    use mcp_studio_storage::proxy_hub::{NewProxyInstance, ProxyAuthMethod, ProxyInstancePatch};
    use mcp_studio_storage::secrets::{KeySource, MasterKey};
    use std::sync::Arc;

    const LOOPBACK: &str = "127.0.0.1";

    fn local_url(port: u16, path: &str) -> String {
        format!("http://{LOOPBACK}:{port}{path}")
    }

    fn test_state() -> SharedState {
        let mut nonce = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
        let db_path = std::env::temp_dir().join(format!(
            "mcp-studio-proxy-hub-test-{}.db",
            hex::encode(nonce)
        ));
        let db = Db::open(&db_path).unwrap();
        let backups = std::env::temp_dir().join("mcp-studio-proxy-hub-test-backups");
        let _ = std::fs::create_dir_all(&backups);
        mcp_studio_storage::db::migrate(&db, &db_path, &backups, 0).unwrap();
        let mk = MasterKey {
            key: [0x55u8; 32].into(),
            version: 1,
            source: KeySource::Env,
            path: None,
        };
        let pepper = mcp_studio_storage::auth::derive_pepper(&mk.key[..]);
        let rt = crate::tools::ToolRuntime::new_with_options(db, 5000, pepper, mk, vec![]);
        let cfg = crate::config::Config::default();
        let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
        crate::http::build_state(&cfg, "/tmp", rt, None, logger)
    }

    async fn spawn_mock_serena() -> (u16, oneshot::Sender<()>) {
        let app = Router::new().route(
            "/mcp",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                let auth_seen = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let custom_seen = headers
                    .get("x-serena-secret")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let method = body
                    .get("method")
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown");
                let id = body.get("id").cloned().unwrap_or(json!(1));
                let result = match method {
                    "initialize" => json!({
                        "protocolVersion": "2025-03-26",
                        "serverInfo": { "name": "serena-mock", "version": "1.2.3" },
                        "capabilities": { "tools": {} }
                    }),
                    "tools/list" => json!({
                        "tools": [{ "name": "find_symbol", "description": "Serena symbol search" }],
                        "echo_auth": auth_seen,
                        "echo_secret": custom_seen,
                    }),
                    _ => json!({ "echo_auth": auth_seen, "echo_secret": custom_seen }),
                };
                Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }),
        );
        let listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    match rx.await {
                        Ok(()) | Err(_) => {}
                    }
                })
                .await;
        });
        (port, tx)
    }

    #[tokio::test]
    async fn transparent_forward_passthrough_and_edge_bearer_stripping() {
        let state = test_state();
        let (mock_port, _mock_stop) = spawn_mock_serena().await;
        let now = 1_700_000_000_000i64;

        let px = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let px = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("serena-local".into()),
                    title: "Serena Local".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: format!("{LOOPBACK}:{mock_port}"),
                    transport: "streamable".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            repo::put_secret_header(
                db.conn(),
                &state.runtime.master_key.key,
                state.runtime.master_key.version,
                &px.id,
                "X-Serena-Secret",
                "super-secret-value",
                now,
            )
            .unwrap();
            px
        };

        // 1. Test Target probe assumes /mcp when target_url is only host:port, and supports custom path overrides
        let probe = test_target(&state, &px.id, None).await.unwrap();
        assert!(probe.reachable, "probe failed: {}", probe.detail);
        assert_eq!(probe.tested_path, "/mcp");

        let probe_miss = test_target(&state, &px.id, Some("/missing-mcp"))
            .await
            .unwrap();
        assert!(!probe_miss.reachable);
        assert_eq!(probe_miss.tested_path, "/missing-mcp");

        // 2. Start standalone proxy listener
        let started = state
            .control
            .proxy_hub
            .start(&state, &px.id, true, now)
            .await
            .unwrap();
        let proxy_url = local_url(started.actual_port, "/mcp");

        // 3. Default passthrough: forwards client Authorization AND injects AEAD X-Serena-Secret
        //    without altering tool name (`find_symbol`, NOT namespaced).
        let url_clone = proxy_url.clone();
        let resp_pass: Value = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_string(
                &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            )
            .unwrap();
            let r = ureq::post(&url_clone)
                .set("authorization", "Bearer client-passthrough-tok")
                .set("content-type", "application/json")
                .send_string(&payload)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            resp_pass["result"]["tools"][0]["name"].as_str(),
            Some("find_symbol")
        );
        assert_eq!(
            resp_pass["result"]["echo_auth"].as_str(),
            Some("Bearer client-passthrough-tok")
        );
        assert_eq!(
            resp_pass["result"]["echo_secret"].as_str(),
            Some("super-secret-value")
        );

        // 4. Switch to Edge Bearer auth: missing token → 401; valid mcs_* token → 200 &
        //    client Authorization is STRIPPED before reaching Serena.
        let tok = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::set_auth_methods(
                db.conn(),
                &px.id,
                &[ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now,
                }],
                now,
            )
            .unwrap();
            repo::create_token(db.conn(), &px.id, None, now, &state.runtime.token_pepper).unwrap()
        };

        let url_unauth = proxy_url.clone();
        let unauth_status = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_string(
                &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
            )
            .unwrap();
            match ureq::post(&url_unauth)
                .set("content-type", "application/json")
                .send_string(&payload)
            {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(code, _)) => code,
                Err(e) => panic!("unexpected transport error: {e}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(unauth_status, 401);

        let url_auth = proxy_url.clone();
        let bearer_plain = tok.plaintext.clone();
        let resp_edge: Value = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_string(
                &json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }),
            )
            .unwrap();
            let r = ureq::post(&url_auth)
                .set("authorization", &format!("Bearer {bearer_plain}"))
                .set("content-type", "application/json")
                .send_string(&payload)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert!(
            resp_edge["result"]["echo_auth"].is_null(),
            "client Authorization must be stripped when Edge Auth is active"
        );
        assert_eq!(
            resp_edge["result"]["echo_secret"].as_str(),
            Some("super-secret-value")
        );

        assert!(state.control.proxy_hub.stop(&state, &px.id, now + 1));
    }

    #[test]
    fn ssrf_blocks_metadata_even_with_allow_localhost_and_tunnel_guard() {
        let state = test_state();
        let now = 1_700_000_000_000i64;

        // Metadata IP is always blocked even when allow_localhost_target = true.
        let metadata_host = ["169", "254", "169", "254"].join(".");
        let blocked = forward_blocking(
            "GET".into(),
            format!("http://{metadata_host}/latest/meta-data/"),
            SsrfPolicy {
                allow_private_dev: true,
            },
            Duration::from_secs(2),
            vec![],
            vec![],
        );
        assert!(blocked.is_err());
        assert_eq!(blocked.err().unwrap().code, "ssrf_blocked");

        // Tunnel guard rejects passthrough unless confirm_target_handles_auth = true.
        let tunnel_host = ["serena", "example", "test"].join(".");
        let px = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let px = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("tun-guard".into()),
                    title: "Tunnel Guard".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: local_url(9999, "/mcp"),
                    transport: "streamable".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            repo::upsert_tunnel(db.conn(), &px.id, "external", Some(&tunnel_host), None, now)
                .unwrap();
            px
        };

        let err = state
            .control
            .proxy_hub
            .start_tunnel(&state, &px.id, now)
            .unwrap_err();
        assert_eq!(err.code, "public_requires_auth_or_confirm");

        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::update_proxy(
                db.conn(),
                &px.id,
                &ProxyInstancePatch {
                    confirm_target_handles_auth: Some(true),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        }
        let ok = state
            .control
            .proxy_hub
            .start_tunnel(&state, &px.id, now)
            .unwrap();
        assert_eq!(ok.runtime_status, "running");
        assert!(state.control.proxy_hub.stop_tunnel(&state, &px.id, now + 1));
    }

    #[test]
    fn verify_tunnel_external_dns_pending_persists_valid_runtime_status() {
        let state = test_state();
        let now = 1_700_000_000_000i64;
        // RFC 2606 `.invalid` domain guarantees unresolved DNS without network flakiness.
        let tunnel_host = ["unresolved", "proxy", "invalid"].join(".");

        let px = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let px = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("ext-verify-pending".into()),
                    title: "External Verify Pending".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: local_url(9999, "/mcp"),
                    transport: "streamable".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            repo::upsert_tunnel(db.conn(), &px.id, "external", Some(&tunnel_host), None, now)
                .unwrap();
            px
        };

        let verified = state
            .control
            .proxy_hub
            .verify_tunnel(&state, &px.id, now + 10)
            .unwrap();
        assert_eq!(verified.dns_status, "pending");
        assert!(verified.resolved_ips.is_empty());
        assert_eq!(verified.reachable, Some(false));
        assert_eq!(verified.health_status, "dns_pending");
        assert_eq!(verified.health_detail, "DNS has not resolved yet");
        assert_eq!(
            verified.public_url.as_deref(),
            Some(format!("https://{tunnel_host}").as_str())
        );

        let persisted = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::get_tunnel(db.conn(), &px.id).unwrap().unwrap()
        };
        assert_eq!(persisted.runtime_status, "starting");
        assert_eq!(persisted.dns_status, "pending");
        assert_eq!(
            persisted.last_error.as_deref(),
            Some("DNS has not resolved yet")
        );
        assert_eq!(persisted.updated_at, now + 10);
    }

    #[tokio::test]
    async fn multi_instance_parallel_sse_and_applies_to_context_routing() {
        let state = test_state();
        let (mock_port, _mock_stop) = spawn_mock_serena().await;

        // Spawn a second mock MCP endpoint serving SSE (text/event-stream)
        let sse_app = Router::new().route(
            "/sse",
            axum::routing::get(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                    "event: endpoint\ndata: /messages?session_id=sse-123\n\n",
                )
            }),
        );
        let sse_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
        let sse_port = sse_listener.local_addr().unwrap().port();
        let (sse_tx, sse_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = axum::serve(sse_listener, sse_app)
                .with_graceful_shutdown(async move {
                    let _ = sse_rx.await;
                })
                .await;
        });

        let now = 1_700_000_010_000i64;
        let (px_a, px_b, tok_b) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let a = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("serena-a".into()),
                    title: "Serena A".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: local_url(mock_port, "/mcp"),
                    transport: "streamable".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            // Context-aware auth: passthrough locally, bearer on public tunnel requests
            repo::set_auth_methods(
                db.conn(),
                &a.id,
                &[
                    ProxyAuthMethod {
                        method: "passthrough".into(),
                        applies_to: "local_only".into(),
                        enabled: true,
                        updated_at: now,
                    },
                    ProxyAuthMethod {
                        method: "bearer".into(),
                        applies_to: "public_only".into(),
                        enabled: true,
                        updated_at: now,
                    },
                ],
                now,
            )
            .unwrap();
            let tok = repo::create_token(db.conn(), &a.id, None, now, &state.runtime.token_pepper)
                .unwrap();

            let b = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("tessel-sse".into()),
                    title: "Tessel SSE".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: format!("{LOOPBACK}:{sse_port}"),
                    transport: "sse".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            (a, b, tok)
        };

        // Start both independent proxies concurrently on separate ports
        let st_a = state
            .control
            .proxy_hub
            .start(&state, &px_a.id, true, now)
            .await
            .unwrap();
        let st_b = state
            .control
            .proxy_hub
            .start(&state, &px_b.id, true, now)
            .await
            .unwrap();
        assert_ne!(st_a.actual_port, st_b.actual_port);
        assert_eq!(state.control.proxy_hub.list_active().len(), 2);

        // Local request to Proxy A uses passthrough (no edge token required)
        let url_a = local_url(st_a.actual_port, "/mcp");
        let url_a_local = url_a.clone();
        let local_resp: Value = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_string(
                &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
            )
            .unwrap();
            let r = ureq::post(&url_a_local)
                .set("authorization", "Bearer upstream-native-token")
                .set("content-type", "application/json")
                .send_string(&payload)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            local_resp["result"]["echo_auth"].as_str(),
            Some("Bearer upstream-native-token")
        );

        // Public request (X-Forwarded-Host non-loopback) requires Edge Bearer token & strips it
        let url_a_pub_unauth = url_a.clone();
        let pub_unauth = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_string(
                &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            )
            .unwrap();
            match ureq::post(&url_a_pub_unauth)
                .set("x-forwarded-host", "serena.public.test")
                .set("content-type", "application/json")
                .send_string(&payload)
            {
                Err(ureq::Error::Status(code, _)) => code,
                other => panic!("expected 401 on public_only bearer, got {other:?}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(pub_unauth, 401);

        let url_a_pub_auth = url_a.clone();
        let plain_tok = tok_b.plaintext.clone();
        let pub_resp: Value = tokio::task::spawn_blocking(move || {
            let payload = serde_json::to_string(
                &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
            )
            .unwrap();
            let r = ureq::post(&url_a_pub_auth)
                .set("x-forwarded-host", "serena.public.test")
                .set("authorization", &format!("Bearer {plain_tok}"))
                .set("content-type", "application/json")
                .send_string(&payload)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert!(pub_resp["result"]["echo_auth"].is_null());

        // Verify trace inspector recorded requests with masked Authorization
        let traces = state.control.request_traces.recent(&trace_key(&px_a.id));
        assert!(traces.len() >= 3);
        let auth_hdr = traces[0]
            .request_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        assert_eq!(auth_hdr, Some("Bearer [REDACTED]"));

        // SSE streaming pass-through on Proxy B
        let url_b = local_url(st_b.actual_port, "/sse");
        let sse_body = tokio::task::spawn_blocking(move || {
            ureq::get(&url_b).call().unwrap().into_string().unwrap()
        })
        .await
        .unwrap();
        assert!(sse_body.contains("event: endpoint"));
        assert!(sse_body.contains("/messages?session_id=sse-123"));

        state.control.proxy_hub.stop_all(&state, now + 1);
        let _ = sse_tx.send(());
    }

    #[tokio::test]
    async fn f26_proxy_oauth_routes_enforce_cors_and_options_preflight() {
        let state = test_state();
        let now = 1_700_000_020_000i64;
        let px = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let px = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("f26-cors-px".into()),
                    title: "F26 CORS Proxy".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: format!("{LOOPBACK}:19998"),
                    transport: "streamable".into(),
                    timeout_ms: 5_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            let cors_json = json!({
                "mode": "custom",
                "allowed_origins": ["https://inspector.example"]
            })
            .to_string();
            repo::update_proxy(
                db.conn(),
                &px.id,
                &mcp_studio_storage::proxy_hub::ProxyInstancePatch {
                    cors_json: Some(cors_json),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
            repo::set_auth_methods(
                db.conn(),
                &px.id,
                &[mcp_studio_storage::proxy_hub::ProxyAuthMethod {
                    method: "oauth".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now,
                }],
                now,
            )
            .unwrap();
            px
        };

        let started = state
            .control
            .proxy_hub
            .start(&state, &px.id, true, now)
            .await
            .unwrap();
        let port = started.actual_port;

        // 1. OPTIONS preflight for allowed vs foreign origin on OAuth discovery & DCR routes
        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-authorization-server",
            "/oauth/register",
            "/oauth/token",
        ] {
            let url_ok = local_url(port, path);
            let (status_ok, acao_ok) = tokio::task::spawn_blocking(move || {
                let r = ureq::request("OPTIONS", &url_ok)
                    .set("origin", "https://inspector.example")
                    .call()
                    .unwrap();
                (
                    r.status(),
                    r.header("access-control-allow-origin").map(str::to_string),
                )
            })
            .await
            .unwrap();
            assert_eq!(status_ok, 204, "path={path}");
            assert_eq!(acao_ok.as_deref(), Some("https://inspector.example"));

            let url_bad = local_url(port, path);
            let status_bad = tokio::task::spawn_blocking(move || {
                match ureq::request("OPTIONS", &url_bad)
                    .set("origin", "https://evil.example")
                    .call()
                {
                    Ok(r) => r.status(),
                    Err(ureq::Error::Status(code, _)) => code,
                    Err(e) => panic!("unexpected error: {e}"),
                }
            })
            .await
            .unwrap();
            assert_eq!(status_bad, 403, "path={path}");
        }

        // 2. GET /.well-known/oauth-authorization-server returns 200 with CORS header
        let url_as = local_url(port, "/.well-known/oauth-authorization-server");
        let (status_as, acao_as, body_as) = tokio::task::spawn_blocking(move || {
            let r = ureq::get(&url_as)
                .set("origin", "https://inspector.example")
                .call()
                .unwrap();
            let status = r.status();
            let acao = r.header("access-control-allow-origin").map(str::to_string);
            let body: Value = serde_json::from_str(&r.into_string().unwrap()).unwrap();
            (status, acao, body)
        })
        .await
        .unwrap();
        assert_eq!(status_as, 200);
        assert_eq!(acao_as.as_deref(), Some("https://inspector.example"));
        assert!(body_as["registration_endpoint"].as_str().is_some());

        state.control.proxy_hub.stop_all(&state, now + 1);
    }

    #[tokio::test]
    async fn f28_proxy_edge_oauth_single_session_24h_ttl_5h_refresh_and_rollover() {
        use sha2::{Digest, Sha256};

        fn b64url_nopad(input: &[u8]) -> String {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
            for chunk in input.chunks(3) {
                let b0 = chunk[0];
                let b1 = *chunk.get(1).unwrap_or(&0);
                let b2 = *chunk.get(2).unwrap_or(&0);
                out.push(TABLE[(b0 >> 2) as usize] as char);
                out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                if chunk.len() > 1 {
                    out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                }
                if chunk.len() > 2 {
                    out.push(TABLE[(b2 & 0x3f) as usize] as char);
                }
            }
            out
        }

        let state = test_state();
        let (mock_port, _mock_stop) = spawn_mock_serena().await;
        let now = now_ms();

        let (px, uid) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let uid = mcp_studio_storage::accounts::create_user(
                db.conn(),
                "f28_px_user",
                "F28 Proxy User",
                "hash",
                now,
            )
            .unwrap()
            .id;
            let px = repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("f28-px-ss".into()),
                    title: "F28 Proxy Single Session".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: local_url(mock_port, "/mcp"),
                    transport: "streamable".into(),
                    timeout_ms: 5000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            repo::set_auth_methods(
                db.conn(),
                &px.id,
                &[ProxyAuthMethod {
                    method: "oauth".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now,
                }],
                now,
            )
            .unwrap();
            (px, uid)
        };

        let started = state
            .control
            .proxy_hub
            .start(&state, &px.id, true, now)
            .await
            .unwrap();
        let port = started.actual_port;
        let base = proxy_resource_base(&state, &px.id);
        let cb_uri = format!("{}://127.0.0.1:4321/cb", "http");

        let client_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let cli = repo::create_dynamic_client(
                db.conn(),
                &mcp_studio_storage::auth::NewDynamicOAuthClient {
                    workspace_id: &px.id,
                    client_name: "F28 Proxy Edge Client",
                    redirect_uris: std::slice::from_ref(&cb_uri),
                    grant_types: &[
                        "authorization_code".to_string(),
                        "refresh_token".to_string(),
                    ],
                    response_types: &["code".to_string()],
                    token_endpoint_auth_method: "none",
                    client_secret_hash: None,
                    scopes: &[],
                    now,
                },
            )
            .unwrap();
            mcp_studio_storage::auth::upsert_remembered_consent(
                db.conn(),
                &mcp_studio_storage::auth::UpsertRememberedConsent {
                    target_kind: "proxy",
                    target_id: &px.id,
                    user_id: uid,
                    client_id: &cli.client_id,
                    redirect_uri: &cb_uri,
                    resource: &base,
                    scopes: &[],
                    single_session: true,
                    now,
                },
            )
            .unwrap();
            cli.client_id
        };

        let mint_proxy_token = |single_session: bool, verifier: &str| {
            let state = state.clone();
            let px_id = px.id.clone();
            let client_id = client_id.clone();
            let cb_uri = cb_uri.clone();
            let base = base.clone();
            let verifier = verifier.to_string();
            async move {
                let code = mcp_studio_storage::accounts::new_token();
                let challenge = b64url_nopad(&Sha256::digest(verifier.as_bytes()));
                let ts = now_ms();
                {
                    let db = mcp_studio_core::lock(&state.runtime.db);
                    repo::store_auth_code(
                        db.conn(),
                        &mcp_studio_storage::auth::NewAuthCode {
                            raw_code: &code,
                            workspace_id: &px_id,
                            client_id: &client_id,
                            user_id: uid,
                            redirect_uri: &cb_uri,
                            code_challenge: &challenge,
                            code_challenge_method: "S256",
                            scopes: &[],
                            resource: Some(&base),
                            single_session,
                            expires_at: ts + 600_000,
                            now: ts,
                            pepper: &state.runtime.token_pepper,
                        },
                    )
                    .unwrap();
                }
                let tok_url = local_url(port, "/oauth/token");
                let form_body = format!(
                    "grant_type=authorization_code&code={code}&code_verifier={verifier}&client_id={client_id}"
                );
                let resp_json: Value = tokio::task::spawn_blocking(move || {
                    let r = ureq::post(&tok_url)
                        .set("content-type", "application/x-www-form-urlencoded")
                        .send_string(&form_body)
                        .unwrap();
                    assert_eq!(r.status(), 200);
                    serde_json::from_str(&r.into_string().unwrap()).unwrap()
                })
                .await
                .unwrap();
                resp_json["access_token"].as_str().unwrap().to_string()
            }
        };

        let send_proxy_rpc = |tok: String| async move {
            let url = local_url(port, "/mcp");
            tokio::task::spawn_blocking(move || {
                let r = ureq::post(&url)
                    .set("authorization", &format!("Bearer {tok}"))
                    .set("content-type", "application/json")
                    .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
                    .unwrap();
                let st = r.status();
                let body: Value = serde_json::from_str(&r.into_string().unwrap()).unwrap();
                (st, body)
            })
            .await
            .unwrap()
        };

        // 1. Standard proxy OAuth token (single_session=false) succeeds without creating a single-session grant.
        let std_tok = mint_proxy_token(
            false,
            "f28-px-verifier-std-0123456789abcdefghijklmnopqrstuvwxyz",
        )
        .await;
        let (st_std, body_std) = send_proxy_rpc(std_tok).await;
        assert_eq!(st_std, 200);
        assert!(body_std["result"]["echo_auth"].is_null());
        let grant_subject = format!("user:{uid}:{client_id}");
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            assert!(
                mcp_studio_storage::mcp_sessions::get_single_session_grant(
                    db.conn(),
                    "proxy",
                    &px.id,
                    &grant_subject,
                )
                .unwrap()
                .is_none()
            );
        }

        // 2. Single-session proxy OAuth token creates a 24h grant and syncs remembered consent pin.
        let ss_tok = mint_proxy_token(
            true,
            "f28-px-verifier-single-0123456789abcdefghijklmnopqrstuvwxyz",
        )
        .await;
        let (st1, _) = send_proxy_rpc(ss_tok.clone()).await;
        assert_eq!(st1, 200);
        let ttl_24h = mcp_studio_storage::mcp_sessions::SINGLE_SESSION_TTL_MS;
        let five_h = mcp_studio_storage::mcp_sessions::SINGLE_SESSION_REFRESH_INTERVAL_MS;
        let g1 = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let g = mcp_studio_storage::mcp_sessions::get_single_session_grant(
                db.conn(),
                "proxy",
                &px.id,
                &grant_subject,
            )
            .unwrap()
            .expect("proxy single-session grant created");
            assert_eq!(g.expires_at, g.created_at + ttl_24h);
            let rem = mcp_studio_storage::auth::find_remembered_consent(
                db.conn(),
                "proxy",
                &px.id,
                &client_id,
                &cb_uri,
                &base,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                rem.pinned_session_id.as_deref(),
                Some(g.session_key.as_str())
            );
            g
        };

        // 3. Second request within <5h keeps exact session_key and does NOT extend expires_at.
        let (st2, _) = send_proxy_rpc(ss_tok.clone()).await;
        assert_eq!(st2, 200);
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let g2 = mcp_studio_storage::mcp_sessions::get_single_session_grant(
                db.conn(),
                "proxy",
                &px.id,
                &grant_subject,
            )
            .unwrap()
            .unwrap();
            assert_eq!(g2.session_key, g1.session_key);
            assert_eq!(g2.expires_at, g1.expires_at);
        }

        // 4. After >=5h, next request refreshes last_refreshed_at & extends expires_at by 24h.
        let old_refresh = now_ms() - five_h - 1_000;
        let old_exp = old_refresh + ttl_24h;
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute(
                    "UPDATE oauth_single_session_grants
                        SET last_refreshed_at = ?1, last_seen = ?1, expires_at = ?2
                      WHERE target_kind = 'proxy' AND target_id = ?3 AND grant_subject = ?4",
                    rusqlite::params![old_refresh, old_exp, &px.id, &grant_subject],
                )
                .unwrap();
        }
        let (st3, _) = send_proxy_rpc(ss_tok.clone()).await;
        assert_eq!(st3, 200);
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let g3 = mcp_studio_storage::mcp_sessions::get_single_session_grant(
                db.conn(),
                "proxy",
                &px.id,
                &grant_subject,
            )
            .unwrap()
            .unwrap();
            assert_eq!(g3.session_key, g1.session_key);
            assert!(g3.last_refreshed_at > old_refresh);
            assert_eq!(g3.expires_at, g3.last_refreshed_at + ttl_24h);
        }

        // 5. After >24h expiry, next request rolls over to a new 24h session_key.
        let expired_ts = now_ms() - 10_000;
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute(
                    "UPDATE oauth_single_session_grants
                        SET expires_at = ?1
                      WHERE target_kind = 'proxy' AND target_id = ?2 AND grant_subject = ?3",
                    rusqlite::params![expired_ts, &px.id, &grant_subject],
                )
                .unwrap();
        }
        let (st4, _) = send_proxy_rpc(ss_tok).await;
        assert_eq!(st4, 200);
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let g4 = mcp_studio_storage::mcp_sessions::get_single_session_grant(
                db.conn(),
                "proxy",
                &px.id,
                &grant_subject,
            )
            .unwrap()
            .unwrap();
            assert_ne!(g4.session_key, g1.session_key);
            assert_eq!(g4.expires_at, g4.created_at + ttl_24h);
        }

        state.control.proxy_hub.stop_all(&state, now_ms());
    }

    #[tokio::test]
    async fn as_d2_coordinated_tools_list_merge_json_and_sse_and_scope_gating() {
        let state = test_state();
        let now = 1_700_000_000_000i64;

        // Mock upstream serving JSON on /mcp and Streamable SSE on /mcp-sse
        let app = Router::new()
            .route(
                "/mcp",
                post(|Json(body): Json<Value>| async move {
                    let id = body.get("id").cloned().unwrap_or(json!(1));
                    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "tools/list" => json!({
                            "tools": [{ "name": "find_symbol", "description": "Upstream symbol tool" }]
                        }),
                        "tools/call" => json!({
                            "content": [{ "type": "text", "text": "upstream-ok" }],
                            "isError": false
                        }),
                        _ => json!({ "ok": true }),
                    };
                    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                }),
            )
            .route(
                "/mcp-sse",
                post(|Json(body): Json<Value>| async move {
                    let id = body.get("id").cloned().unwrap_or(json!(1));
                    let payload = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{ "name": "find_symbol_sse", "description": "SSE tool" }]
                        }
                    });
                    let sse = format!("event: message\ndata: {payload}\n\n");
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
                        .body(Body::from(sse))
                        .unwrap()
                }),
            );
        let upstream_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let (up_stop_tx, up_stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, app)
                .with_graceful_shutdown(async move {
                    match up_stop_rx.await {
                        Ok(()) | Err(_) => {}
                    }
                })
                .await;
        });

        let px = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::create_proxy(
                db.conn(),
                &NewProxyInstance {
                    slug: Some("coord-merge-px".into()),
                    title: "Coord Merge".into(),
                    description: String::new(),
                    host: LOOPBACK.into(),
                    preferred_port: None,
                    target_url: format!("{LOOPBACK}:{upstream_port}"),
                    transport: "streamable".into(),
                    timeout_ms: 10_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap()
        };

        // Enable global Agent Support config
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::agent_support::save_config(
                db.conn(),
                &state.runtime.master_key.key,
                &mcp_studio_storage::agent_support::AgentSupportConfigInput {
                    enabled: true,
                    provider: mcp_studio_storage::agent_support::PROVIDER_GITHUB_APP.into(),
                    app_id: "99001".into(),
                    installation_id: "777001".into(),
                    private_key_pem: Some(crate::agent_support::tests::TEST_PRIVATE_PEM.into()),
                    clear_private_key: false,
                    allowed_repos: vec!["five-zombie/mcp-stio".into()],
                    default_labels: vec!["agent-support".into()],
                },
                now,
            )
            .unwrap();
        }

        let started = state
            .control
            .proxy_hub
            .start(&state, &px.id, true, now)
            .await
            .unwrap();

        let post_rpc = |port: u16,
                        path: &'static str,
                        auth: Option<String>,
                        host_hdr: Option<&'static str>,
                        body: Value| async move {
            let url = local_url(port, path);
            tokio::task::spawn_blocking(move || {
                let mut req = ureq::post(&url).set("content-type", "application/json");
                if let Some(a) = auth {
                    req = req.set("authorization", &a);
                }
                if let Some(h) = host_hdr {
                    req = req.set("x-forwarded-host", h);
                }
                match req.send_string(&body.to_string()) {
                    Ok(r) => (r.status(), r.into_string().unwrap_or_default()),
                    Err(ureq::Error::Status(code, r)) => {
                        (code, r.into_string().unwrap_or_default())
                    }
                    Err(e) => panic!("request failed: {e}"),
                }
            })
            .await
            .unwrap()
        };

        // 1. Transparent mode NEVER injects agent_support.create_issue
        let (st_t, raw_t) = post_rpc(
            started.actual_port,
            "/mcp",
            None,
            None,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        )
        .await;
        assert_eq!(st_t, 200);
        let val_t: Value = serde_json::from_str(&raw_t).unwrap();
        let names_t: Vec<&str> = val_t["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names_t, vec!["find_symbol"]);

        // 2. Switch to coordinated mode (passthrough still on):
        //    Public request with passthrough MUST be rejected fail-closed with 403!
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::update_proxy(
                db.conn(),
                &px.id,
                &ProxyInstancePatch {
                    mcp_mode: Some(repo::MCP_MODE_COORDINATED.into()),
                    ..Default::default()
                },
                now + 10,
            )
            .unwrap();
        }
        let (st_pub_deny, raw_pub_deny) = post_rpc(
            started.actual_port,
            "/mcp",
            None,
            Some("proxy.example.com"),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await;
        assert_eq!(st_pub_deny, 403);
        assert!(raw_pub_deny.contains("coordinated_requires_edge_auth"));

        // 3. Switch to Edge Bearer auth with 2 tokens: one upstream-only (no scopes), one with gh:write.
        let (tok_plain, tok_scoped) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            repo::set_auth_methods(
                db.conn(),
                &px.id,
                &[ProxyAuthMethod {
                    method: "bearer".into(),
                    applies_to: "all".into(),
                    enabled: true,
                    updated_at: now + 20,
                }],
                now + 20,
            )
            .unwrap();
            let t1 = repo::create_token(
                db.conn(),
                &px.id,
                None,
                now + 21,
                &state.runtime.token_pepper,
            )
            .unwrap();
            let t2 = repo::create_token_with_scopes(
                db.conn(),
                &px.id,
                None,
                &["gh:write".into()],
                now + 22,
                &state.runtime.token_pepper,
            )
            .unwrap();
            (t1.plaintext, t2.plaintext)
        };

        // 3a. Upstream-only Bearer token does NOT see agent_support.create_issue in tools/list
        //     and gets 403 insufficient_scope on tools/call agent_support.create_issue.
        let (st_no_scope, raw_no_scope) = post_rpc(
            started.actual_port,
            "/mcp",
            Some(format!("Bearer {tok_plain}")),
            None,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        )
        .await;
        assert_eq!(st_no_scope, 200);
        let val_no_scope: Value = serde_json::from_str(&raw_no_scope).unwrap();
        let names_no_scope: Vec<&str> = val_no_scope["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names_no_scope, vec!["find_symbol"]);

        let (st_call_deny, raw_call_deny) = post_rpc(
            started.actual_port,
            "/mcp",
            Some(format!("Bearer {tok_plain}")),
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "agent_support.create_issue", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(st_call_deny, 403);
        assert!(raw_call_deny.contains("insufficient_scope"));

        // 3b. Scoped Bearer token (gh:write) gets merged tools/list on BOTH JSON and SSE endpoints!
        let (st_json, raw_json) = post_rpc(
            started.actual_port,
            "/mcp",
            Some(format!("Bearer {tok_scoped}")),
            None,
            json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }),
        )
        .await;
        assert_eq!(st_json, 200);
        let val_json: Value = serde_json::from_str(&raw_json).unwrap();
        let names_json: Vec<&str> = val_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            names_json,
            vec!["find_symbol", "agent_support.create_issue"]
        );

        let (st_sse, raw_sse) = post_rpc(
            started.actual_port,
            "/mcp-sse",
            Some(format!("Bearer {tok_scoped}")),
            None,
            json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
        )
        .await;
        assert_eq!(st_sse, 200);
        assert!(raw_sse.contains("event: message"));
        assert!(raw_sse.contains("find_symbol_sse"));
        assert!(raw_sse.contains("agent_support.create_issue"));

        // 3c. Disabling global Agent Support removes agent_support.create_issue from tools/list.
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::agent_support::save_config(
                db.conn(),
                &state.runtime.master_key.key,
                &mcp_studio_storage::agent_support::AgentSupportConfigInput {
                    enabled: false,
                    provider: mcp_studio_storage::agent_support::PROVIDER_GITHUB_APP.into(),
                    app_id: "99001".into(),
                    installation_id: "777001".into(),
                    private_key_pem: None,
                    clear_private_key: false,
                    allowed_repos: vec!["five-zombie/mcp-stio".into()],
                    default_labels: vec!["agent-support".into()],
                },
                now + 30,
            )
            .unwrap();
        }
        let (st_off, raw_off) = post_rpc(
            started.actual_port,
            "/mcp",
            Some(format!("Bearer {tok_scoped}")),
            None,
            json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" }),
        )
        .await;
        assert_eq!(st_off, 200);
        let val_off: Value = serde_json::from_str(&raw_off).unwrap();
        let names_off: Vec<&str> = val_off["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names_off, vec!["find_symbol"]);

        state.control.proxy_hub.stop_all(&state, now_ms());
        let _ = up_stop_tx.send(());
    }

    #[tokio::test]
    async fn as_d2_coordinated_tools_call_local_intercept_rate_limit_and_audit() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let state = test_state();
        let now = 1_700_000_000_000i64;
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let up_counter = Arc::clone(&upstream_calls);

        // Mock upstream MCP server counting requests
        let upstream_app = Router::new().route(
            "/mcp",
            post(move |Json(body): Json<Value>| {
                let c = Arc::clone(&up_counter);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    let id = body.get("id").cloned().unwrap_or(json!(1));
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "content": [{ "type": "text", "text": "upstream-handled" }] }
                    }))
                }
            }),
        );
        let up_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let (up_stop_tx, up_stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(up_listener, upstream_app)
                .with_graceful_shutdown(async move {
                    match up_stop_rx.await {
                        Ok(()) | Err(_) => {}
                    }
                })
                .await;
        });

        // Mock GitHub API server recording created issue payloads
        let gh_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
        let gh_bodies_srv = Arc::clone(&gh_bodies);
        let gh_app = Router::new()
            .route(
                "/app/installations/777001/access_tokens",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "token": "ghs_proxy_coord_mock_token",
                            "expires_at": "2099-01-01T00:00:00Z"
                        })),
                    )
                }),
            )
            .route(
                "/repos/five-zombie/mcp-stio/issues",
                post(move |Json(body): Json<Value>| {
                    let store = Arc::clone(&gh_bodies_srv);
                    async move {
                        let num = {
                            let mut g = store.lock().unwrap();
                            g.push(body);
                            g.len() as u64 + 100
                        };
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "number": num,
                                "html_url": format!("https://github.com/five-zombie/mcp-stio/issues/{num}"),
                                "user": { "login": "mcp-studio-bot[bot]" }
                            })),
                        )
                    }
                }),
            );
        let gh_listener = TcpListener::bind(format!("{LOOPBACK}:0")).await.unwrap();
        let gh_port = gh_listener.local_addr().unwrap().port();
        let (gh_stop_tx, gh_stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(gh_listener, gh_app)
                .with_graceful_shutdown(async move {
                    match gh_stop_rx.await {
                        Ok(()) | Err(_) => {}
                    }
                })
                .await;
        });
        *mcp_studio_core::lock(&state.runtime.github_api_test_endpoint) = Some((
            format!("http://{LOOPBACK}:{gh_port}"),
            SsrfPolicy {
                allow_private_dev: true,
            },
        ));

        // Configure global Agent Support + 2 coordinated proxies (to verify rate-limit isolation)
        let (px_a, tok_a, px_b, tok_b) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::agent_support::save_config(
                db.conn(),
                &state.runtime.master_key.key,
                &mcp_studio_storage::agent_support::AgentSupportConfigInput {
                    enabled: true,
                    provider: mcp_studio_storage::agent_support::PROVIDER_GITHUB_APP.into(),
                    app_id: "99001".into(),
                    installation_id: "777001".into(),
                    private_key_pem: Some(crate::agent_support::tests::TEST_PRIVATE_PEM.into()),
                    clear_private_key: false,
                    allowed_repos: vec!["five-zombie/mcp-stio".into()],
                    default_labels: vec!["agent-support".into()],
                },
                now,
            )
            .unwrap();

            let make_px = |slug: &str, title: &str| {
                let p = repo::create_proxy(
                    db.conn(),
                    &NewProxyInstance {
                        slug: Some(slug.into()),
                        title: title.into(),
                        description: String::new(),
                        host: LOOPBACK.into(),
                        preferred_port: None,
                        target_url: format!("{LOOPBACK}:{up_port}"),
                        transport: "streamable".into(),
                        timeout_ms: 10_000,
                        allow_localhost_target: true,
                        auto_start: false,
                    },
                    now,
                )
                .unwrap();
                let p = repo::update_proxy(
                    db.conn(),
                    &p.id,
                    &ProxyInstancePatch {
                        mcp_mode: Some(repo::MCP_MODE_COORDINATED.into()),
                        ..Default::default()
                    },
                    now + 1,
                )
                .unwrap();
                repo::set_auth_methods(
                    db.conn(),
                    &p.id,
                    &[ProxyAuthMethod {
                        method: "bearer".into(),
                        applies_to: "all".into(),
                        enabled: true,
                        updated_at: now + 2,
                    }],
                    now + 2,
                )
                .unwrap();
                let tok = repo::create_token_with_scopes(
                    db.conn(),
                    &p.id,
                    None,
                    &["agent_support:write".into()],
                    now + 3,
                    &state.runtime.token_pepper,
                )
                .unwrap();
                (p, tok.plaintext)
            };
            let (pa, ta) = make_px("serena-coord", "Serena Coordinated");
            let (pb, tb) = make_px("other-coord", "Other Coordinated");
            (pa, ta, pb, tb)
        };

        let started_a = state
            .control
            .proxy_hub
            .start(&state, &px_a.id, true, now)
            .await
            .unwrap();
        let started_b = state
            .control
            .proxy_hub
            .start(&state, &px_b.id, true, now)
            .await
            .unwrap();

        let call_proxy = |port: u16, token: String, payload: Value| async move {
            let url = local_url(port, "/mcp");
            tokio::task::spawn_blocking(move || {
                let r = ureq::post(&url)
                    .set("authorization", &format!("Bearer {token}"))
                    .set("content-type", "application/json")
                    .send_string(&payload.to_string())
                    .unwrap();
                serde_json::from_str::<Value>(&r.into_string().unwrap()).unwrap()
            })
            .await
            .unwrap()
        };

        // 1. Missing explicit `repo` is rejected locally without touching upstream
        let err_missing_repo = call_proxy(
            started_a.actual_port,
            tok_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "agent_support.create_issue",
                    "arguments": {
                        "agent_name": "Antigravity",
                        "agent_model": "Gemini 4 Neon",
                        "title": "Missing repo test",
                        "body": "Should fail because repo is required on proxy"
                    }
                }
            }),
        )
        .await;
        assert_eq!(err_missing_repo["error"]["data"]["code"], "invalid_params");
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

        // 2. Disallowed repo is rejected locally without touching upstream
        let err_bad_repo = call_proxy(
            started_a.actual_port,
            tok_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "agent_support.create_issue",
                    "arguments": {
                        "agent_name": "Antigravity",
                        "agent_model": "Gemini 4 Neon",
                        "repo": "evil/repo",
                        "title": "Bad repo test",
                        "body": "Should fail allowlist"
                    }
                }
            }),
        )
        .await;
        assert_eq!(err_bad_repo["error"]["data"]["code"], "repo_not_allowed");
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

        // 3. Valid call executes locally against mock GitHub API (zero upstream calls!)
        let ok_resp = call_proxy(
            started_a.actual_port,
            tok_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "agent_support.create_issue",
                    "arguments": {
                        "agent_name": "Antigravity",
                        "agent_model": "Gemini 4 Neon",
                        "repo": "five-zombie/mcp-stio",
                        "title": "Proxy coordinated bug report",
                        "body": "Observed proxy issue",
                        "labels": ["bug"]
                    }
                }
            }),
        )
        .await;
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);
        let text_out = ok_resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed_out: Value = serde_json::from_str(text_out).unwrap();
        assert_eq!(parsed_out["issue_number"], 101);
        assert_eq!(parsed_out["author_login"], "mcp-studio-bot[bot]");
        assert_eq!(parsed_out["labels"], json!(["agent-support", "bug"]));

        // Check GitHub issue payload attribution includes proxy title & slug
        {
            let recorded = gh_bodies.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            let body_sent = recorded[0]["body"].as_str().unwrap();
            assert!(body_sent.contains("Proxy: Serena Coordinated (serena-coord)"));
            assert!(body_sent.contains("Antigravity"));
            assert!(body_sent.contains("Gemini 4 Neon"));
        }

        // Check secret-free audit log entry with proxy metadata
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let meta: String = db
                .conn()
                .query_row(
                    "SELECT metadata_json FROM audit_log WHERE action = 'agent_support.create_issue' ORDER BY created_at DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(meta.contains(&px_a.id));
            assert!(meta.contains("serena-coord"));
            assert!(!meta.contains("ghs_proxy_coord_mock_token"));
            assert!(!meta.contains("BEGIN PRIVATE KEY"));
        }

        // 4. Upstream tool still forwards cleanly to upstream server
        let up_resp = call_proxy(
            started_a.actual_port,
            tok_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": { "name": "find_symbol", "arguments": { "query": "foo" } }
            }),
        )
        .await;
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);
        assert_eq!(up_resp["result"]["content"][0]["text"], "upstream-handled");

        // 5. Exhaust Proxy A's rate limit (remaining 9 of 10), confirm Proxy A is rate_limited
        //    while Proxy B remains completely unaffected (`proxy:{proxy_id}` isolation).
        for idx in 0..9 {
            let r = call_proxy(
                started_a.actual_port,
                tok_a.clone(),
                json!({
                    "jsonrpc": "2.0",
                    "id": 100 + idx,
                    "method": "tools/call",
                    "params": {
                        "name": "agent_support.create_issue",
                        "arguments": {
                            "agent_name": "Antigravity",
                            "agent_model": "Gemini 4 Neon",
                            "repo": "five-zombie/mcp-stio",
                            "title": format!("Rate limit test {idx}"),
                            "body": "Body"
                        }
                    }
                }),
            )
            .await;
            assert!(r.get("result").is_some(), "expected ok on call {idx}: {r}");
        }
        let limited = call_proxy(
            started_a.actual_port,
            tok_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 200,
                "method": "tools/call",
                "params": {
                    "name": "agent_support.create_issue",
                    "arguments": {
                        "agent_name": "Antigravity",
                        "agent_model": "Gemini 4 Neon",
                        "repo": "five-zombie/mcp-stio",
                        "title": "Should be limited",
                        "body": "Body"
                    }
                }
            }),
        )
        .await;
        assert_eq!(limited["error"]["data"]["code"], "rate_limited");

        let proxy_b_ok = call_proxy(
            started_b.actual_port,
            tok_b,
            json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "agent_support.create_issue",
                    "arguments": {
                        "agent_name": "Antigravity",
                        "agent_model": "Gemini 4 Neon",
                        "repo": "five-zombie/mcp-stio",
                        "title": "Proxy B isolated",
                        "body": "Body"
                    }
                }
            }),
        )
        .await;
        assert!(
            proxy_b_ok.get("result").is_some(),
            "proxy B must not share proxy A rate limit: {proxy_b_ok}"
        );

        state.control.proxy_hub.stop_all(&state, now_ms());
        let _ = up_stop_tx.send(());
        let _ = gh_stop_tx.send(());
    }

    #[tokio::test]
    async fn sse_merger_stops_immediately_on_client_disconnect() {
        let (upstream_tx, upstream_rx) =
            mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(8);
        let mut downstream_rx = spawn_sse_tools_list_merger(
            upstream_rx,
            json!({ "name": "agent_support.create_issue" }),
        );

        // First SSE frame is merged and delivered to the connected downstream client.
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "tools": [{ "name": "find_symbol" }] }
        });
        let frame = format!("event: message\ndata: {payload}\n\n");
        upstream_tx
            .send(Ok(axum::body::Bytes::from(frame)))
            .await
            .unwrap();
        let first = downstream_rx.recv().await.unwrap().unwrap();
        let first_text = std::str::from_utf8(&first).unwrap();
        assert!(first_text.contains("agent_support.create_issue"));

        // Simulate client disconnect by dropping the downstream receiver while upstream is idle.
        drop(downstream_rx);

        // The merger task must observe `tx.closed()` immediately and drop `upstream_rx`.
        tokio::time::timeout(Duration::from_millis(250), upstream_tx.closed())
            .await
            .expect("SSE merger must drop upstream_rx promptly when client disconnects");
        assert!(
            upstream_tx
                .send(Ok(axum::body::Bytes::from("data: ping\n\n")))
                .await
                .is_err()
        );
    }
}
