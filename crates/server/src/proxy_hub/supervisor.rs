//! Proxy Hub listener and tunnel lifecycle supervisor (`ProxyHubSupervisor`).

use std::collections::HashMap;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::config;
use crate::http::SharedState;
use crate::logging::{field, int_field};
use crate::tunnel;
use mcp_studio_core::proxy::{SsrfPolicy, validate_upstream_url};
use mcp_studio_storage::proxy_hub::{self as repo, ProxyRuntime, SECRET_TUNNEL_TOKEN};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::workspaces;

use super::proxy_app;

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
