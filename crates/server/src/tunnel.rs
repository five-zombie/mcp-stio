//! Per-workspace tunnel supervisor (F5: T-5.2, T-5.3, T-5.4, T-5.5;
//! features/tunnel-domain.md).
//!
//! Providers:
//! - `cloudflare`: supervises `cloudflared tunnel run` with the token from the
//!   `TUNNEL_TOKEN` env (never passed through CLI arguments / logs).
//! - `ngrok`: supervises `ngrok http <host>:<port>` with optional `--domain` and `NGROK_AUTHTOKEN` env.
//! - `tailscale`: supervises `tailscale funnel --bg=false <port>` for Tailscale Funnel ingress.
//! - `bore`: supervises `bore local <port> --to <server>` with optional `BORE_SECRET` env.
//! - `generic`: runs a command template (`{host}`, `{port}`, `{hostname}`).
//! - `external`: ingress is managed externally; the supervisor tracks
//!   `running`/`degraded` status following the local listener condition without a child process.
//! - `none`: no public ingress.
//!
//! Locked security rules:
//! - Workspace `auth_mode == "none"` is ALWAYS rejected for starting a tunnel
//!   (`public_requires_auth`).
//! - Tunnel alive while the local listener is down → status `degraded`.
//! - Restarting the tunnel never disconnects the local listener.

use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnels::{self, TunnelConfig, TunnelRuntime};
use mcp_studio_storage::workspaces;

pub const TUNNEL_SECRET_NAME: &str = "token";

struct ActiveTunnel {
    child: Option<Child>,
    reconnects: u32,
}

#[derive(Default)]
pub struct TunnelSupervisor {
    active: Mutex<HashMap<String, ActiveTunnel>>,
    cloudflared_bin: Option<std::path::PathBuf>,
}

impl TunnelSupervisor {
    pub fn new(cloudflared_bin: Option<std::path::PathBuf>) -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            cloudflared_bin,
        }
    }

    pub(crate) fn resolve_cloudflared_binary(&self) -> Option<String> {
        if let Some(ref custom) = self.cloudflared_bin {
            if let Ok(meta) = std::fs::metadata(custom)
                && meta.is_file()
                && is_executable_file(&meta)
            {
                return Some(custom.to_string_lossy().into_owned());
            }
            return None;
        }
        find_cloudflared_binary()
    }
}

impl Drop for TunnelSupervisor {
    fn drop(&mut self) {
        let mut g = mcp_studio_core::lock(&self.active);
        for (_, mut act) in g.drain() {
            if let Some(mut ch) = act.child.take() {
                // Best-effort cleanup on shutdown so no zombie process is left behind.
                // Best-effort kill + reap of supervised tunnel child process on stop/drop.
                mcp_studio_core::terminate_child(&mut ch);
            }
        }
    }
}

#[derive(Debug)]
pub struct TunnelStartOutcome {
    pub runtime_status: String,
    pub dns_status: String,
    pub provider: String,
}

#[derive(Debug)]
pub struct TunnelActionError {
    pub code: &'static str,
    pub message: String,
}

impl TunnelActionError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyOutcome {
    pub dns_status: String,
    pub resolved_ips: Vec<String>,
    pub public_reachable: Option<bool>,
    pub health_status: String,
    pub health_detail: String,
    pub instructions: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CloudflaredProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    /// `"service"`, `"cli"`, or `"mcp_studio"`
    pub source: String,
    pub listening_ports: Vec<u16>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CloudflaredStartupService {
    pub configured: bool,
    pub enabled: bool,
    pub active: bool,
    pub manager: Option<String>,
    pub unit_path: Option<String>,
    /// `"token"` or `"config_file"` (the token value is never exposed)
    pub run_mode: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CloudflaredProbe {
    pub installed: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub listening: bool,
    pub listening_ports: Vec<u16>,
    pub cli_running: bool,
    pub service_running: bool,
    pub any_running: bool,
    pub processes: Vec<CloudflaredProcessInfo>,
    pub startup_service: CloudflaredStartupService,
}

impl TunnelSupervisor {
    pub fn reconnect_count(&self, workspace_id: &str) -> u32 {
        let g = mcp_studio_core::lock(&self.active);
        g.get(workspace_id).map(|a| a.reconnects).unwrap_or(0)
    }

    /// Check the `cloudflared` status on the local host:
    /// 1) whether the binary is installed,
    /// 2) whether it is already running/listening (via manual CLI, background service, or MCP Studio),
    /// 3) whether it is configured as a startup on-boot supervisor (systemd / launchd).
    pub fn probe_cloudflared(&self) -> CloudflaredProbe {
        let managed_pids: std::collections::HashSet<u32> = {
            let g = mcp_studio_core::lock(&self.active);
            g.values()
                .filter_map(|a| a.child.as_ref().map(Child::id))
                .collect()
        };

        let binary_path = self.resolve_cloudflared_binary();
        let installed = binary_path.is_some();
        let version = binary_path.as_deref().and_then(read_cloudflared_version);

        let mut startup_service = detect_cloudflared_startup_service();
        let processes = scan_cloudflared_processes(&managed_pids);

        let service_running =
            processes.iter().any(|p| p.source == "service") || is_systemd_cloudflared_active();
        startup_service.active = service_running;

        let cli_running = processes.iter().any(|p| p.source == "cli");
        let any_running = !processes.is_empty() || service_running;

        let mut listening_ports: Vec<u16> = processes
            .iter()
            .flat_map(|p| p.listening_ports.iter().copied())
            .collect();
        listening_ports.sort_unstable();
        listening_ports.dedup();
        let listening = !listening_ports.is_empty();

        CloudflaredProbe {
            installed,
            binary_path,
            version,
            listening,
            listening_ports,
            cli_running,
            service_running,
            any_running,
            processes,
            startup_service,
        }
    }

    /// Start the tunnel for a workspace. Rejects `auth_mode == "none"`.
    pub fn start(
        &self,
        state: &SharedState,
        workspace_id: &str,
        now: i64,
    ) -> Result<TunnelStartOutcome, TunnelActionError> {
        let (ws, cfg, token) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let ws = workspaces::get(db.conn(), workspace_id)
                .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| TunnelActionError::new("not_found", "workspace not found"))?;
            let cfg = tunnels::get_config(db.conn(), workspace_id)
                .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    TunnelActionError::new("tunnel_unavailable", "tunnel is not configured")
                })?;
            let tok = secrets::get_secret(
                db.conn(),
                &state.runtime.master_key.key,
                SecretOwnerType::Tunnel,
                workspace_id,
                TUNNEL_SECRET_NAME,
            )
            .map_err(|e| {
                TunnelActionError::new("secret_error", format!("failed to read tunnel token: {e}"))
            })?
            .and_then(|z| String::from_utf8(z.to_vec()).ok());
            (ws, cfg, tok)
        };

        // Hard rule: a workspace must have at least one public-capable auth method (bearer/oauth).
        let allows_public = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::auth::workspace_allows_public_auth(conn.conn(), workspace_id)
                .map_err(|e| {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to evaluate workspace public auth policy",
                        &[
                            crate::logging::field("workspace_id", workspace_id),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                    TunnelActionError::new(
                        "db_error",
                        format!("failed to evaluate workspace public auth policy: {e}"),
                    )
                })?
        };
        if !allows_public {
            return Err(TunnelActionError::new(
                "public_requires_auth",
                "a workspace with no public-capable auth method (bearer/oauth) cannot be exposed publicly",
            ));
        }

        if cfg.provider == "none" {
            return Err(TunnelActionError::new(
                "tunnel_unavailable",
                "tunnel provider is still 'none'",
            ));
        }

        let listener_running = state.control.supervisor.is_running(workspace_id);
        let target_port = state
            .control
            .supervisor
            .actual_port(workspace_id)
            .or_else(|| ws.preferred_port.map(|p| p as u16))
            .unwrap_or(0);

        let child = match cfg.provider.as_str() {
            "external" => None,
            "cloudflare" => {
                if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
                    // The token is supplied through the `TUNNEL_TOKEN` env, not a CLI argument, so
                    // it does not show up in `ps` or logs.
                    let cf_bin = self
                        .cloudflared_bin
                        .as_deref()
                        .map(|p| p.as_os_str().to_os_string())
                        .or_else(|| self.resolve_cloudflared_binary().map(Into::into))
                        .unwrap_or_else(|| std::ffi::OsString::from("cloudflared"));
                    let mut cmd = Command::new(cf_bin);
                    cmd.args(["tunnel", "--no-autoupdate", "run"])
                        .env("TUNNEL_TOKEN", tok)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    let ch = cmd.spawn().map_err(|e| {
                        let msg = format!("failed to run cloudflared: {e}");
                        self.write_error(state, workspace_id, &msg, now);
                        TunnelActionError::new("tunnel_unavailable", msg)
                    })?;
                    Some(ch)
                } else {
                    let probe = self.probe_cloudflared();
                    if probe.any_running {
                        // cloudflared is already running via the startup service or CLI;
                        // use the existing daemon without spawning a duplicate process.
                        None
                    } else {
                        self.write_error(
                            state,
                            workspace_id,
                            "cloudflared is not running and TUNNEL_TOKEN is not set",
                            now,
                        );
                        return Err(TunnelActionError::new(
                            "secret_missing",
                            "cloudflared is not running on the system; set TUNNEL_TOKEN or start the cloudflared service/CLI first",
                        ));
                    }
                }
            }
            "generic" => {
                let tmpl = cfg
                    .command
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        self.write_error(
                            state,
                            workspace_id,
                            "generic provider command is empty",
                            now,
                        );
                        TunnelActionError::new(
                            "invalid_config",
                            "the command field is required for the generic provider",
                        )
                    })?;
                let (prog, args) = parse_generic_command(
                    tmpl,
                    &ws.host,
                    target_port,
                    cfg.hostname.as_deref().unwrap_or(""),
                )
                .inspect_err(|e| {
                    self.write_error(state, workspace_id, &e.message, now);
                })?;
                let mut cmd = Command::new(&prog);
                cmd.args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let ch = cmd.spawn().map_err(|e| {
                    let msg = format!("failed to run the tunnel command: {e}");
                    self.write_error(state, workspace_id, &msg, now);
                    TunnelActionError::new("tunnel_unavailable", msg)
                })?;
                Some(ch)
            }
            "ngrok" | "tailscale" | "bore" => {
                let spec = build_provider_command(&cfg, &ws.host, target_port, token.as_deref())
                    .inspect_err(|e| {
                        self.write_error(state, workspace_id, &e.message, now);
                    })?;
                let mut cmd = Command::new(&spec.program);
                cmd.args(&spec.args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                for (k, v) in &spec.env {
                    cmd.env(k, v);
                }
                let ch = cmd.spawn().map_err(|e| {
                    let msg = format!("failed to run {} tunnel: {e}", cfg.provider);
                    self.write_error(state, workspace_id, &msg, now);
                    TunnelActionError::new("tunnel_unavailable", msg)
                })?;
                Some(ch)
            }
            _ => {
                return Err(TunnelActionError::new(
                    "invalid_config",
                    "unknown tunnel provider",
                ));
            }
        };

        // The tunnel may be alive without a local listener, but its status is `degraded`.
        let runtime_status = if listener_running {
            "running"
        } else {
            "degraded"
        };
        let dns_status = cfg
            .hostname
            .as_deref()
            .map(check_dns_status)
            .map(|(st, _)| st)
            .unwrap_or_else(|| "pending".to_string());

        {
            let mut g = mcp_studio_core::lock(&self.active);
            let prev_reconn = g
                .get(workspace_id)
                .map(|a| a.reconnects.saturating_add(1))
                .unwrap_or(0);
            if let Some(mut old) = g.remove(workspace_id)
                && let Some(mut ch) = old.child.take()
            {
                // Best-effort cleanup of replaced tunnel child process to avoid zombies.
                // Best-effort kill + reap of supervised tunnel child process on stop/drop.
                mcp_studio_core::terminate_child(&mut ch);
            }
            g.insert(
                workspace_id.to_string(),
                ActiveTunnel {
                    child,
                    reconnects: prev_reconn,
                },
            );
        }

        self.write_runtime(
            state,
            TunnelRuntime {
                workspace_id: workspace_id.to_string(),
                runtime_status: runtime_status.to_string(),
                dns_status: dns_status.clone(),
                last_checked_at: Some(now),
                last_error: if listener_running {
                    None
                } else {
                    Some("local listener is not running".into())
                },
                updated_at: now,
            },
        );

        state.control.logger.info(
            "workspace tunnel active",
            &[
                field("workspace_id", workspace_id),
                field("workspace", &ws.slug),
                field("provider", &cfg.provider),
                field("status", runtime_status),
            ],
        );

        Ok(TunnelStartOutcome {
            runtime_status: runtime_status.to_string(),
            dns_status,
            provider: cfg.provider,
        })
    }

    /// Stop all active workspace tunnels cleanly on server shutdown (AUD-T5-02).
    pub fn stop_all(&self, state: &SharedState, now: i64) {
        let ids: Vec<String> = {
            let g = mcp_studio_core::lock(&self.active);
            g.keys().cloned().collect()
        };
        for id in ids {
            self.stop(state, &id, now);
        }
    }

    /// Stop the tunnel without stopping the local listener.
    pub fn stop(&self, state: &SharedState, workspace_id: &str, now: i64) {
        let removed = {
            let mut g = mcp_studio_core::lock(&self.active);
            g.remove(workspace_id)
        };
        if let Some(mut act) = removed
            && let Some(mut ch) = act.child.take()
        {
            // Best-effort cleanup on tunnel stop to avoid leaving a zombie process.
            // Best-effort kill + reap of supervised tunnel child process on restart/shutdown.
            mcp_studio_core::terminate_child(&mut ch);
        }
        let prev_dns = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            match tunnels::get_runtime(db.conn(), workspace_id) {
                Ok(rt) => rt.map(|r| r.dns_status).unwrap_or_else(|| "pending".into()),
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to read previous tunnel dns_status during stop",
                        &[
                            field("workspace_id", workspace_id),
                            field("error", &e.to_string()),
                        ],
                    );
                    "pending".into()
                }
            }
        };
        self.write_runtime(
            state,
            TunnelRuntime {
                workspace_id: workspace_id.to_string(),
                runtime_status: "stopped".into(),
                dns_status: prev_dns,
                last_checked_at: Some(now),
                last_error: None,
                updated_at: now,
            },
        );
    }

    /// Restart the tunnel without disconnecting the local listener.
    pub fn restart(
        &self,
        state: &SharedState,
        workspace_id: &str,
        now: i64,
    ) -> Result<TunnelStartOutcome, TunnelActionError> {
        self.stop(state, workspace_id, now);
        self.start(state, workspace_id, now)
    }

    /// Verify DNS & the public endpoint healthcheck (T-5.5).
    pub fn verify(
        &self,
        state: &SharedState,
        workspace_id: &str,
        now: i64,
    ) -> Result<VerifyOutcome, TunnelActionError> {
        let cfg = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            tunnels::get_config(db.conn(), workspace_id)
                .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    TunnelActionError::new("tunnel_unavailable", "tunnel is not configured")
                })?
        };

        let instructions = dns_instructions(&cfg);
        let (dns_status, resolved_ips) = match cfg.hostname.as_deref() {
            Some(host) if !host.is_empty() => check_dns_status(host),
            _ => ("pending".to_string(), Vec::new()),
        };

        let (public_reachable, health_status, health_detail) = if dns_status == "active"
            && let Some(pub_url) = cfg.public_url.as_deref()
        {
            let check_url = format!("{}{}", pub_url.trim_end_matches('/'), cfg.health_path);
            probe_public_health(&check_url)
        } else if cfg.hostname.as_deref().is_some_and(|h| !h.is_empty()) {
            (
                None,
                "skipped".to_string(),
                "waiting for DNS to resolve before healthcheck".to_string(),
            )
        } else {
            (
                None,
                "skipped".to_string(),
                "Hostname is not set".to_string(),
            )
        };

        let (cur_rt_status, cur_last_err) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            match tunnels::get_runtime(db.conn(), workspace_id) {
                Ok(rt) => rt
                    .map(|r| (r.runtime_status, r.last_error))
                    .unwrap_or_else(|| ("stopped".into(), None)),
                Err(e) => {
                    return Err(TunnelActionError::new("db_error", e.to_string()));
                }
            }
        };
        self.write_runtime(
            state,
            TunnelRuntime {
                workspace_id: workspace_id.to_string(),
                runtime_status: cur_rt_status,
                dns_status: dns_status.clone(),
                last_checked_at: Some(now),
                last_error: cur_last_err,
                updated_at: now,
            },
        );

        Ok(VerifyOutcome {
            dns_status,
            resolved_ips,
            public_reachable,
            health_status,
            health_detail,
            instructions,
        })
    }

    /// Verify DNS & public health for a specific domain entry in `workspace_domains` (F19: T-19.1).
    pub fn verify_domain(
        &self,
        state: &SharedState,
        workspace_id: &str,
        domain_id: &str,
        now: i64,
    ) -> Result<(tunnels::WorkspaceDomain, VerifyOutcome), TunnelActionError> {
        let (dom, cfg_opt) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let dom = tunnels::get_domain(db.conn(), workspace_id, domain_id)
                .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| TunnelActionError::new("not_found", "workspace domain not found"))?;
            let cfg = tunnels::get_config(db.conn(), workspace_id)
                .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?;
            (dom, cfg)
        };

        let mut synth_cfg = cfg_opt.unwrap_or(TunnelConfig {
            workspace_id: workspace_id.to_string(),
            provider: "external".to_string(),
            hostname: Some(dom.hostname.clone()),
            public_url: Some(dom.public_url.clone()),
            command: None,
            auto_start: false,
            health_path: "/health".to_string(),
            trusted_proxy_cidrs_json: "[]".to_string(),
            verify_public_url: false,
            cf_access_team_domain: None,
            cf_access_aud: None,
            cf_access_jwks_url: None,
            updated_at: now,
        });
        synth_cfg.hostname = Some(dom.hostname.clone());
        synth_cfg.public_url = Some(dom.public_url.clone());

        let instructions = dns_instructions(&synth_cfg);
        let (dns_status, resolved_ips) = check_dns_status(&dom.hostname);
        let (public_reachable, health_status, health_detail) = if dns_status == "active" {
            let check_url = format!(
                "{}{}",
                dom.public_url.trim_end_matches('/'),
                synth_cfg.health_path
            );
            probe_public_health(&check_url)
        } else {
            (
                None,
                "skipped".to_string(),
                "waiting for DNS to resolve before healthcheck".to_string(),
            )
        };

        let updated = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            tunnels::update_domain_verification(
                db.conn(),
                workspace_id,
                domain_id,
                &dns_status,
                &health_detail,
                now,
            )
            .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?
        };

        Ok((
            updated,
            VerifyOutcome {
                dns_status,
                resolved_ips,
                public_reachable,
                health_status,
                health_detail,
                instructions,
            },
        ))
    }

    fn write_runtime(&self, state: &SharedState, rt: TunnelRuntime) {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = tunnels::upsert_runtime(db.conn(), &rt) {
            state.control.logger.warn(
                "failed to update tunnel_runtime",
                &[
                    field("workspace_id", &rt.workspace_id),
                    field("error", &e.to_string()),
                ],
            );
        }
    }

    fn write_error(&self, state: &SharedState, workspace_id: &str, msg: &str, now: i64) {
        state.control.logger.warn(
            "workspace tunnel error",
            &[field("workspace_id", workspace_id), field("error", msg)],
        );
        self.write_runtime(
            state,
            TunnelRuntime {
                workspace_id: workspace_id.to_string(),
                runtime_status: "error".into(),
                dns_status: "pending".into(),
                last_checked_at: Some(now),
                last_error: Some(msg.to_string()),
                updated_at: now,
            },
        );
    }
}

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '{', '}', '\\', '\'', '"', '\0', '\r', '\n',
];

const FORBIDDEN_TUNNEL_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
];

fn is_valid_host_subst(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

fn is_valid_hostname_subst(hostname: &str) -> bool {
    hostname
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// Tokenize a generic tunnel command template BEFORE substituting `{host}`, `{port}`,
/// and `{hostname}` so interpolated values can never split into extra arguments.
/// Rejects shell wrappers, control characters, and shell metacharacters.
pub fn parse_generic_command(
    template: &str,
    host: &str,
    port: u16,
    hostname: &str,
) -> Result<(String, Vec<String>), TunnelActionError> {
    if !is_valid_host_subst(host) {
        return Err(TunnelActionError::new(
            "invalid_config",
            "generic tunnel host contains disallowed characters",
        ));
    }
    if !is_valid_hostname_subst(hostname) {
        return Err(TunnelActionError::new(
            "invalid_config",
            "generic tunnel hostname contains disallowed characters",
        ));
    }

    // Strip known placeholders before checking for forbidden characters so `{host}` braces pass
    // while stray `{`/`}` or shell metacharacters are rejected.
    let stripped = template
        .replace("{host}", "")
        .replace("{port}", "")
        .replace("{hostname}", "");
    if stripped.chars().any(|c| SHELL_METACHARS.contains(&c)) {
        return Err(TunnelActionError::new(
            "invalid_config",
            "generic tunnel command contains forbidden shell metacharacters or control characters",
        ));
    }

    let port_str = port.to_string();
    let tokens: Vec<String> = template
        .split_whitespace()
        .map(|tok| {
            tok.replace("{host}", host)
                .replace("{port}", &port_str)
                .replace("{hostname}", hostname)
        })
        .collect();

    let Some((prog, args)) = tokens.split_first() else {
        return Err(TunnelActionError::new(
            "invalid_config",
            "generic provider command is empty",
        ));
    };

    if prog.is_empty() || prog.starts_with('-') || prog.contains("..") {
        return Err(TunnelActionError::new(
            "invalid_config",
            "generic tunnel program name is invalid",
        ));
    }

    let base_name = std::path::Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog.as_str())
        .to_ascii_lowercase();
    if FORBIDDEN_TUNNEL_SHELLS.contains(&base_name.as_str()) {
        return Err(TunnelActionError::new(
            "invalid_config",
            "generic tunnel command must invoke the tunnel binary directly, not a shell",
        ));
    }

    Ok((prog.clone(), args.to_vec()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Sensitive credentials (e.g. `NGROK_AUTHTOKEN`, `BORE_SECRET`) are passed via env, never CLI args.
    pub env: Vec<(String, String)>,
}

/// Build the executable command and environment for `ngrok`, `tailscale`, or `bore` adapters (T-17.3).
pub fn build_provider_command(
    cfg: &TunnelConfig,
    host: &str,
    port: u16,
    token: Option<&str>,
) -> Result<ProviderCommandSpec, TunnelActionError> {
    if !is_valid_host_subst(host) {
        return Err(TunnelActionError::new(
            "invalid_config",
            "workspace host contains disallowed characters",
        ));
    }
    if port == 0 {
        return Err(TunnelActionError::new(
            "invalid_config",
            "workspace listener port must be bound or preferred_port configured before starting tunnel",
        ));
    }
    let clean_token = token.map(str::trim).filter(|s| !s.is_empty());
    let clean_hostname = cfg
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(h) = clean_hostname
        && !is_valid_hostname_subst(h)
    {
        return Err(TunnelActionError::new(
            "invalid_config",
            "tunnel hostname contains disallowed characters",
        ));
    }

    match cfg.provider.as_str() {
        "ngrok" => {
            let mut args = vec!["http".to_string(), format!("{host}:{port}")];
            if let Some(h) = clean_hostname {
                args.push(format!("--domain={h}"));
            }
            let mut env = Vec::new();
            if let Some(tok) = clean_token {
                env.push(("NGROK_AUTHTOKEN".to_string(), tok.to_string()));
            }
            Ok(ProviderCommandSpec {
                program: "ngrok".to_string(),
                args,
                env,
            })
        }
        "tailscale" => Ok(ProviderCommandSpec {
            program: "tailscale".to_string(),
            args: vec![
                "funnel".to_string(),
                "--bg=false".to_string(),
                format!("http://{host}:{port}"),
            ],
            env: Vec::new(),
        }),
        "bore" => {
            let server = clean_hostname.unwrap_or("bore.pub");
            let mut env = Vec::new();
            if let Some(tok) = clean_token {
                env.push(("BORE_SECRET".to_string(), tok.to_string()));
            }
            Ok(ProviderCommandSpec {
                program: "bore".to_string(),
                args: vec![
                    "local".to_string(),
                    port.to_string(),
                    "--to".to_string(),
                    server.to_string(),
                ],
                env,
            })
        }
        _ => Err(TunnelActionError::new(
            "invalid_config",
            "unsupported adapter provider",
        )),
    }
}

pub fn dns_instructions(cfg: &TunnelConfig) -> String {
    let host = cfg.hostname.as_deref().unwrap_or("<hostname>");
    match cfg.provider.as_str() {
        "cloudflare" => format!(
            "Add a CNAME record for {host} pointing to <tunnel-id>.cfargotunnel.com (proxied) in Cloudflare DNS."
        ),
        "ngrok" => format!(
            "Configure the reserved domain {host} in your ngrok dashboard and point its CNAME to the ngrok edge target."
        ),
        "tailscale" => format!(
            "Enable Tailscale Funnel for your tailnet node so {host} routes HTTPS traffic to the workspace port."
        ),
        "bore" => format!(
            "Ensure bore server {host} is reachable and note the assigned public port from the bore server."
        ),
        "generic" => format!(
            "Point the DNS for {host} to the generic provider endpoint and make sure the local target matches the workspace port."
        ),
        "external" => format!(
            "Point the external reverse proxy for {host} to the workspace local listener and add the proxy IP to trusted_proxy_cidrs."
        ),
        _ => "Tunnel is not active (provider: none).".to_string(),
    }
}

const MAX_TUNNEL_HEALTH_PROBE_BYTES: usize = 64 * 1024;

pub(crate) fn probe_public_health(url: &str) -> (Option<bool>, String, String) {
    match crate::outbound::http_get_text(
        url,
        std::time::Duration::from_secs(3),
        MAX_TUNNEL_HEALTH_PROBE_BYTES,
        mcp_studio_core::proxy::SsrfPolicy::default(),
    ) {
        Ok((status, _body)) => (
            Some(true),
            "healthy".to_string(),
            format!("HTTP {status} OK"),
        ),
        Err(crate::outbound::OutboundError::UnsafeUrl(reason)) => (
            Some(false),
            "unsafe_url".to_string(),
            format!("health probe blocked by SSRF guard: {reason}"),
        ),
        Err(crate::outbound::OutboundError::HttpStatus(code)) => {
            if matches!(code, 502 | 503 | 530) {
                (
                    Some(false),
                    "origin_unreachable".to_string(),
                    format!(
                        "Tunnel is active, the local origin has not responded yet (HTTP {code})"
                    ),
                )
            } else {
                (Some(false), "unhealthy".to_string(), format!("HTTP {code}"))
            }
        }
        Err(e) => (Some(false), "unreachable".to_string(), e.to_string()),
    }
}

pub(crate) fn check_dns_status(hostname: &str) -> (String, Vec<String>) {
    match (hostname, 443u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            ips.sort();
            ips.dedup();
            if ips.is_empty() {
                ("pending".to_string(), ips)
            } else {
                ("active".to_string(), ips)
            }
        }
        Err(_) => ("pending".to_string(), Vec::new()),
    }
}

pub(crate) fn find_cloudflared_binary() -> Option<String> {
    let bin_name = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(dir.join(bin_name));
        }
    }
    #[cfg(unix)]
    for fixed in [
        "/usr/local/bin/cloudflared",
        "/usr/bin/cloudflared",
        "/bin/cloudflared",
    ] {
        candidates.push(std::path::PathBuf::from(fixed));
    }
    #[cfg(target_os = "macos")]
    candidates.push(std::path::PathBuf::from("/opt/homebrew/bin/cloudflared"));

    for cand in candidates {
        if let Ok(meta) = std::fs::metadata(&cand)
            && meta.is_file()
            && is_executable_file(&meta)
        {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable_file(_meta: &std::fs::Metadata) -> bool {
    true
}

fn read_cloudflared_version(bin_path: &str) -> Option<String> {
    let out = Command::new(bin_path)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(120).collect())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn detect_cloudflared_startup_service() -> CloudflaredStartupService {
    let mut unit_candidates: Vec<(String, &'static str)> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        unit_candidates.push(("/etc/systemd/system/cloudflared.service".into(), "systemd"));
        unit_candidates.push(("/lib/systemd/system/cloudflared.service".into(), "systemd"));
        unit_candidates.push((
            "/usr/lib/systemd/system/cloudflared.service".into(),
            "systemd",
        ));
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            unit_candidates.push((
                format!("{home}/.config/systemd/user/cloudflared.service"),
                "systemd-user",
            ));
        }
    }

    #[cfg(target_os = "macos")]
    {
        unit_candidates.push((
            "/Library/LaunchDaemons/com.cloudflare.cloudflared.plist".into(),
            "launchd",
        ));
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            unit_candidates.push((
                format!("{home}/Library/LaunchAgents/com.cloudflare.cloudflared.plist"),
                "launchd-user",
            ));
        }
    }

    for (path_str, mgr) in unit_candidates {
        let p = std::path::Path::new(&path_str);
        if p.is_file() {
            let content = std::fs::read_to_string(p).unwrap_or_default();
            let run_mode = parse_unit_run_mode(&content);
            let enabled = check_service_enabled(mgr);
            return CloudflaredStartupService {
                configured: true,
                enabled,
                active: false,
                manager: Some(mgr.to_string()),
                unit_path: Some(path_str),
                run_mode,
            };
        }
    }

    CloudflaredStartupService {
        configured: false,
        enabled: false,
        active: false,
        manager: None,
        unit_path: None,
        run_mode: None,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_cloudflared_startup_service() -> CloudflaredStartupService {
    CloudflaredStartupService {
        configured: false,
        enabled: false,
        active: false,
        manager: None,
        unit_path: None,
        run_mode: None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_unit_run_mode(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("ExecStart=") {
            if trimmed.contains("--token") {
                return Some("token".to_string());
            }
            if trimmed.contains("--config") || trimmed.contains("tunnel") {
                return Some("config_file".to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn check_service_enabled(manager: &str) -> bool {
    if manager == "systemd" {
        for link in [
            "/etc/systemd/system/multi-user.target.wants/cloudflared.service",
            "/etc/systemd/system/default.target.wants/cloudflared.service",
        ] {
            if std::path::Path::new(link).exists() {
                return true;
            }
        }
        if let Ok(out) = Command::new("systemctl")
            .args(["is-enabled", "cloudflared"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            return String::from_utf8_lossy(&out.stdout).trim() == "enabled";
        }
    } else if manager == "systemd-user"
        && let Ok(home) = std::env::var("HOME")
    {
        let link = format!("{home}/.config/systemd/user/default.target.wants/cloudflared.service");
        if std::path::Path::new(&link).exists() {
            return true;
        }
    }
    false
}

#[cfg(all(not(target_os = "linux"), target_os = "macos"))]
fn check_service_enabled(_manager: &str) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn is_systemd_cloudflared_active() -> bool {
    if let Ok(out) = Command::new("systemctl")
        .args(["is-active", "cloudflared"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        return String::from_utf8_lossy(&out.stdout).trim() == "active";
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn is_systemd_cloudflared_active() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn is_cloudflared_cmdline(bytes: &[u8]) -> bool {
    let Some(first) = bytes.split(|&b| b == 0).next() else {
        return false;
    };
    match std::str::from_utf8(first) {
        Ok(argv0) => argv0 == "cloudflared" || argv0.ends_with("/cloudflared"),
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn scan_cloudflared_processes(
    managed_pids: &std::collections::HashSet<u32>,
) -> Vec<CloudflaredProcessInfo> {
    let listening_inodes = collect_listening_socket_inodes();
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let comm = std::fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let is_cf = if comm == "cloudflared" {
            true
        } else {
            match std::fs::read(proc_dir.join("cmdline")) {
                Ok(bytes) => is_cloudflared_cmdline(&bytes),
                Err(_) => false,
            }
        };
        if !is_cf {
            continue;
        }

        let ppid = read_proc_ppid(&proc_dir).unwrap_or(0);
        let cgroup = std::fs::read_to_string(proc_dir.join("cgroup")).unwrap_or_default();
        let source = if managed_pids.contains(&pid) {
            "mcp_studio"
        } else if ppid == 1 || cgroup.contains("cloudflared.service") {
            "service"
        } else {
            "cli"
        };

        let mut ports = collect_pid_listening_ports(&proc_dir, &listening_inodes);
        ports.sort_unstable();
        ports.dedup();

        out.push(CloudflaredProcessInfo {
            pid,
            ppid,
            source: source.to_string(),
            listening_ports: ports,
        });
    }
    out.sort_by_key(|p| p.pid);
    out
}

#[cfg(not(target_os = "linux"))]
fn scan_cloudflared_processes(
    managed_pids: &std::collections::HashSet<u32>,
) -> Vec<CloudflaredProcessInfo> {
    let mut out = Vec::new();
    if let Ok(resp) = Command::new("pgrep")
        .args(["-x", "cloudflared"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && resp.status.success()
    {
        for line in String::from_utf8_lossy(&resp.stdout).lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                let source = if managed_pids.contains(&pid) {
                    "mcp_studio"
                } else {
                    "cli"
                };
                out.push(CloudflaredProcessInfo {
                    pid,
                    ppid: 0,
                    source: source.to_string(),
                    listening_ports: Vec::new(),
                });
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn read_proc_ppid(proc_dir: &std::path::Path) -> Option<u32> {
    let stat = std::fs::read_to_string(proc_dir.join("stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1.trim();
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn collect_listening_socket_inodes() -> HashMap<u64, u16> {
    let mut map = HashMap::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = std::fs::read_to_string(table) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // State `0A` = TCP_LISTEN
            if cols[3] != "0A" {
                continue;
            }
            let Some((_, port_hex)) = cols[1].rsplit_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            if inode > 0 {
                map.insert(inode, port);
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn collect_pid_listening_ports(
    proc_dir: &std::path::Path,
    listening_inodes: &HashMap<u64, u16>,
) -> Vec<u16> {
    let mut ports = Vec::new();
    if listening_inodes.is_empty() {
        return ports;
    }
    let Ok(fds) = std::fs::read_dir(proc_dir.join("fd")) else {
        return ports;
    };
    for fd in fds.flatten() {
        let Ok(target) = std::fs::read_link(fd.path()) else {
            continue;
        };
        let Some(s) = target.to_str() else {
            continue;
        };
        if let Some(inner) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
            && let Ok(inode) = inner.parse::<u64>()
            && let Some(&port) = listening_inodes.get(&inode)
        {
            ports.push(port);
        }
    }
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_command_valid_substitution_and_rejection() {
        let host = std::net::Ipv4Addr::LOCALHOST.to_string();
        let (prog, args) = parse_generic_command(
            "ngrok http {host}:{port} --domain={hostname}",
            &host,
            9845,
            "mcp.example.com",
        )
        .unwrap();
        assert_eq!(prog, "ngrok");
        assert_eq!(
            args,
            vec![
                "http".to_string(),
                format!("{host}:9845"),
                "--domain=mcp.example.com".to_string(),
            ]
        );

        // Shell wrappers are rejected
        assert!(parse_generic_command("sh -c echo", &host, 9845, "").is_err());
        assert!(parse_generic_command("/bin/bash -c id", &host, 9845, "").is_err());

        // Shell metacharacters / control characters rejected
        assert!(parse_generic_command("ngrok http {port}; id", &host, 9845, "").is_err());
        assert!(parse_generic_command("ngrok http $(id)", &host, 9845, "").is_err());
        assert!(parse_generic_command("ngrok http {port}\nid", &host, 9845, "").is_err());

        // Whitespace / injection inside host or hostname rejected
        let bad_host = format!("{host} --evil");
        assert!(parse_generic_command("ngrok http {host}:{port}", &bad_host, 9845, "").is_err());
        assert!(
            parse_generic_command("ngrok http {port} --domain={hostname}", &host, 9845, "a b")
                .is_err()
        );
        assert!(parse_generic_command("../ngrok http {port}", &host, 9845, "").is_err());
    }

    #[test]
    fn custom_cloudflared_bin_missing_returns_none() {
        let sup = TunnelSupervisor::new(Some(std::path::PathBuf::from(
            "/nonexistent/path/to/cloudflared",
        )));
        assert_eq!(sup.resolve_cloudflared_binary(), None);
    }

    #[test]
    fn provider_adapters_ngrok_tailscale_bore_commands_and_validation() {
        let host = std::net::Ipv4Addr::LOCALHOST.to_string();
        let base_cfg = TunnelConfig {
            workspace_id: "ws-1".into(),
            provider: "ngrok".into(),
            hostname: Some("mcp.example.com".into()),
            public_url: Some("https://mcp.example.com".into()),
            command: None,
            auto_start: false,
            health_path: "/health".into(),
            trusted_proxy_cidrs_json: "[]".into(),
            verify_public_url: false,
            cf_access_team_domain: None,
            cf_access_aud: None,
            cf_access_jwks_url: None,
            updated_at: 0,
        };

        // ngrok passes token via NGROK_AUTHTOKEN env, never in CLI args
        let ngrok = build_provider_command(&base_cfg, &host, 9845, Some("ng-secret-1")).unwrap();
        assert_eq!(ngrok.program, "ngrok");
        assert_eq!(
            ngrok.args,
            vec![
                "http".to_string(),
                format!("{host}:9845"),
                "--domain=mcp.example.com".to_string()
            ]
        );
        assert_eq!(
            ngrok.env,
            vec![("NGROK_AUTHTOKEN".into(), "ng-secret-1".into())]
        );
        assert!(dns_instructions(&base_cfg).contains("ngrok"));

        // tailscale funnel
        let mut ts_cfg = base_cfg.clone();
        ts_cfg.provider = "tailscale".into();
        let ts = build_provider_command(&ts_cfg, &host, 9845, None).unwrap();
        assert_eq!(ts.program, "tailscale");
        assert_eq!(
            ts.args,
            vec![
                "funnel".to_string(),
                "--bg=false".to_string(),
                format!("http://{host}:9845")
            ]
        );
        assert!(ts.env.is_empty());
        assert!(dns_instructions(&ts_cfg).contains("Tailscale"));

        // bore passes secret via BORE_SECRET env
        let mut bore_cfg = base_cfg.clone();
        bore_cfg.provider = "bore".into();
        bore_cfg.hostname = Some("bore.example.com".into());
        let bore = build_provider_command(&bore_cfg, &host, 9845, Some("bore-sec")).unwrap();
        assert_eq!(bore.program, "bore");
        assert_eq!(bore.args, vec!["local", "9845", "--to", "bore.example.com"]);
        assert_eq!(bore.env, vec![("BORE_SECRET".into(), "bore-sec".into())]);
        assert!(dns_instructions(&bore_cfg).contains("bore"));

        // port 0 rejected
        assert!(build_provider_command(&base_cfg, &host, 0, None).is_err());
        // invalid host rejected
        let bad_host = format!("{host}; id");
        assert!(build_provider_command(&base_cfg, &bad_host, 9845, None).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn is_cloudflared_cmdline_checks_argv0_and_invalid_utf8() {
        assert!(is_cloudflared_cmdline(b"cloudflared\0tunnel\0run\0"));
        assert!(is_cloudflared_cmdline(b"/usr/local/bin/cloudflared\0"));
        assert!(!is_cloudflared_cmdline(b"/usr/bin/nginx\0"));
        assert!(!is_cloudflared_cmdline(b"not-cloudflared\0"));
        assert!(!is_cloudflared_cmdline(b""));
        assert!(!is_cloudflared_cmdline(b"\xff\xfe\0"));
    }
}
