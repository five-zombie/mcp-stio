//! Supervisor tunnel per workspace (F5: T-5.2, T-5.3, T-5.4, T-5.5;
//! features/tunnel-domain.md).
//!
//! Provider:
//! - `cloudflare`: supervisi `cloudflared tunnel run` dengan token dari env
//!   `TUNNEL_TOKEN` (tidak pernah diteruskan lewat argumen CLI / log).
//! - `generic`: menjalankan template perintah (`{host}`, `{port}`, `{hostname}`).
//! - `external`: ingress dikelola eksternal; supervisor melacak status
//!   `running`/`degraded` mengikuti kondisi listener lokal tanpa child process.
//! - `none`: tidak ada public ingress.
//!
//! Aturan keamanan terkunci:
//! - Workspace `auth_mode == "none"` SELALU ditolak untuk start tunnel
//!   (`public_requires_auth`).
//! - Tunnel hidup saat listener lokal mati → status `degraded`.
//! - Restart tunnel tidak pernah memutus listener lokal.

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
}

impl Drop for TunnelSupervisor {
    fn drop(&mut self) {
        let mut g = mcp_studio_core::lock(&self.active);
        for (_, mut act) in g.drain() {
            if let Some(mut ch) = act.child.take() {
                // Cleanup best-effort saat shutdown agar tidak meninggalkan proses zombie.
                let _ = ch.kill();
                let _ = ch.wait();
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

#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    pub dns_status: String,
    pub resolved_ips: Vec<String>,
    pub public_reachable: Option<bool>,
    pub instructions: String,
}

impl TunnelSupervisor {
    pub fn reconnect_count(&self, workspace_id: &str) -> u32 {
        let g = mcp_studio_core::lock(&self.active);
        g.get(workspace_id).map(|a| a.reconnects).unwrap_or(0)
    }

    /// Mulai tunnel untuk workspace. Menolak `auth_mode == "none"`.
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
                .ok_or_else(|| TunnelActionError::new("not_found", "workspace tidak ditemukan"))?;
            let cfg = tunnels::get_config(db.conn(), workspace_id)
                .map_err(|e| TunnelActionError::new("db_error", e.to_string()))?
                .ok_or_else(|| {
                    TunnelActionError::new("tunnel_unavailable", "tunnel belum dikonfigurasi")
                })?;
            let tok = secrets::get_secret(
                db.conn(),
                &state.runtime.master_key.key,
                SecretOwnerType::Tunnel,
                workspace_id,
                TUNNEL_SECRET_NAME,
            )
            .ok()
            .flatten()
            .and_then(|z| String::from_utf8(z.to_vec()).ok());
            (ws, cfg, tok)
        };

        // Aturan keras: workspace `auth: none` tidak boleh diekspos publik.
        if ws.auth_mode == "none" {
            return Err(TunnelActionError::new(
                "public_requires_auth",
                "workspace dengan auth_mode 'none' tidak dapat diekspos publik; aktifkan bearer atau oauth",
            ));
        }

        if cfg.provider == "none" {
            return Err(TunnelActionError::new(
                "tunnel_unavailable",
                "provider tunnel masih 'none'",
            ));
        }

        let listener_running = state.control.supervisor.is_running(workspace_id);
        let target_port = state
            .control
            .supervisor
            .actual_port(workspace_id)
            .or_else(|| ws.preferred_port.map(|p| p as u16))
            .unwrap_or(state.control.instance.mcp_port);

        let child = match cfg.provider.as_str() {
            "external" => None,
            "cloudflare" => {
                let tok = token.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    self.write_error(
                        state,
                        workspace_id,
                        "token tunnel Cloudflare belum diisi",
                        now,
                    );
                    TunnelActionError::new(
                        "secret_missing",
                        "token tunnel Cloudflare wajib diisi sebelum start",
                    )
                })?;
                // Token diberikan lewat env `TUNNEL_TOKEN`, bukan argumen CLI agar
                // tidak terlihat di `ps` maupun log.
                let mut cmd = Command::new("cloudflared");
                cmd.args(["tunnel", "--no-autoupdate", "run"])
                    .env("TUNNEL_TOKEN", tok)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let ch = cmd.spawn().map_err(|e| {
                    let msg = format!("gagal menjalankan cloudflared: {e}");
                    self.write_error(state, workspace_id, &msg, now);
                    TunnelActionError::new("tunnel_unavailable", msg)
                })?;
                Some(ch)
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
                            "command provider generic kosong",
                            now,
                        );
                        TunnelActionError::new(
                            "invalid_config",
                            "field command wajib diisi untuk provider generic",
                        )
                    })?;
                let rendered = render_generic_command(
                    tmpl,
                    &ws.host,
                    target_port,
                    cfg.hostname.as_deref().unwrap_or(""),
                );
                let parts: Vec<&str> = rendered.split_whitespace().collect();
                let Some((prog, args)) = parts.split_first() else {
                    return Err(TunnelActionError::new(
                        "invalid_config",
                        "command provider generic kosong",
                    ));
                };
                let mut cmd = Command::new(prog);
                cmd.args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let ch = cmd.spawn().map_err(|e| {
                    let msg = format!("gagal menjalankan command tunnel: {e}");
                    self.write_error(state, workspace_id, &msg, now);
                    TunnelActionError::new("tunnel_unavailable", msg)
                })?;
                Some(ch)
            }
            _ => {
                return Err(TunnelActionError::new(
                    "invalid_config",
                    "provider tunnel tidak dikenal",
                ));
            }
        };

        // Tunnel boleh hidup tanpa listener lokal, tetapi statusnya `degraded`.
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
                let _ = ch.kill();
                let _ = ch.wait();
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
                    Some("listener lokal belum berjalan".into())
                },
                updated_at: now,
            },
        );

        state.control.logger.info(
            "tunnel workspace aktif",
            &[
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

    /// Hentikan tunnel tanpa menghentikan listener lokal.
    pub fn stop(&self, state: &SharedState, workspace_id: &str, now: i64) {
        let removed = {
            let mut g = mcp_studio_core::lock(&self.active);
            g.remove(workspace_id)
        };
        if let Some(mut act) = removed
            && let Some(mut ch) = act.child.take()
        {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        let prev_dns = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            tunnels::get_runtime(db.conn(), workspace_id)
                .ok()
                .flatten()
                .map(|r| r.dns_status)
                .unwrap_or_else(|| "pending".into())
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

    /// Restart tunnel tanpa memutus listener lokal.
    pub fn restart(
        &self,
        state: &SharedState,
        workspace_id: &str,
        now: i64,
    ) -> Result<TunnelStartOutcome, TunnelActionError> {
        self.stop(state, workspace_id, now);
        self.start(state, workspace_id, now)
    }

    /// Verifikasi DNS & opsional konektivitas public URL (T-5.5).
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
                    TunnelActionError::new("tunnel_unavailable", "tunnel belum dikonfigurasi")
                })?
        };

        let instructions = dns_instructions(&cfg);
        let (dns_status, resolved_ips) = match cfg.hostname.as_deref() {
            Some(host) if !host.is_empty() => check_dns_status(host),
            _ => ("pending".to_string(), Vec::new()),
        };

        let public_reachable = if cfg.verify_public_url
            && let Some(pub_url) = cfg.public_url.as_deref()
        {
            let check_url = format!("{}{}", pub_url.trim_end_matches('/'), cfg.health_path);
            Some(
                ureq::get(&check_url)
                    .timeout(std::time::Duration::from_secs(3))
                    .call()
                    .is_ok(),
            )
        } else {
            None
        };

        let cur_rt_status = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            tunnels::get_runtime(db.conn(), workspace_id)
                .ok()
                .flatten()
                .map(|r| r.runtime_status)
                .unwrap_or_else(|| "stopped".into())
        };
        self.write_runtime(
            state,
            TunnelRuntime {
                workspace_id: workspace_id.to_string(),
                runtime_status: cur_rt_status,
                dns_status: dns_status.clone(),
                last_checked_at: Some(now),
                last_error: None,
                updated_at: now,
            },
        );

        Ok(VerifyOutcome {
            dns_status,
            resolved_ips,
            public_reachable,
            instructions,
        })
    }

    fn write_runtime(&self, state: &SharedState, rt: TunnelRuntime) {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = tunnels::upsert_runtime(db.conn(), &rt) {
            state.control.logger.warn(
                "gagal memperbarui tunnel_runtime",
                &[
                    field("workspace_id", &rt.workspace_id),
                    field("error", &e.to_string()),
                ],
            );
        }
    }

    fn write_error(&self, state: &SharedState, workspace_id: &str, msg: &str, now: i64) {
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

pub fn render_generic_command(template: &str, host: &str, port: u16, hostname: &str) -> String {
    template
        .replace("{host}", host)
        .replace("{port}", &port.to_string())
        .replace("{hostname}", hostname)
}

pub fn dns_instructions(cfg: &TunnelConfig) -> String {
    let host = cfg.hostname.as_deref().unwrap_or("<hostname>");
    match cfg.provider.as_str() {
        "cloudflare" => format!(
            "Tambahkan CNAME record untuk {host} mengarah ke <tunnel-id>.cfargotunnel.com (proxied) di Cloudflare DNS."
        ),
        "generic" => format!(
            "Arahkan DNS {host} ke endpoint provider generic dan pastikan target lokal sesuai port workspace."
        ),
        "external" => format!(
            "Arahkan reverse proxy eksternal untuk {host} ke listener lokal workspace dan tambahkan IP proxy ke trusted_proxy_cidrs."
        ),
        _ => "Tunnel belum aktif (provider: none).".to_string(),
    }
}

fn check_dns_status(hostname: &str) -> (String, Vec<String>) {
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
