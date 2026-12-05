//! Supervisor lifecycle listener per workspace (F4b: T-4.4, T-4.5).
//!
//! Mengelola bind TCP per workspace, deteksi port bentrok + fallback ke port
//! bebas, graceful shutdown, dan pencatatan kondisi aktual di
//! `workspace_runtime` (terpisah dari config `workspaces`).

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::config;
use crate::http::{self, SharedState};
use crate::logging::{field, int_field};
use mcp_studio_storage::workspaces::{self, WorkspaceRuntime};

struct RunningListener {
    actual_port: u16,
    shutdown: oneshot::Sender<()>,
}

/// Registry listener aktif yang dikelola control plane.
#[derive(Default)]
pub struct WorkspaceSupervisor {
    listeners: Mutex<HashMap<String, RunningListener>>,
}

#[derive(Debug)]
pub struct StartOutcome {
    pub actual_port: u16,
    pub fallback_used: bool,
}

#[derive(Debug)]
pub struct LifecycleError {
    pub code: &'static str,
    pub message: String,
}

impl LifecycleError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl WorkspaceSupervisor {
    pub fn actual_port(&self, workspace_id: &str) -> Option<u16> {
        let g = mcp_studio_core::lock(&self.listeners);
        g.get(workspace_id).map(|l| l.actual_port)
    }

    pub fn is_running(&self, workspace_id: &str) -> bool {
        self.actual_port(workspace_id).is_some()
    }

    /// Daftar seluruh `(workspace_id, actual_port)` yang sedang aktif (F7: T-7.1).
    pub fn list_active(&self) -> Vec<(String, u16)> {
        let g = mcp_studio_core::lock(&self.listeners);
        let mut out: Vec<(String, u16)> =
            g.iter().map(|(k, v)| (k.clone(), v.actual_port)).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Mulai seluruh workspace tambahan yang bertanda `auto_start = true` secara independen.
    /// Kegagalan satu workspace dicatat dan tidak memengaruhi workspace lain (F7: T-7.3).
    pub async fn start_auto_workspaces(&self, state: &SharedState, now: i64) {
        let list = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::list(db.conn()).unwrap_or_default()
        };
        for ws in list {
            if ws.id == mcp_studio_storage::tickets::DEFAULT_WORKSPACE || !ws.auto_start {
                continue;
            }
            if let Err(e) = self.start(state, &ws.id, true, now).await {
                state.control.logger.warn(
                    "gagal auto-start workspace",
                    &[
                        field("workspace", &ws.slug),
                        field("code", e.code),
                        field("error", &e.message),
                    ],
                );
            }
        }
    }

    /// Mulai listener MCP untuk workspace; bila preferred_port bentrok dan
    /// `port_fallback == true`, otomatis pilih port bebas (port 0).
    pub async fn start(
        &self,
        state: &SharedState,
        workspace_id: &str,
        port_fallback: bool,
        now: i64,
    ) -> Result<StartOutcome, LifecycleError> {
        if let Some(p) = self.actual_port(workspace_id) {
            return Ok(StartOutcome {
                actual_port: p,
                fallback_used: false,
            });
        }

        let ws = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::get(db.conn(), workspace_id)
                .map_err(|e| LifecycleError::new("db_error", e.to_string()))?
                .ok_or_else(|| LifecycleError::new("not_found", "workspace tidak ditemukan"))?
        };

        if !ws.project_dir.is_empty() {
            let dir = std::path::Path::new(&ws.project_dir);
            if !dir.is_dir() {
                self.record_error(state, workspace_id, "direktori proyek tidak ditemukan", now);
                return Err(LifecycleError::new(
                    "invalid_project_dir",
                    "direktori proyek tidak ada atau bukan direktori",
                ));
            }
        }

        if ws.auth_mode == "none" && !workspaces::is_loopback_host(&ws.host) {
            self.record_error(
                state,
                workspace_id,
                "auth_mode none ditolak pada host non-loopback",
                now,
            );
            return Err(LifecycleError::new(
                "insecure_config",
                "auth_mode 'none' hanya diizinkan pada host loopback",
            ));
        }

        self.write_runtime(
            state,
            WorkspaceRuntime {
                workspace_id: workspace_id.to_string(),
                status: "starting".into(),
                actual_port: None,
                pid: None,
                started_at: None,
                last_error: None,
                updated_at: now,
            },
        );

        let preferred = ws.preferred_port.map(|p| p as u16);
        let target_port = preferred.unwrap_or(0);
        let addr = config::bind_address(&ws.host, target_port).map_err(|e| {
            self.record_error(state, workspace_id, &e, now);
            LifecycleError::new("invalid_host", e)
        })?;

        let (listener, fallback_used) = match TcpListener::bind(addr).await {
            Ok(l) => (l, false),
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && port_fallback
                    && target_port != 0 =>
            {
                let fb_addr = config::bind_address(&ws.host, 0).map_err(|err| {
                    self.record_error(state, workspace_id, &err, now);
                    LifecycleError::new("invalid_host", err)
                })?;
                let l = TcpListener::bind(fb_addr).await.map_err(|err| {
                    let msg = format!("gagal bind fallback port: {err}");
                    self.record_error(state, workspace_id, &msg, now);
                    LifecycleError::new("port_bind_failed", msg)
                })?;
                (l, true)
            }
            Err(e) => {
                let code = if e.kind() == std::io::ErrorKind::AddrInUse {
                    "port_in_use"
                } else {
                    "port_bind_failed"
                };
                let msg = format!("gagal bind {addr}: {e}");
                self.record_error(state, workspace_id, &msg, now);
                return Err(LifecycleError::new(code, msg));
            }
        };

        let actual_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(target_port);
        let (tx, rx) = oneshot::channel::<()>();
        let router = http::mcp_router_for_workspace(ws.id.clone()).with_state(state.clone());
        let logger = state.control.logger.clone();
        let ws_log = ws.slug.clone();

        tokio::spawn(async move {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                let _ = rx.await;
            });
            if let Err(e) = server.await {
                logger.error(
                    "listener workspace berhenti dengan error",
                    &[field("workspace", &ws_log), field("error", &e.to_string())],
                );
            }
        });

        {
            let mut g = mcp_studio_core::lock(&self.listeners);
            g.insert(
                workspace_id.to_string(),
                RunningListener {
                    actual_port,
                    shutdown: tx,
                },
            );
        }

        self.write_runtime(
            state,
            WorkspaceRuntime {
                workspace_id: workspace_id.to_string(),
                status: "running".into(),
                actual_port: Some(i64::from(actual_port)),
                pid: Some(i64::from(std::process::id())),
                started_at: Some(now),
                last_error: None,
                updated_at: now,
            },
        );

        state.control.logger.info(
            "workspace listener berjalan",
            &[
                field("workspace", &ws.slug),
                int_field("actual_port", i64::from(actual_port)),
                field("fallback", if fallback_used { "true" } else { "false" }),
            ],
        );

        Ok(StartOutcome {
            actual_port,
            fallback_used,
        })
    }

    /// Hentikan listener workspace secara graceful.
    pub async fn stop(&self, state: &SharedState, workspace_id: &str, now: i64) {
        let removed = {
            let mut g = mcp_studio_core::lock(&self.listeners);
            g.remove(workspace_id)
        };
        if let Some(running) = removed {
            let _ = running.shutdown.send(());
        }
        self.write_runtime(
            state,
            WorkspaceRuntime {
                workspace_id: workspace_id.to_string(),
                status: "stopped".into(),
                actual_port: None,
                pid: None,
                started_at: None,
                last_error: None,
                updated_at: now,
            },
        );
    }

    /// Restart: stop lalu start ulang dengan konfigurasi terbaru.
    pub async fn restart(
        &self,
        state: &SharedState,
        workspace_id: &str,
        port_fallback: bool,
        now: i64,
    ) -> Result<StartOutcome, LifecycleError> {
        self.stop(state, workspace_id, now).await;
        // Beri waktu singkat agar socket sebelumnya selesai rilis.
        tokio::task::yield_now().await;
        self.start(state, workspace_id, port_fallback, now).await
    }

    /// Reload: validasi ulang konfigurasi aman tanpa memutus listener.
    pub fn reload(
        &self,
        state: &SharedState,
        workspace_id: &str,
        now: i64,
    ) -> Result<(), LifecycleError> {
        let ws = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::get(db.conn(), workspace_id)
                .map_err(|e| LifecycleError::new("db_error", e.to_string()))?
                .ok_or_else(|| LifecycleError::new("not_found", "workspace tidak ditemukan"))?
        };
        if ws.auth_mode == "none" && !workspaces::is_loopback_host(&ws.host) {
            return Err(LifecycleError::new(
                "insecure_config",
                "auth_mode 'none' hanya diizinkan pada host loopback",
            ));
        }
        let running_port = self.actual_port(workspace_id);
        self.write_runtime(
            state,
            WorkspaceRuntime {
                workspace_id: workspace_id.to_string(),
                status: if running_port.is_some() {
                    "running".into()
                } else {
                    "stopped".into()
                },
                actual_port: running_port.map(i64::from),
                pid: running_port.map(|_| i64::from(std::process::id())),
                started_at: None,
                last_error: None,
                updated_at: now,
            },
        );
        Ok(())
    }

    /// Cek ketersediaan port tanpa menyimpan listener.
    pub async fn check_port(host: &str, port: u16) -> Result<bool, LifecycleError> {
        let addr =
            config::bind_address(host, port).map_err(|e| LifecycleError::new("invalid_host", e))?;
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                drop(listener);
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Ok(false),
            Err(e) => Err(LifecycleError::new("port_check_failed", e.to_string())),
        }
    }

    fn write_runtime(&self, state: &SharedState, rt: WorkspaceRuntime) {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Err(e) = workspaces::upsert_runtime(db.conn(), &rt) {
            state.control.logger.warn(
                "gagal memperbarui workspace_runtime",
                &[
                    field("workspace_id", &rt.workspace_id),
                    field("error", &e.to_string()),
                ],
            );
        }
    }

    fn record_error(&self, state: &SharedState, workspace_id: &str, msg: &str, now: i64) {
        self.write_runtime(
            state,
            WorkspaceRuntime {
                workspace_id: workspace_id.to_string(),
                status: "error".into(),
                actual_port: None,
                pid: None,
                started_at: None,
                last_error: Some(msg.to_string()),
                updated_at: now,
            },
        );
    }
}
