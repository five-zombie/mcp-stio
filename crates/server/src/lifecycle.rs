//! Per-workspace listener lifecycle supervisor (F4b: T-4.4, T-4.5).
//!
//! Manages the per-workspace TCP bind, conflicting-port detection + fallback to a
//! free port, graceful shutdown, and recording of the actual state in
//! `workspace_runtime` (separate from the `workspaces` config).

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

/// Registry of active listeners managed by the control plane.
#[derive(Default)]
pub struct WorkspaceSupervisor {
    listeners: Mutex<HashMap<String, RunningListener>>,
}

#[derive(Debug)]
pub struct StartOutcome {
    pub actual_port: u16,
    pub fallback_used: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RestartOptions {
    pub port_fallback: bool,
    pub keep_port: bool,
    pub force_new_port: bool,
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

    /// List all currently active `(workspace_id, actual_port)` pairs (F7: T-7.1).
    pub fn list_active(&self) -> Vec<(String, u16)> {
        let g = mcp_studio_core::lock(&self.listeners);
        let mut out: Vec<(String, u16)> =
            g.iter().map(|(k, v)| (k.clone(), v.actual_port)).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Start all additional workspaces marked `auto_start = true`, independently.
    /// A failure in one workspace is recorded and does not affect the others (F7: T-7.3).
    pub async fn start_auto_workspaces(&self, state: &SharedState, now: i64) {
        let list = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            match workspaces::list(db.conn()) {
                Ok(list) => list,
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.error(
                        "failed to list workspaces for auto-start",
                        &[field("error", &e.to_string())],
                    );
                    return;
                }
            }
        };
        for ws in list {
            if !ws.auto_start {
                continue;
            }
            if let Err(e) = self.start(state, &ws.id, true, now).await {
                state.control.logger.warn(
                    "failed to auto-start workspace",
                    &[
                        field("workspace_id", &ws.id),
                        field("workspace", &ws.slug),
                        field("code", e.code),
                        field("error", &e.message),
                    ],
                );
            }
        }
    }

    /// Start the MCP listener for a workspace; if the preferred_port is in use and
    /// `port_fallback == true`, automatically pick a free port (port 0).
    pub async fn start(
        &self,
        state: &SharedState,
        workspace_id: &str,
        port_fallback: bool,
        now: i64,
    ) -> Result<StartOutcome, LifecycleError> {
        self.start_inner(state, workspace_id, port_fallback, None, now)
            .await
    }

    async fn start_inner(
        &self,
        state: &SharedState,
        workspace_id: &str,
        port_fallback: bool,
        port_override: Option<u16>,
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
                .ok_or_else(|| LifecycleError::new("not_found", "workspace not found"))?
        };

        if !ws.project_dir.is_empty() {
            let dir = std::path::Path::new(&ws.project_dir);
            if !dir.is_dir() {
                self.record_error(state, workspace_id, "project directory not found", now);
                return Err(LifecycleError::new(
                    "invalid_project_dir",
                    "project directory does not exist or is not a directory",
                ));
            }
        }

        if ws.auth_mode == "none" && !workspaces::is_loopback_host(&ws.host) {
            self.record_error(
                state,
                workspace_id,
                "auth_mode none rejected on a non-loopback host",
                now,
            );
            return Err(LifecycleError::new(
                "insecure_config",
                "auth_mode 'none' is only allowed on a loopback host",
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
        let reset_requested = port_override == Some(0);
        let target_port = port_override.unwrap_or_else(|| preferred.unwrap_or(0));
        let addr = config::bind_address(&ws.host, target_port).map_err(|e| {
            self.record_error(state, workspace_id, &e, now);
            LifecycleError::new("invalid_host", e)
        })?;

        let mut bind_res = TcpListener::bind(addr).await;
        if let Err(ref e) = bind_res
            && e.kind() == std::io::ErrorKind::AddrInUse
            && target_port != 0
        {
            // Give a short pause so the socket of the port that was just closed (restart / force close)
            // is fully released by the OS before the fallback.
            for _ in 0..6 {
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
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
                let fb_addr = config::bind_address(&ws.host, 0).map_err(|err| {
                    self.record_error(state, workspace_id, &err, now);
                    LifecycleError::new("invalid_host", err)
                })?;
                let l = TcpListener::bind(fb_addr).await.map_err(|err| {
                    let msg = format!("failed to bind fallback port: {err}");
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
                let msg = format!("failed to bind {addr}: {e}");
                self.record_error(state, workspace_id, &msg, now);
                return Err(LifecycleError::new(code, msg));
            }
        };

        let actual_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(target_port);

        // Pin the port into the permanent `workspaces.preferred_port` config the first time
        // an automatic port is obtained or when the operator performs a Port Reset.
        // That way both force-close (Ctrl+C) and a normal restart always use the same port.
        if (preferred.is_none() || reset_requested) && actual_port >= 1024 {
            let updated = {
                let db = mcp_studio_core::lock(&state.runtime.db);
                if let Err(e) = workspaces::update(
                    db.conn(),
                    workspace_id,
                    &workspaces::WorkspacePatch {
                        preferred_port: Some(Some(actual_port)),
                        ..Default::default()
                    },
                    now,
                ) {
                    state.control.logger.warn(
                        "failed to persist workspace permanent port",
                        &[
                            field("workspace_id", workspace_id),
                            field("workspace", &ws.slug),
                            field("error", &e.to_string()),
                        ],
                    );
                    false
                } else {
                    true
                }
            };
            if updated {
                state.runtime.invalidate_workspace_meta(workspace_id);
            }
        }

        let (tx, rx) = oneshot::channel::<()>();
        let router = http::mcp_app_for_workspace(ws.id.clone(), state.clone());
        let logger = state.control.logger.clone();
        let ws_id_log = ws.id.clone();
        let ws_log = ws.slug.clone();

        tokio::spawn(async move {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                // Shutdown triggers either on explicit send or when the sender is dropped.
                match rx.await {
                    Ok(()) | Err(_) => {}
                }
            });
            if let Err(e) = server.await {
                logger.error(
                    "workspace listener stopped with an error",
                    &[
                        field("workspace_id", &ws_id_log),
                        field("workspace", &ws_log),
                        field("error", &e.to_string()),
                    ],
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
            "workspace listener running",
            &[
                field("workspace_id", workspace_id),
                field("workspace", &ws.slug),
                int_field("actual_port", i64::from(actual_port)),
                field("fallback", if fallback_used { "true" } else { "false" }),
            ],
        );

        crate::cloudflare_api::maybe_spawn_auto_sync_workspace_port(
            state.clone(),
            workspace_id.to_string(),
            actual_port,
        );

        Ok(StartOutcome {
            actual_port,
            fallback_used,
        })
    }

    /// Stop a workspace listener gracefully.
    pub async fn stop(&self, state: &SharedState, workspace_id: &str, now: i64) {
        let removed = {
            let mut g = mcp_studio_core::lock(&self.listeners);
            g.remove(workspace_id)
        };
        if let Some(running) = removed {
            // Best-effort signal; send failure means the listener task already exited.
            if running.shutdown.send(()).is_err() { /* listener task already exited */ }
            state.control.logger.info(
                "workspace listener stopped",
                &[
                    field("workspace_id", workspace_id),
                    int_field("previous_port", i64::from(running.actual_port)),
                ],
            );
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

    /// Stop all active workspace listeners gracefully on server shutdown (AUD-T5-02).
    pub async fn stop_all(&self, state: &SharedState, now: i64) {
        let ids: Vec<String> = {
            let g = mcp_studio_core::lock(&self.listeners);
            g.keys().cloned().collect()
        };
        for id in ids {
            self.stop(state, &id, now).await;
        }
    }

    /// Restart: stop then start again with the port policy chosen by the operator.
    pub async fn restart(
        &self,
        state: &SharedState,
        workspace_id: &str,
        opts: RestartOptions,
        now: i64,
    ) -> Result<(StartOutcome, Option<u16>), LifecycleError> {
        let prev_port = self.actual_port(workspace_id);
        self.stop(state, workspace_id, now).await;
        tokio::task::yield_now().await;

        let port_override = if opts.force_new_port {
            Some(0)
        } else if opts.keep_port {
            prev_port
        } else {
            None
        };

        let outcome = self
            .start_inner(state, workspace_id, opts.port_fallback, port_override, now)
            .await?;
        Ok((outcome, prev_port))
    }

    /// Reload: re-validate a safe configuration without dropping the listener.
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
                .ok_or_else(|| LifecycleError::new("not_found", "workspace not found"))?
        };
        if ws.auth_mode == "none" && !workspaces::is_loopback_host(&ws.host) {
            return Err(LifecycleError::new(
                "insecure_config",
                "auth_mode 'none' is only allowed on a loopback host",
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

    /// Check port availability without keeping the listener.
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
                "failed to update workspace_runtime",
                &[
                    field("workspace_id", &rt.workspace_id),
                    field("error", &e.to_string()),
                ],
            );
        }
    }

    fn record_error(&self, state: &SharedState, workspace_id: &str, msg: &str, now: i64) {
        state.control.logger.warn(
            "workspace listener error",
            &[field("workspace_id", workspace_id), field("error", msg)],
        );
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::config::{Config, Level};
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;

    #[tokio::test]
    async fn t_debt_3_start_auto_workspaces_counts_persist_error_on_db_failure() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-lifecycle-tdebt3-{}-{}",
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
        db.conn().execute("DROP TABLE workspaces", []).unwrap();

        let rt = ToolRuntime::new(db, 60_000);
        let state = http::build_state(
            &Config::default(),
            &dir.to_string_lossy(),
            rt,
            Some("tok-lc"),
            Arc::new(Logger::new(Level::Error)),
        );
        let sup = WorkspaceSupervisor::default();
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            0
        );

        sup.start_auto_workspaces(&state, 1_000).await;

        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );
        assert!(sup.list_active().is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }
}
