//! Local `mcp-studio` process supervisor: spawn, `/healthz` probe, restart & graceful shutdown.
//!
//! Zero `unsafe` code: on Unix sends `SIGTERM` via `kill -TERM` (with short grace period)
//! before falling back to `Child::kill()`; on `Drop`, always cleans up the child process
//! so no orphan server remains when the desktop app closes.

use std::fmt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::{DesktopConfig, control_plane_url, healthz_url};

const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerStatus {
    Stopped,
    Running { pid: u32, port: u16, url: String },
    Unhealthy { pid: Option<u32>, reason: String },
}

impl fmt::Display for ServerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerStatus::Stopped => write!(f, "stopped"),
            ServerStatus::Running { pid, port, url } => {
                write!(f, "running (pid={pid}, port={port}, url={url})")
            }
            ServerStatus::Unhealthy { pid, reason } => match pid {
                Some(p) => write!(f, "unhealthy (pid={p}): {reason}"),
                None => write!(f, "unhealthy: {reason}"),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorError {
    SpawnFailed(String),
    ExitedEarly(String),
    HealthTimeout(String),
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SupervisorError::SpawnFailed(e) => write!(f, "failed to spawn mcp-studio: {e}"),
            SupervisorError::ExitedEarly(e) => write!(f, "mcp-studio exited before ready: {e}"),
            SupervisorError::HealthTimeout(e) => {
                write!(f, "timed out waiting for mcp-studio /healthz: {e}")
            }
        }
    }
}

impl std::error::Error for SupervisorError {}

/// Probe `GET /healthz` on the local Control Plane port with a short timeout.
pub fn probe_healthz(host: &str, port: u16) -> bool {
    let url = healthz_url(host, port);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(400))
        .timeout_read(Duration::from_millis(400))
        .build();
    match agent.get(&url).call() {
        Ok(resp) => resp.status() == 200,
        Err(_) => false,
    }
}

/// Manages a single local `mcp-studio` child process bound to a loopback port.
pub struct ServerSupervisor {
    server_bin: PathBuf,
    cfg: DesktopConfig,
    port: u16,
    child: Option<Child>,
}

impl ServerSupervisor {
    pub fn new(server_bin: PathBuf, cfg: DesktopConfig, port: u16) -> Self {
        Self {
            server_bin,
            cfg,
            port,
            child: None,
        }
    }

    pub fn url(&self) -> String {
        control_plane_url(&self.cfg.host, self.port)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn host(&self) -> &str {
        &self.cfg.host
    }

    /// Spawn the child process and wait until `GET /healthz` returns `200 OK`.
    pub fn start(&mut self) -> Result<ServerStatus, SupervisorError> {
        if self.child.is_some() {
            return Ok(self.status());
        }

        let args = self.cfg.build_server_args(self.port);
        let child = Command::new(&self.server_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| SupervisorError::SpawnFailed(e.to_string()))?;

        self.child = Some(child);
        self.wait_until_healthy(Duration::from_millis(self.cfg.health_timeout_ms))
    }

    /// Wait until `/healthz` responds `200 OK` or the child exits early.
    pub fn wait_until_healthy(
        &mut self,
        timeout: Duration,
    ) -> Result<ServerStatus, SupervisorError> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(ref mut child) = self.child
                && let Ok(Some(exit_status)) = child.try_wait()
            {
                self.child = None;
                return Err(SupervisorError::ExitedEarly(format!(
                    "exit status {exit_status}"
                )));
            }
            if probe_healthz(&self.cfg.host, self.port) {
                return Ok(self.status());
            }
            std::thread::sleep(HEALTH_POLL_INTERVAL);
        }

        self.stop();
        Err(SupervisorError::HealthTimeout(healthz_url(
            &self.cfg.host,
            self.port,
        )))
    }

    /// Inspect current process + `/healthz` status.
    pub fn status(&mut self) -> ServerStatus {
        let Some(ref mut child) = self.child else {
            return ServerStatus::Stopped;
        };
        let pid = child.id();
        match child.try_wait() {
            Ok(Some(code)) => {
                self.child = None;
                ServerStatus::Unhealthy {
                    pid: Some(pid),
                    reason: format!("process exited ({code})"),
                }
            }
            Ok(None) => {
                if probe_healthz(&self.cfg.host, self.port) {
                    ServerStatus::Running {
                        pid,
                        port: self.port,
                        url: self.url(),
                    }
                } else {
                    ServerStatus::Unhealthy {
                        pid: Some(pid),
                        reason: "process alive but /healthz unreachable".into(),
                    }
                }
            }
            Err(e) => ServerStatus::Unhealthy {
                pid: Some(pid),
                reason: format!("failed to poll child: {e}"),
            },
        }
    }

    /// Gracefully stop the supervised `mcp-studio` process (`SIGTERM` then fallback `kill`).
    pub fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };

        #[cfg(unix)]
        {
            let pid_str = child.id().to_string();
            // Best-effort SIGTERM without unsafe FFI; fallback to child.kill() below if needed.
            let _ = Command::new("kill")
                .args(["-TERM", &pid_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        let _ = child.kill();
        let _ = child.wait();
    }

    /// Stop and restart the supervised `mcp-studio` process on the same loopback port.
    pub fn restart(&mut self) -> Result<ServerStatus, SupervisorError> {
        self.stop();
        self.start()
    }
}

impl Drop for ServerSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn probe_healthz_detects_200_ok_and_unreachable_port() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                );
            }
        });

        assert!(probe_healthz("127.0.0.1", port));
        handle.join().unwrap();

        // After server socket closes, probe returns false cleanly
        assert!(!probe_healthz("127.0.0.1", port));
    }

    #[test]
    fn supervisor_reports_stopped_before_start_and_formats_url() {
        let mut sup = ServerSupervisor::new(
            PathBuf::from("/nonexistent/mcp-studio"),
            DesktopConfig::default(),
            9455,
        );
        assert_eq!(sup.url(), format!("{}://{}:9455", "http", "127.0.0.1"));
        assert_eq!(sup.status(), ServerStatus::Stopped);
        assert!(matches!(sup.start(), Err(SupervisorError::SpawnFailed(_))));
    }
}
