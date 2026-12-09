//! In-process `mcp-studio` runtime supervisor & zero-port router dispatcher (F21: T-21.1).
//!
//! Replaces child-process TCP server management with direct in-process `SharedState`
//! and `axum::Router` dispatch via `tower::ServiceExt::oneshot`. Zero TCP sockets
//! are opened for the Control Plane Dashboard.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use tower::ServiceExt;

use mcp_studio_server::SharedState;
use mcp_studio_server::config::Config;
use mcp_studio_server::control;
use mcp_studio_server::logging::{Logger, field};
use mcp_studio_storage::{db, secrets};

pub struct InProcessSupervisor {
    rt: tokio::runtime::Runtime,
    state: SharedState,
}

impl InProcessSupervisor {
    pub fn init_and_start(
        data_dir: PathBuf,
        trusted_dirs: Vec<PathBuf>,
        logger: Arc<Logger>,
    ) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

        std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        let db_path = data_dir.join("mcp-studio.db");
        let database = db::Db::open(&db_path).map_err(|e| e.to_string())?;
        let backups_dir = data_dir.join("backups");
        std::fs::create_dir_all(&backups_dir).map_err(|e| e.to_string())?;

        let started_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        db::migrate(&database, &db_path, &backups_dir, started_at).map_err(|e| e.to_string())?;

        let master_key = secrets::resolve_master_key(&data_dir, None).map_err(|e| e.to_string())?;
        let token_pepper = mcp_studio_storage::auth::derive_pepper(&master_key.key[..]);

        if let Err(e) =
            mcp_studio_storage::workspaces::reconcile_runtime_on_boot(database.conn(), started_at)
        {
            logger.warn(
                "workspace runtime reconciliation failed",
                &[field("error", &e.to_string())],
            );
        }
        if let Err(e) =
            mcp_studio_storage::tunnels::reconcile_runtime_on_boot(database.conn(), started_at)
        {
            logger.warn(
                "tunnel runtime reconciliation failed",
                &[field("error", &e.to_string())],
            );
        }

        let runtime = mcp_studio_server::tools::ToolRuntime::new_with_options(
            database,
            60_000,
            token_pepper,
            master_key,
            trusted_dirs,
        );

        let state = rt.block_on(async {
            runtime.start_queue();
            if let Err(e) =
                runtime.recover_durable_queue_on_boot(mcp_studio_core::queue::ReplayPolicy::None)
            {
                logger.warn("durable queue boot recovery failed", &[field("error", &e)]);
            }

            let setup_token = if control::setup_required(&runtime) {
                Some(control::new_setup_token())
            } else {
                None
            };

            runtime.set_journal_root(data_dir.join("buffers"));
            let cfg = Config {
                desktop_only: true,
                ..Config::default()
            };

            let state = mcp_studio_server::http::build_state(
                &cfg,
                &data_dir.to_string_lossy(),
                runtime,
                setup_token.as_deref(),
                logger.clone(),
            );

            state
                .control
                .supervisor
                .start_auto_workspaces(&state, started_at)
                .await;

            state
        });

        Ok(Self { rt, state })
    }

    /// Dispatch an HTTP request directly to the in-process Control Plane router
    /// simulating origin `mcpstudio://localhost`.
    pub async fn dispatch(
        &self,
        uri_path: &str,
        method: &str,
        req_headers: &[(String, String)],
        body_bytes: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let app: Router = control::router(self.state.clone());
        let meth = match method.to_ascii_uppercase().as_str() {
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "PATCH" => Method::PATCH,
            "DELETE" => Method::DELETE,
            "HEAD" => Method::HEAD,
            "OPTIONS" => Method::OPTIONS,
            _ => Method::GET,
        };

        let default_cfg = Config::default();
        let inprocess_host = format!(
            "{}:{}",
            default_cfg.control_plane_host, default_cfg.control_plane_port
        );
        let mut builder = Request::builder()
            .method(meth)
            .uri(uri_path)
            .header("host", inprocess_host)
            .header("origin", crate::config::DESKTOP_ORIGIN);

        let mut has_content_type = false;
        for (name, value) in req_headers {
            let lower = name.to_ascii_lowercase();
            if lower == "host" || lower == "origin" {
                continue;
            }
            if lower == "content-type" {
                has_content_type = true;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !has_content_type && !body_bytes.is_empty() {
            builder = builder.header("content-type", "application/json");
        }

        let req = match builder
            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                8787,
            ))))
            .body(Body::from(body_bytes))
        {
            Ok(r) => r,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    HeaderMap::new(),
                    b"invalid request".to_vec(),
                );
            }
        };

        match app.oneshot(req).await {
            Ok(resp) => {
                let status = resp.status();
                let headers = resp.headers().clone();
                let bytes = axum::body::to_bytes(resp.into_body(), 10 * 1024 * 1024)
                    .await
                    .unwrap_or_default()
                    .to_vec();
                (status, headers, bytes)
            }
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                b"internal error".to_vec(),
            ),
        }
    }

    /// Synchronous wrapper around [`Self::dispatch`] using the supervisor's owned Tokio runtime.
    pub fn dispatch_blocking(
        &self,
        uri_path: &str,
        method: &str,
        req_headers: &[(String, String)],
        body_bytes: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.rt
            .block_on(self.dispatch(uri_path, method, req_headers, body_bytes))
    }

    pub fn state(&self) -> SharedState {
        self.state.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_studio_server::config::Level;

    #[test]
    fn in_process_supervisor_dispatches_healthz_and_dashboard_without_tcp_port() {
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-desktop-inproc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logger = Arc::new(Logger::new(Level::Error));

        let sup = InProcessSupervisor::init_and_start(dir.clone(), Vec::new(), logger)
            .expect("supervisor init");

        let (health_status, _headers, health_body) =
            sup.dispatch_blocking("/healthz", "GET", &[], Vec::new());
        assert_eq!(health_status, StatusCode::OK);
        assert!(!health_body.is_empty());

        let (index_status, _headers, index_body) =
            sup.dispatch_blocking("/", "GET", &[], Vec::new());
        assert_eq!(index_status, StatusCode::OK);
        let html = String::from_utf8_lossy(&index_body);
        assert!(html.contains("MCP Studio"));

        drop(sup);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
