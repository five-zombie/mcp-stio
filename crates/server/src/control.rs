//! Control plane API & dashboard foundation (F4a: T-4.1, T-4.2, T-4.15).
//!
//! Control plane router on a separate port (default 127.0.0.1:8787). All
//! API access is protected by session + CSRF except for: `/healthz`, `/readyz`, `/version`,
//! `/api/v1/setup/status`, and `POST /api/v1/setup` (docs/control-plane-api.md
//! §3–§5). The control plane never executes MCP tools.
//!
//! HTTP security (§12): Host is validated (anti DNS rebinding), foreign Origin
//! rejected, security headers (CSP without inline, no-store) are set on all
//! responses. Dashboard assets are embedded, no CDN.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, Extension, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::VERSION;
use crate::config::Config;
use crate::http::{AppState, SharedState};
use crate::logging::{Logger, field};
use crate::tools::ToolRuntime;
use mcp_studio_storage::accounts;
use mcp_studio_storage::auth as token_repo;
use mcp_studio_storage::workspaces as ws_repo;

pub const SESSION_COOKIE: &str = "mcp_studio_session";
const SESSION_IDLE_MS: i64 = 30 * 60 * 1000; // idle 30 minutes
const SESSION_ABSOLUTE_MS: i64 = 12 * 60 * 60 * 1000; // absolute 12 hours
const SETUP_TOKEN_TTL_MS: i64 = 15 * 60 * 1000; // 15 minutes
const LOGIN_WINDOW_MS: i64 = 60 * 1000;
const LOGIN_MAX: usize = 5;
const SETUP_WINDOW_MS: i64 = 60 * 1000;
const SETUP_MAX: usize = 3;
const MAX_USER_AGENT: usize = 512;
const LOOPBACK_IP: &str = "127.0.0.1";
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
     connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const INDEX_HTML: &str = include_str!("assets/index.html");
const APP_CSS: &str = include_str!("assets/app.css");
const APP_JS: &str = include_str!("assets/app.js");
const FAVICON_SVG: &str = include_str!("../../../logo.svg");

/// Snapshot of instance settings (read-only; no sensitive values here).
#[derive(Debug, Clone)]
pub struct InstanceView {
    pub control_plane_host: String,
    pub control_plane_port: u16,
    pub data_dir: String,
    pub log_level: String,
    pub mcp_timeout_ms: u32,
    pub max_body_bytes: usize,
    pub trusted_dir_projects: Vec<String>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub tls_mode: String,
    pub control_plane_public_origin: Option<String>,
    pub symbol_info_budget: usize,
    pub default_max_tool_answer_chars: usize,
    pub line_ending: String,
}

impl InstanceView {
    pub fn from_config(cfg: &Config, data_dir: &str) -> InstanceView {
        InstanceView {
            control_plane_host: cfg.control_plane_host.clone(),
            control_plane_port: cfg.control_plane_port,
            data_dir: data_dir.to_string(),
            log_level: cfg.log_level.label().to_string(),
            mcp_timeout_ms: cfg.mcp_timeout_ms,
            max_body_bytes: cfg.max_body_bytes,
            trusted_dir_projects: cfg
                .trusted_dir_projects
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            trusted_proxy_cidrs: cfg.control_plane_trusted_proxy_cidrs.clone(),
            tls_mode: cfg.control_plane_tls_mode.label().to_string(),
            control_plane_public_origin: cfg
                .control_plane_public_origin
                .as_deref()
                .and_then(|o| crate::config::normalize_public_origin(o).ok()),
            symbol_info_budget: cfg.symbol_info_budget,
            default_max_tool_answer_chars: cfg.default_max_tool_answer_chars,
            line_ending: cfg.line_ending.as_str().to_string(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "control_plane_host": self.control_plane_host,
            "control_plane_port": self.control_plane_port,
            "data_dir": self.data_dir,
            "log_level": self.log_level,
            "mcp_timeout_ms": self.mcp_timeout_ms,
            "max_body_bytes": self.max_body_bytes,
            "trusted_dir_projects": self.trusted_dir_projects,
            "trusted_proxy_cidrs": self.trusted_proxy_cidrs,
            "tls_mode": self.tls_mode,
            "control_plane_public_origin": self.control_plane_public_origin,
            "symbol_info_budget": self.symbol_info_budget,
            "default_max_tool_answer_chars": self.default_max_tool_answer_chars,
            "line_ending": self.line_ending,
        })
    }
}

/// Request-scoped indicator set by the control-plane `guard` middleware when a
/// request arrives over HTTPS through a configured trusted reverse-proxy CIDR.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestHttps(pub bool);

/// Control plane state (inside AppState).
pub struct ControlState {
    pub instance: InstanceView,
    pub tls_mode: crate::config::TlsMode,
    pub trusted_proxy_cidrs: Vec<mcp_studio_core::cors::Cidr>,
    pub started_at_ms: i64,
    pub setup: Mutex<SetupState>,
    pub login: Mutex<LoginLimiter>,
    pub setup_limit: Mutex<LoginLimiter>,
    pub oauth_states: Mutex<crate::dashboard_oauth::OauthStateStore>,
    pub oauth_consents: Mutex<HashMap<String, crate::oauth_provider::PendingConsent>>,
    pub dashboard_origin: Mutex<Option<String>>,
    pub supervisor: crate::lifecycle::WorkspaceSupervisor,
    pub tunnels: crate::tunnel::TunnelSupervisor,
    pub proxy: crate::proxy::ProxyManager,
    pub proxy_hub: crate::proxy_hub::ProxyHubSupervisor,
    pub webhooks: crate::observability::WebhookDispatcher,
    pub live_subscribers: Mutex<Vec<tokio::sync::mpsc::Sender<(String, String)>>>,
    pub request_traces: crate::logging::HttpTraceStore,
    pub logger: Arc<Logger>,
}

pub struct SetupState {
    pub token_hash: Option<Vec<u8>>,
    pub expires_at: i64,
}

const MAX_LIMITER_KEYS: usize = 4096;

#[derive(Default)]
pub struct LoginLimiter {
    hits: HashMap<String, Vec<i64>>,
}

impl LoginLimiter {
    fn allow(&mut self, key: &str, now: i64, window_ms: i64, max: usize) -> bool {
        match self.hits.get_mut(key) {
            Some(e) => {
                e.retain(|t| now.saturating_sub(*t) < window_ms);
                let ok = e.len() < max;
                if e.is_empty() {
                    self.hits.remove(key);
                }
                ok
            }
            None => true,
        }
    }
    fn record(&mut self, key: &str, now: i64) {
        if !self.hits.contains_key(key) && self.hits.len() >= MAX_LIMITER_KEYS {
            self.hits.retain(|_, v| !v.is_empty());
            if self.hits.len() >= MAX_LIMITER_KEYS
                && let Some(oldest) = self
                    .hits
                    .iter()
                    .min_by_key(|(_, v)| v.last().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
            {
                self.hits.remove(&oldest);
            }
        }
        self.hits.entry(key.to_string()).or_default().push(now);
    }
    fn clear(&mut self, key: &str) {
        self.hits.remove(key);
    }
}

impl ControlState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        instance: InstanceView,
        tls_mode: crate::config::TlsMode,
        started_at_ms: i64,
        now: i64,
        setup_token: Option<&str>,
        logger: Arc<Logger>,
        trusted_proxy_cidrs: Vec<mcp_studio_core::cors::Cidr>,
        cloudflared_bin: Option<std::path::PathBuf>,
    ) -> ControlState {
        let setup = match setup_token {
            Some(t) => SetupState {
                token_hash: Some(accounts::token_hash(t)),
                expires_at: now.saturating_add(SETUP_TOKEN_TTL_MS),
            },
            None => SetupState {
                token_hash: None,
                expires_at: 0,
            },
        };
        ControlState {
            instance,
            tls_mode,
            trusted_proxy_cidrs,
            started_at_ms,
            setup: Mutex::new(setup),
            login: Mutex::new(LoginLimiter::default()),
            setup_limit: Mutex::new(LoginLimiter::default()),
            oauth_states: Mutex::new(crate::dashboard_oauth::OauthStateStore::default()),
            oauth_consents: Mutex::default(),
            dashboard_origin: Mutex::default(),
            supervisor: crate::lifecycle::WorkspaceSupervisor::default(),
            tunnels: crate::tunnel::TunnelSupervisor::new(cloudflared_bin),
            proxy: crate::proxy::ProxyManager::default(),
            proxy_hub: crate::proxy_hub::ProxyHubSupervisor::default(),
            webhooks: crate::observability::WebhookDispatcher::default(),
            live_subscribers: Mutex::new(Vec::new()),
            request_traces: crate::logging::HttpTraceStore::default(),
            logger,
        }
    }

    /// Subscribe to real-time control-plane SSE events (e.g. `ticket.note_added`).
    pub fn subscribe_events(&self) -> tokio::sync::mpsc::Receiver<(String, String)> {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut subs = mcp_studio_core::lock(&self.live_subscribers);
        subs.retain(|s| !s.is_closed());
        subs.push(tx);
        rx
    }

    /// Publish an SSE event to all active dashboard subscribers (non-blocking, bounded).
    pub fn publish_event(&self, event: &str, data: String) {
        let mut subs = mcp_studio_core::lock(&self.live_subscribers);
        subs.retain(|tx| match tx.try_send((event.to_string(), data.clone())) {
            Ok(()) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        });
    }
}

/// New random setup token (printed to the console on first run).
pub fn new_setup_token() -> String {
    accounts::new_token()
}

/// True when no account exists yet (setup not finished). A DB error is treated as "closed"
/// so a setup token is never issued while the DB is failing.
pub fn setup_required(rt: &ToolRuntime) -> bool {
    let conn = mcp_studio_core::lock(&rt.db);
    matches!(accounts::count_users(conn.conn()), Ok(0))
}

// ---------------------------------------------------------------- router

pub fn router(state: SharedState) -> Router {
    let max_body = state.max_body;
    Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(asset_css))
        .route("/assets/app.js", get(asset_js))
        .route("/favicon.ico", get(asset_favicon))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
        .route("/api/v1/setup/status", get(setup_status))
        .route("/api/v1/setup", post(setup))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/logout-all", post(logout_all))
        .route("/api/v1/auth/me", get(me))
        .route(
            "/api/v1/oauth/consent/{id}",
            get(crate::oauth_provider::consent_details).post(crate::oauth_provider::decide_consent),
        )
        .route("/api/v1/account", get(account_get).patch(account_patch))
        // F23 (T-23.4 / D41) — Global User Profile singleton (SQLite, never in git repos)
        .route(
            "/api/v1/account/profile",
            get(account_profile_get)
                .put(account_profile_put)
                .delete(account_profile_delete),
        )
        .route(
            "/api/v1/account/password",
            post(account_password).patch(account_password),
        )
        // F17 (T-17.1) — single-account TOTP MFA
        .route("/api/v1/account/mfa", get(account_mfa_get))
        .route("/api/v1/account/mfa/enroll", post(account_mfa_enroll_start))
        .route(
            "/api/v1/account/mfa/confirm",
            post(account_mfa_enroll_confirm),
        )
        .route(
            "/api/v1/account/mfa/recovery/regenerate",
            post(account_mfa_recovery_regenerate),
        )
        .route("/api/v1/account/mfa/disable", post(account_mfa_disable))
        // F3d — OAuth dashboard (single-account linking, no auto-provision)
        .route(
            "/api/v1/account/oauth",
            get(crate::dashboard_oauth::account_oauth_get)
                .put(crate::dashboard_oauth::account_oauth_put),
        )
        .route(
            "/api/v1/account/oauth/link/start",
            post(crate::dashboard_oauth::account_oauth_link_start),
        )
        .route(
            "/api/v1/account/oauth/link",
            delete(crate::dashboard_oauth::account_oauth_link_delete),
        )
        .route(
            "/api/v1/auth/oauth/start",
            post(crate::dashboard_oauth::auth_oauth_start),
        )
        .route(
            "/api/v1/auth/oauth/callback",
            get(crate::dashboard_oauth::auth_oauth_callback),
        )
        .route("/api/v1/sessions", get(sessions_list))
        .route("/api/v1/sessions/{id}", delete(session_delete))
        .route("/api/v1/system/info", get(system_info))
        .route("/api/v1/system/settings", get(system_settings))
        // F18 (T-18.1) — operational backup & restore (scoped to <data_dir>/backups/<name>)
        .route("/api/v1/system/backup", post(system_backup))
        .route("/api/v1/system/restore", post(system_restore))
        // F21 (T-21.2) — encrypted cross-machine state replication (workspaces, templates, FR-10 memories)
        .route(
            "/api/v1/system/replication/export",
            post(system_replication_export),
        )
        .route(
            "/api/v1/system/replication/preview",
            post(system_replication_preview),
        )
        .route(
            "/api/v1/system/replication/apply",
            post(system_replication_apply),
        )
        .route("/api/v1/fs/browse", get(crate::workspaces_api::fs_browse))
        // F19 (T-19.2, T-19.3) — stack auto-detect, workspace templates & portable clone bundle
        .route(
            "/api/v1/fs/detect-stack",
            post(crate::workspaces_api::fs_detect_stack),
        )
        .route(
            "/api/v1/workspace-templates",
            get(crate::workspaces_api::workspace_templates_list),
        )
        .route(
            "/api/v1/workspaces/import-bundle",
            post(crate::workspaces_api::workspaces_import_bundle),
        )
        .route(
            "/api/v1/workspaces/{id}/portable-bundle",
            get(crate::workspaces_api::workspaces_portable_bundle),
        )
        // F19 (T-19.4) — Config-as-Code sync (mcp-studio.workspace.json)
        .route(
            "/api/v1/workspaces/{id}/config-sync/diff",
            get(crate::workspaces_api::workspaces_config_sync_diff),
        )
        .route(
            "/api/v1/workspaces/{id}/config-sync/export",
            post(crate::workspaces_api::workspaces_config_sync_export),
        )
        .route(
            "/api/v1/workspaces/{id}/config-sync/apply",
            post(crate::workspaces_api::workspaces_config_sync_apply),
        )
        // F4b — workspace CRUD, lifecycle, port check, clone, export, operations (T-4.3–T-4.5, T-4.14)
        .route(
            "/api/v1/workspaces",
            get(workspaces_list).post(crate::workspaces_api::workspaces_create),
        )
        .route("/api/v1/listeners", get(listeners_list))
        .route(
            "/api/v1/workspaces/{id}",
            get(crate::workspaces_api::workspaces_get)
                .patch(crate::workspaces_api::workspaces_patch)
                .delete(crate::workspaces_api::workspaces_delete),
        )
        .route(
            "/api/v1/workspaces/{id}/clone",
            post(crate::workspaces_api::workspaces_clone),
        )
        .route(
            "/api/v1/workspaces/{id}/export",
            get(crate::workspaces_api::workspaces_export),
        )
        .route(
            "/api/v1/workspaces/{id}/actions/start",
            post(crate::workspaces_api::action_start),
        )
        .route(
            "/api/v1/workspaces/{id}/actions/stop",
            post(crate::workspaces_api::action_stop),
        )
        .route(
            "/api/v1/workspaces/{id}/actions/restart",
            post(crate::workspaces_api::action_restart),
        )
        .route(
            "/api/v1/workspaces/{id}/actions/reload",
            post(crate::workspaces_api::action_reload),
        )
        .route(
            "/api/v1/workspaces/{id}/status",
            get(crate::workspaces_api::workspace_status),
        )
        .route(
            "/api/v1/workspaces/{id}/port/check",
            post(crate::workspaces_api::workspace_port_check),
        )
        .route(
            "/api/v1/operations",
            get(crate::workspaces_api::operations_list),
        )
        .route(
            "/api/v1/operations/{id}",
            get(crate::workspaces_api::operations_get)
                .delete(crate::observability::operations_cancel),
        )
        // F4d — observability, audit trail & live SSE (T-4.10–T-4.12)
        .route(
            "/api/v1/workspaces/{id}/metrics",
            get(crate::observability::workspace_metrics),
        )
        .route(
            "/api/v1/workspaces/{id}/queue",
            get(crate::observability::workspace_queue),
        )
        .route(
            "/api/v1/workspaces/{id}/tools",
            get(crate::observability::workspace_tools),
        )
        .route(
            "/api/v1/workspaces/{id}/logs",
            get(crate::observability::workspace_logs),
        )
        .route(
            "/api/v1/workspaces/{id}/requests",
            get(crate::observability::workspace_requests)
                .delete(crate::observability::workspace_requests_clear),
        )
        .route("/api/v1/audit", get(crate::observability::audit_list))
        .route("/api/v1/events", get(crate::observability::live_events))
        // F18 (T-18.4) — Prometheus metrics & HMAC-SHA256 notification webhooks
        .route(
            "/api/v1/metrics/prometheus",
            get(crate::observability::prometheus_metrics),
        )
        .route(
            "/api/v1/webhooks",
            get(crate::observability::webhooks_list).post(crate::observability::webhooks_create),
        )
        .route(
            "/api/v1/webhooks/{id}",
            axum::routing::patch(crate::observability::webhooks_patch)
                .delete(crate::observability::webhooks_delete),
        )
        .route(
            "/api/v1/webhooks/{id}/test",
            post(crate::observability::webhooks_test),
        )
        // F5 — tunnel, domain & public access (T-5.1–T-5.9)
        .route(
            "/api/v1/tunnel/cloudflared/status",
            get(crate::tunnel_api::cloudflared_status),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel",
            get(crate::tunnel_api::tunnel_get).put(crate::tunnel_api::tunnel_put),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/actions/start",
            post(crate::tunnel_api::tunnel_start),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/actions/stop",
            post(crate::tunnel_api::tunnel_stop),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/actions/restart",
            post(crate::tunnel_api::tunnel_restart),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/verify",
            post(crate::tunnel_api::tunnel_verify),
        )
        // F19 (T-19.1) — multi-domain per workspace & domain history
        .route(
            "/api/v1/workspaces/{id}/domains",
            get(crate::tunnel_api::domains_list).post(crate::tunnel_api::domains_add),
        )
        .route(
            "/api/v1/workspaces/{id}/domains/history",
            get(crate::tunnel_api::domains_history),
        )
        .route(
            "/api/v1/workspaces/{id}/domains/{domain_id}",
            delete(crate::tunnel_api::domains_delete),
        )
        .route(
            "/api/v1/workspaces/{id}/domains/{domain_id}/primary",
            post(crate::tunnel_api::domains_promote_primary),
        )
        .route(
            "/api/v1/workspaces/{id}/domains/{domain_id}/verify",
            post(crate::tunnel_api::domains_verify),
        )
        // F6 — upstream connections / proxy gateway (T-6.1–T-6.9)
        .route(
            "/api/v1/workspaces/{id}/connections",
            get(crate::proxy_api::connections_list).post(crate::proxy_api::connections_create),
        )
        .route(
            "/api/v1/connections/{id}",
            get(crate::proxy_api::connections_get)
                .patch(crate::proxy_api::connections_patch)
                .delete(crate::proxy_api::connections_delete),
        )
        .route(
            "/api/v1/connections/{id}/test",
            post(crate::proxy_api::connections_test),
        )
        // F25 (D43 / T-25.4) — Standalone Transparent MCP Proxy Gateway (#proxy-hub)
        .route(
            "/api/v1/proxies",
            get(crate::proxy_hub_api::proxies_list).post(crate::proxy_hub_api::proxies_create),
        )
        .route(
            "/api/v1/proxies/{id}",
            get(crate::proxy_hub_api::proxies_get)
                .patch(crate::proxy_hub_api::proxies_patch)
                .delete(crate::proxy_hub_api::proxies_delete),
        )
        .route(
            "/api/v1/proxies/{id}/actions/start",
            post(crate::proxy_hub_api::proxies_start),
        )
        .route(
            "/api/v1/proxies/{id}/actions/stop",
            post(crate::proxy_hub_api::proxies_stop),
        )
        .route(
            "/api/v1/proxies/{id}/actions/restart",
            post(crate::proxy_hub_api::proxies_restart),
        )
        .route(
            "/api/v1/proxies/{id}/test-target",
            post(crate::proxy_hub_api::proxies_test_target),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel",
            get(crate::proxy_hub_api::proxy_tunnel_get).put(crate::proxy_hub_api::proxy_tunnel_put),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel/actions/start",
            post(crate::proxy_hub_api::proxy_tunnel_start),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel/actions/stop",
            post(crate::proxy_hub_api::proxy_tunnel_stop),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel/verify",
            post(crate::proxy_hub_api::proxy_tunnel_verify),
        )
        .route(
            "/api/v1/proxies/{id}/cors",
            get(crate::proxy_hub_api::proxy_cors_get).put(crate::proxy_hub_api::proxy_cors_put),
        )
        .route(
            "/api/v1/proxies/{id}/auth",
            get(crate::proxy_hub_api::proxy_auth_get).put(crate::proxy_hub_api::proxy_auth_put),
        )
        .route(
            "/api/v1/proxies/{id}/tokens",
            get(crate::proxy_hub_api::proxy_tokens_list)
                .post(crate::proxy_hub_api::proxy_tokens_create),
        )
        .route(
            "/api/v1/proxies/{id}/tokens/{token_id}",
            delete(crate::proxy_hub_api::proxy_tokens_revoke),
        )
        .route(
            "/api/v1/proxies/{id}/tokens/{token_id}/rotate",
            post(crate::proxy_hub_api::proxy_tokens_rotate),
        )
        .route(
            "/api/v1/proxies/{id}/oauth",
            get(crate::proxy_hub_api::proxy_oauth_get)
                .put(crate::proxy_hub_api::proxy_oauth_put)
                .delete(crate::proxy_hub_api::proxy_oauth_delete),
        )
        .route(
            "/api/v1/proxies/{id}/oauth/refresh-tokens",
            get(crate::proxy_hub_api::proxy_oauth_refresh_tokens_list),
        )
        .route(
            "/api/v1/proxies/{id}/oauth/refresh-tokens/{token_id}",
            delete(crate::proxy_hub_api::proxy_oauth_refresh_token_revoke),
        )
        .route(
            "/api/v1/proxies/{id}/oauth/clients",
            get(crate::proxy_hub_api::proxy_oauth_clients_list),
        )
        .route(
            "/api/v1/proxies/{id}/oauth/clients/{client_id}",
            delete(crate::proxy_hub_api::proxy_oauth_client_delete),
        )
        .route(
            "/api/v1/proxies/{id}/requests",
            get(crate::proxy_hub_api::proxy_requests_list)
                .delete(crate::proxy_hub_api::proxy_requests_clear),
        )
        .route(
            "/api/v1/proxies/{id}/logs",
            get(crate::proxy_hub_api::proxy_logs_list),
        )
        // F4c — editor config, auth UI, diagnostics, snippet (T-4.6–T-4.9)
        .route(
            "/api/v1/workspaces/{id}/headers",
            get(ws_headers_get).put(ws_headers_put),
        )
        .route(
            "/api/v1/workspaces/{id}/cors",
            get(ws_cors_get).put(ws_cors_put),
        )
        // F17 (T-17.2) — per-workspace Policy DSL CRUD & dry-run test
        .route(
            "/api/v1/workspaces/{id}/policy",
            get(ws_policy_get).put(ws_policy_put),
        )
        .route("/api/v1/workspaces/{id}/policy/test", post(ws_policy_test))
        // F18 (T-18.2) — per-workspace resource & rate-budget quotas
        .route(
            "/api/v1/workspaces/{id}/quotas",
            get(ws_quotas_get).put(ws_quotas_put),
        )
        .route(
            "/api/v1/workspaces/{id}/auth",
            get(ws_auth_get).put(ws_auth_put),
        )
        .route(
            "/api/v1/workspaces/{id}/tokens",
            get(tokens_list).post(tokens_create),
        )
        .route("/api/v1/tokens/{id}/rotate", post(token_rotate))
        .route("/api/v1/tokens/{id}", delete(token_revoke))
        .route(
            "/api/v1/workspaces/{id}/oauth",
            get(ws_oauth_get).put(ws_oauth_put),
        )
        .route(
            "/api/v1/workspaces/{id}/oauth/refresh-tokens",
            get(ws_oauth_refresh_tokens_list),
        )
        .route(
            "/api/v1/workspaces/{id}/oauth/refresh-tokens/{token_id}",
            delete(ws_oauth_refresh_token_revoke),
        )
        .route(
            "/api/v1/workspaces/{id}/oauth/clients",
            get(ws_oauth_clients_list),
        )
        .route(
            "/api/v1/workspaces/{id}/oauth/clients/{client_id}",
            delete(ws_oauth_client_delete),
        )
        .route("/api/v1/workspaces/{id}/diagnostics", post(ws_diagnostics))
        .route("/api/v1/workspaces/{id}/snippets", get(ws_snippets))
        // F23 (T-23.4 / D41) — Project Profile & Constitution (.knowledges/project-profile.md)
        .route(
            "/api/v1/workspaces/{id}/profile",
            get(ws_profile_get).put(ws_profile_put),
        )
        .route(
            "/api/v1/workspaces/{id}/profile/audit-done",
            post(ws_profile_mark_audit_done),
        )
        // Read-only .knowledges/ viewer for remote concept review in Dashboard
        .route(
            "/api/v1/workspaces/{id}/knowledges",
            get(ws_knowledges_list),
        )
        .route(
            "/api/v1/workspaces/{id}/knowledges/file",
            get(ws_knowledges_file),
        )
        // F12 — Guided Workflow Plans & Milestones (D32 / T-12.6)
        .route(
            "/api/v1/workspaces/{id}/plans",
            get(crate::tickets_api::plans_list),
        )
        .route(
            "/api/v1/workspaces/{id}/plans/{plan_id}",
            get(crate::tickets_api::plan_get),
        )
        .route(
            "/api/v1/workspaces/{id}/plans/{plan_id}/approve",
            post(crate::tickets_api::plan_approve),
        )
        .route(
            "/api/v1/workspaces/{id}/plans/{plan_id}/reject",
            post(crate::tickets_api::plan_reject),
        )
        // F9 — Task Board Tickets & Operator Notes (D27 / T-9.7)
        .route(
            "/api/v1/workspaces/{id}/tickets",
            get(crate::tickets_api::tickets_list),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}",
            get(crate::tickets_api::ticket_get).delete(crate::tickets_api::ticket_delete),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/notes",
            post(crate::tickets_api::ticket_add_note),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/approve-request",
            post(crate::tickets_api::ticket_approve_request),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/reject-request",
            post(crate::tickets_api::ticket_reject_request),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/release-ownership",
            post(crate::tickets_api::ticket_release_ownership),
        )
        // F9 D29 (T-9.9) — Active agent sessions & alias rename
        .route(
            "/api/v1/workspaces/{id}/sessions",
            get(crate::tickets_api::workspace_sessions_list),
        )
        .route(
            "/api/v1/workspaces/{id}/sessions/{session_id}/alias",
            axum::routing::patch(crate::tickets_api::workspace_session_rename_alias),
        )
        .route(
            "/api/v1/workspaces/{id}/sessions/{session_id}/knowledge-write",
            axum::routing::patch(
                crate::tickets_api::workspace_session_set_knowledge_write_delegate,
            ),
        )
        .route(
            "/api/v1/workspaces/{id}/sessions/{session_id}/ticket-create",
            axum::routing::patch(crate::tickets_api::workspace_session_set_ticket_create_delegate),
        )
        // F20 (T-20.2 / FR-10) — Project & Global Markdown Memories
        .route(
            "/api/v1/workspaces/{id}/memories",
            get(crate::memories_api::memories_list).post(crate::memories_api::memories_create),
        )
        .route(
            "/api/v1/workspaces/{id}/memories/{name}",
            get(crate::memories_api::memories_get)
                .put(crate::memories_api::memories_put)
                .delete(crate::memories_api::memories_delete),
        )
        .route(
            "/api/v1/workspaces/{id}/memories/{name}/rename",
            post(crate::memories_api::memories_rename),
        )
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

// ---------------------------------------------------------------- middleware

async fn guard(State(state): State<SharedState>, mut req: Request, next: Next) -> Response {
    let direct_tls = state.control.tls_mode == crate::config::TlsMode::File;

    // Allow in-process custom protocol origin (mcpstudio://localhost) for zero-port desktop mode.
    let is_desktop_protocol = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o.starts_with("mcpstudio://"));

    let host_ok = is_desktop_protocol
        || req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| host_matches(h, &state.control.instance));
    if !host_ok {
        return with_security_headers(
            ApiError::new(StatusCode::FORBIDDEN, "invalid_host", "Unknown host").into_response(),
            direct_tls,
        );
    }

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let is_https =
        direct_tls || request_is_https(peer_ip, &state.control.trusted_proxy_cidrs, req.headers());

    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let is_desktop_allowed = origin.starts_with("mcpstudio://");
        if !is_desktop_allowed && !origin_matches(origin, &state.control.instance, is_https) {
            return with_security_headers(
                ApiError::new(StatusCode::FORBIDDEN, "invalid_origin", "Origin rejected")
                    .into_response(),
                is_https,
            );
        }
    }

    req.extensions_mut().insert(RequestHttps(is_https));
    with_security_headers(next.run(req).await, is_https)
}

/// True only when `peer_ip` matches a configured trusted proxy CIDR and
/// `X-Forwarded-Proto` is `https`. Spoofed headers from untrusted peers are ignored.
fn request_is_https(
    peer_ip: Option<std::net::IpAddr>,
    trusted_cidrs: &[mcp_studio_core::cors::Cidr],
    headers: &HeaderMap,
) -> bool {
    let Some(ip) = peer_ip else {
        return false;
    };
    let xfp = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok());
    let fwd = mcp_studio_core::cors::resolve_forwarded(ip, trusted_cidrs, None, xfp, None);
    fwd.trusted && fwd.proto.as_deref() == Some("https")
}

fn host_matches(host: &str, inst: &InstanceView) -> bool {
    let port = inst.control_plane_port;
    if acceptable_hosts(effective_host(inst))
        .into_iter()
        .any(|n| host == n || host == host_bracket(n) || host == host_port(n, port))
    {
        return true;
    }
    if let Some(ref pub_origin) = inst.control_plane_public_origin
        && let Some((scheme, authority)) = pub_origin.split_once("://")
    {
        return host.eq_ignore_ascii_case(authority)
            || (!authority.contains(':')
                && ((scheme == "https"
                    && host.eq_ignore_ascii_case(&format!("{authority}:443")))
                    || (scheme == "http"
                        && host.eq_ignore_ascii_case(&format!("{authority}:80")))));
    }
    false
}

fn origin_matches(origin: &str, inst: &InstanceView, is_https: bool) -> bool {
    if let Some(ref pub_origin) = inst.control_plane_public_origin
        && origin
            .trim_end_matches('/')
            .eq_ignore_ascii_case(pub_origin)
    {
        return true;
    }
    let port = inst.control_plane_port;
    let scheme = if is_https { "https" } else { "http" };
    acceptable_hosts(effective_host(inst)).into_iter().any(|n| {
        origin == format!("{scheme}://{}", host_port(n, port))
            || origin == format!("{scheme}://{}", host_bracket(n))
    })
}

pub(crate) fn host_bracket(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// When the host is configured as loopback, all loopback aliases are accepted (e.g.
/// `localhost` vs `127.0.0.1`); a non-loopback host must match exactly.
fn acceptable_hosts(h: &str) -> Vec<&str> {
    if LOOPBACK_HOSTS.contains(&h) {
        LOOPBACK_HOSTS.to_vec()
    } else {
        vec![h]
    }
}

/// `host:port` with IPv6 brackets.
fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn effective_host(inst: &InstanceView) -> &str {
    if inst.control_plane_host.is_empty() {
        LOOPBACK_IP
    } else {
        inst.control_plane_host.as_str()
    }
}

fn with_security_headers(mut res: Response, is_https: bool) -> Response {
    let h = res.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if is_https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}

// ---------------------------------------------------------------- system

async fn index() -> impl IntoResponse {
    Html(INDEX_HTML)
}

async fn asset_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}

async fn asset_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

async fn asset_favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG)
}

async fn healthz(State(state): State<SharedState>) -> Response {
    let metrics = state.runtime.metrics.snapshot(state.runtime.queue_depth());
    Json(json!({"status": "ok", "version": VERSION, "metrics": metrics})).into_response()
}

async fn readyz(State(state): State<SharedState>) -> Response {
    let ok = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.query_int("SELECT 1").is_ok()
    };
    if ok {
        (StatusCode::OK, Json(json!({"status": "ready"}))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "unavailable"})),
        )
            .into_response()
    }
}

async fn version() -> Response {
    Json(json!({
        "data": { "app": VERSION, "protocol": crate::mcp::PROTOCOL_VERSION }
    }))
    .into_response()
}

async fn not_found() -> Response {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "endpoint not found").into_response()
}

// ---------------------------------------------------------------- setup & auth

async fn setup_status(State(state): State<SharedState>) -> Result<Json<Value>, ApiError> {
    let has = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::count_users(conn.conn()).map_err(|e| map_err(&state, &e))? > 0
    };
    Ok(Json(json!({
        "data": { "setup_required": !has, "setup_closed": has }
    })))
}

#[derive(Deserialize)]
struct SetupBody {
    username: String,
    #[serde(default)]
    display_name: String,
    password: String,
}

async fn setup(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SetupBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();

    let is_desktop_protocol = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o.starts_with("mcpstudio://"));
    if !is_desktop_protocol && !peer.ip().is_loopback() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "setup_loopback_only",
            "setup can only be performed from loopback",
        ));
    }
    let key = peer.ip().to_string();
    if !{
        let mut lim = mcp_studio_core::lock(&state.control.setup_limit);
        lim.allow(&key, now, SETUP_WINDOW_MS, SETUP_MAX)
    } {
        return Err(rate_limited(SETUP_WINDOW_MS / 1000));
    }
    mcp_studio_core::lock(&state.control.setup_limit).record(&key, now);

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if accounts::count_users(conn.conn()).map_err(|e| map_err(&state, &e))? > 0 {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "setup_closed",
                "setup already completed",
            ));
        }
    }
    check_setup_token(&state, &headers, now)?;

    if !accounts::valid_username(body.username.trim()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid username (3-32, alphanumeric/_/-)",
        ));
    }
    if !accounts::valid_password(&body.password) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password must be at least 12 characters",
        ));
    }

    let pw = body.password.clone();
    let hash = tokio::task::spawn_blocking(move || accounts::hash_password(&pw))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?
        .map_err(|e| map_err(&state, &e))?;

    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let u = accounts::create_user(
            conn.conn(),
            body.username.trim(),
            body.display_name.trim(),
            &hash,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        // audit on the same path; an audit failure does not fail setup.
        let uid_s = u.id.to_string();
        if let Err(e) = accounts::insert_audit(
            conn.conn(),
            "system",
            None,
            "setup.complete",
            Some("user"),
            Some(&uid_s),
            Some(LOOPBACK_IP),
            "{}",
            now,
        ) {
            state
                .control
                .logger
                .error("audit setup failed", &[field("detail", &e.to_string())]);
        }
        u
    };

    // consume setup token (single use)
    {
        let mut s = mcp_studio_core::lock(&state.control.setup);
        s.token_hash = None;
        s.expires_at = 0;
    }

    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    Ok(json_with_cookie(
        StatusCode::CREATED,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        Some(session_cookie(&token, is_https)),
    ))
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
    #[serde(default)]
    otp: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

async fn login(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<LoginBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let key = peer.ip().to_string();
    if !{
        let mut lim = mcp_studio_core::lock(&state.control.login);
        lim.allow(&key, now, LOGIN_WINDOW_MS, LOGIN_MAX)
    } {
        return Err(rate_limited(LOGIN_WINDOW_MS / 1000));
    }

    let stored = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(conn.conn(), body.username.trim())
            .map_err(|e| map_err(&state, &e))?
    };

    let Some((user_id, phash)) = stored else {
        // Dummy verification so response time matches the case where the username exists
        // (anti-enumeration via timing). The result is intentionally discarded.
        let pw = body.password.clone();
        let _timing = tokio::task::spawn_blocking(move || {
            accounts::verify_password(accounts::dummy_password_hash(), &pw)
        })
        .await;
        record_login_fail(&state, &key, now);
        return Err(invalid_credentials());
    };

    let pw = body.password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &pw))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?;
    if !ok {
        record_login_fail(&state, &key, now);
        audit(
            &state,
            "user",
            Some(&user_id.to_string()),
            "login.failed",
            now,
        );
        return Err(invalid_credentials());
    }

    let (user, mfa_outcome) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let u = accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found")
            })?;
        if u.mfa_enabled {
            let has_otp = body.otp.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_rc = body
                .recovery_code
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !has_otp && !has_rc {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "mfa_required",
                    "MFA verification code or recovery code required",
                ));
            }
            match accounts::verify_login_mfa(
                conn.conn(),
                &state.runtime.master_key.key,
                u.id,
                body.otp.as_deref(),
                body.recovery_code.as_deref(),
                now,
            ) {
                Ok(outcome) => (u, Some(outcome)),
                Err(accounts::AccountError::InvalidMfaCode) => {
                    let uid_s = u.id.to_string();
                    audit_conn(
                        &state.control.logger,
                        conn.conn(),
                        "user",
                        Some(&uid_s),
                        "login.mfa_failed",
                        now,
                    );
                    drop(conn);
                    record_login_fail(&state, &key, now);
                    return Err(ApiError::new(
                        StatusCode::UNAUTHORIZED,
                        "invalid_mfa_code",
                        "invalid MFA code or recovery code",
                    ));
                }
                Err(e) => return Err(map_err(&state, &e)),
            }
        } else {
            (u, None)
        }
    };

    mcp_studio_core::lock(&state.control.login).clear(&key);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid_s = user.id.to_string();
        let action = match mfa_outcome {
            Some(accounts::MfaVerifyOutcome::RecoveryCode) => "login.success_recovery_code",
            _ => "login.success",
        };
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            action,
            now,
        );
    };

    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    Ok(json_with_cookie(
        StatusCode::OK,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        Some(session_cookie(&token, is_https)),
    ))
}

async fn logout(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::delete_session(conn.conn(), auth.user_id, &hex::encode(&th))
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "logout",
            now,
        );
    }
    Ok(json_with_cookie(
        StatusCode::NO_CONTENT,
        json!({}),
        Some(clear_cookie(is_https)),
    ))
}

async fn logout_all(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::delete_all_sessions(conn.conn(), auth.user_id, None)
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "logout_all",
            now,
        );
    }
    Ok(json_with_cookie(
        StatusCode::NO_CONTENT,
        json!({}),
        Some(clear_cookie(is_https)),
    ))
}

async fn me(
    State(state): State<SharedState>,
    Extension(RequestHttps(is_https)): Extension<RequestHttps>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, _auth) = session_from(&state, &headers, now)?;
    // The guard validated this Host and resolved HTTPS from a trusted proxy.
    // Remember the origin actually used by this operator (localhost and
    // 127.0.0.1 have different cookie jars even when they share a listener).
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let scheme = if is_https { "https" } else { "http" };
        *mcp_studio_core::lock(&state.control.dashboard_origin) =
            Some(format!("{scheme}://{host}"));
    }
    // CSRF rotation: the raw value is sent once, the DB stores only the hash.
    let csrf = accounts::new_token();
    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::rotate_csrf(conn.conn(), &th, &accounts::token_hash(&csrf))
            .map_err(|e| map_err(&state, &e))?;
        accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))?
    };
    Ok(Json(json!({
        "data": { "user": user_json(&user), "csrf_token": csrf }
    }))
    .into_response())
}

// ---------------------------------------------------------------- accounts & sessions

async fn account_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    let user = load_user(&state, auth.user_id)?;
    Ok(Json(json!({ "data": { "user": user_json(&user) } })).into_response())
}

// ---------------------------------------------------------------- F23 User & Project Profile

#[derive(Deserialize)]
struct UserProfileBody {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    engineering_maturity: Option<String>,
    #[serde(default)]
    autonomy_level: Option<String>,
    #[serde(default)]
    tradeoff_bias: Option<String>,
    #[serde(default)]
    communication_style: Option<String>,
    #[serde(default)]
    pushback_level: Option<String>,
    #[serde(default)]
    negative_constraints: Option<Vec<String>>,
}

async fn account_profile_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let (profile, skipped) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let p = mcp_studio_storage::profile::get_user_profile(conn.conn()).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to load user profile",
            )
        })?;
        let sk = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn()).unwrap_or(false);
        (p, sk)
    };
    Ok(Json(json!({
        "data": {
            "user_profile": profile,
            "configured": profile.is_some(),
            "user_profile_skipped": skipped,
        }
    }))
    .into_response())
}

async fn account_profile_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::clear_user_profile(conn.conn(), now).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to clear user profile",
            )
        })?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.profile.clear",
            now,
        );
    }
    Ok(Json(json!({
        "data": {
            "user_profile": Value::Null,
            "configured": false,
            "user_profile_skipped": false,
        }
    }))
    .into_response())
}

async fn account_profile_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UserProfileBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let mut profile = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::get_user_profile(conn.conn())
            .ok()
            .flatten()
            .unwrap_or_default()
    };
    if let Some(v) = req.role {
        profile.role = v.trim().to_string();
    }
    if let Some(v) = req.engineering_maturity {
        profile.engineering_maturity = v.trim().to_string();
    }
    if let Some(v) = req.autonomy_level {
        profile.autonomy_level =
            mcp_studio_core::profile::AutonomyLevel::parse(&v).map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "invalid autonomy_level",
                )
            })?;
    }
    if let Some(v) = req.tradeoff_bias {
        profile.tradeoff_bias = v.trim().to_string();
    }
    if let Some(v) = req.communication_style {
        profile.communication_style = v.trim().to_string();
    }
    if let Some(v) = req.pushback_level {
        profile.pushback_level = v.trim().to_string();
    }
    if let Some(list) = req.negative_constraints {
        profile.negative_constraints = list
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    profile.validate().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "user profile validation failed",
        )
    })?;

    let saved = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let saved = mcp_studio_storage::profile::upsert_user_profile(conn.conn(), &profile, now)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to save user profile",
                )
            })?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.profile.update",
            now,
        );
        saved
    };

    Ok(Json(json!({
        "data": {
            "user_profile": saved,
            "configured": true,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ProjectProfileBody {
    #[serde(default)]
    project_type: Option<String>,
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    stack_familiarity: Option<String>,
    #[serde(default)]
    principles: Option<Vec<String>>,
    #[serde(default)]
    audit_cadence: Option<String>,
    #[serde(default)]
    audit_every_n: Option<u32>,
    #[serde(default)]
    audit_skills_source: Option<String>,
    #[serde(default)]
    audit_skills: Option<Vec<String>>,
    #[serde(default)]
    install_audit_skills: Option<bool>,
    #[serde(default)]
    dod_preset: Option<String>,
    #[serde(default)]
    dod_items: Option<Vec<String>>,
    #[serde(default)]
    vision: Option<String>,
    #[serde(default)]
    v1_target: Option<String>,
    #[serde(default)]
    future_potential: Option<String>,
    #[serde(default)]
    hard_constraints: Option<Vec<String>>,
    #[serde(default)]
    non_goals: Option<Vec<String>>,
    #[serde(default)]
    project_constraints: Option<Vec<String>>,
}

async fn ws_profile_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let (ws, user_profile, changes_since_audit, profiling_skipped) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws = mcp_studio_storage::workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query workspace",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?;
        let user_profile = mcp_studio_storage::profile::get_user_profile(conn.conn())
            .ok()
            .flatten();
        let changes =
            mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), &id).unwrap_or(0);
        let skipped = mcp_studio_storage::profile::is_workspace_profiling_skipped(conn.conn(), &id)
            .unwrap_or(false);
        (ws, user_profile, changes, skipped)
    };
    let project_mode = if !ws.project_dir.trim().is_empty()
        && crate::knowledges::is_brownfield_project_in(
            std::path::Path::new(&ws.project_dir),
            &ws.knowledge_dir,
        ) {
        "brownfield"
    } else {
        "greenfield"
    };
    let project_profile = if ws.project_dir.trim().is_empty() {
        None
    } else {
        crate::knowledges::read_project_profile_in(
            std::path::Path::new(&ws.project_dir),
            &ws.knowledge_dir,
        )
        .ok()
        .flatten()
    };
    let audit_due = project_profile
        .as_ref()
        .is_some_and(|p| p.audit_cadence.is_due(changes_since_audit, p.audit_every_n));
    let compact_digest = mcp_studio_core::profile::build_compact_constitution_digest(
        user_profile.as_ref(),
        project_profile.as_ref(),
        audit_due,
    );
    let recommended = mcp_studio_core::profile::recommended_audit_skills(
        project_profile
            .as_ref()
            .map(|p| p.stack_familiarity.as_str())
            .unwrap_or(""),
        project_profile
            .as_ref()
            .map(|p| p.project_type.as_str())
            .unwrap_or("service"),
    );

    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "project_mode": project_mode,
            "profiling_skipped": profiling_skipped,
            "project_profile": project_profile,
            "configured": project_profile.is_some(),
            "compact_digest": compact_digest,
            "changes_since_audit": changes_since_audit,
            "audit_due": audit_due,
            "recommended_audit_skills": recommended,
        }
    }))
    .into_response())
}

async fn ws_profile_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ProjectProfileBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let ws = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query workspace",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?
    };
    if ws.project_dir.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "workspace project_dir is not configured",
        ));
    }
    let dir = std::path::PathBuf::from(&ws.project_dir);
    let mut profile = crate::knowledges::read_project_profile_in(&dir, &ws.knowledge_dir)
        .ok()
        .flatten()
        .unwrap_or_default();

    let clean_vec = |v: Vec<String>| -> Vec<String> {
        v.into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };

    if let Some(v) = req.project_type {
        profile.project_type = v.trim().to_string();
    }
    if let Some(v) = req.phase {
        profile.phase = mcp_studio_core::profile::ProjectPhase::parse(&v).map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_params", "invalid phase")
        })?;
    }
    if let Some(v) = req.stack_familiarity {
        profile.stack_familiarity = v.trim().to_string();
    }
    if let Some(v) = req.principles {
        profile.principles = clean_vec(v);
    }
    if let Some(v) = req.audit_cadence {
        profile.audit_cadence =
            mcp_studio_core::profile::AuditCadence::parse(&v).map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "invalid audit_cadence",
                )
            })?;
    }
    if let Some(v) = req.audit_every_n {
        profile.audit_every_n = v.clamp(1, 100);
    }
    if let Some(v) = req.audit_skills_source {
        profile.audit_skills_source = v.trim().to_string();
    }
    if let Some(v) = req.audit_skills {
        profile.audit_skills = clean_vec(v);
    }
    if let Some(v) = req.dod_preset {
        let preset = mcp_studio_core::profile::DodPreset::parse(&v).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_params",
                "invalid dod_preset",
            )
        })?;
        profile.dod_preset = preset;
        if req.dod_items.is_none() && preset != mcp_studio_core::profile::DodPreset::Custom {
            profile.dod_items = preset.default_items();
        }
    }
    if let Some(v) = req.dod_items {
        profile.dod_items = clean_vec(v);
    }
    if let Some(v) = req.vision {
        profile.vision = v.trim().to_string();
    }
    if let Some(v) = req.v1_target {
        profile.v1_target = v.trim().to_string();
    }
    if let Some(v) = req.future_potential {
        profile.future_potential = v.trim().to_string();
    }
    if let Some(v) = req.hard_constraints {
        profile.hard_constraints = clean_vec(v);
    }
    if let Some(v) = req.non_goals {
        profile.non_goals = clean_vec(v);
    }
    if let Some(v) = req.project_constraints {
        profile.project_constraints = clean_vec(v);
    }

    let (path, recalibration_hint, warnings) =
        crate::knowledges::write_project_profile_in(&dir, &ws.knowledge_dir, &profile, now)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "failed to write project profile",
                )
            })?;

    let sync_skills = req
        .install_audit_skills
        .unwrap_or(!profile.audit_skills.is_empty());
    let audit_skills_sync = if sync_skills {
        Some(crate::knowledges::sync_audit_skills_offline_safe(
            &dir,
            &profile.audit_skills_source,
            &profile.audit_skills,
        ))
    } else {
        None
    };

    profile.updated_at = now;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.profile.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }

    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "path": path,
            "project_profile": profile,
            "phase_recalibration_hint": recalibration_hint,
            "audit_skills_sync": audit_skills_sync,
            "warnings": warnings,
        }
    }))
    .into_response())
}

async fn ws_profile_mark_audit_done(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query workspace",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?;
        mcp_studio_storage::profile::reset_workspace_audit_counter(conn.conn(), &id, now).map_err(
            |_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to reset audit counter",
                )
            },
        )?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.profile.audit_done",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "changes_since_audit": 0,
            "audit_due": false,
            "reset_at": now,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct KnowledgeFileQuery {
    path: String,
}

async fn ws_knowledges_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
    let kdir_warning = mcp_studio_storage::workspaces::knowledge_dir_warning(&kdir);
    if ws.project_dir.trim().is_empty() {
        return Ok(Json(json!({
            "data": {
                "workspace_id": id,
                "configured": false,
                "knowledge_dir": kdir,
                "knowledge_dir_warning": kdir_warning,
                "project_mode": "greenfield",
                "project_profile_ready": false,
                "tier1_ready": false,
                "files": [],
            }
        }))
        .into_response());
    }
    let dir = std::path::Path::new(&ws.project_dir);
    let files = crate::knowledges::list_knowledge_files_in(dir, &kdir).unwrap_or_default();
    let tiers = crate::knowledges::inspect_knowledge_tiers_in(dir, &kdir);
    let is_brownfield = crate::knowledges::is_brownfield_project_in(dir, &kdir);
    let project_profile_ready = crate::knowledges::read_project_profile_in(dir, &kdir)
        .ok()
        .flatten()
        .is_some();
    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "configured": true,
            "knowledge_dir": kdir,
            "knowledge_dir_warning": kdir_warning,
            "project_mode": if is_brownfield { "brownfield" } else { "greenfield" },
            "project_profile_ready": project_profile_ready,
            "tier1_ready": tiers.tier1_ready,
            "files": files,
        }
    }))
    .into_response())
}

async fn ws_knowledges_file(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<KnowledgeFileQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    if ws.project_dir.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "workspace project_dir is not configured",
        ));
    }
    let dir = std::path::Path::new(&ws.project_dir);
    let (norm_path, content) =
        crate::knowledges::read_knowledge_file_in(dir, &ws.knowledge_dir, &query.path).map_err(
            |msg| {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("not found")
                    || lower.contains("no such file")
                    || lower.contains("does not exist")
                    || lower.contains("does not have")
                {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "knowledge file not found",
                    )
                } else if lower.contains("exceeds") {
                    ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "knowledge file exceeds maximum readable size",
                    )
                } else if lower.contains("utf-8") {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_encoding",
                        "knowledge file is not valid UTF-8",
                    )
                } else {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_params",
                        "invalid knowledge file path",
                    )
                }
            },
        )?;
    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "path": norm_path,
            "bytes": content.len(),
            "content": content,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct AccountPatch {
    display_name: String,
}

async fn account_patch(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AccountPatch>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    if body.display_name.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "display_name must not be empty",
        ));
    }
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::update_display_name(conn.conn(), &body.display_name, now)
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.update",
            now,
        );
    }
    let user = load_user(&state, auth.user_id)?;
    Ok(Json(json!({ "data": { "user": user_json(&user) } })).into_response())
}

#[derive(Deserialize)]
struct PasswordBody {
    current_password: String,
    new_password: String,
}

async fn account_password(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PasswordBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    if !accounts::valid_password(&body.new_password) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password must be at least 12 characters",
        ));
    }

    let phash = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(
            conn.conn(),
            &load_user(&state, auth.user_id)?.username,
        )
        .map_err(|e| map_err(&state, &e))?
        .map(|(_, h)| h)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))?
    };
    let current = body.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &current))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?;
    if !ok {
        return Err(invalid_credentials());
    }

    let np = body.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || accounts::hash_password(&np))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?
        .map_err(|e| map_err(&state, &e))?;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::update_password(conn.conn(), &new_hash, now).map_err(|e| map_err(&state, &e))?;
        // revoke other sessions, keep the current session
        accounts::delete_all_sessions(conn.conn(), auth.user_id, Some(&th))
            .map_err(|e| map_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.password",
            now,
        );
    }
    Ok(Json(json!({ "data": { "ok": true } })).into_response())
}

// ---------------------------------------------------------------- TOTP MFA (F17: T-17.1)

fn mfa_status_json(st: &accounts::MfaStatus) -> Value {
    json!({
        "enabled": st.enabled,
        "enrolled_at": st.enrolled_at,
        "pending": st.pending,
        "recovery_codes_remaining": st.recovery_codes_remaining,
    })
}

async fn account_mfa_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let _ = session_from(&state, &headers, now)?;
    let st = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?
    };
    Ok(Json(json!({ "data": mfa_status_json(&st) })).into_response())
}

async fn account_mfa_enroll_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let started = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::start_mfa_enrollment(
            conn.conn(),
            &state.runtime.master_key.key,
            "MCP Studio",
            now,
        )
        .map_err(|e| map_err(&state, &e))?
    };
    Ok(Json(json!({
        "data": {
            "secret_base32": started.secret_base32,
            "otpauth_uri": started.otpauth_uri,
            "digits": 6,
            "period": accounts::TOTP_PERIOD_SECS,
            "algorithm": "SHA1",
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct MfaConfirmBody {
    code: String,
}

async fn account_mfa_enroll_confirm(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<MfaConfirmBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (recovery_codes, status) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let codes = accounts::confirm_mfa_enrollment(
            conn.conn(),
            &state.runtime.master_key.key,
            &body.code,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        let st = accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?;
        (codes, st)
    };
    Ok(Json(json!({
        "data": {
            "status": mfa_status_json(&status),
            "recovery_codes": recovery_codes,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct MfaRegenerateBody {
    otp: String,
}

async fn account_mfa_recovery_regenerate(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<MfaRegenerateBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (recovery_codes, status) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let codes = accounts::regenerate_recovery_codes(
            conn.conn(),
            &state.runtime.master_key.key,
            &body.otp,
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        let st = accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?;
        (codes, st)
    };
    Ok(Json(json!({
        "data": {
            "status": mfa_status_json(&status),
            "recovery_codes": recovery_codes,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct MfaDisableBody {
    current_password: String,
    #[serde(default)]
    otp: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

async fn account_mfa_disable(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<MfaDisableBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let phash = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::password_hash_for_username(
            conn.conn(),
            &load_user(&state, auth.user_id)?.username,
        )
        .map_err(|e| map_err(&state, &e))?
        .map(|(_, h)| h)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))?
    };
    let current = body.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &current))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process",
            )
        })?;
    if !ok {
        return Err(invalid_credentials());
    }

    let status = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::disable_mfa(
            conn.conn(),
            &state.runtime.master_key.key,
            body.otp.as_deref(),
            body.recovery_code.as_deref(),
            now,
        )
        .map_err(|e| map_err(&state, &e))?;
        accounts::get_mfa_status(conn.conn()).map_err(|e| map_err(&state, &e))?
    };
    Ok(Json(json!({ "data": mfa_status_json(&status) })).into_response())
}

async fn sessions_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, auth) = session_from(&state, &headers, now)?;
    let current = hex::encode(&th);
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::list_sessions(conn.conn(), auth.user_id).map_err(|e| map_err(&state, &e))?
    };
    let data: Vec<Value> = list
        .into_iter()
        .map(|s| {
            json!({
                "id_hash_hex": s.id_hash_hex,
                "created_at": s.created_at,
                "last_seen": s.last_seen,
                "expires_at": s.expires_at,
                "ip": s.ip,
                "user_agent": s.user_agent,
                "current": s.id_hash_hex == current,
            })
        })
        .collect();
    Ok(Json(json!({ "data": data })).into_response())
}

async fn session_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let removed = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::delete_session(conn.conn(), auth.user_id, &id).map_err(|e| map_err(&state, &e))?
    };
    if !removed {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "session not found",
        ));
    }
    Ok(Json(json!({ "data": { "ok": true } })).into_response())
}

// ---------------------------------------------------------------- system info

async fn system_info(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    Ok(Json(json!({
        "data": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": VERSION,
            "uptime_ms": now.saturating_sub(state.control.started_at_ms),
            "tls": state.control.tls_mode.label(),
        }
    }))
    .into_response())
}

async fn system_settings(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    Ok(Json(json!({ "data": { "instance": state.control.instance.to_json() } })).into_response())
}

fn valid_backup_bundle_name(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || s == "."
        || s == ".."
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(s.to_string())
}

fn map_backup_err(e: &mcp_studio_storage::db::BackupError) -> ApiError {
    use mcp_studio_storage::db::BackupError;
    match e {
        BackupError::InvalidPath(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "invalid backup bundle name",
        ),
        BackupError::TargetExists(_) => ApiError::new(
            StatusCode::CONFLICT,
            "backup_exists",
            "backup bundle already exists",
        ),
        BackupError::MissingFile(_) => ApiError::new(
            StatusCode::NOT_FOUND,
            "backup_not_found",
            "backup bundle or required file not found",
        ),
        BackupError::InvalidManifest(_) | BackupError::UnsupportedFormatVersion(_) => {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_backup",
                "invalid or unsupported backup manifest",
            )
        }
        BackupError::SchemaEpochMismatch { .. } | BackupError::SchemaVersionUnsupported { .. } => {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_mismatch",
                "backup schema epoch or version is incompatible",
            )
        }
        BackupError::ChecksumMismatch { .. } | BackupError::CorruptSnapshot(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "corrupt_backup",
            "backup snapshot checksum or integrity check failed",
        ),
        BackupError::KeyVersionMismatch { .. } | BackupError::MasterKeyMismatch => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "key_mismatch",
            "master key or key_version does not match backup",
        ),
        BackupError::Io(_) | BackupError::Sqlite(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup_failed",
            "backup or restore operation failed",
        ),
    }
}

#[derive(Deserialize, Default)]
struct SystemBackupBody {
    #[serde(default)]
    name: Option<String>,
}

async fn system_backup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SystemBackupBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let name = match body.name.as_deref() {
        Some(raw) if !raw.trim().is_empty() => valid_backup_bundle_name(raw).ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_path",
                "backup bundle name must be 1..64 safe filename characters without path separators",
            )
        })?,
        _ => format!("backup-{now}"),
    };

    let backups_root = std::path::PathBuf::from(&state.control.instance.data_dir).join("backups");
    let bundle_dir = backups_root.join(&name);
    let non_secret_cfg = state.control.instance.to_json();

    let rep = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rep =
            mcp_studio_storage::db::create_backup_bundle(&conn, &bundle_dir, non_secret_cfg, now)
                .map_err(|e| map_backup_err(&e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "system.backup.create",
            Some("system"),
            Some(&name),
            now,
        );
        rep
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": {
                "name": name,
                "bundle_dir": rep.bundle_dir.to_string_lossy(),
                "manifest": rep.manifest,
            }
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct SystemRestoreBody {
    name: String,
}

async fn system_restore(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SystemRestoreBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let name = valid_backup_bundle_name(&body.name).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "backup bundle name must be 1..64 safe filename characters without path separators",
        )
    })?;

    let backups_root = std::path::PathBuf::from(&state.control.instance.data_dir).join("backups");
    let bundle_dir = backups_root.join(&name);

    let rep = {
        let mut conn = mcp_studio_core::lock(&state.runtime.db);
        let expected_kv = mcp_studio_storage::secrets::current_key_version(conn.conn()).ok();
        let rep = mcp_studio_storage::db::restore_backup_bundle(
            &mut conn,
            &bundle_dir,
            expected_kv,
            Some(&state.runtime.master_key.key),
            Some(&backups_root),
            now,
        )
        .map_err(|e| map_backup_err(&e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "system.backup.restore",
            Some("system"),
            Some(&name),
            now,
        );
        rep
    };

    Ok(Json(json!({
        "data": {
            "name": name,
            "manifest": rep.manifest,
            "verified_secrets": rep.verified_secrets,
            "pre_restore_backup": rep.pre_restore_backup,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------- F21 (T-21.2) cross-machine replication

fn map_replication_err(e: &mcp_studio_storage::replication::ReplicationError) -> ApiError {
    use mcp_studio_storage::replication::ReplicationError as E;
    match e {
        E::InvalidSyncKey(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_sync_key",
            "sync_key must be at least 8 characters",
        ),
        E::InvalidEnvelope(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_replication_bundle",
            "replication envelope is invalid or corrupted",
        ),
        E::UnsupportedFormat { .. } | E::SchemaEpochMismatch { .. } => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incompatible_replication_bundle",
            "replication bundle format or schema_epoch is incompatible",
        ),
        E::AuthFailed => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "replication_auth_failed",
            "replication decryption failed: wrong sync_key or tampered envelope",
        ),
        E::ConflictAborted(_) => ApiError::new(
            StatusCode::CONFLICT,
            "replication_conflict",
            "replication aborted due to conflict(s) under abort_on_conflict strategy",
        ),
        E::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "replication database operation failed",
        ),
    }
}

#[derive(Deserialize)]
struct ReplicationExportBody {
    sync_key: String,
    #[serde(default)]
    source_machine_id: Option<String>,
    #[serde(default)]
    since_ts: i64,
}

async fn system_replication_export(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReplicationExportBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let machine_id = body
        .source_machine_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("mcp-studio-{}", state.control.instance.control_plane_port));

    let (envelope, summary) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let res = mcp_studio_storage::replication::export_replication(
            conn.conn(),
            &body.sync_key,
            &machine_id,
            body.since_ts.max(0),
            now,
        )
        .map_err(|e| map_replication_err(&e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "system.replication.export",
            Some("system"),
            Some(&machine_id),
            now,
        );
        res
    };

    Ok(Json(json!({
        "data": {
            "envelope": envelope,
            "summary": summary,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ReplicationPreviewBody {
    sync_key: String,
    envelope: mcp_studio_storage::replication::ReplicationEnvelope,
}

async fn system_replication_preview(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReplicationPreviewBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let report = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::replication::preview_replication(
            conn.conn(),
            &body.envelope,
            &body.sync_key,
        )
        .map_err(|e| map_replication_err(&e))?
    };

    Ok(Json(json!({ "data": { "report": report } })).into_response())
}

#[derive(Deserialize)]
struct ReplicationApplyBody {
    sync_key: String,
    envelope: mcp_studio_storage::replication::ReplicationEnvelope,
    #[serde(default)]
    strategy: Option<String>,
}

async fn system_replication_apply(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReplicationApplyBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let strategy = match body.strategy.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            mcp_studio_storage::replication::ConflictStrategy::parse(raw).ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_strategy",
                    "strategy must be preview, prefer_local, prefer_remote, or abort_on_conflict",
                )
            })?
        }
        _ => mcp_studio_storage::replication::ConflictStrategy::AbortOnConflict,
    };

    let report = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rep = mcp_studio_storage::replication::apply_replication(
            conn.conn(),
            &body.envelope,
            &body.sync_key,
            strategy,
            now,
        )
        .map_err(|e| map_replication_err(&e))?;
        if rep.applied {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "system.replication.apply",
                Some("system"),
                Some(&rep.source_machine_id),
                now,
            );
        }
        rep
    };

    Ok(Json(json!({ "data": { "report": report } })).into_response())
}

// ---------------------------------------------------------------- F4c workspaces

/// Hop-by-hop / server-managed headers: must not be set by the operator.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
];
/// Authentication headers must not be required for entry.
const AUTH_HEADERS: &[&str] = &["authorization", "cookie"];

fn invalid_header(msg: &'static str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_header", msg)
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_response_header(name: &str, value: &str) -> Result<(), ApiError> {
    if !valid_header_name(name) {
        return Err(invalid_header("invalid response header name"));
    }
    if FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(invalid_header(
            "header forbidden for operator configuration",
        ));
    }
    if value.contains('\r') || value.contains('\n') {
        return Err(invalid_header("header value contains CR/LF"));
    }
    if value.len() > 4096 {
        return Err(invalid_header("header value too long"));
    }
    Ok(())
}

fn workspace_or_404(state: &AppState, id: &str) -> Result<ws_repo::Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    ws_repo::get(conn.conn(), id)
        .map_err(|e| map_ws_err(state, &e))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "workspace_not_found",
                "workspace not found",
            )
        })
}

fn map_ws_err(state: &AppState, e: &mcp_studio_storage::db::DbError) -> ApiError {
    state
        .control
        .logger
        .error("workspace repo error", &[field("detail", &e.to_string())]);
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "internal error",
    )
}

fn parse_json_or<'a>(raw: &'a str, fallback: &'a Value) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| fallback.clone())
}

async fn ws_headers_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let resp = parse_json_or(&ws.response_headers_json, &json!({}));
    let req = parse_json_or(&ws.require_headers_json, &json!([]));
    Ok(Json(json!({
        "data": { "response_headers": resp, "require_headers": req }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct HeadersBody {
    #[serde(default)]
    response_headers: Option<Value>,
    #[serde(default)]
    require_headers: Option<Vec<String>>,
}

async fn ws_headers_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<HeadersBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = workspace_or_404(&state, &id)?;

    let resp_json = match &body.response_headers {
        None => ws.response_headers_json.clone(),
        Some(v) => {
            let obj = v
                .as_object()
                .ok_or_else(|| invalid_header("response_headers must be an object"))?;
            for (k, val) in obj {
                let s = val
                    .as_str()
                    .ok_or_else(|| invalid_header("header value must be a string"))?;
                check_response_header(k, s)?;
            }
            serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string())
        }
    };
    let req_json = match &body.require_headers {
        None => ws.require_headers_json.clone(),
        Some(list) => {
            for n in list {
                if !valid_header_name(n) {
                    return Err(invalid_header("invalid required header name"));
                }
                if AUTH_HEADERS.contains(&n.to_ascii_lowercase().as_str()) {
                    return Err(invalid_header("auth header must not be required"));
                }
            }
            serde_json::to_string(list).unwrap_or_else(|_| "[]".to_string())
        }
    };

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_headers(conn.conn(), &id, Some(&resp_json), Some(&req_json), now)
            .map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.headers.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    let resp = parse_json_or(&resp_json, &json!({}));
    let req = parse_json_or(&req_json, &json!([]));
    Ok(Json(json!({
        "data": { "response_headers": resp, "require_headers": req }
    }))
    .into_response())
}

async fn ws_cors_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let cors = parse_json_or(&ws.cors_json, &json!({"mode": "auto"}));
    Ok(Json(json!({ "data": { "cors": cors } })).into_response())
}

async fn ws_cors_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    validate_cors(&body)?;
    let cors_json =
        serde_json::to_string(&body).unwrap_or_else(|_| "{\"mode\":\"auto\"}".to_string());
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_cors(conn.conn(), &id, &cors_json, now).map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.cors.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({ "data": { "cors": body } })).into_response())
}

fn policy_dsl_err_msg(e: &mcp_studio_core::policy::PolicyDslError) -> &'static str {
    use mcp_studio_core::policy::PolicyDslError;
    match e {
        PolicyDslError::InvalidJson(_) => "invalid policy DSL JSON",
        PolicyDslError::TooManyRules(_) => "policy DSL exceeds maximum allowed rule count",
        PolicyDslError::EmptyRuleId => "policy rule id must not be empty",
        PolicyDslError::InvalidRuleId(_) => "policy rule id contains disallowed characters",
        PolicyDslError::DuplicateRuleId(_) => "duplicate policy rule id",
        PolicyDslError::InvalidPattern { .. } => "policy rule contains an invalid match pattern",
        PolicyDslError::InvalidSessionSource { .. } => {
            "policy rule has an invalid session_source (expected mcp_header, body_uuid, or wildcard)"
        }
        PolicyDslError::InvalidUtcWindow { .. } => "policy rule has an invalid utc_window (HH:MM)",
    }
}

async fn ws_quotas_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let quotas = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::get_quotas(conn.conn(), &id).map_err(|e| map_ws_err(&state, &e))?
    };
    Ok(Json(json!({ "data": { "quotas": quotas } })).into_response())
}

async fn ws_quotas_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<mcp_studio_core::policy::WorkspaceQuotaConfig>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_quotas(conn.conn(), &id, &body, now).map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.quotas.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({ "data": { "quotas": body } })).into_response())
}

async fn ws_policy_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let raw = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::get_policy_dsl(conn.conn(), &id).map_err(|e| map_ws_err(&state, &e))?
    };
    let policy = mcp_studio_core::policy::parse_policy_dsl(&raw).unwrap_or_default();
    Ok(Json(json!({ "data": { "policy": policy } })).into_response())
}

async fn ws_policy_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<mcp_studio_core::policy::PolicyRuleSet>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    body.validate().map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_policy",
            policy_dsl_err_msg(&e),
        )
    })?;
    let serialized = serde_json::to_string(&body).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to serialize policy DSL",
        )
    })?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_policy_dsl(conn.conn(), &id, &serialized, now)
            .map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.policy.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({ "data": { "policy": body } })).into_response())
}

#[derive(Deserialize)]
struct PolicyTestBody {
    tool: String,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    session_source: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    now_ms: Option<i64>,
    /// Optional unsaved ruleset override for dry-run testing before saving.
    #[serde(default)]
    policy: Option<mcp_studio_core::policy::PolicyRuleSet>,
}

async fn ws_policy_test(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PolicyTestBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    if body.tool.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_input",
            "tool must not be empty",
        ));
    }

    let ruleset = if let Some(candidate) = body.policy {
        candidate.validate().map_err(|e| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_policy",
                policy_dsl_err_msg(&e),
            )
        })?;
        candidate
    } else {
        let raw = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            ws_repo::get_policy_dsl(conn.conn(), &id).map_err(|e| map_ws_err(&state, &e))?
        };
        mcp_studio_core::policy::parse_policy_dsl(&raw).map_err(|e| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_policy",
                policy_dsl_err_msg(&e),
            )
        })?
    };

    let ctx = mcp_studio_core::policy::PolicyContext {
        agent_id: body.agent_id.as_deref(),
        session_source: body.session_source.as_deref(),
        tool: body.tool.trim(),
        path: body.path.as_deref(),
        branch: body.branch.as_deref(),
        now_ms: body.now_ms.unwrap_or(now),
    };
    let decision = ruleset.evaluate(&ctx);
    Ok(Json(json!({ "data": { "decision": decision } })).into_response())
}

/// CORS validation: known modes; wildcard origin + credentials forbidden
/// (control-plane-api.md §5.4, features/tunnel-domain.md).
fn validate_cors(body: &Value) -> Result<(), ApiError> {
    let obj = body.as_object().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cors",
            "cors must be an object",
        )
    })?;
    let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("auto");
    if !["off", "auto", "custom"].contains(&mode) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cors",
            "cors mode must be off/auto/custom",
        ));
    }
    let creds = obj
        .get("allow_credentials")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if creds {
        let wildcard = obj
            .get("allowed_origins")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|x| x.as_str() == Some("*")))
            .unwrap_or(false);
        if wildcard {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cors",
                "origin '*' must not be combined with allow_credentials",
            ));
        }
    }
    Ok(())
}

fn oauth_config_json(cfg: &token_repo::OAuthConfig) -> Value {
    json!({
        "issuer": cfg.issuer,
        "client_id": cfg.client_id,
        "scopes": cfg.scopes,
        "audience": cfg.audience,
        "resource": cfg.resource,
        "pkce_required": cfg.pkce_required,
        "jwks_cache_ttl_ms": cfg.jwks_cache_ttl_ms,
        "introspection": cfg.introspection,
        "access_token_ttl_secs": cfg.access_token_ttl_secs,
        "effective_access_token_ttl_secs": cfg
            .access_token_ttl_secs
            .unwrap_or(token_repo::DEFAULT_OAUTH_ACCESS_TTL_SECS),
        "updated_at": cfg.updated_at,
    })
}

fn token_json(t: &token_repo::ApiToken) -> Value {
    json!({
        "id": t.id,
        "prefix": t.prefix,
        "scopes": t.scopes,
        "expires_at": t.expires_at,
        "last_used_at": t.last_used_at,
        "revoked_at": t.revoked_at,
        "created_at": t.created_at,
    })
}

fn workspace_json(w: &ws_repo::Workspace) -> Value {
    json!({
        "id": w.id,
        "slug": w.slug,
        "title": w.title,
        "auth_mode": w.auth_mode,
        "project_dir": w.project_dir,
        "host": w.host,
        "preferred_port": w.preferred_port,
    })
}

fn build_workspace_entries(state: &SharedState) -> Result<Vec<Value>, ApiError> {
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::list(conn.conn()).map_err(|e| map_ws_err(state, &e))?
    };

    // Count usage of the same `project_dir` for the write-conflict warning (multi-port-gui.md).
    let mut dir_counts: HashMap<String, usize> = HashMap::new();
    for w in &list {
        let p = w.project_dir.trim();
        if !p.is_empty() {
            *dir_counts.entry(p.to_string()).or_insert(0) += 1;
        }
    }

    let conn = mcp_studio_core::lock(&state.runtime.db);
    let session_counts =
        mcp_studio_storage::mcp_sessions::count_active_sessions_by_workspace(conn.conn(), now_ms());
    let mut out = Vec::with_capacity(list.len());
    for w in &list {
        let rt = ws_repo::get_runtime(conn.conn(), &w.id).ok().flatten();
        let tun = mcp_studio_storage::tunnels::get_config(conn.conn(), &w.id)
            .ok()
            .flatten();
        let tun_rt = mcp_studio_storage::tunnels::get_runtime(conn.conn(), &w.id)
            .ok()
            .flatten();
        let live_port = state.control.supervisor.actual_port(&w.id);
        let shared_dir = !w.project_dir.trim().is_empty()
            && dir_counts.get(w.project_dir.trim()).copied().unwrap_or(0) > 1;
        let mut item = workspace_json(w);
        if let Some(obj) = item.as_object_mut() {
            obj.insert(
                "runtime".into(),
                json!({
                    "status": if live_port.is_some() {
                        "running"
                    } else {
                        rt.as_ref().map(|r| r.status.as_str()).unwrap_or("stopped")
                    },
                    "actual_port": live_port.map(i64::from).or_else(|| rt.as_ref().and_then(|r| r.actual_port)),
                    "last_error": rt.as_ref().and_then(|r| r.last_error.clone()),
                }),
            );
            obj.insert(
                "tunnel".into(),
                json!({
                    "provider": tun.as_ref().map(|t| t.provider.as_str()).unwrap_or("none"),
                    "public_url": tun.as_ref().and_then(|t| t.public_url.clone()),
                    "status": tun_rt.as_ref().map(|r| r.runtime_status.as_str()).unwrap_or("stopped"),
                }),
            );
            obj.insert("shared_project_dir_warning".into(), Value::Bool(shared_dir));
            obj.insert(
                "connected_sessions".into(),
                json!(session_counts.get(&w.id).copied().unwrap_or(0)),
            );
        }
        out.push(item);
    }
    Ok(out)
}

async fn workspaces_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let items = build_workspace_entries(&state)?;
    Ok(Json(json!({ "data": items })).into_response())
}

/// `GET /api/v1/listeners` — registry of all listeners/workspaces (F7: T-7.1, T-7.4).
async fn listeners_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let items = build_workspace_entries(&state)?;
    let active = state.control.supervisor.list_active();
    Ok(Json(json!({
        "data": {
            "active_count": active.len(),
            "listeners": items,
        }
    }))
    .into_response())
}

async fn ws_auth_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let (auth_methods, tokens, oauth) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let auth_methods = token_repo::list_auth_methods(conn.conn(), &id)
            .map_err(|e| map_auth_err(&state, &e))?;
        let tokens =
            token_repo::list_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?;
        let oauth =
            token_repo::get_oauth_config(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?;
        (auth_methods, tokens, oauth)
    };
    Ok(Json(json!({
        "data": {
            "mode": ws.auth_mode,
            "auth_methods": auth_methods,
            "tokens": tokens.iter().map(token_json).collect::<Vec<_>>(),
            "oauth": oauth.as_ref().map(oauth_config_json),
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct AuthMethodInput {
    method: String,
    #[serde(default = "default_applies_to")]
    applies_to: String,
    #[serde(default = "default_enabled_true")]
    enabled: bool,
}

fn default_applies_to() -> String {
    "all".to_string()
}

fn default_enabled_true() -> bool {
    true
}

#[derive(Deserialize)]
struct AuthModeBody {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    auth_methods: Option<Vec<AuthMethodInput>>,
}

async fn ws_auth_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AuthModeBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = workspace_or_404(&state, &id)?;

    let desired_methods: Vec<token_repo::AuthMethodConfig> = if let Some(list) = body.auth_methods {
        if list.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "at least one auth method is required",
            ));
        }
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            let method = item.method.trim().to_ascii_lowercase();
            let applies_to = item.applies_to.trim().to_ascii_lowercase();
            token_repo::validate_auth_method(&method, &applies_to).map_err(|_| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "invalid auth method or applies_to (none requires local_only)",
                )
            })?;
            if method == "none" && item.enabled && !is_loopback(&ws.host) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "auth 'none' is only for loopback host",
                ));
            }
            out.push(token_repo::AuthMethodConfig {
                method,
                applies_to,
                enabled: item.enabled,
                updated_at: now,
            });
        }
        out
    } else if let Some(raw_mode) = body.mode {
        let mode = raw_mode.trim().to_ascii_lowercase();
        if !["bearer", "oauth", "none"].contains(&mode.as_str()) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "auth_mode must be bearer/oauth/none",
            ));
        }
        if mode == "none" && !is_loopback(&ws.host) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "auth 'none' is only for loopback host",
            ));
        }
        let applies_to = if mode == "none" { "local_only" } else { "all" };
        vec![token_repo::AuthMethodConfig {
            method: mode,
            applies_to: applies_to.to_string(),
            enabled: true,
            updated_at: now,
        }]
    } else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth_methods or mode is required",
        ));
    };

    let saved_methods = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let saved = token_repo::set_workspace_auth_methods(conn.conn(), &id, &desired_methods, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.auth_mode",
            Some("workspace"),
            Some(&id),
            now,
        );
        saved
    };
    let summary_mode = token_repo::summarize_auth_mode(&saved_methods);
    Ok(Json(json!({
        "data": {
            "mode": summary_mode,
            "auth_methods": saved_methods,
        }
    }))
    .into_response())
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn map_auth_err(state: &AppState, e: &mcp_studio_storage::auth::AuthError) -> ApiError {
    use mcp_studio_storage::auth::AuthError;
    match e {
        AuthError::InvalidScope(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "unknown scope",
        ),
        AuthError::Invalid(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid auth configuration",
        ),
        AuthError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
        }
        AuthError::TokenNotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "token not found")
        }
        AuthError::TokenRevoked | AuthError::TokenExpired => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "token is no longer active",
        ),
        AuthError::Db(e) => {
            state
                .control
                .logger
                .error("auth repo error", &[field("detail", &e.to_string())]);
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal error",
            )
        }
    }
}

async fn tokens_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::list_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": list.iter().map(token_json).collect::<Vec<_>>() })).into_response())
}

#[derive(Deserialize)]
struct TokenCreateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    expires_in_days: Option<i64>,
}

fn expires_at_from(now: i64, days: Option<i64>) -> Result<Option<i64>, ApiError> {
    // AUD-20: blank/omitted expiry defaults to 1 year (365 days), never permanent NULL.
    match days {
        None => Ok(Some(now.saturating_add(
            token_repo::DEFAULT_TOKEN_EXPIRY_DAYS.saturating_mul(86_400_000),
        ))),
        Some(d) if d <= 0 => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "expires_in_days must be > 0",
        )),
        Some(d) => Ok(Some(now.saturating_add(d.saturating_mul(86_400_000)))),
    }
}

async fn tokens_create(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<TokenCreateBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    let expires_at = expires_at_from(now, body.expires_in_days)?;
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let c = token_repo::create_token(
            conn.conn(),
            &id,
            &body.scopes,
            expires_at,
            now,
            &state.runtime.token_pepper,
        )
        .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "token.create",
            Some("api_token"),
            Some(&c.token.id),
            now,
        );
        c
    };
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": {
                "id": created.token.id,
                "prefix": created.token.prefix,
                "token": created.plaintext,
                "scopes": created.token.scopes,
                "expires_at": created.token.expires_at,
            },
            "meta": { "name": body.name }
        })),
    )
        .into_response())
}

async fn token_rotate(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let c = token_repo::rotate_token(conn.conn(), &id, now, &state.runtime.token_pepper)
            .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "token.rotate",
            Some("api_token"),
            Some(&c.token.id),
            now,
        );
        c
    };
    Ok(Json(json!({
        "data": {
            "id": created.token.id,
            "prefix": created.token.prefix,
            "token": created.plaintext,
            "scopes": created.token.scopes,
            "expires_at": created.token.expires_at,
        }
    }))
    .into_response())
}

async fn token_revoke(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let removed = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let r = token_repo::revoke_token(conn.conn(), &id, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        if r {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "token.revoke",
                Some("api_token"),
                Some(&id),
                now,
            );
        }
        r
    };
    if !removed {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "token not found or already revoked",
        ));
    }
    Ok((StatusCode::NO_CONTENT, Json(json!({}))).into_response())
}

async fn ws_oauth_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let cfg = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::get_oauth_config(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": cfg.as_ref().map(oauth_config_json) })).into_response())
}

#[derive(Deserialize)]
struct OAuthBody {
    issuer: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    pkce_required: Option<bool>,
    #[serde(default)]
    jwks_cache_ttl_ms: Option<i64>,
    #[serde(default)]
    introspection: Option<bool>,
    #[serde(default)]
    access_token_ttl_secs: Option<i64>,
}

fn valid_url(u: &str) -> bool {
    u.starts_with("https://") || u.starts_with("http://")
}

async fn ws_oauth_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<OAuthBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    if !valid_url(&body.issuer) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "issuer must be http(s)",
        ));
    }
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if let Ok(Some(t)) = mcp_studio_storage::tunnels::get_config(conn.conn(), &id)
            && t.provider != "none"
            && let Some(h) = t
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let expected_origin = format!("https://{h}");
            let matches_registered = body.issuer == expected_origin
                || body
                    .issuer
                    .strip_prefix(&expected_origin)
                    .is_some_and(|rest| rest.starts_with('/'));
            if !matches_registered {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "issuer must use a registered workspace hostname",
                ));
            }
        }
    }
    if let Some(r) = &body.resource
        && !valid_url(r)
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "resource must be http(s)",
        ));
    }
    // Validate token scopes so typos do not slip through (fail early).
    token_repo::normalize_scopes(&body.scopes).map_err(|e| map_auth_err(&state, &e))?;
    let ttl = body.jwks_cache_ttl_ms.unwrap_or(600_000);
    if ttl < 1000 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "jwks_cache_ttl_ms minimal 1000",
        ));
    }
    if let Some(at_ttl) = body.access_token_ttl_secs
        && at_ttl < 60
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "access_token_ttl_secs must be >= 60",
        ));
    }

    let cfg = token_repo::OAuthConfig {
        workspace_id: id.clone(),
        issuer: body.issuer.clone(),
        client_id: body.client_id.clone(),
        scopes: body.scopes.clone(),
        audience: body.audience.clone(),
        resource: body.resource.clone(),
        pkce_required: body.pkce_required.unwrap_or(true),
        jwks_cache_ttl_ms: ttl,
        introspection: body.introspection.unwrap_or(false),
        access_token_ttl_secs: body.access_token_ttl_secs,
        updated_at: now,
    };
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::upsert_oauth_config(conn.conn(), &cfg, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.oauth.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({ "data": oauth_config_json(&cfg) })).into_response())
}

async fn ws_oauth_refresh_tokens_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::list_refresh_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": list })).into_response())
}

async fn ws_oauth_refresh_token_revoke(
    State(state): State<SharedState>,
    Path((id, token_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    let revoked = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ok = token_repo::revoke_refresh_token_by_id(conn.conn(), &id, &token_id, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        if ok {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "workspace.oauth.refresh_token.revoke",
                Some("workspace"),
                Some(&id),
                now,
            );
        }
        ok
    };
    if !revoked {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "refresh token not found or already revoked",
        ));
    }
    Ok(Json(json!({ "data": { "revoked": true } })).into_response())
}

async fn ws_oauth_clients_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::list_dynamic_clients(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": list })).into_response())
}

async fn ws_oauth_client_delete(
    State(state): State<SharedState>,
    Path((id, client_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    let deleted = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ok = token_repo::delete_dynamic_client(conn.conn(), &id, &client_id)
            .map_err(|e| map_auth_err(&state, &e))?;
        if ok {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "workspace.oauth.client.delete",
                Some("workspace"),
                Some(&id),
                now,
            );
        }
        ok
    };
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "oauth dynamic client not found",
        ));
    }
    Ok(Json(json!({ "data": { "deleted": true } })).into_response())
}

async fn ws_diagnostics(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;

    let mut checks: Vec<Value> = Vec::new();

    // Project directory
    if ws.project_dir.is_empty() {
        checks.push(json!({"name": "project_dir", "status": "warn", "detail": "not set yet"}));
    } else {
        let dir = std::path::Path::new(&ws.project_dir);
        let status = if dir.is_dir() { "ok" } else { "error" };
        checks.push(json!({
            "name": "project_dir",
            "status": status,
            "detail": ws.project_dir
        }));
        let trusted_ok =
            mcp_studio_core::policy::validate_project_dir(dir, &state.runtime.trusted_dir_projects)
                .is_ok();
        checks.push(json!({
            "name": "trusted_dir",
            "status": if trusted_ok { "ok" } else { "warn" },
            "detail": if trusted_ok {
                "inside trusted_dir_projects"
            } else {
                "outside trusted_dir_projects (mutation rejected)"
            }
        }));
        let git = dir.join(".git").exists();
        checks.push(json!({
            "name": "git",
            "status": if git { "ok" } else { "warn" },
            "detail": if git { "git repo detected" } else { "not a git repo" }
        }));
    }

    // Port
    match ws.preferred_port {
        None => checks.push(json!({"name": "port", "status": "ok", "detail": "auto-assign"})),
        Some(p) if !(1024..=65535).contains(&p) => checks
            .push(json!({"name": "port", "status": "error", "detail": "port outside 1024-65535"})),
        Some(p) => {
            let bind = tokio::net::TcpListener::bind((ws.host.as_str(), p as u16)).await;
            checks.push(match bind {
                Ok(l) => {
                    drop(l);
                    json!({"name": "port", "status": "ok", "detail": p})
                }
                Err(_) => {
                    json!({"name": "port", "status": "error", "detail": "port cannot be bound"})
                }
            });
        }
    }

    // Grammar Rust (tree-sitter)
    let grammar = mcp_studio_ast_engine::check_syntax("fn _diagnostic() {}");
    checks.push(match grammar {
        Ok(()) => json!({"name": "grammar", "status": "ok", "detail": "tree-sitter Rust"}),
        Err(e) => json!({"name": "grammar", "status": "error", "detail": e.to_string()}),
    });

    // MCP wiring self-test: parse + protocol version.
    let handshake = crate::mcp::parse(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    );
    checks.push(match handshake {
        Ok(p) if p.method == "initialize" => json!({
            "name": "mcp_initialize",
            "status": "ok",
            "detail": crate::mcp::PROTOCOL_VERSION
        }),
        _ => {
            json!({"name": "mcp_initialize", "status": "error", "detail": "invalid handshake"})
        }
    });

    let ok = checks
        .iter()
        .all(|c| c.get("status").and_then(|s| s.as_str()) != Some("error"));
    Ok(Json(json!({ "data": { "ok": ok, "checks": checks } })).into_response())
}

async fn ws_snippets(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let (tunnel_pub_url, rt_port) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let pub_url = mcp_studio_storage::tunnels::get_config(conn.conn(), &ws.id)
            .ok()
            .flatten()
            .filter(|t| t.provider != "none")
            .and_then(|t| t.public_url)
            .filter(|u| !u.trim().is_empty());
        let rt_p = ws_repo::get_runtime(conn.conn(), &ws.id)
            .ok()
            .flatten()
            .and_then(|r| r.actual_port);
        (pub_url, rt_p)
    };
    let port = state
        .control
        .supervisor
        .actual_port(&ws.id)
        .map(i64::from)
        .or(rt_port)
        .or(ws.preferred_port);
    let base = tunnel_pub_url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| match port {
            Some(p) => format!("http://{}:{}", ws.host, p),
            None => format!("http://{}", ws.host),
        });

    Ok(Json(json!({
        "data": {
            "base_url": base,
            "auth_mode": ws.auth_mode,
            "streamable": {
                "transport": "streamable-http",
                "url": format!("{base}/mcp"),
                "headers": { "Accept": "application/json, text/event-stream" }
            },
            "sse": {
                "transport": "sse",
                "url": format!("{base}/sse"),
                "available": false,
                "note": "legacy HTTP+SSE not yet served by the listener (F4c)"
            },
            "mcp_servers": {
                ws.slug.clone(): {
                    "url": format!("{base}/mcp"),
                    "transport": "streamable-http"
                }
            }
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------- helpers

pub(crate) fn create_session(
    state: &AppState,
    user_id: i64,
    headers: &HeaderMap,
    now: i64,
) -> Result<(String, String), ApiError> {
    let token = accounts::new_token();
    let csrf = accounts::new_token();
    let th = accounts::token_hash(&token);
    let ch = accounts::token_hash(&csrf);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(MAX_USER_AGENT).collect::<String>());
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::insert_session(
            conn.conn(),
            &accounts::NewSession {
                token_hash: &th,
                csrf_hash: &ch,
                user_id,
                now,
                expires_at: now.saturating_add(SESSION_ABSOLUTE_MS),
                ip: Some(LOOPBACK_IP),
                user_agent: ua.as_deref(),
            },
        )
        .map_err(|e| map_err(state, &e))?;
    }
    Ok((token, csrf))
}

pub(crate) fn session_from(
    state: &AppState,
    headers: &HeaderMap,
    now: i64,
) -> Result<(Vec<u8>, accounts::SessionAuth), ApiError> {
    let Some(token) = cookie(headers, SESSION_COOKIE) else {
        // Before an account exists, all routes are protected → 403 setup_required
        // (docs/control-plane-api.md §3), not 401.
        if setup_pending(state) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "setup_required",
                "account setup not finished",
            ));
        }
        return Err(unauthorized());
    };
    let th = accounts::token_hash(&token);
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let auth =
        accounts::lookup_session(conn.conn(), &th, now, SESSION_IDLE_MS, SESSION_ABSOLUTE_MS)
            .map_err(|e| map_err(state, &e))?;
    auth.map(|a| (th, a)).ok_or_else(unauthorized)
}

fn setup_pending(state: &AppState) -> bool {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    matches!(accounts::count_users(conn.conn()), Ok(0))
}

fn unauthorized() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "session_expired",
        "session not found or expired",
    )
}

pub(crate) fn require_csrf(
    headers: &HeaderMap,
    auth: &accounts::SessionAuth,
) -> Result<(), ApiError> {
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided.is_empty() || !constant_eq(&accounts::token_hash(provided), &auth.csrf_hash) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_invalid",
            "invalid CSRF token",
        ));
    }
    Ok(())
}

fn check_setup_token(state: &AppState, headers: &HeaderMap, now: i64) -> Result<(), ApiError> {
    let provided = headers
        .get("x-setup-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let s = mcp_studio_core::lock(&state.control.setup);
    let ok = match &s.token_hash {
        Some(h) if now < s.expires_at => constant_eq(h, &accounts::token_hash(provided)),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "setup_token_invalid",
            "wrong or expired setup token",
        ))
    }
}

fn load_user(state: &AppState, _user_id: i64) -> Result<accounts::User, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    accounts::get_user(conn.conn())
        .map_err(|e| map_err(state, &e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "account not found"))
}

fn record_login_fail(state: &AppState, key: &str, now: i64) {
    mcp_studio_core::lock(&state.control.login).record(key, now);
}

fn audit(state: &AppState, actor: &str, actor_id: Option<&str>, action: &str, now: i64) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    audit_conn(
        &state.control.logger,
        conn.conn(),
        actor,
        actor_id,
        action,
        now,
    );
}

pub(crate) fn audit_conn(
    logger: &Logger,
    conn: &rusqlite::Connection,
    actor: &str,
    actor_id: Option<&str>,
    action: &str,
    now: i64,
) {
    audit_conn_target(
        logger,
        conn,
        actor,
        actor_id,
        action,
        Some(actor),
        actor_id,
        now,
    );
}

#[allow(clippy::too_many_arguments)] // internal audit helper; splitting into a struct only adds boilerplate
pub(crate) fn audit_conn_target(
    logger: &Logger,
    conn: &rusqlite::Connection,
    actor: &str,
    actor_id: Option<&str>,
    action: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    now: i64,
) {
    // Audit does not fail the main action, but its failure MUST be visible
    // in the log (the "no swallowed failures" rule) — without secrets.
    if let Err(e) = accounts::insert_audit(
        conn,
        actor,
        actor_id,
        action,
        target_type,
        target_id,
        Some(LOOPBACK_IP),
        "{}",
        now,
    ) {
        logger.error(
            "failed to write control plane audit",
            &[field("action", action), field("detail", &e.to_string())],
        );
    }
}

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "wrong username or password",
    )
}

fn rate_limited(retry_after_secs: i64) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "too many attempts; try again later",
    )
    .with_retry_after(retry_after_secs)
}

pub(crate) fn user_json(u: &accounts::User) -> Value {
    json!({
        "id": u.id,
        "username": u.username,
        "display_name": u.display_name,
        "mfa_enabled": u.mfa_enabled
    })
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    let prefix = format!("{name}=");
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&prefix) {
            return Some(v.to_string());
        }
    }
    None
}

pub(crate) fn session_cookie(token: &str, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{sec}",
        SESSION_ABSOLUTE_MS / 1000
    )
}

fn clear_cookie(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{sec}")
}

pub(crate) fn json_with_cookie(
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
) -> Response {
    let mut res = (status, Json(body)).into_response();
    if let Some(c) = cookie
        && let Ok(v) = HeaderValue::from_str(&c)
    {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    res
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn map_err(state: &AppState, e: &accounts::AccountError) -> ApiError {
    match e {
        accounts::AccountError::InvalidUsername => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid username",
        ),
        accounts::AccountError::WeakPassword => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password too weak",
        ),
        accounts::AccountError::SetupClosed => ApiError::new(
            StatusCode::FORBIDDEN,
            "setup_closed",
            "setup already completed",
        ),
        accounts::AccountError::UserExists => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_config",
            "account already exists",
        ),
        accounts::AccountError::InvalidCredentials => invalid_credentials(),
        accounts::AccountError::MfaAlreadyEnabled => ApiError::new(
            StatusCode::CONFLICT,
            "mfa_already_enabled",
            "MFA is already enabled",
        ),
        accounts::AccountError::MfaNotEnabled => ApiError::new(
            StatusCode::CONFLICT,
            "mfa_not_enabled",
            "MFA is not enabled",
        ),
        accounts::AccountError::MfaNotPending => ApiError::new(
            StatusCode::CONFLICT,
            "mfa_not_pending",
            "no pending MFA enrollment",
        ),
        accounts::AccountError::InvalidMfaCode => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_mfa_code",
            "invalid MFA code or recovery code",
        ),
        accounts::AccountError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found")
        }
        accounts::AccountError::Hash
        | accounts::AccountError::SecretStore(_)
        | accounts::AccountError::Db(_) => {
            state
                .control
                .logger
                .error("control plane error", &[field("detail", &e.to_string())]);
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal error",
            )
        }
    }
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- error

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    retry_after: Option<i64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> ApiError {
        ApiError {
            status,
            code,
            message,
            retry_after: None,
        }
    }

    pub fn message(&self) -> &'static str {
        self.message
    }

    fn with_retry_after(mut self, secs: i64) -> ApiError {
        self.retry_after = Some(secs);
        self
    }
}

/// JSON extractor that maps axum rejections to the contract error envelope
/// (`control-plane-api.md §2`), not the default `text/plain` body.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => Ok(ApiJson(v)),
            Err(rej) => Err(ApiError::new(
                rej.status(),
                "invalid_json",
                "invalid JSON body",
            )),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut res = (
            self.status,
            Json(json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                    "details": Value::Null,
                    "request_id": accounts::new_id(),
                }
            })),
        )
            .into_response();
        if let Some(secs) = self.retry_after
            && let Ok(v) = HeaderValue::from_str(&secs.to_string())
        {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        res
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const HOST: &str = "127.0.0.1:8787";

    fn test_state(setup_token: Option<&str>) -> SharedState {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-control-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
        mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
            .unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let cfg = crate::config::Config::default();
        crate::http::build_state(
            &cfg,
            "/tmp/mcp-studio-control-test",
            runtime,
            setup_token,
            Arc::new(Logger::new(crate::config::Level::Error)),
        )
    }

    fn req(
        method: Method,
        path: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        body: Option<Value>,
    ) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("content-type", "application/json");
        if let Some(c) = cookie {
            b = b.header("cookie", format!("{SESSION_COOKIE}={c}"));
        }
        if let Some(t) = csrf {
            b = b.header("x-csrf-token", t);
        }
        let body = match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        };
        with_peer(b.body(body).unwrap(), [127, 0, 0, 1])
    }

    /// Inject the peer address (ConnectInfo) the way `axum::serve` does.
    fn with_peer(mut r: Request<Body>, ip: [u8; 4]) -> Request<Body> {
        r.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 40000))));
        r
    }

    fn has_session_cookie(res: &Response) -> bool {
        res.headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with(&format!("{SESSION_COOKIE}=")))
    }

    fn session_cookie(res: &Response) -> Option<String> {
        let raw = res.headers().get(header::SET_COOKIE)?.to_str().ok()?;
        let v = raw.strip_prefix(&format!("{SESSION_COOKIE}="))?;
        Some(v.split(';').next()?.to_string())
    }

    async fn json_body(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    async fn cookie_and_json(res: Response) -> (Option<String>, Value) {
        let cookie = session_cookie(&res);
        (cookie, json_body(res).await)
    }

    #[tokio::test]
    async fn setup_login_csrf_end_to_end() {
        let setup_token = "test-token-123";
        let app = router(test_state(Some(setup_token)));

        // public healthz
        let res = app
            .clone()
            .oneshot(req(Method::GET, "/healthz", None, None, None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Foreign host rejected (anti DNS rebinding)
        let bad = Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .header("host", "evil.example")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(bad).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // setup_required = true
        let res = app
            .clone()
            .oneshot(req(Method::GET, "/api/v1/setup/status", None, None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert!(j["data"]["setup_required"].as_bool().unwrap());
        assert!(!j["data"]["setup_closed"].as_bool().unwrap());

        // protected route before setup → 403 setup_required
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/system/settings",
                None,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // setup without token → 403
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/setup",
                None,
                None,
                Some(json!({"username": "operator", "display_name": "Op", "password": "strong-password"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // setup sukses
        let setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", setup_token)
            .body(Body::from(
                json!({"username": "operator", "display_name": "Op", "password": "strong-password"})
                    .to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert!(has_session_cookie(&res));
        let (cookie, j) = cookie_and_json(res).await;
        let cookie = cookie.unwrap();
        assert_eq!(j["data"]["user"]["username"], "operator");

        // me → rotate CSRF
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/auth/me",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();
        assert!(!csrf.is_empty());

        // mutation without CSRF → 403 csrf_invalid
        let res = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                "/api/v1/account",
                Some(&cookie),
                None,
                Some(json!({"display_name": "New Name"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // mutation with CSRF → 200
        let res = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                "/api/v1/account",
                Some(&cookie),
                Some(&csrf),
                Some(json!({"display_name": "New Name"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["user"]["display_name"], "New Name");

        // setup permanently closed
        let res = app
            .clone()
            .oneshot(req(Method::GET, "/api/v1/setup/status", None, None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert!(j["data"]["setup_closed"].as_bool().unwrap());
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/setup",
                None,
                None,
                Some(json!({"username": "second", "display_name": "Two", "password": "strong-password"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // login correct / wrong
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({"username": "operator", "password": "strong-password"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({"username": "operator", "password": "wrong"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // system settings needs a session; with a session it returns the read-only instance
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/system/settings",
                None,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/system/settings",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert!(j["data"]["instance"]["control_plane_port"].is_number());
    }

    #[tokio::test]
    async fn session_and_logout_all() {
        let setup_token = "tok-2";
        let app = router(test_state(Some(setup_token)));

        let setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", setup_token)
            .body(Body::from(
                json!({"username": "operator", "display_name": "Op", "password": "strong-password"})
                    .to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
            .await
            .unwrap();
        let cookie = session_cookie(&res).unwrap();

        // session list marks the current session
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/sessions",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        let list = j["data"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0]["current"].as_bool().unwrap());

        // logout-all revokes sessions
        let res_me = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/auth/me",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res_me).await;
        let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();

        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/logout-all",
                Some(&cookie),
                Some(&csrf),
                Some(json!({})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // session is no longer valid
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/auth/me",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_rate_limit_and_retry_after() {
        let app = router(test_state(None));
        let mut last = StatusCode::OK;
        for _ in 0..6 {
            let res = app
                .clone()
                .oneshot(req(
                    Method::POST,
                    "/api/v1/auth/login",
                    None,
                    None,
                    Some(json!({"username": "x", "password": "y"})),
                ))
                .await
                .unwrap();
            last = res.status();
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

        // the next attempt is also 429 and includes Retry-After
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({"username": "x", "password": "y"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn setup_loopback_only() {
        let app = router(test_state(Some("tok")));
        let r = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", "tok")
            .body(Body::from(
                json!({"username": "operator", "password": "strong-password"}).to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(r, [10, 0, 0, 5]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["error"]["code"], "setup_loopback_only");
    }

    #[tokio::test]
    async fn setup_rate_limit_429() {
        let app = router(test_state(Some("tok")));
        let mut last = StatusCode::OK;
        for _ in 0..4 {
            let r = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/setup")
                .header("host", HOST)
                .header("content-type", "application/json")
                .header("x-setup-token", "wrong")
                .body(Body::from(
                    json!({"username": "op", "password": "strong-password"}).to_string(),
                ))
                .unwrap();
            let res = app
                .clone()
                .oneshot(with_peer(r, [127, 0, 0, 1]))
                .await
                .unwrap();
            last = res.status();
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn foreign_origin_rejected() {
        let app = router(test_state(None));
        let r = Request::builder()
            .method(Method::GET)
            .uri("/version")
            .header("host", HOST)
            .header("origin", "http://evil.example")
            .body(Body::empty())
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(r, [127, 0, 0, 1]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn host_alias_loopback_accepted() {
        let app = router(test_state(None));
        let r = Request::builder()
            .method(Method::GET)
            .uri("/version")
            .header("host", "localhost:8787")
            .body(Body::empty())
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(r, [127, 0, 0, 1]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn corrupt_json_uses_error_envelope() {
        let app = router(test_state(None));
        let r = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from("{bad json"))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(r, [127, 0, 0, 1]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            res.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["error"]["code"], "invalid_json");
    }

    // ---------------------------------------------------------- F4c

    async fn setup_operator(app: &Router, setup_token: &str) -> (String, String) {
        let r = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", setup_token)
            .body(Body::from(
                json!({"username": "operator", "display_name": "Op", "password": "strong-password"})
                    .to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(r, [127, 0, 0, 1]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let (cookie, j) = cookie_and_json(res).await;
        (
            cookie.unwrap(),
            j["data"]["csrf_token"].as_str().unwrap().to_string(),
        )
    }

    fn ws_id() -> &'static str {
        mcp_studio_storage::tickets::DEFAULT_WORKSPACE
    }

    #[tokio::test]
    async fn builtin_oauth_discovery_dashboard_consent_and_mcp_initialize() {
        let state = test_state(Some("consent-test"));
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::workspaces::update(
                db.conn(),
                ws_id(),
                &mcp_studio_storage::workspaces::WorkspacePatch {
                    preferred_port: Some(Some(9845)),
                    ..Default::default()
                },
                now_ms(),
            )
            .unwrap();
        }
        let mcp = crate::http::mcp_router(state.max_body).with_state(state.clone());
        let dashboard = router(state);
        let (cookie, csrf) = setup_operator(&dashboard, "consent-test").await;
        let issuer = "http://127.0.0.1:9845";
        let resource = format!("{issuer}/mcp");
        for (route, body) in [
            ("auth", json!({"mode": "oauth"})),
            (
                "oauth",
                json!({"issuer": resource, "resource": issuer, "scopes": ["tools:read"]}),
            ),
        ] {
            let path = format!("/api/v1/workspaces/{}/{route}", ws_id());
            let r = dashboard
                .clone()
                .oneshot(req(
                    Method::PUT,
                    &path,
                    Some(&cookie),
                    Some(&csrf),
                    Some(body),
                ))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        for (path, field, expected) in [
            (
                "/.well-known/oauth-protected-resource/mcp",
                "resource",
                json!(resource),
            ),
            (
                "/.well-known/oauth-protected-resource/mcp",
                "authorization_servers",
                json!([issuer]),
            ),
            (
                "/.well-known/oauth-authorization-server",
                "issuer",
                json!(issuer),
            ),
        ] {
            let r = mcp
                .clone()
                .oneshot(req(Method::GET, path, None, None, None))
                .await
                .unwrap();
            assert_eq!(json_body(r).await[field], expected);
        }
        let callback = "https://client.example/callback";
        let registration = req(
            Method::POST,
            "/oauth/register",
            None,
            None,
            Some(json!({"redirect_uris": [callback], "scope": "tools:read"})),
        );
        let client = json_body(mcp.clone().oneshot(registration).await.unwrap()).await;
        let id = client["client_id"].as_str().unwrap();
        // RFC 7636 Appendix B test vector
        let authorize = format!(
            "/oauth/authorize?response_type=code&client_id={id}&redirect_uri={callback}&state=original&scope=tools:read&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
        );
        for action in ["deny", "allow"] {
            let r = mcp
                .clone()
                .oneshot(req(Method::GET, &authorize, None, None, None))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::SEE_OTHER);
            let handle = r.headers()["location"]
                .to_str()
                .unwrap()
                .strip_prefix("http://127.0.0.1:8787/?consent=")
                .unwrap();
            let path = format!("/api/v1/oauth/consent/{handle}");
            let details = |cookie| req(Method::GET, &path, cookie, None, None);
            assert_eq!(
                dashboard
                    .clone()
                    .oneshot(details(None))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            let review = json_body(
                dashboard
                    .clone()
                    .oneshot(details(Some(&cookie)))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(review["data"]["client_id"], id);
            let decision = |csrf| {
                req(
                    Method::POST,
                    &path,
                    Some(&cookie),
                    csrf,
                    Some(json!({"action": action})),
                )
            };
            assert_eq!(
                dashboard
                    .clone()
                    .oneshot(decision(None))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
            let r = dashboard
                .clone()
                .oneshot(decision(Some(&csrf)))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let result = json_body(r).await;
            let url = result["data"]["redirect_uri"].as_str().unwrap();
            assert_eq!(
                dashboard
                    .clone()
                    .oneshot(decision(Some(&csrf)))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::GONE
            );
            if action == "deny" {
                assert_eq!(
                    url,
                    format!("{callback}?error=access_denied&state=original")
                );
                continue;
            }
            let code = url
                .strip_prefix(&format!("{callback}?code="))
                .unwrap()
                .strip_suffix("&state=original")
                .unwrap();
            let token = Request::post("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("grant_type=authorization_code&client_id={id}&code={code}&redirect_uri={callback}&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))).unwrap();
            let r = mcp.clone().oneshot(token).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let pair = json_body(r).await;
            let mut init = req(
                Method::POST,
                "/mcp",
                None,
                None,
                Some(
                    json!({"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":crate::mcp::PROTOCOL_VERSION}}),
                ),
            );
            init.headers_mut().insert(
                header::AUTHORIZATION,
                format!("Bearer {}", pair["access_token"].as_str().unwrap())
                    .parse()
                    .unwrap(),
            );
            let r = mcp.clone().oneshot(init).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.headers().contains_key(crate::mcp::SESSION_HEADER));
        }
    }

    #[tokio::test]
    async fn f4c_header_editor_validation_and_persist() {
        let app = router(test_state(Some("tok-f4c-h")));
        let (cookie, csrf) = setup_operator(&app, "tok-f4c-h").await;
        let url = format!("/api/v1/workspaces/{}/headers", ws_id());

        // forbidden header → 422
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"response_headers": {"Host": "x"}})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // CR/LF → 422
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"response_headers": {"X-A": "a\r\nb"}})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // auth header must not be required → 422
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"require_headers": ["Authorization"]})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // mutation without CSRF rejected
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &url,
                Some(&cookie),
                None,
                Some(json!({"response_headers": {"X-A": "1"}})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // valid → 200
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "response_headers": {"X-Frame-Options": "DENY"},
                    "require_headers": ["X-Api-Version"]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // persist
        let res = app
            .clone()
            .oneshot(req(Method::GET, &url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["response_headers"]["X-Frame-Options"], "DENY");
        assert_eq!(j["data"]["require_headers"][0], "X-Api-Version");
    }

    #[tokio::test]
    async fn f4c_tokens_create_list_rotate_revoke() {
        let app = router(test_state(Some("tok-f4c-t")));
        let (cookie, csrf) = setup_operator(&app, "tok-f4c-t").await;
        let url = format!("/api/v1/workspaces/{}/tokens", ws_id());

        // create
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                &url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"name": "ci", "scopes": ["tickets:read"], "expires_in_days": 30})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let (_, j) = cookie_and_json(res).await;
        let token_id = j["data"]["id"].as_str().unwrap().to_string();
        let plaintext = j["data"]["token"].as_str().unwrap().to_string();
        assert!(plaintext.starts_with("mcs_"));
        assert!(j["data"]["expires_at"].is_number());

        // list: prefix shown, plaintext not
        let res = app
            .clone()
            .oneshot(req(Method::GET, &url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        let list = j["data"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0]["token"].is_null());
        assert!(list[0]["prefix"].as_str().unwrap().starts_with("mcs_"));

        // unknown scope → 422
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                &url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"scopes": ["admin"]})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // rotate
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                &format!("/api/v1/tokens/{token_id}/rotate"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert_ne!(j["data"]["token"].as_str().unwrap(), plaintext);
        let rotated_id = j["data"]["id"].as_str().unwrap().to_string();

        // revoke the rotated token
        let res = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/tokens/{rotated_id}"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // revoke the second → 404
        let res = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/tokens/{rotated_id}"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn f4c_auth_mode_and_oauth_config() {
        let app = router(test_state(Some("tok-f4c-a")));
        let (cookie, csrf) = setup_operator(&app, "tok-f4c-a").await;
        let auth_url = format!("/api/v1/workspaces/{}/auth", ws_id());
        let oauth_url = format!("/api/v1/workspaces/{}/oauth", ws_id());

        // initial mode none
        let res = app
            .clone()
            .oneshot(req(Method::GET, &auth_url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["mode"], "none");

        // invalid mode → 422
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &auth_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"mode": "keren"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // choose oauth → 200
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &auth_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"mode": "oauth"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // issuer is not http(s) → 422
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &oauth_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({"issuer": "ftp://x"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // upsert config
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &oauth_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "issuer": "https://idp.example",
                    "audience": "mcp-studio",
                    "scopes": ["tools:read", "tickets:write"]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(req(Method::GET, &oauth_url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["issuer"], "https://idp.example");
        assert_eq!(j["data"]["pkce_required"], true);

        // auth GET merges mode + oauth
        let res = app
            .clone()
            .oneshot(req(Method::GET, &auth_url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["mode"], "oauth");
        assert_eq!(j["data"]["oauth"]["issuer"], "https://idp.example");

        // If the workspace already has a registered tunnel hostname, the issuer must use that hostname
        let tunnel_url = format!("/api/v1/workspaces/{}/tunnel", ws_id());
        let reg_host = "mcp-ws.example";
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &tunnel_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "provider": "cloudflare",
                    "hostname": reg_host
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Other hostname rejected 422
        let wrong_issuer = format!("{}://{}/realms/mcp", "https", "other.example");
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &oauth_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "issuer": wrong_issuer,
                    "client_id": "mcp-dev-1234abcd",
                    "audience": "mcp-studio",
                    "scopes": ["tools:read"]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Registered hostname + valid path → 200
        let valid_issuer = format!("{}://{}/realms/mcp", "https", reg_host);
        let res = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &oauth_url,
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "issuer": valid_issuer,
                    "client_id": "mcp-dev-1234abcd",
                    "audience": "mcp-studio",
                    "scopes": ["tools:read", "tickets:write"]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn f4c_diagnostics_and_snippets() {
        let app = router(test_state(Some("tok-f4c-d")));
        let (cookie, _csrf) = setup_operator(&app, "tok-f4c-d").await;

        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                &format!("/api/v1/workspaces/{}/diagnostics", ws_id()),
                Some(&cookie),
                None,
                Some(json!({})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        let checks = j["data"]["checks"].as_array().unwrap();
        assert!(
            checks
                .iter()
                .any(|c| c["name"] == "mcp_initialize" && c["status"] == "ok")
        );

        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{}/snippets", ws_id()),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert!(
            j["data"]["streamable"]["url"]
                .as_str()
                .unwrap()
                .ends_with("/mcp")
        );
    }

    #[tokio::test]
    async fn f4c_workspace_missing_404() {
        let app = router(test_state(Some("tok-f4c-404")));
        let (cookie, _csrf) = setup_operator(&app, "tok-f4c-404").await;
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/workspaces/does-not-exist/tokens",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["error"]["code"], "workspace_not_found");
    }

    #[tokio::test]
    async fn trusted_proxy_https_origin_and_secure_cookie() {
        let cfg = crate::config::Config {
            control_plane_trusted_proxy_cidrs: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cp-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
        mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
            .unwrap();
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let state = crate::http::build_state(
            &cfg,
            "/tmp/mcp-studio-cp-tls-test",
            runtime,
            Some("tok-tls-1"),
            Arc::new(Logger::new(crate::config::Level::Error)),
        );
        let app = router(state);

        // Setup on plain loopback HTTP -> cookie does NOT include Secure.
        let setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", "tok-tls-1")
            .body(Body::from(
                json!({
                    "username": "operator",
                    "display_name": "Operator",
                    "password": "password-tls-strong-2026"
                })
                .to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let raw_plain = res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(!raw_plain.contains("Secure"));

        // Spoofed X-Forwarded-Proto: https from untrusted peer (192.168.1.9) ->
        // https:// Origin rejected 403 and no Secure cookie issued.
        let spoof_origin = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/setup/status")
            .header("host", HOST)
            .header("origin", format!("https://{HOST}"))
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(spoof_origin, [192, 168, 1, 9]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Trusted proxy peer (10.1.2.3) with X-Forwarded-Proto: https ->
        // https:// Origin accepted, http:// downgraded Origin rejected, login sets `; Secure`.
        let downgraded = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/setup/status")
            .header("host", HOST)
            .header("origin", format!("http://{HOST}"))
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(downgraded, [10, 1, 2, 3]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let login_https = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header("host", HOST)
            .header("origin", format!("https://{HOST}"))
            .header("x-forwarded-proto", "https")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "username": "operator",
                    "password": "password-tls-strong-2026"
                })
                .to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(login_https, [10, 1, 2, 3]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let raw_secure = res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(raw_secure.contains("; Secure"));

        let (cookie, j) = cookie_and_json(res).await;
        let cookie = cookie.unwrap();
        let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();

        // Logout over trusted HTTPS proxy also emits `; Secure` on the clearing cookie.
        let logout_https = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/logout")
            .header("host", HOST)
            .header("origin", format!("https://{HOST}"))
            .header("x-forwarded-proto", "https")
            .header("cookie", format!("{SESSION_COOKIE}={cookie}"))
            .header("x-csrf-token", &csrf)
            .body(Body::empty())
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(logout_https, [10, 1, 2, 3]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        let raw_clear = res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(raw_clear.contains("; Secure"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f17_totp_mfa_enrollment_login_recovery_and_cli_reset() {
        let state = test_state(Some("tok-f17-mfa"));
        let app = router(state.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-f17-mfa").await;

        // 1. Initial MFA status is disabled
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/account/mfa",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["enabled"], false);
        assert_eq!(j["data"]["pending"], false);

        // 2. Enroll requires CSRF
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/account/mfa/enroll",
                Some(&cookie),
                None,
                Some(json!({})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 3. Start enrollment -> returns secret_base32 & otpauth_uri
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/account/mfa/enroll",
                Some(&cookie),
                Some(&csrf),
                Some(json!({})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        let secret_b32 = j["data"]["secret_base32"].as_str().unwrap().to_string();
        let uri = j["data"]["otpauth_uri"].as_str().unwrap().to_string();
        assert!(uri.starts_with("otpauth://totp/"));
        let raw_secret = accounts::base32_decode(&secret_b32).unwrap();

        // 4. Confirm with wrong OTP fails 401
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/account/mfa/confirm",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "code": "000000" })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 5. Confirm with valid OTP enables MFA and returns 8 recovery codes
        let valid_code = accounts::totp_code_at_ms(&raw_secret, now_ms());
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/account/mfa/confirm",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "code": valid_code })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["status"]["enabled"], true);
        let recovery_codes: Vec<String> = j["data"]["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(recovery_codes.len(), accounts::MFA_RECOVERY_CODE_COUNT);

        // 6. Login without OTP/recovery code is rejected with 401 mfa_required
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({
                    "username": "operator",
                    "password": "strong-password"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["error"]["code"], "mfa_required");

        // 7. Login with invalid OTP is rejected with 401 invalid_mfa_code
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({
                    "username": "operator",
                    "password": "strong-password",
                    "otp": "999999"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["error"]["code"], "invalid_mfa_code");

        // 8. Login with valid one-time recovery code succeeds, reuse fails
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({
                    "username": "operator",
                    "password": "strong-password",
                    "recovery_code": recovery_codes[0]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (login_cookie, j) = cookie_and_json(res).await;
        assert!(login_cookie.is_some());
        assert_eq!(j["data"]["user"]["mfa_enabled"], true);

        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({
                    "username": "operator",
                    "password": "strong-password",
                    "recovery_code": recovery_codes[0]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 9. CLI --reset-mfa disables MFA and revokes active sessions
        let revoked = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            accounts::reset_mfa_cli(conn.conn(), "operator", now_ms()).unwrap()
        };
        assert!(revoked >= 2);

        // Old session cookie is now unauthorized
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/auth/me",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Login without OTP now succeeds again
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({
                    "username": "operator",
                    "password": "strong-password"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["user"]["mfa_enabled"], false);
    }

    #[tokio::test]
    async fn f18_system_backup_and_restore_api_end_to_end() {
        let state = test_state(Some("tok-f18-bak"));
        let app = router(state.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-f18-bak").await;

        // Seed an encrypted secret so restore verifies AEAD decryption too
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::secrets::put_secret(
                conn.conn(),
                &state.runtime.master_key.key,
                1,
                mcp_studio_storage::secrets::SecretOwnerType::Tunnel,
                "ws-dev-0001",
                "token",
                b"api-backup-secret-value-777",
                now_ms(),
            )
            .unwrap();
        }

        // 1. Path traversal in backup bundle name rejected with 422 invalid_path
        let bad = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/backup",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "name": "../escape" })),
            ))
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let (_, bad_j) = cookie_and_json(bad).await;
        assert_eq!(bad_j["error"]["code"], "invalid_path");

        let uniq = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let snap_name = format!("snap-{uniq}");
        let corrupt_name = format!("snap-corrupt-{uniq}");

        // 2. Create backup bundle -> 201 Created, zero master.key or plaintext secret leakage
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/backup",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "name": snap_name })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["name"], snap_name);
        assert_eq!(
            j["data"]["manifest"]["schema_epoch"],
            mcp_studio_storage::db::SCHEMA_EPOCH
        );
        assert_eq!(j["data"]["manifest"]["key_version"], 1);
        let bundle_dir = std::path::PathBuf::from(j["data"]["bundle_dir"].as_str().unwrap());
        assert!(bundle_dir.join("manifest.json").is_file());
        assert!(bundle_dir.join("snapshot.db").is_file());
        assert!(!bundle_dir.join("master.key").exists());

        // 3. Mutate account display_name after backup
        let patch = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                "/api/v1/account",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "display_name": "Changed After Backup" })),
            ))
            .await
            .unwrap();
        assert_eq!(patch.status(), StatusCode::OK);

        // 4. Restore from snap_name -> 200 OK, display_name reverts to "Op" and secret verified
        let rest = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/restore",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "name": snap_name })),
            ))
            .await
            .unwrap();
        assert_eq!(rest.status(), StatusCode::OK);
        let (_, rest_j) = cookie_and_json(rest).await;
        assert_eq!(rest_j["data"]["verified_secrets"], 1);
        let pre_restore_path = rest_j["data"]["pre_restore_backup"]
            .as_str()
            .map(std::path::PathBuf::from)
            .unwrap();

        let acc = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/account",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(acc.status(), StatusCode::OK);
        let (_, acc_j) = cookie_and_json(acc).await;
        assert_eq!(acc_j["data"]["user"]["display_name"], "Op");

        // 5. Corrupt snapshot in a copied bundle -> 422 corrupt_backup
        let corrupt_dir = bundle_dir.parent().unwrap().join(&corrupt_name);
        std::fs::create_dir_all(&corrupt_dir).unwrap();
        std::fs::copy(
            bundle_dir.join("manifest.json"),
            corrupt_dir.join("manifest.json"),
        )
        .unwrap();
        let mut bytes = std::fs::read(bundle_dir.join("snapshot.db")).unwrap();
        bytes[0] ^= 0xFF;
        std::fs::write(corrupt_dir.join("snapshot.db"), bytes).unwrap();

        let bad_rest = app
            .oneshot(req(
                Method::POST,
                "/api/v1/system/restore",
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "name": corrupt_name })),
            ))
            .await
            .unwrap();
        assert_eq!(bad_rest.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let (_, bad_rest_j) = cookie_and_json(bad_rest).await;
        assert_eq!(bad_rest_j["error"]["code"], "corrupt_backup");

        std::fs::remove_dir_all(&bundle_dir).ok();
        std::fs::remove_dir_all(&corrupt_dir).ok();
        std::fs::remove_file(&pre_restore_path).ok();
    }

    #[tokio::test]
    async fn f21_t2_system_replication_export_preview_apply_and_conflicts() {
        let st_a = test_state(Some("tok-f21-a"));
        let app_a = router(st_a.clone());
        let (cookie_a, csrf_a) = setup_operator(&app_a, "tok-f21-a").await;

        let st_b = test_state(Some("tok-f21-b"));
        let app_b = router(st_b.clone());
        let (cookie_b, csrf_b) = setup_operator(&app_b, "tok-f21-b").await;

        // Seed Machine A with a workspace + project memory + global memory.
        let ws_a_id = {
            let conn = mcp_studio_core::lock(&st_a.runtime.db);
            let ws = mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "repl-alpha".into(),
                    title: "Repl Alpha".into(),
                    description: "Synced workspace".into(),
                    project_dir: "/machine-a/secret-local-path".into(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "mcp-repl-alpha".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: "Follow replication rules".into(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                2_000,
            )
            .unwrap();
            mcp_studio_storage::memories::write(
                conn.conn(),
                &ws.id,
                mcp_studio_storage::memories::SCOPE_PROJECT,
                "design",
                "v1-from-a",
                false,
                2_100,
            )
            .unwrap();
            mcp_studio_storage::memories::write(
                conn.conn(),
                "",
                mcp_studio_storage::memories::SCOPE_GLOBAL,
                "rules",
                "global-v1",
                false,
                2_200,
            )
            .unwrap();
            ws.id
        };

        let sync_key = "cross-machine-sync-passphrase-2026!";

        // 1. Export encrypted delta from Machine A
        let exp = app_a
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/export",
                Some(&cookie_a),
                Some(&csrf_a),
                Some(json!({
                    "sync_key": sync_key,
                    "source_machine_id": "machine-a",
                    "since_ts": 0
                })),
            ))
            .await
            .unwrap();
        assert_eq!(exp.status(), StatusCode::OK);
        let (_, exp_j) = cookie_and_json(exp).await;
        assert_eq!(exp_j["data"]["summary"]["workspaces_exported"], 2);
        assert_eq!(exp_j["data"]["summary"]["memories_exported"], 2);
        let envelope = exp_j["data"]["envelope"].clone();

        // 2. Wrong sync key rejected on Machine B (422 replication_auth_failed)
        let bad_key = app_b
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/preview",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": "wrong-passphrase-999!",
                    "envelope": envelope
                })),
            ))
            .await
            .unwrap();
        assert_eq!(bad_key.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let (_, bad_j) = cookie_and_json(bad_key).await;
        assert_eq!(bad_j["error"]["code"], "replication_auth_failed");

        // 3. Preview on Machine B reports 3 fast_forward items without mutating DB
        let prev = app_b
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/preview",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": sync_key,
                    "envelope": envelope
                })),
            ))
            .await
            .unwrap();
        assert_eq!(prev.status(), StatusCode::OK);
        let (_, prev_j) = cookie_and_json(prev).await;
        assert_eq!(prev_j["data"]["report"]["applied"], false);
        assert_eq!(prev_j["data"]["report"]["fast_forward"], 3);
        assert_eq!(prev_j["data"]["report"]["conflicts"], 0);

        // 4. Apply on Machine B -> 200 OK, idempotent replay -> unchanged: 3
        let app_res = app_b
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/apply",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": sync_key,
                    "envelope": envelope,
                    "strategy": "abort_on_conflict"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(app_res.status(), StatusCode::OK);
        let (_, app_j) = cookie_and_json(app_res).await;
        assert_eq!(app_j["data"]["report"]["applied"], true);
        assert_eq!(app_j["data"]["report"]["fast_forward"], 3);

        let replay = app_b
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/apply",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": sync_key,
                    "envelope": envelope,
                    "strategy": "abort_on_conflict"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::OK);
        let (_, rep_j) = cookie_and_json(replay).await;
        assert_eq!(rep_j["data"]["report"]["unchanged"], 4);
        assert_eq!(rep_j["data"]["report"]["fast_forward"], 0);

        // 5. Divergent edits on Machine A and Machine B -> conflict resolution strategies
        {
            let conn_a = mcp_studio_core::lock(&st_a.runtime.db);
            mcp_studio_storage::memories::write(
                conn_a.conn(),
                &ws_a_id,
                mcp_studio_storage::memories::SCOPE_PROJECT,
                "design",
                "v2-remote",
                false,
                5_000,
            )
            .unwrap();
        }
        let ws_b_id = {
            let conn_b = mcp_studio_core::lock(&st_b.runtime.db);
            let ws_b = mcp_studio_storage::workspaces::get_by_slug(conn_b.conn(), "repl-alpha")
                .unwrap()
                .unwrap();
            assert_eq!(ws_b.project_dir, "");
            mcp_studio_storage::memories::write(
                conn_b.conn(),
                &ws_b.id,
                mcp_studio_storage::memories::SCOPE_PROJECT,
                "design",
                "v2-local",
                false,
                5_100,
            )
            .unwrap();
            ws_b.id
        };

        let exp2 = app_a
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/export",
                Some(&cookie_a),
                Some(&csrf_a),
                Some(json!({
                    "sync_key": sync_key,
                    "source_machine_id": "machine-a",
                    "since_ts": 4_000
                })),
            ))
            .await
            .unwrap();
        let (_, exp2_j) = cookie_and_json(exp2).await;
        let delta_env = exp2_j["data"]["envelope"].clone();

        // 5a. abort_on_conflict -> 409 replication_conflict
        let aborted = app_b
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/apply",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": sync_key,
                    "envelope": delta_env,
                    "strategy": "abort_on_conflict"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(aborted.status(), StatusCode::CONFLICT);
        let (_, ab_j) = cookie_and_json(aborted).await;
        assert_eq!(ab_j["error"]["code"], "replication_conflict");

        // 5b. prefer_local -> 200 OK, keeps v2-local
        let kept = app_b
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/apply",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": sync_key,
                    "envelope": delta_env,
                    "strategy": "prefer_local"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(kept.status(), StatusCode::OK);
        {
            let conn_b = mcp_studio_core::lock(&st_b.runtime.db);
            let m = mcp_studio_storage::memories::read(
                conn_b.conn(),
                &ws_b_id,
                mcp_studio_storage::memories::SCOPE_PROJECT,
                "design",
            )
            .unwrap()
            .unwrap();
            assert_eq!(m.content, "v2-local");
        }

        // 5c. prefer_remote -> 200 OK, overwrites with v2-remote
        let over = app_b
            .oneshot(req(
                Method::POST,
                "/api/v1/system/replication/apply",
                Some(&cookie_b),
                Some(&csrf_b),
                Some(json!({
                    "sync_key": sync_key,
                    "envelope": delta_env,
                    "strategy": "prefer_remote"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(over.status(), StatusCode::OK);
        {
            let conn_b = mcp_studio_core::lock(&st_b.runtime.db);
            let m = mcp_studio_storage::memories::read(
                conn_b.conn(),
                &ws_b_id,
                mcp_studio_storage::memories::SCOPE_PROJECT,
                "design",
            )
            .unwrap()
            .unwrap();
            assert_eq!(m.content, "v2-remote");
        }
    }

    #[tokio::test]
    async fn f23_control_plane_account_and_workspace_profile_api() {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_f23_ctrl_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let st = test_state(Some("tok-f23-ctrl"));
        let app = router(st.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-f23-ctrl").await;

        let ws_id = {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f23-ctrl".into(),
                    title: "F23 Ctrl Workspace".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().to_string(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "f23-ctrl".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                3_000,
            )
            .unwrap()
            .id
        };

        // 1. PUT /api/v1/account/profile (global SQLite user profile)
        let put_u = app
            .clone()
            .oneshot(req(
                Method::PUT,
                "/api/v1/account/profile",
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "role": "tech_lead",
                    "engineering_maturity": "staff_rust",
                    "autonomy_level": "execute_first",
                    "negative_constraints": ["No premature abstractions"]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(put_u.status(), StatusCode::OK);
        let (_, put_u_j) = cookie_and_json(put_u).await;
        assert_eq!(put_u_j["data"]["user_profile"]["role"], "tech_lead");

        // 2. PUT /api/v1/workspaces/{id}/profile (Tier 0 .knowledges/project-profile.md)
        let put_p = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &format!("/api/v1/workspaces/{ws_id}/profile"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "project_type": "cli",
                    "phase": "dev",
                    "stack_familiarity": "expert",
                    "principles": ["KISS", "YAGNI", "Zero-Unwrap"],
                    "audit_cadence": "every_change",
                    "dod_preset": "strict_dev"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(put_p.status(), StatusCode::OK);
        assert!(dir.join(".knowledges/project-profile.md").is_file());

        // 3. Record audit change -> GET returns audit_due=true -> POST audit-done resets it
        {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            mcp_studio_storage::profile::record_workspace_audit_change(conn.conn(), &ws_id, 3_500)
                .unwrap();
        }
        let get_p = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/profile"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(get_p.status(), StatusCode::OK);
        let (_, get_p_j) = cookie_and_json(get_p).await;
        assert_eq!(get_p_j["data"]["audit_due"], true);
        assert!(
            get_p_j["data"]["compact_digest"]
                .as_str()
                .unwrap()
                .contains("role=tech_lead")
        );

        let done_res = app
            .clone()
            .oneshot(req(
                Method::POST,
                &format!("/api/v1/workspaces/{ws_id}/profile/audit-done"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({})),
            ))
            .await
            .unwrap();
        assert_eq!(done_res.status(), StatusCode::OK);
        let (_, done_j) = cookie_and_json(done_res).await;
        assert_eq!(done_j["data"]["audit_due"], false);
        assert_eq!(done_j["data"]["changes_since_audit"], 0);

        // 4. DELETE /api/v1/account/profile clears user profile and skip state (requires CSRF)
        let del_nocsrf = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                "/api/v1/account/profile",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(del_nocsrf.status(), StatusCode::FORBIDDEN);

        let del_ok = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                "/api/v1/account/profile",
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(del_ok.status(), StatusCode::OK);
        let (_, del_j) = cookie_and_json(del_ok).await;
        assert_eq!(del_j["data"]["configured"], false);
        assert_eq!(del_j["data"]["user_profile_skipped"], false);

        let get_u = app
            .oneshot(req(
                Method::GET,
                "/api/v1/account/profile",
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(get_u.status(), StatusCode::OK);
        let (_, get_u_j) = cookie_and_json(get_u).await;
        assert!(get_u_j["data"]["user_profile"].is_null());
        assert_eq!(get_u_j["data"]["user_profile_skipped"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f24_control_plane_multi_auth_crud_and_validation() {
        let st = test_state(Some("tok-f24-ctrl"));
        let app = router(st.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-f24-ctrl").await;

        let ws_id = {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "f24-multi".into(),
                    title: "F24 Multi Auth".into(),
                    description: String::new(),
                    project_dir: "/tmp/f24-multi".into(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "f24-multi".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                4_000,
            )
            .unwrap()
            .id
        };

        // 1. Invalid: none with applies_to="all" rejected 422
        let bad_none = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &format!("/api/v1/workspaces/{ws_id}/auth"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "auth_methods": [
                        { "method": "none", "applies_to": "all", "enabled": true }
                    ]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(bad_none.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 2. Valid: bearer (all) + oauth (public_only) + none (local_only)
        let put_ok = app
            .clone()
            .oneshot(req(
                Method::PUT,
                &format!("/api/v1/workspaces/{ws_id}/auth"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "auth_methods": [
                        { "method": "bearer", "applies_to": "all", "enabled": true },
                        { "method": "oauth", "applies_to": "public_only", "enabled": true },
                        { "method": "none", "applies_to": "local_only", "enabled": true }
                    ]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(put_ok.status(), StatusCode::OK);
        let (_, put_j) = cookie_and_json(put_ok).await;
        assert_eq!(put_j["data"]["auth_methods"].as_array().unwrap().len(), 3);

        // 3. GET /api/v1/workspaces/{id}/auth returns all 3 methods
        let get_ok = app
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/auth"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(get_ok.status(), StatusCode::OK);
        let (_, get_j) = cookie_and_json(get_ok).await;
        let methods = get_j["data"]["auth_methods"].as_array().unwrap();
        assert_eq!(methods.len(), 3);
        assert!(
            methods
                .iter()
                .any(|m| m["method"] == "bearer" && m["applies_to"] == "all")
        );
        assert!(
            methods
                .iter()
                .any(|m| m["method"] == "oauth" && m["applies_to"] == "public_only")
        );
        assert!(
            methods
                .iter()
                .any(|m| m["method"] == "none" && m["applies_to"] == "local_only")
        );
    }

    #[tokio::test]
    async fn f26_guard_admits_configured_public_origin() {
        let cfg = crate::config::Config {
            control_plane_public_origin: Some("https://studio.example.com".into()),
            ..Default::default()
        };
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cp-puborigin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = mcp_studio_storage::db::Db::open(&dir.join("t.db")).unwrap();
        mcp_studio_storage::db::migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1)
            .unwrap();
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let state = crate::http::build_state(
            &cfg,
            "/tmp/mcp-studio-cp-puborigin",
            runtime,
            Some("tok-pub-1"),
            Arc::new(Logger::new(crate::config::Level::Error)),
        );
        let app = router(state);

        let allowed = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/setup/status")
            .header("host", "studio.example.com")
            .header("origin", "https://studio.example.com")
            .body(Body::empty())
            .unwrap();
        let res_ok = app.clone().oneshot(allowed).await.unwrap();
        assert_eq!(res_ok.status(), StatusCode::OK);

        let foreign_host = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/setup/status")
            .header("host", "evil.example.com")
            .body(Body::empty())
            .unwrap();
        let res_bad_host = app.clone().oneshot(foreign_host).await.unwrap();
        assert_eq!(res_bad_host.status(), StatusCode::FORBIDDEN);

        let foreign_origin = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/setup/status")
            .header("host", "studio.example.com")
            .header("origin", "https://evil.example.com")
            .body(Body::empty())
            .unwrap();
        let res_bad_orig = app.oneshot(foreign_origin).await.unwrap();
        assert_eq!(res_bad_orig.status(), StatusCode::FORBIDDEN);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f26_oauth_dcr_clients_list_and_delete_workspace_and_proxy() {
        let st = test_state(Some("tok-f26-dcr"));
        let app = router(st.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-f26-dcr").await;
        let ws_id = crate::auth::default_workspace().to_string();
        let now = now_ms();

        // Seed 1 workspace DCR client + active refresh token, and 1 proxy DCR client + active refresh token.
        let (ws_cid, px_id, px_cid) = {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            let wc = token_repo::create_dynamic_client(
                conn.conn(),
                &token_repo::NewDynamicOAuthClient {
                    workspace_id: &ws_id,
                    client_name: "Test Inspector WS",
                    redirect_uris: &["https://inspector.example/cb".into()],
                    grant_types: &["authorization_code".into(), "refresh_token".into()],
                    response_types: &["code".into()],
                    token_endpoint_auth_method: "none",
                    client_secret_hash: None,
                    scopes: &["tools:read".into()],
                    now,
                },
            )
            .unwrap();
            token_repo::store_refresh_token(
                conn.conn(),
                &token_repo::NewRefreshToken {
                    raw_token: "rt-ws-del-1",
                    workspace_id: &ws_id,
                    client_id: &wc.client_id,
                    user_id: 1,
                    scopes: &["tools:read".into()],
                    resource: None,
                    expires_at: now + token_repo::DEFAULT_OAUTH_REFRESH_TTL_MS,
                    now,
                    pepper: &st.runtime.master_key.key[..],
                },
            )
            .unwrap();

            let px = mcp_studio_storage::proxy_hub::create_proxy(
                conn.conn(),
                &mcp_studio_storage::proxy_hub::NewProxyInstance {
                    slug: Some("f26-dcr-px".into()),
                    title: "F26 DCR Proxy".into(),
                    description: String::new(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    target_url: "127.0.0.1:19999".into(),
                    transport: "streamable".into(),
                    timeout_ms: 5_000,
                    allow_localhost_target: true,
                    auto_start: false,
                },
                now,
            )
            .unwrap();
            let pc = mcp_studio_storage::proxy_hub::create_dynamic_client(
                conn.conn(),
                &token_repo::NewDynamicOAuthClient {
                    workspace_id: &px.id,
                    client_name: "Test Inspector PX",
                    redirect_uris: &["https://inspector.example/cb".into()],
                    grant_types: &["authorization_code".into(), "refresh_token".into()],
                    response_types: &["code".into()],
                    token_endpoint_auth_method: "none",
                    client_secret_hash: None,
                    scopes: &[],
                    now,
                },
            )
            .unwrap();
            mcp_studio_storage::proxy_hub::store_refresh_token(
                conn.conn(),
                &token_repo::NewRefreshToken {
                    raw_token: "rt-px-del-1",
                    workspace_id: &px.id,
                    client_id: &pc.client_id,
                    user_id: 1,
                    scopes: &[],
                    resource: None,
                    expires_at: now + token_repo::DEFAULT_OAUTH_REFRESH_TTL_MS,
                    now,
                    pepper: &st.runtime.master_key.key[..],
                },
            )
            .unwrap();
            (wc.client_id, px.id, pc.client_id)
        };

        // 1. Workspace DCR clients list -> contains seeded client
        let ws_list = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/oauth/clients"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(ws_list.status(), StatusCode::OK);
        let (_, ws_list_j) = cookie_and_json(ws_list).await;
        assert_eq!(ws_list_j["data"].as_array().unwrap().len(), 1);
        assert_eq!(ws_list_j["data"][0]["client_id"], ws_cid);

        // Delete without CSRF -> 403
        let ws_del_nocsrf = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/workspaces/{ws_id}/oauth/clients/{ws_cid}"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(ws_del_nocsrf.status(), StatusCode::FORBIDDEN);

        // Delete with CSRF -> 200 & revokes active refresh tokens
        let ws_del = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/workspaces/{ws_id}/oauth/clients/{ws_cid}"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(ws_del.status(), StatusCode::OK);
        let ws_del_again = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/workspaces/{ws_id}/oauth/clients/{ws_cid}"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(ws_del_again.status(), StatusCode::NOT_FOUND);

        // 2. Proxy DCR clients list & delete -> 200, second delete -> 404
        let px_list = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/proxies/{px_id}/oauth/clients"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(px_list.status(), StatusCode::OK);
        let (_, px_list_j) = cookie_and_json(px_list).await;
        assert_eq!(px_list_j["clients"].as_array().unwrap().len(), 1);
        assert_eq!(px_list_j["clients"][0]["client_id"], px_cid);

        let px_del = app
            .clone()
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/proxies/{px_id}/oauth/clients/{px_cid}"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(px_del.status(), StatusCode::OK);

        let px_del_again = app
            .oneshot(req(
                Method::DELETE,
                &format!("/api/v1/proxies/{px_id}/oauth/clients/{px_cid}"),
                Some(&cookie),
                Some(&csrf),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(px_del_again.status(), StatusCode::NOT_FOUND);

        // Verify refresh tokens for both deleted clients were revoked
        let conn = mcp_studio_core::lock(&st.runtime.db);
        assert!(
            token_repo::list_refresh_tokens(conn.conn(), &ws_id)
                .unwrap()
                .is_empty()
        );
        assert!(
            mcp_studio_storage::proxy_hub::list_refresh_tokens(conn.conn(), &px_id)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn ws_knowledges_list_and_read_file_with_traversal_guard() {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_knl_viewer_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".knowledges/features")).unwrap();
        std::fs::create_dir_all(dir.join(".knowledges/.knl-data")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/main.rs"),
            "fn main() {}
",
        )
        .unwrap();
        std::fs::write(
            dir.join(".knowledges/features/auth_prd.md"),
            "# Auth PRD

- OAuth 2.1
",
        )
        .unwrap();
        std::fs::write(dir.join(".knowledges/.knl-data/internal.bin"), "secret").unwrap();
        crate::knowledges::write_project_profile(&dir, &Default::default(), now_ms()).unwrap();

        let st = test_state(Some("tok-knl-view"));
        let app = router(st.clone());
        let (cookie, _csrf) = setup_operator(&app, "tok-knl-view").await;

        let ws_id = {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "knl-view-ws".into(),
                    title: "Knowledge Viewer WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().to_string(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "knl-view-ws".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap()
            .id
        };

        // 1. GET /api/v1/workspaces/{id}/knowledges lists files (excluding .knl-data) + metadata badges
        let list_res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/knowledges"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let (_, list_j) = cookie_and_json(list_res).await;
        assert_eq!(list_j["data"]["project_mode"], "brownfield");
        assert_eq!(list_j["data"]["project_profile_ready"], true);
        assert_eq!(list_j["data"]["tier1_ready"], true);
        let files: Vec<String> = list_j["data"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(files.contains(&".knowledges/project-profile.md".to_string()));
        assert!(files.contains(&".knowledges/features/auth_prd.md".to_string()));
        assert!(!files.iter().any(|f| f.contains(".knl-data")));

        // 2. GET /api/v1/workspaces/{id}/knowledges/file reads existing doc
        let read_res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!(
                    "/api/v1/workspaces/{ws_id}/knowledges/file?path=.knowledges/features/auth_prd.md"
                ),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(read_res.status(), StatusCode::OK);
        let (_, read_j) = cookie_and_json(read_res).await;
        assert_eq!(read_j["data"]["path"], ".knowledges/features/auth_prd.md");
        assert!(
            read_j["data"]["content"]
                .as_str()
                .unwrap()
                .contains("# Auth PRD")
        );

        // 3. Missing file returns 404
        let miss_res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!(
                    "/api/v1/workspaces/{ws_id}/knowledges/file?path=.knowledges/does-not-exist.md"
                ),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(miss_res.status(), StatusCode::NOT_FOUND);

        // 4. Path traversal outside .knowledges/ is rejected with 400
        let trav_res = app
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/knowledges/file?path=../../src/main.rs"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(trav_res.status(), StatusCode::BAD_REQUEST);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ws_custom_knowledge_dir_and_non_dot_warning_e2e() {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_custom_kdir_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".specs/features")).unwrap();
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            dir.join(".specs/features/billing_prd.md"),
            "# Billing PRD\n\n- Subscription invoices\n",
        )
        .unwrap();
        std::fs::write(dir.join("docs/guide.md"), "# User Guide\n").unwrap();
        crate::knowledges::write_project_profile_in(&dir, ".specs", &Default::default(), now_ms())
            .unwrap();

        let st = test_state(Some("tok-custom-kdir"));
        let app = router(st.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-custom-kdir").await;

        let ws_id = {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            mcp_studio_storage::workspaces::create(
                conn.conn(),
                &mcp_studio_storage::workspaces::NewWorkspace {
                    slug: "custom-kdir-ws".into(),
                    title: "Custom Kdir WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().to_string(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "custom-kdir-ws".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                now_ms(),
            )
            .unwrap()
            .id
        };

        // 1. Switch workspace knowledge_dir to dot-prefixed `.specs` -> 200 OK, no warning
        let patch_specs = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                &format!("/api/v1/workspaces/{ws_id}"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "knowledge_dir": ".specs" })),
            ))
            .await
            .unwrap();
        assert_eq!(patch_specs.status(), StatusCode::OK);
        let (_, patch_j) = cookie_and_json(patch_specs).await;
        assert_eq!(patch_j["data"]["knowledge_dir"], ".specs");
        assert!(patch_j["data"]["knowledge_dir_warning"].is_null());

        // 2. Knowledges viewer lists and reads from `.specs/`
        let list_res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/knowledges"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let (_, list_j) = cookie_and_json(list_res).await;
        assert_eq!(list_j["data"]["knowledge_dir"], ".specs");
        assert!(list_j["data"]["knowledge_dir_warning"].is_null());
        assert_eq!(list_j["data"]["project_profile_ready"], true);
        let files: Vec<String> = list_j["data"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(files.contains(&".specs/project-profile.md".to_string()));
        assert!(files.contains(&".specs/features/billing_prd.md".to_string()));

        let read_res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!(
                    "/api/v1/workspaces/{ws_id}/knowledges/file?path=.specs/features/billing_prd.md"
                ),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(read_res.status(), StatusCode::OK);
        let (_, read_j) = cookie_and_json(read_res).await;
        assert!(
            read_j["data"]["content"]
                .as_str()
                .unwrap()
                .contains("# Billing PRD")
        );

        // 3. Non-dot folder (`docs`) is allowed with an explicit advisory warning
        let patch_docs = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                &format!("/api/v1/workspaces/{ws_id}"),
                Some(&cookie),
                Some(&csrf),
                Some(json!({ "knowledge_dir": "docs" })),
            ))
            .await
            .unwrap();
        assert_eq!(patch_docs.status(), StatusCode::OK);
        let (_, docs_j) = cookie_and_json(patch_docs).await;
        assert_eq!(docs_j["data"]["knowledge_dir"], "docs");
        assert!(
            docs_j["data"]["knowledge_dir_warning"]
                .as_str()
                .unwrap()
                .contains("end-user and API documentation")
        );

        let list_docs = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{ws_id}/knowledges"),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(list_docs.status(), StatusCode::OK);
        let (_, list_docs_j) = cookie_and_json(list_docs).await;
        assert_eq!(list_docs_j["data"]["knowledge_dir"], "docs");
        assert!(list_docs_j["data"]["knowledge_dir_warning"].is_string());

        // 4. Reserved / traversal paths are still strictly rejected with 422
        for bad in [".git", "../escape", "node_modules", "/etc"] {
            let bad_res = app
                .clone()
                .oneshot(req(
                    Method::PATCH,
                    &format!("/api/v1/workspaces/{ws_id}"),
                    Some(&cookie),
                    Some(&csrf),
                    Some(json!({ "knowledge_dir": bad })),
                ))
                .await
                .unwrap();
            assert_eq!(
                bad_res.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "expected 422 for knowledge_dir={bad:?}"
            );
        }

        std::fs::remove_dir_all(&dir).ok();
    }
}
