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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::VERSION;
use crate::config::Config;
use crate::http::{AppState, SharedState};
use crate::logging::{Logger, field};
use crate::tools::ToolRuntime;
use mcp_studio_storage::accounts;

mod account;
mod profile_knowledges;
mod system;
mod workspace_config;

use account::*;
use profile_knowledges::*;
use system::*;
use workspace_config::*;

pub const SESSION_COOKIE: &str = "mcp_studio_session";
const SESSION_IDLE_MS: i64 = 30 * 60 * 1000; // idle 30 minutes
const SESSION_ABSOLUTE_MS: i64 = 12 * 60 * 60 * 1000; // absolute 12 hours
const SETUP_TOKEN_TTL_MS: i64 = 15 * 60 * 1000; // 15 minutes
const LOGIN_WINDOW_MS: i64 = 60 * 1000;
const LOGIN_MAX: usize = 5;
const SETUP_WINDOW_MS: i64 = 60 * 1000;
const SETUP_MAX: usize = 3;
const MAX_USER_AGENT: usize = 512;
const LOOPBACK_IP: &str = mcp_studio_core::DEFAULT_BIND_HOST;
const LOOPBACK_HOSTS: [&str; 3] = [mcp_studio_core::DEFAULT_BIND_HOST, "localhost", "::1"];

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
     connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");
const JS_CORE: &str = include_str!("../assets/js/core.js");
const JS_PROXY_HUB: &str = include_str!("../assets/js/proxy-hub.js");
const JS_TUNNEL_HOSTS: &str = include_str!("../assets/js/tunnel-hosts.js");
const JS_WORKSPACE: &str = include_str!("../assets/js/workspace.js");
const JS_COMMANDS: &str = include_str!("../assets/js/commands.js");
const JS_TICKETS: &str = include_str!("../assets/js/tickets.js");
const JS_RAW_ASSETS: &str = include_str!("../assets/js/raw-assets.js");
const JS_DOCS_EN: &str = include_str!("../assets/js/docs-en.js");
const JS_DOCS_ID: &str = include_str!("../assets/js/docs-id.js");
const JS_DOCS: &str = include_str!("../assets/js/docs.js");
const JS_BINDINGS: &str = include_str!("../assets/js/bindings.js");
const FAVICON_SVG: &str = include_str!("../../../../logo.svg");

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
    pub shutting_down: AtomicBool,
    pub live_subscribers: Mutex<Vec<tokio::sync::mpsc::Sender<(String, String)>>>,
    pub live_workspaces_cache: Mutex<
        Option<(
            i64,
            Vec<mcp_studio_storage::workspaces::WorkspaceStatusSummary>,
        )>,
    >,
    pub request_traces: crate::logging::HttpTraceStore,
    pub logger: Arc<Logger>,
    #[cfg(test)]
    pub(crate) cf_test_endpoint: Mutex<Option<(String, mcp_studio_core::proxy::SsrfPolicy)>>,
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

/// Initialization parameters for [`ControlState::new`].
pub struct ControlStateInit<'a> {
    pub instance: InstanceView,
    pub tls_mode: crate::config::TlsMode,
    pub started_at_ms: i64,
    pub now: i64,
    pub setup_token: Option<&'a str>,
    pub logger: Arc<Logger>,
    pub trusted_proxy_cidrs: Vec<mcp_studio_core::cors::Cidr>,
    pub cloudflared_bin: Option<std::path::PathBuf>,
}

impl ControlState {
    pub fn new(init: ControlStateInit<'_>) -> ControlState {
        let ControlStateInit {
            instance,
            tls_mode,
            started_at_ms,
            now,
            setup_token,
            logger,
            trusted_proxy_cidrs,
            cloudflared_bin,
        } = init;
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
            shutting_down: AtomicBool::new(false),
            live_subscribers: Mutex::new(Vec::new()),
            live_workspaces_cache: Mutex::new(None),
            request_traces: crate::logging::HttpTraceStore::default(),
            logger,
            #[cfg(test)]
            cf_test_endpoint: Mutex::new(None),
        }
    }

    /// True once a process shutdown signal (`SIGINT` / `SIGTERM`) has been received.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Mark the control plane as shutting down and drop all active SSE dashboard senders
    /// so open `/api/v1/events` streams terminate immediately on `Ctrl+C` / `SIGTERM`.
    pub fn close_live_subscribers(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut subs = mcp_studio_core::lock(&self.live_subscribers);
        subs.clear();
    }

    /// Subscribe to real-time control-plane SSE events (e.g. `ticket.note_added`).
    /// Bounded to `MAX_LIVE_SUBSCRIBERS` active streams (evicts closed or oldest entries, AUD-T6-03).
    pub fn subscribe_events(&self) -> tokio::sync::mpsc::Receiver<(String, String)> {
        const MAX_LIVE_SUBSCRIBERS: usize = 128;
        if self.is_shutting_down() {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            return rx;
        }
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut subs = mcp_studio_core::lock(&self.live_subscribers);
        if self.is_shutting_down() {
            return rx;
        }
        subs.retain(|s| !s.is_closed());
        while subs.len() >= MAX_LIVE_SUBSCRIBERS {
            subs.remove(0);
        }
        subs.push(tx);
        rx
    }

    /// True when at least one active SSE dashboard subscriber is connected.
    pub fn has_live_subscribers(&self) -> bool {
        let mut subs = mcp_studio_core::lock(&self.live_subscribers);
        subs.retain(|tx| !tx.is_closed());
        !subs.is_empty()
    }

    /// Cooperatively clear the short-lived SSE workspace summary cache under pressure (`D48`).
    /// Returns `true` when a cached snapshot was dropped.
    pub fn reclaim_live_workspaces_cache(
        &self,
        level: mcp_studio_core::resources::PressureLevel,
        now: i64,
    ) -> bool {
        use mcp_studio_core::resources::PressureLevel;
        let mut cache = mcp_studio_core::lock(&self.live_workspaces_cache);
        match level {
            PressureLevel::Normal | PressureLevel::Tight => {
                if let Some((fetched_at, _)) = *cache
                    && now.saturating_sub(fetched_at) >= 2_000
                {
                    *cache = None;
                    return true;
                }
                false
            }
            PressureLevel::Contention | PressureLevel::Critical => cache.take().is_some(),
        }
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
        .route("/assets/js/core.js", get(asset_js_core))
        .route("/assets/js/proxy-hub.js", get(asset_js_proxy_hub))
        .route("/assets/js/tunnel-hosts.js", get(asset_js_tunnel_hosts))
        .route("/assets/js/workspace.js", get(asset_js_workspace))
        .route("/assets/js/commands.js", get(asset_js_commands))
        .route("/assets/js/tickets.js", get(asset_js_tickets))
        .route("/assets/js/raw-assets.js", get(asset_js_raw_assets))
        .route("/assets/js/docs-en.js", get(asset_js_docs_en))
        .route("/assets/js/docs-id.js", get(asset_js_docs_id))
        .route("/assets/js/docs.js", get(asset_js_docs))
        .route("/assets/js/bindings.js", get(asset_js_bindings))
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
        .route(
            "/api/v1/system/cloudflare",
            get(crate::cloudflare_api::global_cf_settings_get)
                .put(crate::cloudflare_api::global_cf_settings_put),
        )
        .route(
            "/api/v1/system/cloudflare/verify",
            post(crate::cloudflare_api::global_cf_settings_verify),
        )
        // F41 (FR-16) — Global Menu Standalone Tunnel Hosts
        .route(
            "/api/v1/tunnel-hosts",
            get(crate::tunnel_hosts_api::tunnel_hosts_list)
                .post(crate::tunnel_hosts_api::tunnel_hosts_create),
        )
        .route(
            "/api/v1/tunnel-hosts/zones",
            get(crate::tunnel_hosts_api::tunnel_hosts_zones),
        )
        .route(
            "/api/v1/tunnel-hosts/cleanup-orphan",
            post(crate::tunnel_hosts_api::tunnel_hosts_cleanup_orphan),
        )
        .route(
            "/api/v1/tunnel-hosts/{id}",
            get(crate::tunnel_hosts_api::tunnel_hosts_get)
                .put(crate::tunnel_hosts_api::tunnel_hosts_put)
                .delete(crate::tunnel_hosts_api::tunnel_hosts_delete),
        )
        .route(
            "/api/v1/tunnel-hosts/{id}/sync",
            post(crate::tunnel_hosts_api::tunnel_hosts_sync),
        )
        // Agent Support GitHub App Bot configuration & connection verification (AS-A.3)
        .route(
            "/api/control/agent-support",
            get(crate::agent_support::agent_support_get)
                .put(crate::agent_support::agent_support_put),
        )
        .route(
            "/api/control/agent-support/test",
            post(crate::agent_support::agent_support_test),
        )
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
        .route("/api/v1/fs/mkdir", post(crate::workspaces_api::fs_mkdir))
        .route(
            "/api/v1/fs/bootstrap",
            post(crate::workspaces_api::fs_bootstrap),
        )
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
        .route(
            "/api/v1/workspaces/{id}/tunnel/cloudflare",
            get(crate::cloudflare_api::workspace_cf_remote_get)
                .put(crate::cloudflare_api::workspace_cf_remote_put),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/cloudflare/zones",
            get(crate::cloudflare_api::workspace_cf_remote_zones),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/cloudflare/sync",
            post(crate::cloudflare_api::workspace_cf_remote_sync),
        )
        .route(
            "/api/v1/workspaces/{id}/tunnel/cloudflare/cleanup-orphan",
            post(crate::cloudflare_api::workspace_cf_remote_cleanup_orphan),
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
            "/api/v1/proxies/{id}/client-config",
            get(crate::proxy_hub_api::proxy_client_config),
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
            "/api/v1/proxies/{id}/tunnel/cloudflare",
            get(crate::cloudflare_api::proxy_cf_remote_get)
                .put(crate::cloudflare_api::proxy_cf_remote_put),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel/cloudflare/zones",
            get(crate::cloudflare_api::proxy_cf_remote_zones),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel/cloudflare/sync",
            post(crate::cloudflare_api::proxy_cf_remote_sync),
        )
        .route(
            "/api/v1/proxies/{id}/tunnel/cloudflare/cleanup-orphan",
            post(crate::cloudflare_api::proxy_cf_remote_cleanup_orphan),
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
        .route(
            "/api/v1/workspaces/{id}/client-config",
            get(ws_client_config),
        )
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
        // F42 (T-42.2 / FR-17) — Workspace Raw Assets (streaming upload, Range 206, CSP sandbox)
        .route(
            "/api/v1/workspaces/{id}/raw-assets",
            get(crate::raw_assets_api::raw_assets_list)
                .delete(crate::raw_assets_api::raw_assets_delete)
                .patch(crate::raw_assets_api::raw_assets_rename)
                .merge(
                    post(crate::raw_assets_api::raw_assets_upload)
                        .layer(axum::extract::DefaultBodyLimit::disable()),
                ),
        )
        .route(
            "/api/v1/workspaces/{id}/raw-assets/content",
            get(crate::raw_assets_api::raw_assets_content),
        )
        .route(
            "/api/v1/workspaces/{id}/raw-assets/extract",
            get(crate::raw_assets_api::raw_assets_extract),
        )
        .route(
            "/api/v1/workspaces/{id}/raw-assets/video-frame",
            get(crate::raw_assets_api::raw_assets_video_frame),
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
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/diff",
            get(crate::tickets_api::ticket_diff),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/notes",
            post(crate::tickets_api::ticket_add_note),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/review-request",
            post(crate::tickets_api::ticket_review_request),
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
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/extend-claim",
            post(crate::tickets_api::ticket_extend_claim),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/priority",
            post(crate::tickets_api::ticket_set_priority),
        )
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/override-verification",
            post(crate::tickets_api::ticket_override_verification),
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
        .route(
            "/api/v1/workspaces/{id}/sessions/{session_id}/lsp-exec",
            axum::routing::patch(crate::tickets_api::workspace_session_set_lsp_exec_delegate),
        )
        .route(
            "/api/v1/workspaces/{id}/sessions/{session_id}/reset-breaker",
            post(crate::tickets_api::workspace_session_reset_breaker),
        )
        // Dashboard-managed workspace commands (auto-start, clean process-group kill, MCP alias exec)
        .route(
            "/api/v1/workspaces/{id}/commands",
            get(crate::commands_api::commands_list).post(crate::commands_api::commands_create),
        )
        .route(
            "/api/v1/workspaces/{id}/commands/{cmd_id}",
            axum::routing::patch(crate::commands_api::commands_patch)
                .delete(crate::commands_api::commands_delete),
        )
        .route(
            "/api/v1/workspaces/{id}/commands/{cmd_id}/start",
            post(crate::commands_api::commands_start),
        )
        .route(
            "/api/v1/workspaces/{id}/commands/{cmd_id}/kill",
            post(crate::commands_api::commands_kill),
        )
        .route(
            "/api/v1/workspaces/{id}/commands/{cmd_id}/logs",
            get(crate::commands_api::commands_logs),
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
        // F35 (T-35.1) — Cross-Workspace Contract Change Watchers
        .route(
            "/api/v1/workspaces/{id}/contract-watchers",
            get(crate::contract_watchers_api::contract_watchers_list)
                .post(crate::contract_watchers_api::contract_watchers_create),
        )
        .route(
            "/api/v1/workspaces/{id}/contract-watchers/{sub_id}",
            axum::routing::patch(crate::contract_watchers_api::contract_watchers_patch)
                .delete(crate::contract_watchers_api::contract_watchers_delete),
        )
        // F37/F39/F40 — Workspace Capability Policy & Bounded Capability Probes
        .route(
            "/api/v1/workspaces/{id}/capability-policy",
            get(crate::capability_api::capability_policy_get)
                .put(crate::capability_api::capability_policy_put),
        )
        .route(
            "/api/v1/workspaces/{id}/capability-probes",
            get(crate::capability_api::capability_probes_list)
                .post(crate::capability_api::capability_probe_create),
        )
        .route(
            "/api/v1/workspaces/{id}/capability-probes/{probe_id}",
            get(crate::capability_api::capability_probe_get)
                .patch(crate::capability_api::capability_probe_patch)
                .delete(crate::capability_api::capability_probe_delete),
        )
        // F39 (T-39.3) — Multi-Lead Governance & Evidence-Weighted Disputes
        .route(
            "/api/v1/workspaces/{id}/disputes",
            get(crate::disputes_api::disputes_list),
        )
        .route(
            "/api/v1/workspaces/{id}/disputes/{dispute_id}",
            get(crate::disputes_api::dispute_get),
        )
        .route(
            "/api/v1/workspaces/{id}/disputes/{dispute_id}/resolve",
            post(crate::disputes_api::dispute_resolve),
        )
        .route(
            "/api/v1/workspaces/{id}/disputes/{dispute_id}/escalate",
            post(crate::disputes_api::dispute_escalate),
        )
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

// ---------------------------------------------------------------- middleware

async fn guard(State(state): State<SharedState>, mut req: Request, next: Next) -> Response {
    let direct_tls = state.control.tls_mode == crate::config::TlsMode::File;

    let host_ok = req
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
        && !origin_matches(origin, &state.control.instance, is_https)
    {
        return with_security_headers(
            ApiError::new(StatusCode::FORBIDDEN, "invalid_origin", "Origin rejected")
                .into_response(),
            is_https,
        );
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

fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            return None;
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            Some((host, None))
        } else {
            let port_str = after.strip_prefix(':')?;
            let port = port_str.parse::<u16>().ok()?;
            Some((host, Some(port)))
        }
    } else if let Some((h, p)) = trimmed.split_once(':') {
        if h.is_empty() {
            return None;
        }
        if h.contains(':') {
            // Bare IPv6 literal without brackets
            Some((trimmed, None))
        } else {
            let port = p.parse::<u16>().ok()?;
            Some((h, Some(port)))
        }
    } else {
        Some((trimmed, None))
    }
}

fn is_wildcard_bind(bind_host: &str) -> bool {
    bind_host == "0.0.0.0" || bind_host == "::"
}

fn host_matches(host: &str, inst: &InstanceView) -> bool {
    let port = inst.control_plane_port;
    let bind_host = effective_host(inst);
    if acceptable_hosts(bind_host)
        .into_iter()
        .any(|n| host == n || host == host_bracket(n) || host == host_port(n, port))
    {
        return true;
    }
    if is_wildcard_bind(bind_host)
        && let Some((req_host, req_port)) = split_authority(host)
    {
        if LOOPBACK_HOSTS.contains(&req_host) {
            return true;
        }
        if req_host.parse::<std::net::IpAddr>().is_ok() && req_port.unwrap_or(port) == port {
            return true;
        }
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
    let bind_host = effective_host(inst);
    if acceptable_hosts(bind_host).into_iter().any(|n| {
        origin == format!("{scheme}://{}", host_port(n, port))
            || origin == format!("{scheme}://{}", host_bracket(n))
    }) {
        return true;
    }
    if is_wildcard_bind(bind_host)
        && let Some((orig_scheme, orig_auth)) = origin.trim_end_matches('/').split_once("://")
        && orig_scheme == scheme
        && let Some((orig_host, orig_port)) = split_authority(orig_auth)
    {
        if LOOPBACK_HOSTS.contains(&orig_host) {
            return true;
        }
        if orig_host.parse::<std::net::IpAddr>().is_ok() && orig_port.unwrap_or(port) == port {
            return true;
        }
    }
    false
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

/// Opt-in response extension marker allowing `/api/v1/workspaces/{id}/raw-assets/content`
/// to preserve route-specific CSP `sandbox`, framing, and caching headers without weakening
/// global Control Plane defaults on any other route.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreserveRawAssetHeaders;

fn with_security_headers(mut res: Response, is_https: bool) -> Response {
    let preserve_asset_headers = res.extensions().get::<PreserveRawAssetHeaders>().is_some();
    let h = res.headers_mut();
    if preserve_asset_headers {
        h.entry("content-security-policy").or_insert_with(|| {
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'self'")
        });
        h.entry("x-frame-options")
            .or_insert_with(|| HeaderValue::from_static("DENY"));
        h.entry(header::CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("private, max-age=60"));
        h.entry("cross-origin-resource-policy")
            .or_insert_with(|| HeaderValue::from_static("same-origin"));
    } else {
        h.insert("content-security-policy", HeaderValue::from_static(CSP));
        h.insert("x-frame-options", HeaderValue::from_static("DENY"));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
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

fn js_asset(body: &'static str) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        body,
    )
}

async fn asset_js() -> impl IntoResponse {
    js_asset(APP_JS)
}

async fn asset_js_core() -> impl IntoResponse {
    js_asset(JS_CORE)
}

async fn asset_js_proxy_hub() -> impl IntoResponse {
    js_asset(JS_PROXY_HUB)
}

async fn asset_js_workspace() -> impl IntoResponse {
    js_asset(JS_WORKSPACE)
}

async fn asset_js_commands() -> impl IntoResponse {
    js_asset(JS_COMMANDS)
}

async fn asset_js_tickets() -> impl IntoResponse {
    js_asset(JS_TICKETS)
}

async fn asset_js_raw_assets() -> impl IntoResponse {
    js_asset(JS_RAW_ASSETS)
}

async fn asset_js_tunnel_hosts() -> impl IntoResponse {
    js_asset(JS_TUNNEL_HOSTS)
}

async fn asset_js_docs_en() -> impl IntoResponse {
    js_asset(JS_DOCS_EN)
}

async fn asset_js_docs_id() -> impl IntoResponse {
    js_asset(JS_DOCS_ID)
}

async fn asset_js_docs() -> impl IntoResponse {
    js_asset(JS_DOCS)
}

async fn asset_js_bindings() -> impl IntoResponse {
    js_asset(JS_BINDINGS)
}

async fn asset_favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG)
}

async fn healthz(State(state): State<SharedState>) -> Response {
    let metrics = state.runtime.metrics.snapshot(state.runtime.queue_depth());
    let res = state.runtime.governor.snapshot();
    let effective_workers = state.runtime.effective_worker_limit();
    Json(json!({
        "status": "ok",
        "version": VERSION,
        "metrics": metrics,
        "resources": {
            "pressure_level": res.pressure_level.as_str(),
            "pressure_level_code": res.pressure_level.as_u8(),
            "rss_bytes": res.rss_bytes,
            "soft_ceiling_bytes": res.soft_ceiling_bytes,
            "hard_ceiling_bytes": res.hard_ceiling_bytes,
            "floor_bytes": res.floor_bytes,
            "effective_budget_bytes": res.effective_budget_bytes,
            "claimed_bytes": res.claimed_bytes,
            "survival_freeze": res.survival_freeze,
            "effective_workers": effective_workers,
            "reclaim_events_total": res.reclaim_events_total,
            "claim_retries_total": res.claim_retries_total,
            "claim_rejected_total": res.claim_rejected_total,
        }
    }))
    .into_response()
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
    message: std::borrow::Cow<'static, str>,
    retry_after: Option<i64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> ApiError {
        ApiError {
            status,
            code,
            message: std::borrow::Cow::Borrowed(message),
            retry_after: None,
        }
    }

    pub fn owned(status: StatusCode, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError {
            status,
            code,
            message: std::borrow::Cow::Owned(message.into()),
            retry_after: None,
        }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn with_retry_after(mut self, secs: i64) -> ApiError {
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
    use mcp_studio_storage::auth as token_repo;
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
    async fn wildcard_bind_allows_loopback_and_ip_literals_but_rejects_foreign_domains() {
        let cfg = crate::config::Config {
            control_plane_host: "0.0.0.0".into(),
            control_plane_port: 8787,
            ..Default::default()
        };
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cp-wildcard-{}-{}",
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
            "/tmp/mcp-studio-cp-wildcard",
            runtime,
            Some("tok-wildcard-1"),
            Arc::new(Logger::new(crate::config::Level::Error)),
        );
        let app = router(state);

        // Container healthcheck / port-mapped loopback / Kubernetes pod IP probe all pass
        for host in [
            "127.0.0.1:8787",
            "127.0.0.1:18787",
            "localhost:8787",
            "[::1]:8787",
            "10.244.1.23:8787",
        ] {
            let origin = format!("http://{host}");
            let ok_req = Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .header("host", host)
                .header("origin", origin)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(ok_req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "expected OK for {host}");
        }

        // Foreign domain (DNS rebinding) is still rejected
        let bad_host = Request::builder()
            .method(Method::GET)
            .uri("/readyz")
            .header("host", "evil.invalid:8787")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(bad_host).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let bad_origin = Request::builder()
            .method(Method::GET)
            .uri("/readyz")
            .header("host", "127.0.0.1:8787")
            .header("origin", "http://evil.invalid:8787")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(bad_origin).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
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
                    single_session: false,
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
                    single_session: false,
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

    #[test]
    fn live_workspaces_cache_reclaim_clears_stale_or_under_pressure() {
        use mcp_studio_core::resources::PressureLevel;
        let state = test_state(None);
        {
            let mut cache = mcp_studio_core::lock(&state.control.live_workspaces_cache);
            *cache = Some((10_000, Vec::new()));
        }
        // Fresh entry is kept at Normal/Tight.
        assert!(
            !state
                .control
                .reclaim_live_workspaces_cache(PressureLevel::Tight, 11_000)
        );
        // Stale entry (>= 2000ms) is reclaimed at Tight.
        assert!(
            state
                .control
                .reclaim_live_workspaces_cache(PressureLevel::Tight, 12_000)
        );
        assert!(
            !state
                .control
                .reclaim_live_workspaces_cache(PressureLevel::Tight, 12_000)
        );

        // Fresh entry is unconditionally reclaimed at Contention / Critical.
        {
            let mut cache = mcp_studio_core::lock(&state.control.live_workspaces_cache);
            *cache = Some((20_000, Vec::new()));
        }
        assert!(
            state
                .control
                .reclaim_live_workspaces_cache(PressureLevel::Contention, 20_100)
        );
    }

    #[tokio::test]
    async fn f41_t41_3_tunnel_hosts_dashboard_assets_and_csp_cleanliness() {
        let state = test_state(None);
        let app = router(state);

        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html = String::from_utf8(
            html_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for needle in [
            r#"data-nav="tunnel-hosts""#,
            r#"id="nav-tunnel-hosts-count""#,
            r#"id="page-tunnel-hosts""#,
            r#"id="th-scope-filter""#,
            r#"value="tunnel_host""#,
            r#"value="all_managed""#,
            r#"id="modal-tunnel-host""#,
            r#"id="modal-tunnel-host-delete""#,
            r#"id="th-form""#,
            r#"/assets/js/tunnel-hosts.js""#,
        ] {
            assert!(html.contains(needle), "index.html missing {needle}");
        }

        let js_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/js/tunnel-hosts.js")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js_res.status(), StatusCode::OK);
        assert_eq!(
            js_res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/javascript; charset=utf-8")
        );
        let js = String::from_utf8(
            js_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for banned in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "localStorage",
            "sessionStorage",
            "eval(",
        ] {
            assert!(
                !js.contains(banned),
                "tunnel-hosts.js contains banned CSP token {banned}"
            );
        }
        assert!(js.contains("/api/v1/tunnel-hosts"));
        assert!(js.contains("all_managed"));
        assert!(js.contains("loadTunnelHosts"));
        assert!(js.contains("bindTunnelHosts"));
    }

    #[tokio::test]
    async fn f42_dashboard_raw_assets_served_and_csp_safe() {
        let state = test_state(None);
        let app = router(state);

        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html = String::from_utf8(
            html_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for needle in [
            r#"data-tab="raw-assets""#,
            r#"id="ws-tab-raw-assets-count""#,
            r#"id="tab-raw-assets""#,
            r#"id="ra-quota-bar""#,
            r#"id="ra-git-warning""#,
            r#"id="ra-dropzone""#,
            r#"id="ra-upload-conflict""#,
            r#"value="reject" selected"#,
            r#"id="ra-html-frame" class="ra-html-frame" sandbox="""#,
            r#"id="ra-video-player""#,
            r#"id="modal-ra-rename""#,
            r#"id="modal-ra-delete""#,
            r#"/assets/js/raw-assets.js""#,
        ] {
            assert!(html.contains(needle), "index.html missing {needle}");
        }
        assert!(!html.contains("allow-scripts"));
        assert!(!html.contains("allow-same-origin"));

        let js_res = app
            .oneshot(
                Request::builder()
                    .uri("/assets/js/raw-assets.js")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js_res.status(), StatusCode::OK);
        assert_eq!(
            js_res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/javascript; charset=utf-8")
        );
        let js = String::from_utf8(
            js_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for banned in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "localStorage",
            "sessionStorage",
            "eval(",
            "new Function",
            "http://",
            "https://",
            ".style.",
            "catch {}",
            "catch{}",
        ] {
            assert!(
                !js.contains(banned),
                "raw-assets.js contains banned token {banned}"
            );
        }
        assert!(js.contains("XMLHttpRequest"));
        assert!(js.contains("upload.onprogress"));
        assert!(js.contains("loadWorkspaceRawAssets"));
        assert!(js.contains("bindRawAssets"));
        assert!(js.contains("handleRawAssetsUpdatedSse"));
        assert!(js.contains("/raw-assets"));
    }

    #[tokio::test]
    async fn f37_dashboard_documentation_assets_and_i18n_served() {
        let state = test_state(None);
        let app = router(state);

        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html = String::from_utf8(
            html_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains(r#"data-nav="docs""#));
        assert!(html.contains(r#"id="page-docs""#));
        assert!(html.contains(r#"/assets/js/docs-en.js"#));
        assert!(html.contains(r#"/assets/js/docs-id.js"#));
        assert!(html.contains(r#"/assets/js/docs.js"#));

        for (uri, needle) in [
            ("/assets/js/docs-en.js", "getting-started"),
            ("/assets/js/docs-id.js", "getting-started"),
            ("/assets/js/docs.js", "openDocsRoute"),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
            assert_eq!(
                res.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/javascript; charset=utf-8")
            );
            let body =
                String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            assert!(body.contains(needle), "asset {uri} missing {needle}");
        }
    }

    #[tokio::test]
    async fn as_c_dashboard_agent_support_ui_and_docs_served() {
        let state = test_state(None);
        let app = router(state);

        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html = String::from_utf8(
            html_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for needle in [
            r#"data-settings-tab="agent-support""#,
            r#"id="settings-tab-agent-support""#,
            r#"id="agent-support-form""#,
            r#"name="app_id""#,
            r#"name="installation_id""#,
            r#"name="private_key""#,
            r#"name="allowed_repos""#,
            r#"name="default_labels""#,
            r#"id="agent-support-key-badge""#,
            r#"id="agent-support-key-masked""#,
            r#"id="agent-support-btn-test""#,
            r#"id="agent-support-btn-clear-key""#,
        ] {
            assert!(html.contains(needle), "index.html missing {needle}");
        }

        for (uri, needles) in [
            (
                "/assets/js/workspace.js",
                vec![
                    "loadAgentSupportSettings",
                    "saveAgentSupportSettings",
                    "testAgentSupportConnection",
                    "/api/control/agent-support",
                    "/api/control/agent-support/test",
                ],
            ),
            (
                "/assets/js/bindings.js",
                vec![
                    "agent-support-form",
                    "agent-support-btn-test",
                    "agent-support-btn-clear-key",
                    "agent-support-github-app",
                ],
            ),
            (
                "/assets/js/docs-en.js",
                vec![
                    "agent-support-github-app",
                    "agent_support.create_issue",
                    "Installation ID",
                ],
            ),
            (
                "/assets/js/docs-id.js",
                vec![
                    "agent-support-github-app",
                    "agent_support.create_issue",
                    "Installation ID",
                ],
            ),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
            let body =
                String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            for needle in needles {
                assert!(body.contains(needle), "asset {uri} missing {needle}");
            }
        }
    }

    #[tokio::test]
    async fn g4b_dashboard_tool_groups_ui_and_docs_served() {
        let state = test_state(None);
        let app = router(state);

        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html = String::from_utf8(
            html_res
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        for needle in [
            r#"name="tool_list_mode""#,
            r#"id="ws-tool-list-mode""#,
            r#"id="ws-tool-list-mode-summary""#,
            r#"value="grouped""#,
            r#"value="flat""#,
            "MCP Tool List Mode",
        ] {
            assert!(html.contains(needle), "index.html missing {needle}");
        }

        for (uri, needles) in [
            (
                "/assets/js/workspace.js",
                vec![
                    "updateToolListModeSummary",
                    "ws-tool-list-mode-summary",
                    "tool_list_mode",
                ],
            ),
            (
                "/assets/js/bindings.js",
                vec![
                    "wsEditForm.tool_list_mode",
                    "updateToolListModeSummary",
                    "tool_list_mode",
                ],
            ),
            (
                "/assets/js/docs-en.js",
                vec![
                    "mcp-tool-groups",
                    "group.tickets",
                    "tools.schema",
                    "tool_list_mode",
                ],
            ),
            (
                "/assets/js/docs-id.js",
                vec![
                    "mcp-tool-groups",
                    "group.tickets",
                    "tools.schema",
                    "tool_list_mode",
                ],
            ),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "127.0.0.1:8787")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "asset {uri} failed");
            let body =
                String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            for needle in needles {
                assert!(body.contains(needle), "asset {uri} missing {needle}");
            }
        }
    }

    #[tokio::test]
    async fn f31_workspace_client_config_metadata_never_leaks_tokens_and_resolves_routes() {
        let state = test_state(Some("tok-f31-ws"));
        let app = router(state.clone());
        let (cookie, csrf) = setup_operator(&app, "tok-f31-ws").await;

        // Unauthenticated requests are rejected with 401
        let unauth = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{}/client-config", ws_id()),
                None,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Mint an API token whose plaintext must never appear in GET /client-config
        let create_tok = app
            .clone()
            .oneshot(req(
                Method::POST,
                &format!("/api/v1/workspaces/{}/tokens", ws_id()),
                Some(&cookie),
                Some(&csrf),
                Some(json!({
                    "name": "f31-secret-check",
                    "scopes": ["tools:read", "virtual:write"]
                })),
            ))
            .await
            .unwrap();
        assert_eq!(create_tok.status(), StatusCode::CREATED);
        let (_, tok_j) = cookie_and_json(create_tok).await;
        let plaintext = tok_j["data"]["token"].as_str().unwrap().to_string();
        assert!(plaintext.starts_with("mcs_"));

        // Configure runtime actual_port (simulating port fallback) + primary & alias public domains
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::workspaces::upsert_runtime(
                conn.conn(),
                &mcp_studio_storage::workspaces::WorkspaceRuntime {
                    workspace_id: ws_id().to_string(),
                    status: "running".to_string(),
                    actual_port: Some(19876),
                    pid: None,
                    started_at: Some(now_ms()),
                    last_error: None,
                    updated_at: now_ms(),
                },
            )
            .unwrap();
            mcp_studio_storage::tunnels::add_domain(
                conn.conn(),
                ws_id(),
                "ws-primary.example.test",
                None,
                true,
                now_ms(),
            )
            .unwrap();
            mcp_studio_storage::tunnels::add_domain(
                conn.conn(),
                ws_id(),
                "ws-alias.example.test",
                None,
                false,
                now_ms(),
            )
            .unwrap();
        }

        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                &format!("/api/v1/workspaces/{}/client-config", ws_id()),
                Some(&cookie),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, cfg_j) = cookie_and_json(res).await;
        let dumped = cfg_j.to_string();
        assert!(
            !dumped.contains(&plaintext),
            "stored plaintext token must never be leaked by /client-config"
        );
        assert_eq!(cfg_j["data"]["target_type"], "workspace");
        assert_eq!(cfg_j["data"]["effective_port"], 19876);
        let expected_local_base = format!("http://{}:19876", mcp_studio_core::DEFAULT_BIND_HOST);
        assert_eq!(
            cfg_j["data"]["local"]["streamable_url"],
            format!("{expected_local_base}/mcp")
        );
        assert_eq!(
            cfg_j["data"]["local"]["sse_url"],
            format!("{expected_local_base}/sse")
        );
        assert_eq!(
            cfg_j["data"]["public"]["streamable_url"],
            "https://ws-primary.example.test/mcp"
        );
        assert_eq!(
            cfg_j["data"]["public"]["all_base_urls"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            cfg_j["data"]["auth"]["token_placeholder"],
            "<PASTE_YOUR_MCS_TOKEN>"
        );
        assert_eq!(cfg_j["data"]["auth"]["active_token_count"], 1);
    }
}
