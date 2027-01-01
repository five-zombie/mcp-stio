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
#[cfg(test)]
mod tests;
mod updates;
mod webauthn;
mod workspace_config;

use account::*;
use profile_knowledges::*;
use system::*;
use updates::*;
use workspace_config::*;

pub const SESSION_COOKIE: &str = "mcp_studio_session";
pub const MFA_REMEMBER_COOKIE: &str = "mcp_studio_mfa_remember";
const SESSION_IDLE_MS: i64 = 30 * 60 * 1000; // idle 30 minutes
const SESSION_ABSOLUTE_MS: i64 = 12 * 60 * 60 * 1000; // absolute 12 hours
const SETUP_TOKEN_TTL_MS: i64 = 15 * 60 * 1000; // 15 minutes
const LOGIN_WINDOW_MS: i64 = 60 * 1000;
const LOGIN_MAX: usize = 5;
const SETUP_WINDOW_MS: i64 = 60 * 1000;
const SETUP_MAX: usize = 3;
const MAX_USER_AGENT: usize = 512;
const LOOPBACK_IP: &str = mcp_studio_core::DEFAULT_BIND_HOST;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; \
     connect-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const INDEX_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/index.html"));
const APP_CSS: &str = include_str!(concat!(env!("OUT_DIR"), "/app.css"));
const APP_JS: &str = include_str!("../assets/app.js");
const JS_CORE: &str = include_str!("../assets/js/core.js");
const JS_PROXY_HUB: &str = include_str!("../assets/js/proxy-hub.js");
const JS_TUNNEL_HOSTS: &str = include_str!("../assets/js/tunnel-hosts.js");
const JS_WORKSPACE: &str = include_str!("../assets/js/workspace.js");
const JS_WORKSPACE_TUNNEL: &str = include_str!("../assets/js/workspace-tunnel.js");
const JS_WORKSPACE_INTEGRATIONS: &str = include_str!("../assets/js/workspace-integrations.js");
const JS_COMMANDS: &str = include_str!("../assets/js/commands.js");
const JS_TICKETS_LOGS: &str = include_str!("../assets/js/tickets-logs.js");
const JS_TICKETS: &str = include_str!("../assets/js/tickets.js");
const JS_TICKETS_GOVERNANCE: &str = include_str!("../assets/js/tickets-governance.js");
const JS_TICKETS_LIVE: &str = include_str!("../assets/js/tickets-live.js");
const JS_RAW_ASSETS: &str = include_str!("../assets/js/raw-assets.js");
const VENDOR_THREE_GLB: &str = include_str!("../assets/vendor/three-glb-viewer.js");
const JS_ORPHAN_DIRS: &str = include_str!("../assets/js/orphan-dirs.js");
const JS_WEBAUTHN: &str = include_str!("../assets/js/webauthn.js");
const JS_DOCS_EN: &str = include_str!("../assets/js/docs-en.js");
const JS_DOCS_ID: &str = include_str!("../assets/js/docs-id.js");
const JS_DOCS: &str = include_str!("../assets/js/docs.js");
const JS_UPDATES: &str = include_str!("../assets/js/updates.js");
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
    pub webauthn_states: Mutex<webauthn::WebauthnStateStore>,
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
    pub updater_cache: Mutex<crate::updater::UpdaterCache>,
    pub logger: Arc<Logger>,
    #[cfg(test)]
    pub(crate) cf_test_endpoint: Mutex<Option<(String, mcp_studio_core::proxy::SsrfPolicy)>>,
    #[cfg(test)]
    pub(crate) updater_test_endpoint: Mutex<Option<(String, mcp_studio_core::proxy::SsrfPolicy)>>,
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
            webauthn_states: Mutex::new(webauthn::WebauthnStateStore::default()),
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
            updater_cache: Mutex::new(crate::updater::UpdaterCache::default()),
            logger,
            #[cfg(test)]
            cf_test_endpoint: Mutex::new(None),
            #[cfg(test)]
            updater_test_endpoint: Mutex::new(None),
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
        .route(
            "/assets/js/workspace-tunnel.js",
            get(asset_js_workspace_tunnel),
        )
        .route(
            "/assets/js/workspace-integrations.js",
            get(asset_js_workspace_integrations),
        )
        .route("/assets/js/commands.js", get(asset_js_commands))
        .route("/assets/js/tickets-logs.js", get(asset_js_tickets_logs))
        .route("/assets/js/tickets.js", get(asset_js_tickets))
        .route(
            "/assets/js/tickets-governance.js",
            get(asset_js_tickets_governance),
        )
        .route("/assets/js/tickets-live.js", get(asset_js_tickets_live))
        .route("/assets/js/raw-assets.js", get(asset_js_raw_assets))
        .route(
            "/assets/vendor/three-glb-viewer.js",
            get(asset_vendor_three_glb),
        )
        .route("/assets/js/orphan-dirs.js", get(asset_js_orphan_dirs))
        .route("/assets/js/webauthn.js", get(asset_js_webauthn))
        .route("/assets/js/docs-en.js", get(asset_js_docs_en))
        .route("/assets/js/docs-id.js", get(asset_js_docs_id))
        .route("/assets/js/docs.js", get(asset_js_docs))
        .route("/assets/js/updates.js", get(asset_js_updates))
        .route("/assets/js/bindings.js", get(asset_js_bindings))
        .route("/favicon.ico", get(asset_favicon))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
        .route("/api/v1/setup/status", get(setup_status))
        .route("/api/v1/setup", post(setup))
        .route("/api/v1/auth/login", post(login))
        .route(
            "/api/v1/auth/webauthn/login/start",
            post(webauthn::webauthn_login_start),
        )
        .route(
            "/api/v1/auth/webauthn/login/finish",
            post(webauthn::webauthn_login_finish),
        )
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
        .route("/api/v1/account/webauthn", get(webauthn::webauthn_list))
        .route(
            "/api/v1/account/webauthn/register/start",
            post(webauthn::webauthn_register_start),
        )
        .route(
            "/api/v1/account/webauthn/register/finish",
            post(webauthn::webauthn_register_finish),
        )
        .route(
            "/api/v1/account/webauthn/{id}",
            delete(webauthn::webauthn_delete),
        )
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
        .route("/api/v1/system/updates/status", get(system_updates_status))
        .route("/api/v1/system/updates/check", post(system_updates_check))
        .route(
            "/api/v1/system/updates/releases",
            get(system_updates_releases),
        )
        .route("/api/v1/system/updates/diff", get(system_updates_diff))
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
            "/api/v1/workspaces/orphan-dirs",
            get(crate::workspaces_api::workspaces_orphan_dirs_list)
                .delete(crate::workspaces_api::workspaces_orphan_dirs_delete),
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
        .route(
            "/api/v1/workspaces/{id}/raw-assets/git-config",
            post(crate::raw_assets_api::raw_assets_git_config),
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
        .route(
            "/api/v1/workspaces/{id}/tickets/{ticket_id}/parity-review",
            post(crate::tickets_api::ticket_parity_review),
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
        if mcp_studio_core::is_loopback_host(req_host) {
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
        if mcp_studio_core::is_loopback_host(orig_host) {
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
    if mcp_studio_core::is_loopback_host(h) {
        mcp_studio_core::LOOPBACK_HOSTS.to_vec()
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

async fn asset_js_workspace_tunnel() -> impl IntoResponse {
    js_asset(JS_WORKSPACE_TUNNEL)
}

async fn asset_js_workspace_integrations() -> impl IntoResponse {
    js_asset(JS_WORKSPACE_INTEGRATIONS)
}

async fn asset_js_commands() -> impl IntoResponse {
    js_asset(JS_COMMANDS)
}

async fn asset_js_tickets_logs() -> impl IntoResponse {
    js_asset(JS_TICKETS_LOGS)
}

async fn asset_js_tickets() -> impl IntoResponse {
    js_asset(JS_TICKETS)
}

async fn asset_js_tickets_governance() -> impl IntoResponse {
    js_asset(JS_TICKETS_GOVERNANCE)
}

async fn asset_js_tickets_live() -> impl IntoResponse {
    js_asset(JS_TICKETS_LIVE)
}

async fn asset_js_raw_assets() -> impl IntoResponse {
    js_asset(JS_RAW_ASSETS)
}

async fn asset_vendor_three_glb() -> impl IntoResponse {
    js_asset(VENDOR_THREE_GLB)
}

async fn asset_js_orphan_dirs() -> impl IntoResponse {
    js_asset(JS_ORPHAN_DIRS)
}

async fn asset_js_webauthn() -> impl IntoResponse {
    js_asset(JS_WEBAUTHN)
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

async fn asset_js_updates() -> impl IntoResponse {
    js_asset(JS_UPDATES)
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
    let st = state.clone();
    let ok = tokio::task::spawn_blocking(move || {
        st.runtime
            .with_reader(|db| db.query_int("SELECT 1").is_ok())
    })
    .await
    .unwrap_or(false);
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

/// Minimum interval between dashboard session `last_seen` writes (`T-PERF.3.2`).
#[allow(dead_code)]
pub(crate) const DASHBOARD_SESSION_TOUCH_THROTTLE_MS: i64 = 30_000;

/// Async read-pool-backed variant of [`session_from`] (`T-PERF.3.2`).
///
/// Uses `accounts::lookup_session_readonly` on `read_pool` inside `spawn_blocking`, only
/// acquiring the writer mutex when deleting an expired session or throttling a `last_seen` refresh.
#[allow(dead_code)]
pub(crate) async fn session_from_async(
    state: &SharedState,
    headers: &HeaderMap,
    now: i64,
) -> Result<(Vec<u8>, accounts::SessionAuth), ApiError> {
    let Some(token) = cookie(headers, SESSION_COOKIE) else {
        let st = state.clone();
        let pending = tokio::task::spawn_blocking(move || {
            st.runtime
                .with_reader(|db| matches!(accounts::count_users(db.conn()), Ok(0)))
        })
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "task failed",
            )
        })?;
        if pending {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "setup_required",
                "account setup not finished",
            ));
        }
        return Err(unauthorized());
    };
    let th = accounts::token_hash(&token);
    let st = state.clone();
    let th_lookup = th.clone();
    let looked_up = tokio::task::spawn_blocking(move || {
        st.runtime.with_reader(|db| {
            accounts::lookup_session_readonly(
                db.conn(),
                &th_lookup,
                now,
                SESSION_IDLE_MS,
                SESSION_ABSOLUTE_MS,
            )
        })
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "task failed",
        )
    })?
    .map_err(|e| map_err(state, &e))?;

    let Some((auth, last_seen, expired)) = looked_up else {
        return Err(unauthorized());
    };
    if expired {
        let st_del = state.clone();
        let th_del = th.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let conn = mcp_studio_core::lock(&st_del.runtime.db);
            let _ = conn.conn().execute(
                "DELETE FROM sessions WHERE id_hash = ?1",
                rusqlite::params![th_del],
            );
        })
        .await;
        return Err(unauthorized());
    }
    if now.saturating_sub(last_seen) >= DASHBOARD_SESSION_TOUCH_THROTTLE_MS {
        let st_upd = state.clone();
        let th_upd = th.clone();
        let new_exp = now.saturating_add(SESSION_IDLE_MS);
        let _ = tokio::task::spawn_blocking(move || {
            let conn = mcp_studio_core::lock(&st_upd.runtime.db);
            let _ = conn.conn().execute(
                "UPDATE sessions SET last_seen = ?1, expires_at = ?2 WHERE id_hash = ?3",
                rusqlite::params![now, new_exp, th_upd],
            );
        })
        .await;
    }
    Ok((th, auth))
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
    let provided = match headers.get("x-csrf-token") {
        Some(val) => match val.to_str() {
            Ok(s) if !s.is_empty() => s,
            Ok(_) | Err(_) => {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "csrf_invalid",
                    "invalid CSRF token",
                ));
            }
        },
        None => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "csrf_invalid",
                "invalid CSRF token",
            ));
        }
    };
    if !constant_eq(&accounts::token_hash(provided), &auth.csrf_hash) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_invalid",
            "invalid CSRF token",
        ));
    }
    Ok(())
}

fn check_setup_token(state: &AppState, headers: &HeaderMap, now: i64) -> Result<(), ApiError> {
    let provided = match headers.get("x-setup-token") {
        Some(val) => match val.to_str() {
            Ok(s) if !s.is_empty() => s,
            Ok(_) | Err(_) => {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "setup_token_invalid",
                    "wrong or expired setup token",
                ));
            }
        },
        None => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "setup_token_invalid",
                "wrong or expired setup token",
            ));
        }
    };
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

pub(crate) fn mfa_remember_cookie(token: &str, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{MFA_REMEMBER_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{sec}",
        accounts::MFA_REMEMBER_MS / 1000
    )
}

pub(crate) fn clear_mfa_remember_cookie(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{MFA_REMEMBER_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{sec}")
}

pub(crate) fn issue_mfa_remember_cookie(
    state: &SharedState,
    user_id: i64,
    now: i64,
    is_https: bool,
) -> Result<String, ApiError> {
    let raw = accounts::new_token();
    let th = accounts::token_hash(&raw);
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::insert_mfa_trusted_device(
            conn.conn(),
            user_id,
            &th,
            now,
            accounts::MFA_REMEMBER_MS,
        )
        .map_err(|e| map_err(state, &e))?;
    }
    Ok(mfa_remember_cookie(&raw, is_https))
}

pub(crate) fn json_with_cookies(status: StatusCode, body: Value, cookies: &[String]) -> Response {
    let mut res = (status, Json(body)).into_response();
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    res
}

pub(crate) fn json_with_cookie(
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
) -> Response {
    match cookie {
        Some(c) => json_with_cookies(status, body, &[c]),
        None => json_with_cookies(status, body, &[]),
    }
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
