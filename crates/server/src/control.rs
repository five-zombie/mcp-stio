//! Control plane API & fondasi dashboard (F4a: T-4.1, T-4.2, T-4.15).
//!
//! Router control plane pada port terpisah (default 127.0.0.1:8787). Semua
//! akses API dilindungi sesi + CSRF kecuali: `/healthz`, `/readyz`, `/version`,
//! `/api/v1/setup/status`, dan `POST /api/v1/setup` (docs/control-plane-api.md
//! §3–§5). Control plane tidak pernah mengeksekusi tool MCP.
//!
//! Keamanan HTTP (§12): Host divalidasi (anti DNS rebinding), Origin asing
//! ditolak, header keamanan (CSP tanpa inline, no-store) dipasang di semua
//! respons. Aset dashboard ter-embed, tidak ada CDN.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, FromRequest, Path, Request, State};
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
const SESSION_IDLE_MS: i64 = 30 * 60 * 1000; // idle 30 menit
const SESSION_ABSOLUTE_MS: i64 = 12 * 60 * 60 * 1000; // absolute 12 jam
const SETUP_TOKEN_TTL_MS: i64 = 15 * 60 * 1000; // 15 menit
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

/// Snapshot instance settings (read-only; nilai sensitif tidak ada di sini).
#[derive(Debug, Clone)]
pub struct InstanceView {
    pub control_plane_host: String,
    pub control_plane_port: u16,
    pub control_plane_enabled: bool,
    pub mcp_host: String,
    pub mcp_port: u16,
    pub data_dir: String,
    pub log_level: String,
    pub mcp_timeout_ms: u32,
    pub max_body_bytes: usize,
    pub trusted_dir_projects: Vec<String>,
}

impl InstanceView {
    pub fn from_config(cfg: &Config, data_dir: &str) -> InstanceView {
        InstanceView {
            control_plane_host: cfg.control_plane_host.clone(),
            control_plane_port: cfg.control_plane_port,
            control_plane_enabled: cfg.control_plane_enabled,
            mcp_host: cfg.mcp_host.clone(),
            mcp_port: cfg.mcp_port,
            data_dir: data_dir.to_string(),
            log_level: cfg.log_level.label().to_string(),
            mcp_timeout_ms: cfg.mcp_timeout_ms,
            max_body_bytes: cfg.max_body_bytes,
            trusted_dir_projects: cfg
                .trusted_dir_projects
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "control_plane_host": self.control_plane_host,
            "control_plane_port": self.control_plane_port,
            "control_plane_enabled": self.control_plane_enabled,
            "mcp_host": self.mcp_host,
            "mcp_port": self.mcp_port,
            "data_dir": self.data_dir,
            "log_level": self.log_level,
            "mcp_timeout_ms": self.mcp_timeout_ms,
            "max_body_bytes": self.max_body_bytes,
            "trusted_dir_projects": self.trusted_dir_projects,
        })
    }
}

/// State control plane (di dalam AppState).
pub struct ControlState {
    pub instance: InstanceView,
    pub started_at_ms: i64,
    pub setup: Mutex<SetupState>,
    pub login: Mutex<LoginLimiter>,
    pub setup_limit: Mutex<LoginLimiter>,
    pub oauth_states: Mutex<crate::dashboard_oauth::OauthStateStore>,
    pub supervisor: crate::lifecycle::WorkspaceSupervisor,
    pub tunnels: crate::tunnel::TunnelSupervisor,
    pub proxy: crate::proxy::ProxyManager,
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
    pub fn new(
        instance: InstanceView,
        started_at_ms: i64,
        now: i64,
        setup_token: Option<&str>,
        logger: Arc<Logger>,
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
            started_at_ms,
            setup: Mutex::new(setup),
            login: Mutex::new(LoginLimiter::default()),
            setup_limit: Mutex::new(LoginLimiter::default()),
            oauth_states: Mutex::new(crate::dashboard_oauth::OauthStateStore::default()),
            supervisor: crate::lifecycle::WorkspaceSupervisor::default(),
            tunnels: crate::tunnel::TunnelSupervisor::default(),
            proxy: crate::proxy::ProxyManager::default(),
            logger,
        }
    }
}

/// Token setup acak baru (dicetak ke console saat first-run).
pub fn new_setup_token() -> String {
    accounts::new_token()
}

/// True bila belum ada akun (setup belum selesai). Error DB dianggap "closed"
/// agar token setup tidak pernah diterbitkan saat DB bermasalah.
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
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
        .route("/api/v1/setup/status", get(setup_status))
        .route("/api/v1/setup", post(setup))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/logout-all", post(logout_all))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/account", get(account_get).patch(account_patch))
        .route("/api/v1/account/password", post(account_password))
        // F3d — OAuth dashboard (penautan akun tunggal, tanpa auto-provision)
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
        .route("/api/v1/audit", get(crate::observability::audit_list))
        .route("/api/v1/events", get(crate::observability::live_events))
        // F5 — tunnel, domain & public access (T-5.1–T-5.9)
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
        // F4c — editor config, auth UI, diagnostik, snippet (T-4.6–T-4.9)
        .route(
            "/api/v1/workspaces/{id}/headers",
            get(ws_headers_get).put(ws_headers_put),
        )
        .route(
            "/api/v1/workspaces/{id}/cors",
            get(ws_cors_get).put(ws_cors_put),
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
        .route("/api/v1/workspaces/{id}/diagnostics", post(ws_diagnostics))
        .route("/api/v1/workspaces/{id}/snippets", get(ws_snippets))
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

// ---------------------------------------------------------------- middleware

async fn guard(State(state): State<SharedState>, req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| host_matches(h, &state.control.instance));
    if !host_ok {
        return with_security_headers(
            ApiError::new(StatusCode::FORBIDDEN, "invalid_host", "Host tidak dikenal")
                .into_response(),
        );
    }

    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        && !origin_matches(origin, &state.control.instance)
    {
        return with_security_headers(
            ApiError::new(StatusCode::FORBIDDEN, "invalid_origin", "Origin ditolak")
                .into_response(),
        );
    }

    with_security_headers(next.run(req).await)
}

fn host_matches(host: &str, inst: &InstanceView) -> bool {
    let port = inst.control_plane_port;
    acceptable_hosts(effective_host(inst))
        .into_iter()
        .any(|n| host == n || host == host_port(n, port))
}

fn origin_matches(origin: &str, inst: &InstanceView) -> bool {
    let port = inst.control_plane_port;
    acceptable_hosts(effective_host(inst))
        .into_iter()
        .any(|n| origin == format!("http://{n}:{port}") || origin == format!("http://{n}"))
}

/// Saat host dikonfigurasi loopback, semua alias loopback diterima (mis.
/// `localhost` vs `127.0.0.1`); host non-loopback hanya cocok persis.
fn acceptable_hosts(h: &str) -> Vec<&str> {
    if LOOPBACK_HOSTS.contains(&h) {
        LOOPBACK_HOSTS.to_vec()
    } else {
        vec![h]
    }
}

/// `host:port` dengan bracket IPv6.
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

fn with_security_headers(mut res: Response) -> Response {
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
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "endpoint tidak ada").into_response()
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
    headers: HeaderMap,
    ApiJson(body): ApiJson<SetupBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();

    if !peer.ip().is_loopback() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "setup_loopback_only",
            "setup hanya dapat dilakukan dari loopback",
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
                "setup sudah selesai",
            ));
        }
    }
    check_setup_token(&state, &headers, now)?;

    if !accounts::valid_username(body.username.trim()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "username tidak valid (3-32, alfanumerik/_/-)",
        ));
    }
    if !accounts::valid_password(&body.password) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password minimal 12 karakter",
        ));
    }

    let pw = body.password.clone();
    let hash = tokio::task::spawn_blocking(move || accounts::hash_password(&pw))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "gagal memproses",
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
        // audit dijalur yang sama; kegagalan audit tidak menggagalkan setup.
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
                .error("audit setup gagal", &[field("detail", &e.to_string())]);
        }
        u
    };

    // konsumsi setup token (sekali pakai)
    {
        let mut s = mcp_studio_core::lock(&state.control.setup);
        s.token_hash = None;
        s.expires_at = 0;
    }

    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    Ok(json_with_cookie(
        StatusCode::CREATED,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        Some(session_cookie(&token)),
    ))
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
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
        // Verifikasi dummy agar waktu respons setara dengan kasus username ada
        // (anti-enumerasi lewat timing). Hasil sengaja dibuang.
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
                "gagal memproses",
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

    mcp_studio_core::lock(&state.control.login).clear(&key);
    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let u = accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "akun tidak ada"))?;
        let uid_s = u.id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "login.success",
            now,
        );
        u
    };

    let (token, csrf) = create_session(&state, user.id, &headers, now)?;
    Ok(json_with_cookie(
        StatusCode::OK,
        json!({ "data": { "user": user_json(&user), "csrf_token": csrf } }),
        Some(session_cookie(&token)),
    ))
}

async fn logout(
    State(state): State<SharedState>,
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
        Some(clear_cookie()),
    ))
}

async fn logout_all(
    State(state): State<SharedState>,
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
        Some(clear_cookie()),
    ))
}

async fn me(State(state): State<SharedState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let now = now_ms();
    let (th, _auth) = session_from(&state, &headers, now)?;
    // Rotasi CSRF: nilai mentah dikirim sekali, DB hanya menyimpan hash.
    let csrf = accounts::new_token();
    let user = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::rotate_csrf(conn.conn(), &th, &accounts::token_hash(&csrf))
            .map_err(|e| map_err(&state, &e))?;
        accounts::get_user(conn.conn())
            .map_err(|e| map_err(&state, &e))?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "akun tidak ada"))?
    };
    Ok(Json(json!({
        "data": { "user": user_json(&user), "csrf_token": csrf }
    }))
    .into_response())
}

// ---------------------------------------------------------------- akun & sesi

async fn account_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    let user = load_user(&state, auth.user_id)?;
    Ok(Json(json!({ "data": { "user": user_json(&user) } })).into_response())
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
            "display_name tidak boleh kosong",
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
            "password minimal 12 karakter",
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
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "akun tidak ada"))?
    };
    let current = body.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || accounts::verify_password(&phash, &current))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "gagal memproses",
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
                "gagal memproses",
            )
        })?
        .map_err(|e| map_err(&state, &e))?;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        accounts::update_password(conn.conn(), &new_hash, now).map_err(|e| map_err(&state, &e))?;
        // cabut sesi lain, pertahankan sesi saat ini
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
            "sesi tidak ditemukan",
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
            "tls": "off",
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

// ---------------------------------------------------------------- F4c workspaces

/// Header hop-by-hop / yang dikelola server: tidak boleh diatur operator.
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
/// Header autentikasi tidak boleh dijadikan syarat masuk.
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
        return Err(invalid_header("nama header response tidak sah"));
    }
    if FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(invalid_header("header terlarang untuk diatur operator"));
    }
    if value.contains('\r') || value.contains('\n') {
        return Err(invalid_header("nilai header memuat CR/LF"));
    }
    if value.len() > 4096 {
        return Err(invalid_header("nilai header terlalu panjang"));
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
                "workspace tidak ada",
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
        "kesalahan internal",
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
                .ok_or_else(|| invalid_header("response_headers harus object"))?;
            for (k, val) in obj {
                let s = val
                    .as_str()
                    .ok_or_else(|| invalid_header("nilai header harus string"))?;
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
                    return Err(invalid_header("nama header wajib tidak sah"));
                }
                if AUTH_HEADERS.contains(&n.to_ascii_lowercase().as_str()) {
                    return Err(invalid_header("header auth tidak boleh diwajibkan"));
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

/// Validasi CORS: mode dikenal; wildcard origin + credentials dilarang
/// (control-plane-api.md §5.4, features/tunnel-domain.md).
fn validate_cors(body: &Value) -> Result<(), ApiError> {
    let obj = body.as_object().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cors",
            "cors harus object",
        )
    })?;
    let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("auto");
    if !["off", "auto", "custom"].contains(&mode) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cors",
            "mode cors harus off/auto/custom",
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
                "origin '*' tidak boleh digabung allow_credentials",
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

    // Hitung pemakaian `project_dir` yang sama untuk peringatan konflik tulis (multi-port-gui.md).
    let mut dir_counts: HashMap<String, usize> = HashMap::new();
    for w in &list {
        let p = w.project_dir.trim();
        if !p.is_empty() {
            *dir_counts.entry(p.to_string()).or_insert(0) += 1;
        }
    }

    let conn = mcp_studio_core::lock(&state.runtime.db);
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

/// `GET /api/v1/listeners` — registry seluruh listener/workspace (F7: T-7.1, T-7.4).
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
    let (tokens, oauth) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let tokens =
            token_repo::list_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?;
        let oauth =
            token_repo::get_oauth_config(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?;
        (tokens, oauth)
    };
    Ok(Json(json!({
        "data": {
            "mode": ws.auth_mode,
            "tokens": tokens.iter().map(token_json).collect::<Vec<_>>(),
            "oauth": oauth.as_ref().map(oauth_config_json),
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
struct AuthModeBody {
    mode: String,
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
    let mode = body.mode.as_str();
    if !["bearer", "oauth", "none"].contains(&mode) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth_mode harus bearer/oauth/none",
        ));
    }
    if mode == "none" && !is_loopback(&ws.host) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth 'none' hanya untuk host loopback",
        ));
    }
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_auth_mode(conn.conn(), &id, mode, now).map_err(|e| map_ws_err(&state, &e))?;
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
    }
    Ok(Json(json!({ "data": { "mode": mode } })).into_response())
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
            "scope tidak dikenal",
        ),
        AuthError::TokenNotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "token tidak ditemukan")
        }
        AuthError::TokenRevoked | AuthError::TokenExpired => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "token sudah tidak aktif",
        ),
        AuthError::Db(e) => {
            state
                .control
                .logger
                .error("auth repo error", &[field("detail", &e.to_string())]);
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "kesalahan internal",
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
    match days {
        None => Ok(None),
        Some(d) if d <= 0 => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "expires_in_days harus > 0",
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
            "token tidak ditemukan atau sudah dicabut",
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
            "issuer harus http(s)",
        ));
    }
    if let Some(r) = &body.resource
        && !valid_url(r)
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "resource harus http(s)",
        ));
    }
    // Validasi scope token agar salah ketik tidak lolos (fail early).
    token_repo::normalize_scopes(&body.scopes).map_err(|e| map_auth_err(&state, &e))?;
    let ttl = body.jwks_cache_ttl_ms.unwrap_or(600_000);
    if ttl < 1000 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "jwks_cache_ttl_ms minimal 1000",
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

async fn ws_diagnostics(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;

    let mut checks: Vec<Value> = Vec::new();

    // Direktori proyek
    if ws.project_dir.is_empty() {
        checks.push(json!({"name": "project_dir", "status": "warn", "detail": "belum di-set"}));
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
                "di dalam trusted_dir_projects"
            } else {
                "di luar trusted_dir_projects (mutasi ditolak)"
            }
        }));
        let git = dir.join(".git").exists();
        checks.push(json!({
            "name": "git",
            "status": if git { "ok" } else { "warn" },
            "detail": if git { "repo git terdeteksi" } else { "bukan repo git" }
        }));
    }

    // Port
    match ws.preferred_port {
        None => checks.push(json!({"name": "port", "status": "ok", "detail": "auto-assign"})),
        Some(p) if !(1024..=65535).contains(&p) => checks
            .push(json!({"name": "port", "status": "error", "detail": "port di luar 1024-65535"})),
        Some(p) => {
            let bind = tokio::net::TcpListener::bind((ws.host.as_str(), p as u16)).await;
            checks.push(match bind {
                Ok(l) => {
                    drop(l);
                    json!({"name": "port", "status": "ok", "detail": p})
                }
                Err(_) => {
                    json!({"name": "port", "status": "error", "detail": "port tidak dapat di-bind"})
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

    // Self-test wiring MCP: parse + versi protokol.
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
            json!({"name": "mcp_initialize", "status": "error", "detail": "handshake tidak valid"})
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
        .or(ws.preferred_port)
        .unwrap_or(i64::from(state.control.instance.mcp_port));
    let base = tunnel_pub_url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("http://{}:{}", ws.host, port));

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
                "note": "HTTP+SSE legacy belum dilayani listener (F4c)"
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
        // Sebelum ada akun, semua route terlindungi → 403 setup_required
        // (docs/control-plane-api.md §3), bukan 401.
        if setup_pending(state) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "setup_required",
                "setup akun belum selesai",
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
        "sesi tidak ditemukan atau kedaluwarsa",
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
            "CSRF token tidak valid",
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
            "setup token salah atau kedaluwarsa",
        ))
    }
}

fn load_user(state: &AppState, _user_id: i64) -> Result<accounts::User, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    accounts::get_user(conn.conn())
        .map_err(|e| map_err(state, &e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "akun tidak ada"))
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

#[allow(clippy::too_many_arguments)] // helper audit internal; memecah ke struct hanya menambah boilerplate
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
    // Audit tidak menggagalkan aksi utama, tetapi kegagalannya WAJIB terlihat
    // di log (aturan "tidak ada kegagalan yang ditelan") — tanpa secret.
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
            "audit control plane gagal ditulis",
            &[field("action", action), field("detail", &e.to_string())],
        );
    }
}

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "username atau password salah",
    )
}

fn rate_limited(retry_after_secs: i64) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "terlalu banyak percobaan; coba lagi nanti",
    )
    .with_retry_after(retry_after_secs)
}

pub(crate) fn user_json(u: &accounts::User) -> Value {
    json!({ "id": u.id, "username": u.username, "display_name": u.display_name })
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

pub(crate) fn session_cookie(token: &str) -> String {
    format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        SESSION_ABSOLUTE_MS / 1000
    )
}

fn clear_cookie() -> String {
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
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
            "username tidak valid",
        ),
        accounts::AccountError::WeakPassword => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "password terlalu lemah",
        ),
        accounts::AccountError::SetupClosed => {
            ApiError::new(StatusCode::FORBIDDEN, "setup_closed", "setup sudah selesai")
        }
        accounts::AccountError::UserExists => {
            ApiError::new(StatusCode::CONFLICT, "invalid_config", "akun sudah ada")
        }
        accounts::AccountError::InvalidCredentials => invalid_credentials(),
        accounts::AccountError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "tidak ditemukan")
        }
        accounts::AccountError::Hash | accounts::AccountError::Db(_) => {
            state
                .control
                .logger
                .error("control plane error", &[field("detail", &e.to_string())]);
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "kesalahan internal",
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

    fn with_retry_after(mut self, secs: i64) -> ApiError {
        self.retry_after = Some(secs);
        self
    }
}

/// Ekstraktor JSON yang memetakan penolakan axum ke envelope error kontrak
/// (`control-plane-api.md §2`), bukan body `text/plain` bawaan.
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
                "body JSON tidak valid",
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

    /// Sisipkan alamat peer (ConnectInfo) seperti yang dilakukan `axum::serve`.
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
        let setup_token = "token-uji-123";
        let app = router(test_state(Some(setup_token)));

        // healthz publik
        let res = app
            .clone()
            .oneshot(req(Method::GET, "/healthz", None, None, None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Host asing ditolak (anti DNS rebinding)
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

        // route terlindungi sebelum setup → 403 setup_required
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

        // setup tanpa token → 403
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/setup",
                None,
                None,
                Some(json!({"username": "operator", "display_name": "Op", "password": "password-kuat"})),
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
                json!({"username": "operator", "display_name": "Op", "password": "password-kuat"})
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

        // me → rotasi CSRF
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

        // mutasi tanpa CSRF → 403 csrf_invalid
        let res = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                "/api/v1/account",
                Some(&cookie),
                None,
                Some(json!({"display_name": "Nama Baru"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // mutasi dengan CSRF → 200
        let res = app
            .clone()
            .oneshot(req(
                Method::PATCH,
                "/api/v1/account",
                Some(&cookie),
                Some(&csrf),
                Some(json!({"display_name": "Nama Baru"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["user"]["display_name"], "Nama Baru");

        // setup tertutup permanen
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
                Some(json!({"username": "kedua", "display_name": "Dua", "password": "password-kuat"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // login benar / salah
        let res = app
            .clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({"username": "operator", "password": "password-kuat"})),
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
                Some(json!({"username": "operator", "password": "salah"})),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // system settings butuh sesi; dengan sesi menampilkan instance read-only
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
    async fn sesi_dan_logout_all() {
        let setup_token = "tok-2";
        let app = router(test_state(Some(setup_token)));

        let setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", setup_token)
            .body(Body::from(
                json!({"username": "operator", "display_name": "Op", "password": "password-kuat"})
                    .to_string(),
            ))
            .unwrap();
        let res = app
            .clone()
            .oneshot(with_peer(setup_req, [127, 0, 0, 1]))
            .await
            .unwrap();
        let cookie = session_cookie(&res).unwrap();

        // daftar sesi menandai sesi saat ini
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

        // logout-all mencabut sesi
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

        // sesi sudah tidak valid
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
    async fn login_rate_limit_dan_retry_after() {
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

        // percobaan berikutnya juga 429 dan menyertakan Retry-After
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
    async fn setup_hanya_loopback() {
        let app = router(test_state(Some("tok")));
        let r = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-setup-token", "tok")
            .body(Body::from(
                json!({"username": "operator", "password": "password-kuat"}).to_string(),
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
                .header("x-setup-token", "salah")
                .body(Body::from(
                    json!({"username": "op", "password": "password-kuat"}).to_string(),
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
    async fn origin_asing_ditolak() {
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
    async fn host_alias_loopback_diterima() {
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
    async fn json_rusak_memakai_envelope_error() {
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
                json!({"username": "operator", "display_name": "Op", "password": "password-kuat"})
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
    async fn f4c_header_editor_validasi_dan_persist() {
        let app = router(test_state(Some("tok-f4c-h")));
        let (cookie, csrf) = setup_operator(&app, "tok-f4c-h").await;
        let url = format!("/api/v1/workspaces/{}/headers", ws_id());

        // header terlarang → 422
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

        // header auth tidak boleh diwajibkan → 422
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

        // mutasi tanpa CSRF ditolak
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

        // list: prefix tampil, plaintext tidak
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

        // scope tidak dikenal → 422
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

        // revoke token hasil rotasi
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

        // revoke kedua → 404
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
    async fn f4c_auth_mode_dan_oauth_config() {
        let app = router(test_state(Some("tok-f4c-a")));
        let (cookie, csrf) = setup_operator(&app, "tok-f4c-a").await;
        let auth_url = format!("/api/v1/workspaces/{}/auth", ws_id());
        let oauth_url = format!("/api/v1/workspaces/{}/oauth", ws_id());

        // mode awal none
        let res = app
            .clone()
            .oneshot(req(Method::GET, &auth_url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["mode"], "none");

        // mode tidak sah → 422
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

        // pilih oauth → 200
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

        // issuer bukan http(s) → 422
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

        // auth GET menggabungkan mode + oauth
        let res = app
            .clone()
            .oneshot(req(Method::GET, &auth_url, Some(&cookie), None, None))
            .await
            .unwrap();
        let (_, j) = cookie_and_json(res).await;
        assert_eq!(j["data"]["mode"], "oauth");
        assert_eq!(j["data"]["oauth"]["issuer"], "https://idp.example");
    }

    #[tokio::test]
    async fn f4c_diagnostics_dan_snippets() {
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
    async fn f4c_workspace_tidak_ada_404() {
        let app = router(test_state(Some("tok-f4c-404")));
        let (cookie, _csrf) = setup_operator(&app, "tok-f4c-404").await;
        let res = app
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/workspaces/tidak-ada/tokens",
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
}
