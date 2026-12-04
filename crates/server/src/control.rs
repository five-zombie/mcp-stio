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
            "trusted_dir_projects": Vec::<String>::new(),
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
    pub logger: Arc<Logger>,
}

pub struct SetupState {
    pub token_hash: Option<Vec<u8>>,
    pub expires_at: i64,
}

#[derive(Default)]
pub struct LoginLimiter {
    hits: HashMap<String, Vec<i64>>,
}

impl LoginLimiter {
    fn allow(&mut self, key: &str, now: i64, window_ms: i64, max: usize) -> bool {
        let e = self.hits.entry(key.to_string()).or_default();
        e.retain(|t| now - *t < window_ms);
        e.len() < max
    }
    fn record(&mut self, key: &str, now: i64) {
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
        .route("/api/v1/sessions", get(sessions_list))
        .route("/api/v1/sessions/{id}", delete(session_delete))
        .route("/api/v1/system/info", get(system_info))
        .route("/api/v1/system/settings", get(system_settings))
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
        if let Err(e) = accounts::insert_audit(
            conn.conn(),
            "system",
            None,
            "setup.complete",
            Some("user"),
            Some("1"),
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
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some("1"),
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
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some("1"),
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
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some("1"),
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
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some("1"),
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
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some("1"),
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

// ---------------------------------------------------------------- helpers

fn create_session(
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

fn session_from(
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

fn require_csrf(headers: &HeaderMap, auth: &accounts::SessionAuth) -> Result<(), ApiError> {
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

fn audit_conn(
    logger: &Logger,
    conn: &rusqlite::Connection,
    actor: &str,
    actor_id: Option<&str>,
    action: &str,
    now: i64,
) {
    // Audit tidak menggagalkan aksi utama, tetapi kegagalannya WAJIB terlihat
    // di log (aturan "tidak ada kegagalan yang ditelan") — tanpa secret.
    if let Err(e) = accounts::insert_audit(
        conn,
        actor,
        actor_id,
        action,
        Some("user"),
        Some("1"),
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

fn user_json(u: &accounts::User) -> Value {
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

fn session_cookie(token: &str) -> String {
    format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        SESSION_ABSOLUTE_MS / 1000
    )
}

fn clear_cookie() -> String {
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

fn json_with_cookie(status: StatusCode, body: Value, cookie: Option<String>) -> Response {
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

fn map_err(state: &AppState, e: &accounts::AccountError) -> ApiError {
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

fn now_ms() -> i64 {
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
}
