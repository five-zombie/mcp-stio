//! Proxy Edge Auth, RFC 9728 metadata, and CORS evaluation.

use axum::Json;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header::HeaderValue;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::auth::{self, AuthDenied};
use crate::http::{AppState, SharedState};
use crate::logging::field;
use mcp_studio_storage::proxy_hub::{self as repo, ProxyAuthMethod, ProxyInstance};

pub(crate) fn proxy_resource_base(state: &AppState, proxy_id: &str) -> String {
    let db = mcp_studio_core::lock(&state.runtime.db);
    if let Ok(Some(tun)) = repo::get_tunnel(db.conn(), proxy_id)
        && tun.provider != "none"
        && let Some(host) = tun.hostname.as_deref().filter(|s| !s.is_empty())
    {
        return format!("https://{host}");
    }
    if let Ok(Some(px)) = repo::get_proxy(db.conn(), proxy_id) {
        let port = state
            .control
            .proxy_hub
            .actual_port(proxy_id)
            .or_else(|| px.preferred_port.map(|p| p as u16))
            .unwrap_or(0);
        if port > 0 {
            return format!("http://{}:{port}", px.host);
        }
        return format!("http://{}", px.host);
    }
    format!("http://{}", mcp_studio_core::DEFAULT_BIND_HOST)
}

pub fn proxy_protected_resource_metadata(
    state: &SharedState,
    proxy_id: &str,
    resource_base: &str,
    path_suffix: Option<&str>,
) -> Result<Option<Value>, String> {
    if !crate::oauth_provider::proxy_oauth_enabled(state, proxy_id) {
        return Ok(None);
    }
    let (cfg, _) =
        crate::oauth_provider::proxy_resolved_config(&state.runtime, proxy_id, resource_base)?;
    let base_clean = resource_base.trim_end_matches('/');
    let resource = match path_suffix.filter(|s| !s.is_empty() && *s != "/") {
        Some(suf) => format!("{base_clean}/{suf}", suf = suf.trim_start_matches('/')),
        None => cfg
            .resource
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| base_clean.to_string()),
    };
    let scopes_supported =
        crate::oauth_provider::proxy_supported_oauth_scopes(&state.runtime, proxy_id)?;
    Ok(Some(json!({
        "resource": resource,
        "authorization_servers": [cfg.issuer],
        "scopes_supported": scopes_supported,
        "bearer_methods_supported": ["header"],
    })))
}

// ---------------------------------------------------------------- CORS & Edge Auth (T-25.3)

pub(super) fn evaluate_proxy_cors(
    state: &SharedState,
    px: &ProxyInstance,
    headers: &HeaderMap,
    is_preflight: bool,
) -> Result<mcp_studio_core::cors::CorsDecision, String> {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    let cors_cfg = mcp_studio_core::cors::CorsConfig::from_json(&px.cors_json).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.warn(
            "invalid proxy cors_json",
            &[field("proxy_id", &px.id), field("error", &e.to_string())],
        );
        format!("invalid proxy cors_json: {e}")
    })?;
    let public_urls: Vec<String> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_tunnel(db.conn(), &px.id)
            .map_err(|e| {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to load proxy tunnel config for CORS",
                    &[field("proxy_id", &px.id), field("error", &e.to_string())],
                );
                format!("failed to load proxy tunnel config for CORS: {e}")
            })?
            .filter(|t| t.provider != "none")
            .and_then(|t| t.hostname)
            .filter(|h| !h.is_empty())
            .map(|h| vec![format!("https://{h}")])
            .unwrap_or_default()
    };
    Ok(mcp_studio_core::cors::evaluate_cors_with_public_urls(
        &cors_cfg,
        origin,
        &public_urls,
        &[],
        is_preflight,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeAuthOutcome {
    /// Passthrough: forward client `Authorization` header as-is.
    Passthrough,
    /// Edge-authenticated (`bearer` or `oauth`): strip client `Authorization` before forwarding.
    EdgeAuthenticated,
}

#[derive(Debug, Clone)]
pub(super) struct EdgeAuthContext {
    pub(super) outcome: EdgeAuthOutcome,
    pub(super) is_public: bool,
    pub(super) auth_method: &'static str,
    pub(super) audit_actor_type: &'static str,
    pub(super) actor_id: String,
    pub(super) scopes: Vec<String>,
}

impl EdgeAuthContext {
    fn passthrough(is_public: bool) -> Self {
        Self {
            outcome: EdgeAuthOutcome::Passthrough,
            is_public,
            auth_method: "passthrough",
            audit_actor_type: "system",
            actor_id: "proxy:local".to_string(),
            scopes: Vec::new(),
        }
    }

    pub(super) fn allows_agent_support(&self) -> bool {
        match self.outcome {
            EdgeAuthOutcome::Passthrough => !self.is_public,
            EdgeAuthOutcome::EdgeAuthenticated => repo::has_agent_support_scope(&self.scopes),
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = raw[7..].trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

pub(super) fn proxy_auth_denied_response(denied: AuthDenied) -> Response {
    let status = StatusCode::from_u16(denied.status).unwrap_or(StatusCode::UNAUTHORIZED);
    let body = json!({
        "error": {
            "code": denied.code,
            "message": denied.message,
        }
    });
    let mut resp = (status, Json(body)).into_response();
    if let Some(ch) = denied.challenge
        && let Ok(hv) = HeaderValue::from_str(&ch)
    {
        resp.headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, hv);
    }
    resp
}

fn make_proxy_unauthorized(
    resource_base: &str,
    req_path: &str,
    oauth_active: bool,
    message: impl Into<String>,
) -> AuthDenied {
    let mut d = AuthDenied::new(401, "unauthorized", message);
    d.challenge = Some(if oauth_active {
        let base = resource_base.trim_end_matches('/');
        let suffix = req_path.trim_start_matches('/');
        if suffix.is_empty() {
            format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\"")
        } else {
            format!(
                "Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource/{suffix}\""
            )
        }
    } else {
        "Bearer realm=\"mcp-studio-proxy\"".to_string()
    });
    d
}

pub(super) async fn authenticate_proxy_edge(
    state: &SharedState,
    proxy_id: &str,
    req_path: &str,
    headers: &HeaderMap,
    now: i64,
) -> Result<EdgeAuthContext, AuthDenied> {
    let is_public = auth::is_public_request(headers);
    let methods: Vec<ProxyAuthMethod> = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::list_auth_methods(db.conn(), proxy_id)
            .map_err(|e| AuthDenied::new(500, "internal_error", e.to_string()))?
    };

    let allow_bearer = methods
        .iter()
        .any(|m| m.method == "bearer" && m.matches_context(is_public));
    let allow_oauth = methods
        .iter()
        .any(|m| m.method == "oauth" && m.matches_context(is_public));
    let allow_passthrough = methods
        .iter()
        .any(|m| m.method == "passthrough" && m.matches_context(is_public));

    if !allow_bearer && !allow_oauth {
        if allow_passthrough {
            return Ok(EdgeAuthContext::passthrough(is_public));
        }
        return Err(AuthDenied::new(
            403,
            "forbidden",
            "no authentication method is enabled for this proxy endpoint context",
        ));
    }

    let resource_base = proxy_resource_base(state, proxy_id);

    match bearer_token(headers) {
        None => {
            if allow_passthrough {
                return Ok(EdgeAuthContext::passthrough(is_public));
            }
            let msg = if allow_oauth && !allow_bearer {
                "an OAuth access token is required"
            } else {
                "a Bearer token is required"
            };
            Err(make_proxy_unauthorized(
                &resource_base,
                req_path,
                allow_oauth,
                msg,
            ))
        }
        Some(raw) => {
            let is_opaque_api_token = raw.starts_with("mcs_") && raw.split('.').count() != 3;
            let route_to_bearer = if allow_bearer && allow_oauth {
                is_opaque_api_token
            } else {
                allow_bearer
            };
            let route_to_oauth = if allow_bearer && allow_oauth {
                !is_opaque_api_token
            } else {
                allow_oauth
            };

            if route_to_bearer {
                let check = {
                    let db = mcp_studio_core::lock(&state.runtime.db);
                    repo::verify_token(db.conn(), proxy_id, &raw, now, &state.runtime.token_pepper)
                };
                match check {
                    Ok(tok) => Ok(EdgeAuthContext {
                        outcome: EdgeAuthOutcome::EdgeAuthenticated,
                        is_public,
                        auth_method: "bearer",
                        audit_actor_type: "oauth",
                        actor_id: tok.prefix,
                        scopes: tok.scopes,
                    }),
                    Err(e) => Err(make_proxy_unauthorized(
                        &resource_base,
                        req_path,
                        allow_oauth,
                        e.to_string(),
                    )),
                }
            } else if route_to_oauth {
                let (mut cfg, builtin) = crate::oauth_provider::proxy_resolved_config(
                    &state.runtime,
                    proxy_id,
                    &resource_base,
                )
                .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?;
                // Edge auth never blocks upstream MCP calls based on local tool scopes;
                // coordinated local tools inspect `principal.scopes` explicitly.
                cfg.scopes.clear();
                let jwks = if builtin {
                    crate::oauth_provider::proxy_jwks(&state.runtime, proxy_id, now)
                        .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?
                } else {
                    auth::jwks_for(&cfg, now, state.runtime.ssrf_policy())
                        .await
                        .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?
                };
                let principal = auth::verify_oauth_jwt(&raw, &cfg, &jwks, now)
                    .map_err(|e| make_proxy_unauthorized(&resource_base, req_path, true, e))?;
                if principal.single_session {
                    let db = mcp_studio_core::lock(&state.runtime.db);
                    mcp_studio_storage::mcp_sessions::resolve_proxy_single_session(
                        db.conn(),
                        proxy_id,
                        &principal.subject,
                        principal.client_id.as_deref().unwrap_or(""),
                        now,
                    )
                    .map_err(|e| AuthDenied::new(500, "internal_error", e.to_string()))?;
                }
                Ok(EdgeAuthContext {
                    outcome: EdgeAuthOutcome::EdgeAuthenticated,
                    is_public,
                    auth_method: "oauth",
                    audit_actor_type: "oauth",
                    actor_id: principal.subject,
                    scopes: principal.scopes,
                })
            } else if allow_passthrough {
                Ok(EdgeAuthContext::passthrough(is_public))
            } else {
                Err(make_proxy_unauthorized(
                    &resource_base,
                    req_path,
                    allow_oauth,
                    "unauthorized",
                ))
            }
        }
    }
}

// ---------------------------------------------------------------- Coordinated MCP Mode (Plan D / AS-D.2)
