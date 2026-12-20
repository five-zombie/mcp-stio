//! RFC 7591 Dynamic Client Registration endpoint (`POST /oauth/register`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::helpers::{
    DCR_IDLE_PRUNE_MS, DCR_PRUNE_BATCH, MAX_DCR_PER_WORKSPACE, now_ms, oauth_error,
};
use super::metadata::{supported_scopes, workspace_oauth_enabled};
use crate::http::SharedState;
use mcp_studio_storage::accounts;
use mcp_studio_storage::auth as repo;

// ---------------------------------------------------------------- RFC 7591 Dynamic Client Registration

#[derive(Deserialize)]
pub struct DcrRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

pub(super) fn valid_redirect_uri(u: &str) -> bool {
    let trimmed = u.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    if trimmed.contains('#') {
        return false;
    }
    // OAuth 2.1 allows https:// redirect URIs and http:// loopback URIs (localhost / 127.0.0.1 / [::1]).
    if trimmed.starts_with("https://") {
        return trimmed.len() > "https://".len();
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host_port = rest.split('/').next().unwrap_or("");
        let host = if let Some(inner) = host_port.strip_prefix('[') {
            inner.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        return mcp_studio_core::is_loopback_host(host);
    }
    false
}

/// `POST /oauth/register` — RFC 7591 Dynamic Client Registration for 3rd-party MCP clients.
pub async fn register_client(
    State(state): State<SharedState>,
    workspace_id: String,
    body: Bytes,
) -> Response {
    match workspace_oauth_enabled(&state, &workspace_id) {
        Ok(true) => {}
        Ok(false) => {
            return oauth_error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "OAuth is not enabled on this workspace",
            );
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database error",
            );
        }
    }

    let req: DcrRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "invalid JSON registration payload",
            );
        }
    };

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain 1..=16 valid URIs",
        );
    }
    let mut clean_redirects = Vec::with_capacity(req.redirect_uris.len());
    for uri in &req.redirect_uris {
        let trimmed = uri.trim();
        if !valid_redirect_uri(trimmed) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uri must use https:// or http:// loopback without fragment",
            );
        }
        clean_redirects.push(trimmed.to_string());
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    if !matches!(
        auth_method,
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "unsupported token_endpoint_auth_method",
        );
    }

    let grant_types = req.grant_types.unwrap_or_else(|| {
        vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ]
    });
    for gt in &grant_types {
        if !matches!(gt.as_str(), "authorization_code" | "refresh_token") {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "unsupported grant_type",
            );
        }
    }

    let response_types = req
        .response_types
        .unwrap_or_else(|| vec!["code".to_string()]);
    if response_types.iter().any(|rt| rt != "code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only response_type 'code' is supported",
        );
    }

    let allowed = match supported_scopes(&state, &workspace_id) {
        Ok(s) => s,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e),
    };
    let requested_scopes: Vec<String> = match req.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw
            .split_whitespace()
            .filter(|s| allowed.iter().any(|a| a == s))
            .map(str::to_string)
            .collect(),
        _ => allowed.clone(),
    };
    let final_scopes = if requested_scopes.is_empty() {
        allowed
    } else {
        requested_scopes
    };

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .unwrap_or("MCP Client")
        .chars()
        .take(120)
        .collect::<String>();

    let plaintext_secret = if auth_method == "none" {
        None
    } else {
        Some(accounts::new_token())
    };
    let secret_hash = plaintext_secret
        .as_deref()
        .map(|s| repo::hash_token(s, &state.runtime.token_pepper));

    let now = now_ms();
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let existing = match repo::list_dynamic_clients(conn.conn(), &workspace_id) {
            Ok(list) => list,
            Err(err) => {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("failed to check dynamic OAuth client quota: {err}"),
                );
            }
        };
        if existing.len() >= MAX_DCR_PER_WORKSPACE {
            let pruned = match repo::prune_dynamic_clients(
                conn.conn(),
                &workspace_id,
                now,
                DCR_IDLE_PRUNE_MS,
                DCR_PRUNE_BATCH,
            ) {
                Ok(count) => count,
                Err(err) => {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &format!("failed to prune dynamic OAuth clients: {err}"),
                    );
                }
            };
            if pruned == 0 || existing.len().saturating_sub(pruned) >= MAX_DCR_PER_WORKSPACE {
                return oauth_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "invalid_client_metadata",
                    "maximum dynamic OAuth clients reached for this workspace",
                );
            }
        }
        match repo::create_dynamic_client(
            conn.conn(),
            &repo::NewDynamicOAuthClient {
                workspace_id: &workspace_id,
                client_name: &client_name,
                redirect_uris: &clean_redirects,
                grant_types: &grant_types,
                response_types: &response_types,
                token_endpoint_auth_method: auth_method,
                client_secret_hash: secret_hash.as_deref(),
                scopes: &final_scopes,
                now,
            },
        ) {
            Ok(c) => {
                if let Err(err) = accounts::insert_audit(
                    conn.conn(),
                    "oauth",
                    Some(&c.client_id),
                    "oauth.dcr_registered",
                    Some("workspace"),
                    Some(&workspace_id),
                    None,
                    &json!({ "client_name": client_name }).to_string(),
                    now,
                ) {
                    return oauth_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &format!("failed to record OAuth DCR audit log: {err}"),
                    );
                }
                c
            }
            Err(e) => {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &e.to_string(),
                );
            }
        }
    };

    let mut resp = json!({
        "client_id": created.client_id,
        "client_id_issued_at": now / 1000,
        "client_name": created.client_name,
        "redirect_uris": created.redirect_uris,
        "grant_types": created.grant_types,
        "response_types": created.response_types,
        "token_endpoint_auth_method": created.token_endpoint_auth_method,
        "scope": created.scopes.join(" "),
    });
    if let (Some(sec), Some(obj)) = (plaintext_secret, resp.as_object_mut()) {
        obj.insert("client_secret".to_string(), Value::String(sec));
        obj.insert("client_secret_expires_at".to_string(), json!(0));
    }

    (StatusCode::CREATED, Json(resp)).into_response()
}
