//! Built-in OAuth 2.1 Authorization Server + RFC 7591 Dynamic Client Registration (DCR)
//! for per-workspace MCP listeners.
//!
//! Enables cloud 3rd-party MCP clients (Gemini, Claude, ChatGPT, MCP Inspector) to connect
//! to a tunneled workspace listener (`https://<hostname>/mcp`) via:
//! - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` & `/mcp`)
//! - RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server` & `/mcp`)
//! - RFC 7591 Dynamic Client Registration (`POST /oauth/register`)
//! - Authorization Code + PKCE S256 (`GET /oauth/authorize`, approval in the dashboard)
//! - Token Exchange + Refresh Rotation (`POST /oauth/token`)
//! - Token Revocation (`POST /oauth/revoke`)
//! - JWKS Public Key Endpoint (`GET /.well-known/jwks.json`)

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use crate::http::{AppState, SharedState};
use crate::tools::ToolRuntime;
use mcp_studio_storage::accounts;
use mcp_studio_storage::auth as repo;
use mcp_studio_storage::proxy_hub as proxy_repo;
use mcp_studio_storage::secrets::SecretOwnerType;

mod authorize;
mod dcr;
mod helpers;
mod metadata;
mod proxy;
#[cfg(test)]
mod tests;
mod token;

pub use authorize::{
    AuthorizeQuery, ConsentAction, ConsentDecision, PendingConsent, authorize_get, consent_details,
    decide_consent,
};
pub use dcr::{DcrRequest, register_client};
pub use metadata::{
    authorization_server_metadata, jwks_endpoint, proxy_jwks, resolved_config, workspace_jwks,
};
pub use proxy::*;
pub use token::{RevokeForm, TokenRequestForm, revoke_endpoint, token_endpoint};

use dcr::valid_redirect_uri;
use helpers::*;
use token::{ClientAuthUsed, ClientCredentials, ClientCredsError, parse_client_credentials};
