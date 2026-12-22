//! Shared OAuth 2.1 constants, PKCE/ES256 key helpers, URI validation, and HTML/form utilities.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::proxy::origin_of;
use super::token::TokenRequestForm;
use crate::http::AppState;
use crate::tools::ToolRuntime;
use mcp_studio_storage::auth as repo;
use mcp_studio_storage::secrets::{self, SecretOwnerType};

pub(super) const SIGNING_KEY_SECRET_NAME: &str = "oauth_es256_pkcs8_v1";
/// Default 1-year (365-day) lifetime for built-in OAuth tokens so cloud MCP clients
/// without automatic background refresh (e.g. Gemini Web) stay connected without
/// hitting 32-bit JS `setTimeout` overflow or premature client-side expiry caps (AUD-20).
pub(super) const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = repo::DEFAULT_OAUTH_ACCESS_TTL_SECS;
pub(super) const DEFAULT_REFRESH_TOKEN_TTL_MS: i64 = repo::DEFAULT_OAUTH_REFRESH_TTL_MS;
pub(super) const AUTH_CODE_TTL_MS: i64 = 10 * 60 * 1000;
pub(super) const MAX_DCR_PER_WORKSPACE: usize = 64;
pub(super) const DCR_IDLE_PRUNE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub(super) const DCR_PRUNE_BATCH: usize = 16;

pub(super) struct Es256SigningMaterial {
    pub(super) kid: String,
    pub(super) pkcs8_der: Vec<u8>,
    pub(super) x_b64: String,
    pub(super) y_b64: String,
}

pub(super) fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

pub(super) fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_nopad(&digest)
}

pub(super) fn valid_pkce_param(raw: &str) -> bool {
    (43..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub(super) fn is_loopback_origin(url: &str) -> bool {
    let Some(orig) = origin_of(url) else {
        return false;
    };
    let Some((_, authority)) = orig.split_once("://") else {
        return false;
    };
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    mcp_studio_core::is_loopback_host(host)
}

pub(super) fn resolve_dashboard_origin(state: &AppState) -> Option<String> {
    mcp_studio_core::lock(&state.control.dashboard_origin)
        .clone()
        .or_else(|| state.control.instance.control_plane_public_origin.clone())
        .or_else(|| {
            let inst = &state.control.instance;
            let host = inst.control_plane_host.as_str();
            (mcp_studio_core::is_loopback_host(host) && inst.control_plane_port != 0).then(|| {
                format!(
                    "http://{}:{}",
                    crate::control::host_bracket(host),
                    inst.control_plane_port
                )
            })
        })
}

pub(super) fn consent_redirect_response(origin: &str, id: &str) -> Response {
    let url = format!("{origin}/?consent={id}");
    (
        StatusCode::SEE_OTHER,
        [("location", url.as_str()), ("cache-control", "no-store")],
    )
        .into_response()
}

pub(super) fn missing_dashboard_origin_response() -> Response {
    html_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Dashboard Origin Unavailable",
        "Configure control_plane.public_origin or sign into the MCP Studio dashboard before authorizing this client.",
    )
}

pub(super) fn validate_auth_code_redirect_and_pkce(
    record: &repo::AuthCodeRecord,
    form: &TokenRequestForm,
    verifier: &str,
) -> Result<(), Response> {
    if let Some(ru) = form
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && ru != record.redirect_uri
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        ));
    }

    if record.code_challenge_method != "S256"
        || !constant_eq_str(&pkce_s256(verifier), &record.code_challenge)
    {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE code_verifier verification failed",
        ));
    }

    Ok(())
}

pub(super) fn constant_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn signing_material_from_pkcs8(
    pkcs8_der: Vec<u8>,
) -> Result<Es256SigningMaterial, String> {
    let rng = SystemRandom::new();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_der, &rng)
        .map_err(|_| "invalid ES256 PKCS#8 key".to_string())?;
    let pub_bytes = pair.public_key().as_ref();
    // Uncompressed P-256 point: 0x04 || X(32) || Y(32)
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("unexpected P-256 public key encoding".to_string());
    }
    let x_b64 = base64url_nopad(&pub_bytes[1..33]);
    let y_b64 = base64url_nopad(&pub_bytes[33..65]);
    let kid_digest = Sha256::digest(pub_bytes);
    let kid = format!("es256-{}", hex::encode(&kid_digest[..8]));
    Ok(Es256SigningMaterial {
        kid,
        pkcs8_der,
        x_b64,
        y_b64,
    })
}

pub(super) fn load_or_create_signing_material_for(
    rt: &ToolRuntime,
    owner_type: SecretOwnerType,
    owner_id: &str,
    now: i64,
) -> Result<Es256SigningMaterial, String> {
    let conn = mcp_studio_core::lock(&rt.db);
    if let Some(existing) = secrets::get_secret(
        conn.conn(),
        &rt.master_key.key,
        owner_type,
        owner_id,
        SIGNING_KEY_SECRET_NAME,
    )
    .map_err(|e| e.to_string())?
    {
        return signing_material_from_pkcs8(existing.to_vec());
    }

    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "failed to generate ES256 keypair".to_string())?;
    let pkcs8_der = doc.as_ref().to_vec();
    let kv = secrets::current_key_version(conn.conn())
        .map_err(|e| format!("failed to read current key_version: {e}"))?;
    secrets::put_secret(
        conn.conn(),
        &rt.master_key.key,
        kv,
        owner_type,
        owner_id,
        SIGNING_KEY_SECRET_NAME,
        &pkcs8_der,
        now,
    )
    .map_err(|e| format!("failed to persist ES256 signing key: {e}"))?;

    signing_material_from_pkcs8(pkcs8_der)
}

pub(super) fn load_or_create_signing_material(
    rt: &ToolRuntime,
    workspace_id: &str,
    now: i64,
) -> Result<Es256SigningMaterial, String> {
    load_or_create_signing_material_for(rt, SecretOwnerType::WorkspaceOauth, workspace_id, now)
}

pub(super) fn canonicalize_http_uri(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("resource parameter must not be empty");
    }
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return Err("resource URI must not contain whitespace");
    }
    if trimmed.contains('#') {
        return Err("resource URI must not contain a fragment");
    }
    if trimmed.contains('?') {
        return Err("resource URI must not contain a query");
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err("resource URI must include an http or https scheme");
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("resource URI must use http or https");
    }
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("resource URI must include a valid host");
    }
    let (host, port_opt) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("resource URI has malformed IPv6 host");
        };
        let host = authority[..=end].to_ascii_lowercase();
        let after = &authority[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err("resource URI has invalid port");
        };
        (host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    if host.is_empty() || host == "[]" {
        return Err("resource URI must include a host");
    }
    let norm_authority = match port_opt {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
                return Err("resource URI has invalid port");
            }
            if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
                host
            } else {
                format!("{host}:{p}")
            }
        }
        None => host,
    };
    let norm_path = match path_rest {
        Some(p) => {
            let trimmed_path = p.trim_end_matches('/');
            if trimmed_path.is_empty() {
                String::new()
            } else {
                format!("/{trimmed_path}")
            }
        }
        None => String::new(),
    };
    Ok(format!("{scheme}://{norm_authority}{norm_path}"))
}

pub(super) fn validate_target_resource(raw: &str, expected: &str) -> Result<String, &'static str> {
    let canon = canonicalize_http_uri(raw)?;
    let expected_canon = canonicalize_http_uri(expected)?;
    if canon != expected_canon {
        return Err("resource must identify this MCP endpoint");
    }
    Ok(canon)
}

pub(super) fn base64url_or_std_decode(input: &str) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- HTML / Form / Error helpers

/// Distinguish client validation errors (400) from database failures (500) during OAuth authorize (`T-SH.2`).
pub(super) enum ClientLookupError {
    Invalid(&'static str),
    Db,
}

/// Increment `persist_errors`, log a structured warning, and format an error message for OAuth DB failures (`T-SH.2`).
pub(super) fn record_oauth_db_error(
    state: &AppState,
    msg: &str,
    owner_key: &'static str,
    owner_id: &str,
    err: impl std::fmt::Display,
) -> String {
    state
        .runtime
        .metrics
        .persist_errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state.control.logger.warn(
        msg,
        &[
            crate::logging::field(owner_key, owner_id),
            crate::logging::field("error", &err.to_string()),
        ],
    );
    format!("{msg}: {err}")
}

pub(super) fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "error": code,
            "error_description": description,
        })),
    )
        .into_response()
}

pub(super) fn oauth_invalid_client(description: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [
            ("cache-control", "no-store"),
            ("pragma", "no-cache"),
            ("www-authenticate", r#"Basic realm="mcp-studio""#),
        ],
        Json(json!({
            "error": "invalid_client",
            "error_description": description,
        })),
    )
        .into_response()
}

pub(super) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub(super) fn html_error(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem}}.card{{max-width:440px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:1.5rem}}h1{{font-size:1.15rem;margin:0 0 .5rem;color:#f87171}}p{{color:#cbd5e1;font-size:.9rem;line-height:1.5;margin:0}}</style></head><body><div class="card"><h1>{}</h1><p>{}</p></div></body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(message)
    );
    (status, Html(html)).into_response()
}

pub(super) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(super) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn parse_form_urlencoded<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ()> {
    let raw = std::str::from_utf8(body).map_err(|_| ())?;
    let mut map = serde_json::Map::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), Value::String(percent_decode(v)));
    }
    serde_json::from_value(Value::Object(map)).map_err(|_| ())
}

pub(super) fn callback_url(base_uri: &str, params: &[(&str, &str)]) -> String {
    let sep = if base_uri.contains('?') { '&' } else { '?' };
    let mut url = String::from(base_uri);
    let mut first = true;
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        url.push(if first { sep } else { '&' });
        first = false;
        url.push_str(&percent_encode(k));
        url.push('=');
        url.push_str(&percent_encode(v));
    }
    url
}

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
