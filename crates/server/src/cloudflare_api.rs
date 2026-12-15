//! Cloudflare Remote Tunnel Control Plane Sync (Fase 36 / F36: T-36.2, T-36.3).
//!
//! Provisions remotely-managed Cloudflare Tunnels (`cfd_tunnel`) and Zone DNS `CNAME`
//! records directly via the official Cloudflare REST API v4 for both Workspaces and
//! Standalone Proxy Hub (`#proxy-hub`) instances under strict least-privilege and
//! blast-radius boundaries:
//! - Extracts `(account_id, tunnel_id)` from Base64 `TUNNEL_TOKEN` without exposing the
//!   tunnel secret `"s"`.
//! - Verifies Cloudflare API Tokens are active AND rejects over-privileged tokens
//!   (`422 overprivileged_api_token`) via read-only negative capability probes against
//!   `/user/tokens`, `/accounts/{id}/members`, and `/accounts/{id}/workers/scripts`.
//! - Restricts public hostnames to `[single-label dedicated subdomain] + [authorized zone]`
//!   (blocking root apex `@`, wildcards `*`, multi-level dots, and reserved labels), locks
//!   DNS records strictly to `CNAME -> <tunnel_id>.cfargotunnel.com`, and locks local origin
//!   hosts strictly to loopback (`127.0.0.1`, `localhost`, `::1`).
//! - Protects external user applications ("other homes") sharing the same tunnel or zone by
//!   tagging `mcp-studio` DNS records with `comment: "managed-by:mcp-studio:<type>:<id>"`
//!   (`<= 100` chars) and refusing (`409 external_resource_protected`) to overwrite any
//!   pre-existing ingress route or DNS record not owned by this instance.
//! - Auto-syncs `http://127.0.0.1:<actual_port>` on listener start/restart/fallback
//!   without holding the SQLite mutex across network I/O.

use std::io::Read;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::control::{
    ApiError, ApiJson, audit_conn_target, host_bracket, now_ms, require_csrf, session_from,
};
use crate::http::SharedState;
use crate::logging::field;
use crate::outbound::verify_resolved_ips;
use crate::tunnel::TUNNEL_SECRET_NAME;
use mcp_studio_core::proxy::{SsrfPolicy, validate_upstream_url};
use mcp_studio_storage::proxy_hub::{self as proxy_repo, ProxyHubError, SECRET_TUNNEL_TOKEN};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::tunnels::{
    self, CF_API_TOKEN_SECRET_NAME, CF_GLOBAL_SECRET_OWNER_ID, CF_REMOTE_OWNER_PROXY,
    CF_REMOTE_OWNER_WORKSPACE, CloudflareRemoteTunnelConfig, TunnelConfig, TunnelError,
    normalize_loopback_origin_host, valid_cf_identifier, validate_cf_subdomain,
    validate_cf_zone_name,
};
use mcp_studio_storage::workspaces;

pub const CLOUDFLARE_API_V4_BASE: &str = "https://api.cloudflare.com/client/v4";
pub const CF_MANAGED_COMMENT_PREFIX: &str = "managed-by:mcp-studio";
const CF_HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const CF_MAX_RESPONSE_BYTES: usize = 256 * 1024;

fn resolve_cf_endpoint(_state: &SharedState) -> (String, SsrfPolicy) {
    #[cfg(test)]
    {
        if let Some(override_ep) = mcp_studio_core::lock(&_state.control.cf_test_endpoint).clone() {
            return override_ep;
        }
    }
    (CLOUDFLARE_API_V4_BASE.to_string(), SsrfPolicy::default())
}

/// Deterministic Cloudflare DNS `comment` tag (`<= 100` ASCII chars for Free-plan compatibility)
/// identifying the exact MCP Studio workspace or proxy owner that created the CNAME record.
pub fn managed_dns_comment(owner_type: &str, owner_id: &str) -> String {
    let clean_type: String = owner_type
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    let prefix = format!("{CF_MANAGED_COMMENT_PREFIX}:{clean_type}:");
    let max_id_len = 100usize.saturating_sub(prefix.len());
    let clean_id: String = owner_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(max_id_len)
        .collect();
    format!("{prefix}{clean_id}")
}

// ---------------------------------------------------------------- Base64 TUNNEL_TOKEN extractor

fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let mut sextets: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        sextets.push(val);
    }
    if sextets.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(sextets.len() * 3 / 4);
    let mut i = 0;
    while i < sextets.len() {
        let rem = sextets.len() - i;
        let b0 = sextets[i];
        let b1 = sextets[i + 1];
        out.push((b0 << 2) | (b1 >> 4));
        if rem >= 3 {
            let b2 = sextets[i + 2];
            out.push((b1 << 4) | (b2 >> 2));
            if rem >= 4 {
                let b3 = sextets[i + 3];
                out.push((b2 << 6) | b3);
            }
        }
        i += 4;
    }
    Some(out)
}

/// Decode a Cloudflare `TUNNEL_TOKEN` Base64 JSON payload (`{"a":"...","t":"...","s":"..."}`)
/// and return `(account_id, tunnel_id)` without exposing `"s"`.
pub fn extract_ids_from_tunnel_token(raw_token: &str) -> Option<(String, String)> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut decoded = decode_base64_flexible(trimmed)?;
    let parsed: Option<(String, String)> =
        serde_json::from_slice::<Value>(&decoded)
            .ok()
            .and_then(|v| {
                let acc = v.get("a")?.as_str()?.trim().to_string();
                let tun = v.get("t")?.as_str()?.trim().to_string();
                if valid_cf_identifier(&acc) && valid_cf_identifier(&tun) {
                    Some((acc, tun))
                } else {
                    None
                }
            });
    decoded.fill(0);
    parsed
}

// ---------------------------------------------------------------- Pure Ingress Merge & Ownership Guards

pub fn build_origin_request_json(cfg: &CloudflareRemoteTunnelConfig) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("connectTimeout".into(), json!(cfg.connect_timeout_secs));
    map.insert("tlsTimeout".into(), json!(cfg.tls_timeout_secs));
    map.insert("tcpKeepAlive".into(), json!(cfg.tcp_keep_alive_secs));
    map.insert(
        "keepAliveTimeout".into(),
        json!(cfg.keep_alive_timeout_secs),
    );
    map.insert(
        "keepAliveConnections".into(),
        json!(cfg.keep_alive_connections),
    );
    map.insert("noTLSVerify".into(), json!(cfg.no_tls_verify));
    map.insert("noHappyEyeballs".into(), json!(cfg.no_happy_eyeballs));
    if let Some(ref hh) = cfg.http_host_header
        && !hh.trim().is_empty()
    {
        map.insert("httpHostHeader".into(), json!(hh.trim()));
    }
    Value::Object(map)
}

/// Returns `true` if `existing_config.ingress` already contains a non-path hostname rule
/// matching `hostname` (case-insensitive).
pub fn ingress_contains_hostname_rule(existing_config: Option<&Value>, hostname: &str) -> bool {
    let norm = hostname.trim().to_ascii_lowercase();
    let Some(arr) = existing_config
        .and_then(Value::as_object)
        .and_then(|o| o.get("ingress"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    arr.iter().any(|rule| {
        let Some(obj) = rule.as_object() else {
            return false;
        };
        let has_path = obj
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(|p| !p.trim().is_empty());
        if has_path {
            return false;
        }
        obj.get("hostname")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|h| h.eq_ignore_ascii_case(&norm))
    })
}

/// Refuse to overwrite remote Cloudflare Tunnel ingress if `GET .../configurations`
/// returned a null/non-object `config` or omitted the `ingress` array when existing
/// routes are expected, preventing accidental full-array wipes of external hostnames.
fn ensure_tunnel_config_safe_to_mutate(
    current_res: &Value,
    require_existing_ingress: bool,
) -> Result<(), CfWireError> {
    let has_ingress_array = current_res
        .get("config")
        .and_then(Value::as_object)
        .and_then(|o| o.get("ingress"))
        .is_some_and(Value::is_array);

    if has_ingress_array || !require_existing_ingress {
        return Ok(());
    }

    Err(CfWireError::new(
        StatusCode::CONFLICT,
        "tunnel_config_unreadable",
        "Cloudflare returned an empty or null tunnel configuration; refusing to overwrite tunnel ingress to protect existing external routes",
    ))
}

/// Merge or insert the hostname ingress rule inside an existing Cloudflare remote tunnel
/// `config` object while preserving all sibling hostnames, path-scoped rules, top-level
/// settings (such as `warp-routing`), and the required final `http_status:404` catch-all.
///
/// Returns `(merged_config, preserved_sibling_rules_count)`.
pub fn merge_cloudflare_ingress(
    existing_config: Option<&Value>,
    hostname: &str,
    previous_hostname: Option<&str>,
    service_url: &str,
    origin_request: &Value,
) -> (Value, usize) {
    let mut root_obj = existing_config
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let existing_rules = root_obj
        .get("ingress")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let norm_host = hostname.trim().to_ascii_lowercase();
    let stale_prev = previous_hostname
        .map(str::trim)
        .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case(&norm_host))
        .map(str::to_ascii_lowercase);

    let mut kept_rules: Vec<Value> = Vec::new();
    let mut catch_all_rule: Option<Value> = None;
    let mut updated_in_place = false;
    let mut sibling_count = 0usize;

    for rule in existing_rules {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let rule_host = obj
            .get("hostname")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let has_path = obj
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(|p| !p.trim().is_empty());

        if rule_host.is_empty() && !has_path {
            if catch_all_rule.is_none() {
                catch_all_rule = Some(rule);
            }
            continue;
        }

        if let Some(ref prev) = stale_prev
            && !has_path
            && rule_host.eq_ignore_ascii_case(prev)
        {
            continue;
        }

        if !has_path && rule_host.eq_ignore_ascii_case(&norm_host) {
            if !updated_in_place {
                let mut updated = obj.clone();
                updated.insert("hostname".into(), json!(norm_host));
                updated.insert("service".into(), json!(service_url));
                updated.insert("originRequest".into(), origin_request.clone());
                kept_rules.push(Value::Object(updated));
                updated_in_place = true;
            }
            continue;
        }

        sibling_count += 1;
        kept_rules.push(rule);
    }

    if !updated_in_place {
        kept_rules.push(json!({
            "hostname": norm_host,
            "service": service_url,
            "originRequest": origin_request,
        }));
    }

    kept_rules.push(catch_all_rule.unwrap_or_else(|| json!({ "service": "http_status:404" })));
    root_obj.insert("ingress".into(), Value::Array(kept_rules));
    (Value::Object(root_obj), sibling_count)
}

/// Remove the exact hostname ingress rule (non-path-scoped) from an existing Cloudflare
/// remote tunnel `config` object while preserving all sibling hostnames, path-scoped rules,
/// top-level settings (such as `warp-routing`), and the required final `http_status:404` catch-all.
///
/// Returns `(updated_config, removed_count, preserved_sibling_rules_count)`.
pub fn remove_cloudflare_ingress_rule(
    existing_config: Option<&Value>,
    hostname: &str,
) -> (Value, usize, usize) {
    let mut root_obj = existing_config
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let existing_rules = root_obj
        .get("ingress")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let norm_host = hostname.trim().to_ascii_lowercase();
    let mut kept_rules: Vec<Value> = Vec::new();
    let mut catch_all_rule: Option<Value> = None;
    let mut removed_count = 0usize;
    let mut sibling_count = 0usize;

    for rule in existing_rules {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let rule_host = obj
            .get("hostname")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let has_path = obj
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(|p| !p.trim().is_empty());

        if rule_host.is_empty() && !has_path {
            if catch_all_rule.is_none() {
                catch_all_rule = Some(rule);
            }
            continue;
        }

        if !has_path && rule_host.eq_ignore_ascii_case(&norm_host) {
            removed_count += 1;
            continue;
        }

        sibling_count += 1;
        kept_rules.push(rule);
    }

    kept_rules.push(catch_all_rule.unwrap_or_else(|| json!({ "service": "http_status:404" })));
    root_obj.insert("ingress".into(), Value::Array(kept_rules));
    (Value::Object(root_obj), removed_count, sibling_count)
}

fn candidate_zone_names(hostname: &str) -> Vec<String> {
    let labels: Vec<&str> = hostname
        .trim()
        .trim_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = Vec::new();
    if labels.len() < 2 {
        return out;
    }
    // Single-label subdomain policy: for `sub.example.com` or `sub.example.co.id`,
    // only `labels[1..]` (`example.com` or `example.co.id`) is a valid parent zone
    // for a single-label subdomain `labels[0]`.
    if labels.len() >= 3 {
        out.push(labels[1..].join("."));
    }
    out
}

// ---------------------------------------------------------------- Cloudflare HTTP Wire Client

#[derive(Debug)]
pub struct CfWireError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl CfWireError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn into_api_error(self) -> ApiError {
        ApiError::owned(self.status, self.code, self.message)
    }
}

fn read_bounded_utf8(resp: ureq::Response, max_bytes: usize) -> Result<String, CfWireError> {
    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes + 1) as u64);
    limited.read_to_end(&mut buf).map_err(|e| {
        CfWireError::new(
            StatusCode::BAD_GATEWAY,
            "cloudflare_unreachable",
            format!("failed reading Cloudflare response: {e}"),
        )
    })?;
    if buf.len() > max_bytes {
        return Err(CfWireError::new(
            StatusCode::BAD_GATEWAY,
            "cloudflare_response_too_large",
            "Cloudflare API response exceeded size limit",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        CfWireError::new(
            StatusCode::BAD_GATEWAY,
            "cloudflare_invalid_response",
            "Cloudflare API response was not valid UTF-8",
        )
    })
}

fn parse_cf_error_summary(http_code: u16, raw_body: &str) -> CfWireError {
    let detail = serde_json::from_str::<Value>(raw_body)
        .ok()
        .and_then(|v| {
            let errs = v.get("errors")?.as_array()?;
            let parts: Vec<String> = errs
                .iter()
                .filter_map(|e| {
                    let msg = e.get("message")?.as_str()?;
                    match e.get("code").and_then(Value::as_i64) {
                        Some(c) => Some(format!("[{c}] {msg}")),
                        None => Some(msg.to_string()),
                    }
                })
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join("; "))
            }
        })
        .unwrap_or_else(|| format!("Cloudflare API returned HTTP {http_code}"));

    match http_code {
        401 | 403 => CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "cloudflare_auth_failed",
            format!(
                "Cloudflare API rejected token or permissions (need Cloudflare Tunnel: Edit, Zone: Read, and Zone DNS: Edit): {detail}"
            ),
        ),
        404 => CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "cloudflare_resource_not_found",
            format!("Cloudflare Account, Tunnel, or Zone was not found: {detail}"),
        ),
        429 => CfWireError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "cloudflare_rate_limited",
            format!("Cloudflare API rate limit reached: {detail}"),
        ),
        _ => CfWireError::new(
            StatusCode::BAD_GATEWAY,
            "cloudflare_api_error",
            format!("Cloudflare API error: {detail}"),
        ),
    }
}

fn cf_json_request(
    method: &str,
    url: &str,
    api_token: &str,
    body: Option<&Value>,
    policy: SsrfPolicy,
) -> Result<Value, CfWireError> {
    let parsed = validate_upstream_url(url, policy).map_err(|e| {
        CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsafe_upstream",
            format!("invalid Cloudflare API URL: {e}"),
        )
    })?;
    verify_resolved_ips(&parsed.host, parsed.port, policy).map_err(|e| {
        CfWireError::new(
            StatusCode::BAD_GATEWAY,
            "cloudflare_unreachable",
            format!("failed resolving Cloudflare API host: {e}"),
        )
    })?;

    let agent = ureq::AgentBuilder::new()
        .timeout(CF_HTTP_TIMEOUT)
        .redirects(0)
        .build();

    let auth_val = format!("Bearer {}", api_token.trim());
    let mut req = agent
        .request(method, url)
        .set("Authorization", &auth_val)
        .set("Accept", "application/json")
        .set("Connection", "close");
    if body.is_some() {
        req = req.set("Content-Type", "application/json");
    }

    let call_res = match body {
        Some(b) => req.send_string(&b.to_string()),
        None => req.call(),
    };

    let (status_code, raw_text) = match call_res {
        Ok(resp) => {
            let sc = resp.status();
            if (300..400).contains(&sc) {
                return Err(CfWireError::new(
                    StatusCode::BAD_GATEWAY,
                    "cloudflare_unexpected_redirect",
                    "Cloudflare API returned an unexpected redirect",
                ));
            }
            (sc, read_bounded_utf8(resp, CF_MAX_RESPONSE_BYTES)?)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body_txt = read_bounded_utf8(resp, CF_MAX_RESPONSE_BYTES).unwrap_or_default();
            return Err(parse_cf_error_summary(code, &body_txt));
        }
        Err(ureq::Error::Transport(t)) => {
            let msg = t
                .message()
                .map(str::to_string)
                .unwrap_or_else(|| t.to_string());
            return Err(CfWireError::new(
                StatusCode::BAD_GATEWAY,
                "cloudflare_unreachable",
                format!("failed connecting to Cloudflare API: {msg}"),
            ));
        }
    };

    let envelope: Value = serde_json::from_str(&raw_text).map_err(|_| {
        CfWireError::new(
            StatusCode::BAD_GATEWAY,
            "cloudflare_invalid_response",
            "Cloudflare API did not return valid JSON",
        )
    })?;

    if !envelope
        .get("success")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(parse_cf_error_summary(status_code, &raw_text));
    }

    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}

fn percent_encode_query_val(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------- Least-Privilege Token Gate & Zone Discovery

fn probe_excessive_permission(
    url: &str,
    api_token: &str,
    policy: SsrfPolicy,
    scope_label: &str,
) -> Result<(), CfWireError> {
    match cf_json_request("GET", url, api_token, None, policy) {
        Ok(_) => Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "overprivileged_api_token",
            format!(
                "API token rejected because it grants excessive permissions ({scope_label}). \
                 For safety, MCP Studio refuses broad or admin tokens. Create a restricted token \
                 with ONLY Account -> Cloudflare Tunnel -> Edit, Zone -> Zone -> Read, and Zone -> DNS -> Edit."
            ),
        )),
        Err(e)
            if matches!(
                e.code,
                "cloudflare_auth_failed" | "cloudflare_resource_not_found"
            ) =>
        {
            Ok(())
        }
        Err(other) => Err(other),
    }
}

/// Verify that `api_token` is active AND does NOT possess dangerous non-tunnel administrative
/// permissions (User Token management, Account IAM/Members, or Workers Scripts).
pub fn verify_least_privilege_api_token(
    api_base_url: &str,
    api_token: &str,
    account_id: Option<&str>,
    policy: SsrfPolicy,
) -> Result<(), CfWireError> {
    let trimmed = api_token.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "api_token must not be empty or contain whitespace/control characters",
        ));
    }

    let base = api_base_url.trim_end_matches('/');
    let user_verify_url = format!("{base}/user/tokens/verify");
    let verified_active = match cf_json_request("GET", &user_verify_url, trimmed, None, policy) {
        Ok(res) => res
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("active")),
        Err(e)
            if matches!(
                e.code,
                "cloudflare_auth_failed" | "cloudflare_resource_not_found"
            ) =>
        {
            if let Some(acc) = account_id.map(str::trim).filter(|a| valid_cf_identifier(a)) {
                let acc_verify_url = format!("{base}/accounts/{acc}/tokens/verify");
                let res = cf_json_request("GET", &acc_verify_url, trimmed, None, policy)?;
                res.get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("active"))
            } else {
                return Err(e);
            }
        }
        Err(other) => return Err(other),
    };

    if !verified_active {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "cloudflare_auth_failed",
            "Cloudflare API Token is inactive, expired, or revoked",
        ));
    }

    // Negative capability probes: any 200 OK proves the token is over-privileged.
    probe_excessive_permission(
        &format!("{base}/user/tokens?per_page=1"),
        trimmed,
        policy,
        "User API Tokens Read/Edit",
    )?;

    if let Some(acc) = account_id.map(str::trim).filter(|a| valid_cf_identifier(a)) {
        probe_excessive_permission(
            &format!("{base}/accounts/{acc}/members?per_page=1"),
            trimmed,
            policy,
            "Account Members / IAM",
        )?;
        // Cloudflare API v4 may return `200 OK` with an empty `result: []` on `/workers/scripts`
        // for account-scoped tunnel tokens when an account has no Workers deployed. Confirm against
        // `/workers/subdomain` whenever `/workers/scripts` returns an empty list so least-privilege
        // Cloudflare Tunnel tokens are not falsely rejected.
        let scripts_url = format!("{base}/accounts/{acc}/workers/scripts");
        match cf_json_request("GET", &scripts_url, trimmed, None, policy) {
            Ok(res) => {
                let has_scripts = res.as_array().is_some_and(|arr| !arr.is_empty());
                if has_scripts {
                    return Err(CfWireError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "overprivileged_api_token",
                        "API token rejected because it grants excessive permissions (Cloudflare Workers Scripts).                          For safety, MCP Studio refuses broad or admin tokens. Create a restricted token                          with ONLY Account -> Cloudflare Tunnel -> Edit, Zone -> Zone -> Read, and Zone -> DNS -> Edit.",
                    ));
                }
                probe_excessive_permission(
                    &format!("{base}/accounts/{acc}/workers/subdomain"),
                    trimmed,
                    policy,
                    "Cloudflare Workers Scripts",
                )?;
            }
            Err(e)
                if matches!(
                    e.code,
                    "cloudflare_auth_failed" | "cloudflare_resource_not_found"
                ) => {}
            Err(other) => return Err(other),
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CloudflareZoneOption {
    pub id: String,
    pub name: String,
    pub external_count: usize,
    pub managed_count: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CloudflareDiscoveredRoute {
    pub hostname: String,
    pub zone_id: Option<String>,
    pub zone_name: Option<String>,
    pub source: String,
    pub record_type: Option<String>,
    pub target: Option<String>,
    pub ownership: String,
    pub owner_label: String,
}

#[derive(Debug, Clone)]
struct KnownStudioOwner {
    owner_type: String,
    owner_id: String,
    owner_name: String,
    hostname: String,
}

/// Fetch active Cloudflare DNS zones authorized for this least-privilege API token
/// to populate the GUI domain selector (`[Subdomain] . [Select Domain]`).
pub fn fetch_authorized_zones(
    api_base_url: &str,
    api_token: &str,
    account_id: Option<&str>,
    policy: SsrfPolicy,
) -> Result<Vec<CloudflareZoneOption>, CfWireError> {
    verify_least_privilege_api_token(api_base_url, api_token, account_id, policy)?;
    let base = api_base_url.trim_end_matches('/');
    let url = format!("{base}/zones?status=active&per_page=50");
    let res = cf_json_request("GET", &url, api_token, None, policy)?;
    let mut zones: Vec<CloudflareZoneOption> = res
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| {
            let id = item.get("id")?.as_str()?.trim().to_string();
            let raw_name = item.get("name")?.as_str()?;
            if !valid_cf_identifier(&id) {
                return None;
            }
            let name = validate_cf_zone_name(raw_name).ok()?;
            Some(CloudflareZoneOption {
                id,
                name,
                external_count: 0,
                managed_count: 0,
            })
        })
        .collect();
    zones.sort_by(|a, b| a.name.cmp(&b.name));
    zones.dedup_by(|a, b| a.id == b.id);
    Ok(zones)
}

// Pure ownership classifier combining DNS record metadata, tunnel ID, and known studio owners.
#[allow(clippy::too_many_arguments)]
fn classify_route_ownership(
    hostname: &str,
    dns_comment: Option<&str>,
    _dns_type: Option<&str>,
    _dns_target: Option<&str>,
    _tunnel_id: Option<&str>,
    current_owner_type: &str,
    current_owner_id: &str,
    known_owners: &[KnownStudioOwner],
) -> (&'static str, String) {
    let self_comment = managed_dns_comment(current_owner_type, current_owner_id);
    let clean_comment = dns_comment.map(str::trim).filter(|s| !s.is_empty());
    if let Some(c) = clean_comment {
        if c == self_comment {
            return ("self", "MCP Studio (This Service)".to_string());
        }
        if let Some(rest) = c.strip_prefix("managed-by:mcp-studio:") {
            if let Some(k) = known_owners
                .iter()
                .find(|k| format!("{}:{}", k.owner_type, k.owner_id) == rest)
            {
                return ("mcp_studio_other", format!("MCP Studio ({})", k.owner_name));
            }
            return ("mcp_studio_orphan", format!("Orphaned ({rest})"));
        }
    }
    if let Some(found) = known_owners
        .iter()
        .find(|k| k.hostname.eq_ignore_ascii_case(hostname))
    {
        if found.owner_type == current_owner_type && found.owner_id == current_owner_id {
            return ("self", "MCP Studio (This Service)".to_string());
        }
        return (
            "mcp_studio_other",
            format!("MCP Studio ({})", found.owner_name),
        );
    }
    ("external", "External (Outside MCP Studio)".to_string())
}

type HostInventoryEntry = (
    bool,
    Option<String>,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
);

// Aggregates Cloudflare zones, DNS records, and tunnel ingress rules in one blocking pass.
#[allow(clippy::too_many_arguments)]
fn fetch_zones_and_routes_inventory(
    api_base_url: &str,
    api_token: &str,
    account_id: Option<&str>,
    tunnel_id: Option<&str>,
    current_owner_type: &str,
    current_owner_id: &str,
    known_owners: &[KnownStudioOwner],
    policy: SsrfPolicy,
) -> Result<(Vec<CloudflareZoneOption>, Vec<CloudflareDiscoveredRoute>), CfWireError> {
    let mut zones = fetch_authorized_zones(api_base_url, api_token, account_id, policy)?;
    let base = api_base_url.trim_end_matches('/');

    // Map<hostname_lower, (in_tunnel, tunnel_service, in_dns, dns_type, dns_target, dns_comment)>
    let mut host_map: std::collections::BTreeMap<String, HostInventoryEntry> =
        std::collections::BTreeMap::new();

    if let (Some(acc), Some(tun)) = (
        account_id.map(str::trim).filter(|a| valid_cf_identifier(a)),
        tunnel_id.map(str::trim).filter(|t| valid_cf_identifier(t)),
    ) {
        let cfg_url = format!("{base}/accounts/{acc}/cfd_tunnel/{tun}/configurations");
        if let Ok(cfg_res) = cf_json_request("GET", &cfg_url, api_token, None, policy)
            && let Some(arr) = cfg_res
                .get("config")
                .and_then(Value::as_object)
                .and_then(|o| o.get("ingress"))
                .and_then(Value::as_array)
        {
            for rule in arr {
                let Some(obj) = rule.as_object() else {
                    continue;
                };
                let h = obj
                    .get("hostname")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if h.is_empty() {
                    continue;
                }
                let svc = obj
                    .get("service")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string());
                let entry = host_map
                    .entry(h)
                    .or_insert((false, None, false, None, None, None));
                entry.0 = true;
                if entry.1.is_none() {
                    entry.1 = svc;
                }
            }
        }
    }

    for z in &zones {
        let dns_url = format!("{base}/zones/{}/dns_records?per_page=100", z.id);
        let Ok(dns_res) = cf_json_request("GET", &dns_url, api_token, None, policy) else {
            continue;
        };
        let Some(records) = dns_res.as_array() else {
            continue;
        };
        for rec in records {
            let rec_name = rec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .trim_matches('.')
                .to_ascii_lowercase();
            if rec_name.is_empty() || rec_name == z.name {
                continue;
            }
            let rec_type = rec
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase());
            if !matches!(rec_type.as_deref(), Some("A" | "AAAA" | "CNAME" | "ALIAS")) {
                continue;
            }
            let rec_content = rec
                .get("content")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string());
            let rec_comment = rec
                .get("comment")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string());
            let entry = host_map
                .entry(rec_name)
                .or_insert((false, None, false, None, None, None));
            entry.2 = true;
            if entry.3.is_none() {
                entry.3 = rec_type;
            }
            if entry.4.is_none() {
                entry.4 = rec_content;
            }
            if entry.5.is_none() {
                entry.5 = rec_comment;
            }
        }
    }

    let mut routes = Vec::with_capacity(host_map.len());
    for (hostname, (in_tun, tun_svc, in_dns, dns_type, dns_target, dns_comment)) in host_map {
        let matched_zone = zones
            .iter_mut()
            .find(|z| hostname == z.name || hostname.ends_with(&format!(".{}", z.name)));
        let (ownership, owner_label) = classify_route_ownership(
            &hostname,
            dns_comment.as_deref(),
            dns_type.as_deref(),
            dns_target.as_deref(),
            tunnel_id,
            current_owner_type,
            current_owner_id,
            known_owners,
        );
        let (zone_id, zone_name) = if let Some(z) = matched_zone {
            if ownership == "external" {
                z.external_count += 1;
            } else {
                z.managed_count += 1;
            }
            (Some(z.id.clone()), Some(z.name.clone()))
        } else {
            (None, None)
        };
        let source = match (in_tun, in_dns) {
            (true, true) => "tunnel_and_dns",
            (true, false) => "tunnel_ingress",
            _ => "dns",
        };
        let target = tun_svc.or(dns_target);
        routes.push(CloudflareDiscoveredRoute {
            hostname,
            zone_id,
            zone_name,
            source: source.to_string(),
            record_type: dns_type,
            target,
            ownership: ownership.to_string(),
            owner_label,
        });
    }

    Ok((zones, routes))
}

// Validates external DNS and ingress ownership across zone and tunnel endpoints before saving.
#[allow(clippy::too_many_arguments)]
fn check_hostname_external_conflict(
    api_base_url: &str,
    api_token: &str,
    account_id: Option<&str>,
    tunnel_id: Option<&str>,
    zone_id: Option<&str>,
    zone_name: &str,
    hostname: &str,
    current_owner_type: &str,
    current_owner_id: &str,
    known_owners: &[KnownStudioOwner],
    policy: SsrfPolicy,
) -> Result<(), CfWireError> {
    let base = api_base_url.trim_end_matches('/');
    let norm = hostname.trim().to_ascii_lowercase();

    // Check if another MCP Studio workspace/proxy already owns this hostname
    if let Some(other) = known_owners.iter().find(|k| {
        k.hostname.eq_ignore_ascii_case(&norm)
            && !(k.owner_type == current_owner_type && k.owner_id == current_owner_id)
    }) {
        return Err(CfWireError::new(
            StatusCode::CONFLICT,
            "external_resource_protected",
            format!(
                "hostname '{norm}' is already assigned to MCP Studio {} '{}'; choose a dedicated subdomain",
                other.owner_type, other.owner_name
            ),
        ));
    }

    let is_self_owned = known_owners.iter().any(|k| {
        k.hostname.eq_ignore_ascii_case(&norm)
            && k.owner_type == current_owner_type
            && k.owner_id == current_owner_id
    });

    // Check Zone DNS records first: any existing DNS record on this hostname without
    // this MCP Studio service's ownership comment is strictly protected as external.
    let resolved_zid = if let Some(zid) = zone_id.map(str::trim).filter(|z| valid_cf_identifier(z))
    {
        Some(zid.to_string())
    } else if !zone_name.trim().is_empty() {
        let z_url = format!(
            "{base}/zones?name={}&status=active",
            percent_encode_query_val(zone_name.trim())
        );
        cf_json_request("GET", &z_url, api_token, None, policy)
            .ok()
            .and_then(|res| {
                res.as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|z| z.get("id"))
                    .and_then(Value::as_str)
                    .filter(|id| valid_cf_identifier(id))
                    .map(str::to_string)
            })
    } else {
        None
    };

    let mut dns_is_self_owned = false;
    if let Some(zid) = resolved_zid {
        let dns_url = format!(
            "{base}/zones/{zid}/dns_records?name={}",
            percent_encode_query_val(&norm)
        );
        if let Ok(dns_res) = cf_json_request("GET", &dns_url, api_token, None, policy)
            && let Some(records) = dns_res.as_array()
        {
            let expected_comment = managed_dns_comment(current_owner_type, current_owner_id);
            for rec in records {
                let rec_name = rec.get("name").and_then(Value::as_str).unwrap_or("");
                if !rec_name.eq_ignore_ascii_case(&norm) {
                    continue;
                }
                let rec_comment = rec
                    .get("comment")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let is_owned = rec_comment == expected_comment;
                if !is_owned {
                    return Err(CfWireError::new(
                        StatusCode::CONFLICT,
                        "external_resource_protected",
                        format!(
                            "DNS CNAME record for '{}' already exists and is not owned by this MCP Studio service ({}); refusing to overwrite external or manual DNS records. Choose a different subdomain.",
                            hostname, expected_comment
                        ),
                    ));
                }
                dns_is_self_owned = true;
            }
        }
    }

    // Check Cloudflare Tunnel ingress rules (allow only if owned by this service)
    if let (Some(acc), Some(tun)) = (
        account_id.map(str::trim).filter(|a| valid_cf_identifier(a)),
        tunnel_id.map(str::trim).filter(|t| valid_cf_identifier(t)),
    ) {
        let cfg_url = format!("{base}/accounts/{acc}/cfd_tunnel/{tun}/configurations");
        if let Ok(cfg_res) = cf_json_request("GET", &cfg_url, api_token, None, policy)
            && ingress_contains_hostname_rule(cfg_res.get("config"), &norm)
            && !is_self_owned
            && !dns_is_self_owned
        {
            return Err(CfWireError::new(
                StatusCode::CONFLICT,
                "external_resource_protected",
                format!(
                    "hostname '{norm}' is marked External (already configured in Cloudflare Tunnel ingress by another project outside MCP Studio); selection rejected."
                ),
            ));
        }
    }

    Ok(())
}

fn verify_single_label_subdomain_for_zone(
    hostname: &str,
    zone_name: &str,
) -> Result<String, CfWireError> {
    let h = hostname.trim().trim_matches('.').to_ascii_lowercase();
    let z = validate_cf_zone_name(zone_name).map_err(|e| {
        CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            e.to_string(),
        )
    })?;
    if h == z {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_subdomain",
            format!(
                "root apex '{z}' is forbidden; enter a dedicated single-label subdomain (e.g. mcp.{z})"
            ),
        ));
    }
    let suffix = format!(".{z}");
    let Some(raw_sub) = h.strip_suffix(&suffix) else {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_subdomain",
            format!("target hostname '{h}' does not match selected domain '{z}'"),
        ));
    };
    validate_cf_subdomain(raw_sub).map_err(|e| {
        CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_subdomain",
            e.to_string(),
        )
    })
}

fn verify_hostname_subdomain_safety_without_dns(
    hostname: &str,
    cfg: &CloudflareRemoteTunnelConfig,
) -> Result<(), CfWireError> {
    if let Some(ref zname) = cfg.zone_name {
        let sub = verify_single_label_subdomain_for_zone(hostname, zname)?;
        if let Some(ref cfg_sub) = cfg.subdomain
            && !cfg_sub.eq_ignore_ascii_case(&sub)
        {
            return Err(CfWireError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_subdomain",
                "configured subdomain does not match target hostname",
            ));
        }
        return Ok(());
    }
    let candidates = candidate_zone_names(hostname);
    let Some(parent_zone) = candidates.first() else {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_subdomain",
            "root apex domain is forbidden; use a dedicated subdomain (e.g. mcp.example.com)",
        ));
    };
    verify_single_label_subdomain_for_zone(hostname, parent_zone)?;
    Ok(())
}

/// Resolve `(zone_id, zone_name)` against active Cloudflare zones and enforce that `hostname`
/// is strictly `<single_valid_non_reserved_subdomain>.<zone_name>`.
fn resolve_and_verify_zone_for_hostname(
    base: &str,
    api_token: &str,
    hostname: &str,
    cfg: &CloudflareRemoteTunnelConfig,
    policy: SsrfPolicy,
) -> Result<(String, String), CfWireError> {
    if let Some(explicit_zid) = cfg
        .zone_id
        .as_deref()
        .map(str::trim)
        .filter(|z| !z.is_empty())
    {
        if !valid_cf_identifier(explicit_zid) {
            return Err(CfWireError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "zone_id contains invalid characters",
            ));
        }
        if let Some(explicit_zname) = cfg
            .zone_name
            .as_deref()
            .map(str::trim)
            .filter(|z| !z.is_empty())
        {
            let clean_zname = validate_cf_zone_name(explicit_zname).map_err(|e| {
                CfWireError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    e.to_string(),
                )
            })?;
            verify_single_label_subdomain_for_zone(hostname, &clean_zname)?;
            // Confirm zone_id & zone_name match on Cloudflare when Zone:Read is available.
            let url = format!(
                "{base}/zones?name={}&status=active",
                percent_encode_query_val(&clean_zname)
            );
            if let Ok(res) = cf_json_request("GET", &url, api_token, None, policy)
                && let Some(arr) = res.as_array()
                && !arr.is_empty()
            {
                let matched = arr.iter().any(|z| {
                    z.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| id == explicit_zid)
                });
                if !matched {
                    return Err(CfWireError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_config",
                        format!("zone_id '{explicit_zid}' does not match domain '{clean_zname}'"),
                    ));
                }
            }
            return Ok((explicit_zid.to_string(), clean_zname));
        }

        // explicit zone_id without zone_name: verify against single-label parent candidate
        verify_hostname_subdomain_safety_without_dns(hostname, cfg)?;
        let parent_zone = candidate_zone_names(hostname)
            .into_iter()
            .next()
            .unwrap_or_default();
        return Ok((explicit_zid.to_string(), parent_zone));
    }

    // Auto-resolve from active Cloudflare zones using the single-label parent domain candidate
    let candidates = if let Some(ref zname) = cfg.zone_name {
        vec![zname.trim().to_ascii_lowercase()]
    } else {
        candidate_zone_names(hostname)
    };
    if candidates.is_empty() {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_subdomain",
            "root apex domain is forbidden; enter a dedicated subdomain and select an active domain",
        ));
    }

    for candidate in candidates {
        let url = format!(
            "{base}/zones?name={}&status=active",
            percent_encode_query_val(&candidate)
        );
        let res = cf_json_request("GET", &url, api_token, None, policy)?;
        if let Some(arr) = res.as_array()
            && let Some(first) = arr.first()
            && let Some(zid) = first.get("id").and_then(Value::as_str)
            && valid_cf_identifier(zid)
        {
            let resolved_name = first
                .get("name")
                .and_then(Value::as_str)
                .and_then(|n| validate_cf_zone_name(n).ok())
                .unwrap_or(candidate);
            verify_single_label_subdomain_for_zone(hostname, &resolved_name)?;
            return Ok((zid.to_string(), resolved_name));
        }
    }

    Err(CfWireError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "cloudflare_zone_not_found",
        format!(
            "no active Cloudflare DNS zone matched '{hostname}'; load and select an authorized domain from your Cloudflare account"
        ),
    ))
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudflareSyncOutcome {
    pub hostname: String,
    pub service_url: String,
    pub account_id: String,
    pub tunnel_id: String,
    pub zone_id: Option<String>,
    pub zone_name: Option<String>,
    pub dns_record_type: &'static str,
    pub dns_action: String,
    pub dns_target: Option<String>,
    pub dns_comment: Option<String>,
    pub effective_dns_ttl: u32,
    pub dns_proxied: bool,
    pub preserved_sibling_rules: usize,
}

#[derive(Debug, Clone)]
pub struct SyncExecutionSpec {
    pub api_base_url: String,
    pub ssrf_policy: SsrfPolicy,
    pub api_token: String,
    pub account_id: String,
    pub tunnel_id: String,
    pub hostname: String,
    pub service_url: String,
    pub cfg: CloudflareRemoteTunnelConfig,
}

fn verify_loopback_service_url(
    service_url: &str,
    cfg: &CloudflareRemoteTunnelConfig,
) -> Result<(), CfWireError> {
    normalize_loopback_origin_host(&cfg.origin_host).map_err(|e| {
        CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin_host",
            e.to_string(),
        )
    })?;
    let lower = service_url.trim().to_ascii_lowercase();
    let allowed_prefixes = [
        "http://127.0.0.1:",
        "https://127.0.0.1:",
        "http://localhost:",
        "https://localhost:",
        "http://[::1]:",
        "https://[::1]:",
    ];
    if !allowed_prefixes.iter().any(|p| lower.starts_with(p)) {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin_host",
            "local origin service URL is locked strictly to loopback (127.0.0.1, localhost, or [::1])",
        ));
    }
    Ok(())
}

pub fn execute_cloudflare_sync(
    spec: &SyncExecutionSpec,
) -> Result<CloudflareSyncOutcome, CfWireError> {
    if !valid_cf_identifier(&spec.account_id) || !valid_cf_identifier(&spec.tunnel_id) {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "account_id or tunnel_id contains invalid characters",
        ));
    }
    verify_loopback_service_url(&spec.service_url, &spec.cfg)?;
    verify_hostname_subdomain_safety_without_dns(&spec.hostname, &spec.cfg)?;

    let base = spec.api_base_url.trim_end_matches('/');

    // 0. Enforce least-privilege API token policy (including account-scoped IAM & Workers probes)
    verify_least_privilege_api_token(
        base,
        &spec.api_token,
        Some(&spec.account_id),
        spec.ssrf_policy,
    )?;

    // 1. Fetch existing remote tunnel configuration
    let cfg_url = format!(
        "{base}/accounts/{}/cfd_tunnel/{}/configurations",
        spec.account_id, spec.tunnel_id
    );
    let current_res = cf_json_request("GET", &cfg_url, &spec.api_token, None, spec.ssrf_policy)?;
    let config_src = current_res
        .get("source")
        .or_else(|| current_res.get("config_src"))
        .and_then(Value::as_str)
        .unwrap_or("cloudflare");
    if config_src.eq_ignore_ascii_case("local") {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tunnel_locally_managed",
            "this Cloudflare Tunnel is locally-managed (config.yml); migrate it to a remotely-managed tunnel in Cloudflare Zero Trust first",
        ));
    }

    // 2. Track whether this exact hostname was already synced by this service previously.
    let owned_by_prev_sync = spec
        .cfg
        .last_synced_hostname
        .as_deref()
        .is_some_and(|prev| prev.eq_ignore_ascii_case(&spec.hostname));

    // 3. Resolve & verify DNS zone + existing DNS record ownership BEFORE mutating ingress
    //    so a DNS conflict never leaves partial ingress changes behind!
    let effective_dns_ttl = if spec.cfg.dns_proxied {
        1
    } else {
        spec.cfg.dns_ttl
    };

    if !spec.cfg.manage_dns {
        if ingress_contains_hostname_rule(current_res.get("config"), &spec.hostname)
            && !owned_by_prev_sync
        {
            return Err(CfWireError::new(
                StatusCode::CONFLICT,
                "external_resource_protected",
                format!(
                    "hostname '{}' is already configured in Cloudflare Tunnel ingress by another application; MCP Studio refuses to overwrite user-owned routes. Choose a dedicated subdomain.",
                    spec.hostname
                ),
            ));
        }
        ensure_tunnel_config_safe_to_mutate(&current_res, owned_by_prev_sync)?;
        let origin_req = build_origin_request_json(&spec.cfg);
        let (merged_cfg, preserved_sibling_rules) = merge_cloudflare_ingress(
            current_res.get("config"),
            &spec.hostname,
            spec.cfg.last_synced_hostname.as_deref(),
            &spec.service_url,
            &origin_req,
        );
        let put_payload = json!({ "config": merged_cfg });
        cf_json_request(
            "PUT",
            &cfg_url,
            &spec.api_token,
            Some(&put_payload),
            spec.ssrf_policy,
        )?;
        return Ok(CloudflareSyncOutcome {
            hostname: spec.hostname.clone(),
            service_url: spec.service_url.clone(),
            account_id: spec.account_id.clone(),
            tunnel_id: spec.tunnel_id.clone(),
            zone_id: spec.cfg.zone_id.clone(),
            zone_name: spec.cfg.zone_name.clone(),
            dns_record_type: "CNAME",
            dns_action: "skipped".to_string(),
            dns_target: None,
            dns_comment: None,
            effective_dns_ttl,
            dns_proxied: spec.cfg.dns_proxied,
            preserved_sibling_rules,
        });
    }

    let (zone_id, zone_name) = resolve_and_verify_zone_for_hostname(
        base,
        &spec.api_token,
        &spec.hostname,
        &spec.cfg,
        spec.ssrf_policy,
    )?;

    let target_cname = format!("{}.cfargotunnel.com", spec.tunnel_id);
    let expected_comment = managed_dns_comment(&spec.cfg.owner_type, &spec.cfg.owner_id);
    let list_dns_url = format!(
        "{base}/zones/{zone_id}/dns_records?name={}",
        percent_encode_query_val(&spec.hostname)
    );
    let records = cf_json_request(
        "GET",
        &list_dns_url,
        &spec.api_token,
        None,
        spec.ssrf_policy,
    )?;
    let arr = records.as_array().cloned().unwrap_or_default();

    let mut existing_owned_cname: Option<(String, String, bool, u32, String)> = None;
    for rec in &arr {
        let rec_name = rec.get("name").and_then(Value::as_str).unwrap_or("");
        if !rec_name.eq_ignore_ascii_case(&spec.hostname) {
            continue;
        }
        let rec_type = rec
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        let rec_content = rec
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let rec_comment = rec
            .get("comment")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        if rec_type != "CNAME" {
            return Err(CfWireError::new(
                StatusCode::CONFLICT,
                "external_resource_protected",
                format!(
                    "an existing {rec_type} DNS record already exists for '{}'; \
                     MCP Studio is locked strictly to dedicated CNAME tunnel records and refuses to modify user DNS records",
                    spec.hostname
                ),
            ));
        }

        let is_owned = rec_comment == expected_comment;
        if !is_owned {
            return Err(CfWireError::new(
                StatusCode::CONFLICT,
                "external_resource_protected",
                format!(
                    "DNS CNAME record for '{}' already exists and is not owned by this MCP Studio service ({}); refusing to overwrite external or manual DNS records. Choose a different subdomain.",
                    spec.hostname, expected_comment
                ),
            ));
        }

        if let Some(id) = rec.get("id").and_then(Value::as_str)
            && valid_cf_identifier(id)
        {
            let proxied = rec.get("proxied").and_then(Value::as_bool).unwrap_or(false);
            let ttl = rec
                .get("ttl")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1);
            existing_owned_cname = Some((id.to_string(), rec_content, proxied, ttl, rec_comment));
            break;
        }
    }

    // 3b. Anti-hijacking ingress ownership check: allow only if previously synced by this service
    //     or its existing DNS CNAME carries this service's ownership comment.
    let has_owned_cname = existing_owned_cname.is_some();
    if ingress_contains_hostname_rule(current_res.get("config"), &spec.hostname)
        && !owned_by_prev_sync
        && !has_owned_cname
    {
        return Err(CfWireError::new(
            StatusCode::CONFLICT,
            "external_resource_protected",
            format!(
                "hostname '{}' is already configured in Cloudflare Tunnel ingress by another application; MCP Studio refuses to overwrite user-owned routes. Choose a dedicated subdomain.",
                spec.hostname
            ),
        ));
    }

    // 4. Both ingress & DNS ownership checks passed -> apply remote ingress update
    ensure_tunnel_config_safe_to_mutate(&current_res, owned_by_prev_sync)?;
    let origin_req = build_origin_request_json(&spec.cfg);
    let (merged_cfg, preserved_sibling_rules) = merge_cloudflare_ingress(
        current_res.get("config"),
        &spec.hostname,
        spec.cfg.last_synced_hostname.as_deref(),
        &spec.service_url,
        &origin_req,
    );
    let put_payload = json!({ "config": merged_cfg });
    cf_json_request(
        "PUT",
        &cfg_url,
        &spec.api_token,
        Some(&put_payload),
        spec.ssrf_policy,
    )?;

    // 5. Upsert locked CNAME -> <tunnel_id>.cfargotunnel.com with MCP Studio ownership comment
    let dns_payload = json!({
        "type": "CNAME",
        "name": spec.hostname,
        "content": target_cname,
        "proxied": spec.cfg.dns_proxied,
        "ttl": effective_dns_ttl,
        "comment": expected_comment,
    });

    let dns_action = if let Some((rec_id, cur_content, cur_proxied, cur_ttl, cur_comment)) =
        existing_owned_cname
    {
        let ttl_matches = if spec.cfg.dns_proxied {
            cur_ttl == 1
        } else {
            cur_ttl == effective_dns_ttl
        };
        if cur_content.eq_ignore_ascii_case(&target_cname)
            && cur_proxied == spec.cfg.dns_proxied
            && ttl_matches
            && cur_comment == expected_comment
        {
            "unchanged".to_string()
        } else {
            let patch_url = format!("{base}/zones/{zone_id}/dns_records/{rec_id}");
            cf_json_request(
                "PATCH",
                &patch_url,
                &spec.api_token,
                Some(&dns_payload),
                spec.ssrf_policy,
            )?;
            "updated".to_string()
        }
    } else {
        let create_url = format!("{base}/zones/{zone_id}/dns_records");
        cf_json_request(
            "POST",
            &create_url,
            &spec.api_token,
            Some(&dns_payload),
            spec.ssrf_policy,
        )?;
        "created".to_string()
    };

    Ok(CloudflareSyncOutcome {
        hostname: spec.hostname.clone(),
        service_url: spec.service_url.clone(),
        account_id: spec.account_id.clone(),
        tunnel_id: spec.tunnel_id.clone(),
        zone_id: Some(zone_id),
        zone_name: Some(zone_name),
        dns_record_type: "CNAME",
        dns_action,
        dns_target: Some(target_cname),
        dns_comment: Some(expected_comment),
        effective_dns_ttl,
        dns_proxied: spec.cfg.dns_proxied,
        preserved_sibling_rules,
    })
}

// ---------------------------------------------------------------- State Resolution (Workspace & Proxy)

struct ResolvedOwnerContext {
    owner_type: &'static str,
    owner_id: String,
    provider: String,
    hostname: Option<String>,
    allows_public_auth: bool,
    cfg: CloudflareRemoteTunnelConfig,
    account_id: Option<String>,
    account_id_source: &'static str,
    tunnel_id: Option<String>,
    tunnel_id_source: &'static str,
    effective_port: Option<u16>,
    effective_service_url: Option<String>,
    has_override_api_token: bool,
    has_global_api_token: bool,
    api_token: Option<String>,
}

impl ResolvedOwnerContext {
    fn api_token_source(&self) -> &'static str {
        if self.has_override_api_token {
            "override"
        } else if self.has_global_api_token {
            "global"
        } else {
            "none"
        }
    }

    fn to_view_json(&self) -> Value {
        let effective_dns_ttl = if self.cfg.dns_proxied {
            1
        } else {
            self.cfg.dns_ttl
        };
        let target_cname = self
            .tunnel_id
            .as_deref()
            .map(|tid| format!("{tid}.cfargotunnel.com"));
        let ready = self.provider == "cloudflare"
            && self.allows_public_auth
            && self.hostname.as_deref().is_some_and(|h| !h.is_empty())
            && self.account_id.is_some()
            && self.tunnel_id.is_some()
            && self.effective_service_url.is_some()
            && self.api_token.is_some();

        json!({
            "config": self.cfg,
            "resolved": {
                "provider": self.provider,
                "hostname": self.hostname,
                "account_id": self.account_id,
                "account_id_source": self.account_id_source,
                "tunnel_id": self.tunnel_id,
                "tunnel_id_source": self.tunnel_id_source,
                "dns_record_type": "CNAME",
                "dns_target_cname": target_cname,
                "managed_dns_comment": managed_dns_comment(self.owner_type, &self.owner_id),
                "effective_port": self.effective_port,
                "effective_service_url": self.effective_service_url,
                "effective_dns_ttl": effective_dns_ttl,
                "has_override_api_token": self.has_override_api_token,
                "has_global_api_token": self.has_global_api_token,
                "api_token_source": self.api_token_source(),
                "allows_public_auth": self.allows_public_auth,
                "ready_to_sync": ready,
            }
        })
    }
}

fn map_storage_err(e: TunnelError) -> ApiError {
    match e {
        TunnelError::InvalidCloudflareRemoteConfig(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        TunnelError::DuplicateDomain => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_domain",
            "selected subdomain and domain is already used by another workspace or proxy",
        ),
        TunnelError::InvalidHostname => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_hostname",
            "composed public hostname is not valid",
        ),
        other => ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            other.to_string(),
        ),
    }
}

fn map_proxy_err(e: ProxyHubError) -> ApiError {
    match e {
        ProxyHubError::DuplicateHostname => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_domain",
            "selected subdomain and domain is already used by another workspace or proxy",
        ),
        ProxyHubError::Invalid(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", msg)
        }
        other => ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            other.to_string(),
        ),
    }
}

fn format_origin_service_url(scheme: &str, host: &str, port: u16) -> String {
    let bracketed = host_bracket(host);
    format!("{scheme}://{bracketed}:{port}")
}

fn resolve_workspace_context(
    state: &SharedState,
    workspace_id: &str,
) -> Result<ResolvedOwnerContext, ApiError> {
    let live_port = state.control.supervisor.actual_port(workspace_id);
    let db = mcp_studio_core::lock(&state.runtime.db);
    let ws = workspaces::get(db.conn(), workspace_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))?;

    let tun_cfg = tunnels::get_config(db.conn(), &ws.id).map_err(map_storage_err)?;
    let provider = tun_cfg
        .as_ref()
        .map(|t| t.provider.clone())
        .unwrap_or_else(|| "none".into());
    let stored_hostname = tun_cfg
        .and_then(|t| t.hostname)
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());

    let allows_public_auth =
        mcp_studio_storage::auth::workspace_allows_public_auth(db.conn(), &ws.id).unwrap_or(false);

    let cfg = tunnels::get_cf_remote_config(db.conn(), CF_REMOTE_OWNER_WORKSPACE, &ws.id)
        .map_err(map_storage_err)?
        .unwrap_or_else(|| {
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, &ws.id)
        });

    let hostname = cfg.composed_hostname().or(stored_hostname);

    let token_extracted = secrets::get_secret(
        db.conn(),
        &state.runtime.master_key.key,
        SecretOwnerType::Tunnel,
        &ws.id,
        TUNNEL_SECRET_NAME,
    )
    .ok()
    .flatten()
    .and_then(|bytes| {
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(extract_ids_from_tunnel_token)
    });

    let global_cf = tunnels::get_cf_global_settings(db.conn()).unwrap_or_default();

    let (account_id, account_id_source) = if let Some(ref a) = global_cf.account_id {
        (Some(a.clone()), "global")
    } else if let Some(ref a) = cfg.account_id {
        (Some(a.clone()), "explicit")
    } else if let Some((ref a, _)) = token_extracted {
        (Some(a.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let (tunnel_id, tunnel_id_source) = if let Some(ref t) = global_cf.tunnel_id {
        (Some(t.clone()), "global")
    } else if let Some(ref t) = cfg.tunnel_id {
        (Some(t.clone()), "explicit")
    } else if let Some((_, ref t)) = token_extracted {
        (Some(t.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let override_tok = secrets::get_secret(
        db.conn(),
        &state.runtime.master_key.key,
        SecretOwnerType::Tunnel,
        &ws.id,
        CF_API_TOKEN_SECRET_NAME,
    )
    .ok()
    .flatten()
    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
    .filter(|s| !s.trim().is_empty());

    let global_tok = secrets::get_secret(
        db.conn(),
        &state.runtime.master_key.key,
        SecretOwnerType::Tunnel,
        CF_GLOBAL_SECRET_OWNER_ID,
        CF_API_TOKEN_SECRET_NAME,
    )
    .ok()
    .flatten()
    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
    .filter(|s| !s.trim().is_empty());

    let has_override_api_token = override_tok.is_some();
    let has_global_api_token = global_tok.is_some();
    let api_token = override_tok.or(global_tok);

    let effective_port = cfg
        .origin_port_override
        .or(live_port)
        .or_else(|| ws.preferred_port.and_then(|p| u16::try_from(p).ok()));
    let effective_service_url =
        effective_port.map(|p| format_origin_service_url(&cfg.origin_scheme, &cfg.origin_host, p));

    Ok(ResolvedOwnerContext {
        owner_type: CF_REMOTE_OWNER_WORKSPACE,
        owner_id: ws.id,
        provider,
        hostname,
        allows_public_auth,
        cfg,
        account_id,
        account_id_source,
        tunnel_id,
        tunnel_id_source,
        effective_port,
        effective_service_url,
        has_override_api_token,
        has_global_api_token,
        api_token,
    })
}

fn resolve_proxy_context(
    state: &SharedState,
    proxy_id: &str,
) -> Result<ResolvedOwnerContext, ApiError> {
    let live_port = state.control.proxy_hub.actual_port(proxy_id);
    let db = mcp_studio_core::lock(&state.runtime.db);
    let px = proxy_repo::get_proxy(db.conn(), proxy_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "proxy instance not found",
            )
        })?;

    let tun = proxy_repo::get_tunnel(db.conn(), &px.id).ok().flatten();
    let provider = tun
        .as_ref()
        .map(|t| t.provider.clone())
        .unwrap_or_else(|| "none".into());
    let stored_hostname = tun
        .as_ref()
        .and_then(|t| t.hostname.as_deref())
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let proxy_tun_id = tun
        .and_then(|t| t.tunnel_id)
        .map(|t| t.trim().to_string())
        .filter(|t| valid_cf_identifier(t));

    let allows_public_auth =
        proxy_repo::proxy_allows_public_tunnel(db.conn(), &px).unwrap_or(false);

    let cfg = tunnels::get_cf_remote_config(db.conn(), CF_REMOTE_OWNER_PROXY, &px.id)
        .map_err(map_storage_err)?
        .unwrap_or_else(|| {
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_PROXY, &px.id)
        });

    let hostname = cfg.composed_hostname().or(stored_hostname);

    let token_extracted = secrets::get_secret(
        db.conn(),
        &state.runtime.master_key.key,
        SecretOwnerType::ProxyInstance,
        &px.id,
        SECRET_TUNNEL_TOKEN,
    )
    .ok()
    .flatten()
    .and_then(|bytes| {
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(extract_ids_from_tunnel_token)
    });

    let global_cf = tunnels::get_cf_global_settings(db.conn()).unwrap_or_default();

    let (account_id, account_id_source) = if let Some(ref a) = global_cf.account_id {
        (Some(a.clone()), "global")
    } else if let Some(ref a) = cfg.account_id {
        (Some(a.clone()), "explicit")
    } else if let Some((ref a, _)) = token_extracted {
        (Some(a.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let (tunnel_id, tunnel_id_source) = if let Some(ref t) = global_cf.tunnel_id {
        (Some(t.clone()), "global")
    } else if let Some(ref t) = cfg.tunnel_id {
        (Some(t.clone()), "explicit")
    } else if let Some(ref pt) = proxy_tun_id {
        (Some(pt.clone()), "proxy_tunnel")
    } else if let Some((_, ref t)) = token_extracted {
        (Some(t.clone()), "tunnel_token")
    } else {
        (None, "missing")
    };

    let override_tok = secrets::get_secret(
        db.conn(),
        &state.runtime.master_key.key,
        SecretOwnerType::ProxyInstance,
        &px.id,
        CF_API_TOKEN_SECRET_NAME,
    )
    .ok()
    .flatten()
    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
    .filter(|s| !s.trim().is_empty());

    let global_tok = secrets::get_secret(
        db.conn(),
        &state.runtime.master_key.key,
        SecretOwnerType::Tunnel,
        CF_GLOBAL_SECRET_OWNER_ID,
        CF_API_TOKEN_SECRET_NAME,
    )
    .ok()
    .flatten()
    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
    .filter(|s| !s.trim().is_empty());

    let has_override_api_token = override_tok.is_some();
    let has_global_api_token = global_tok.is_some();
    let api_token = override_tok.or(global_tok);

    let effective_port = cfg
        .origin_port_override
        .or(live_port)
        .or_else(|| px.preferred_port.and_then(|p| u16::try_from(p).ok()));
    let effective_service_url =
        effective_port.map(|p| format_origin_service_url(&cfg.origin_scheme, &cfg.origin_host, p));

    Ok(ResolvedOwnerContext {
        owner_type: CF_REMOTE_OWNER_PROXY,
        owner_id: px.id,
        provider,
        hostname,
        allows_public_auth,
        cfg,
        account_id,
        account_id_source,
        tunnel_id,
        tunnel_id_source,
        effective_port,
        effective_service_url,
        has_override_api_token,
        has_global_api_token,
        api_token,
    })
}

// ---------------------------------------------------------------- Request Body & Save Helper

#[derive(Debug, Deserialize)]
pub struct CloudflareRemotePutBody {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub subdomain: Option<String>,
    #[serde(default)]
    pub zone_name: Option<String>,
    #[serde(default = "default_scheme")]
    pub origin_scheme: String,
    #[serde(default = "default_origin_host")]
    pub origin_host: String,
    #[serde(default)]
    pub origin_port_override: Option<u16>,
    #[serde(default = "default_true")]
    pub auto_sync_port: bool,
    #[serde(default = "default_true")]
    pub manage_dns: bool,
    #[serde(default = "default_true")]
    pub dns_proxied: bool,
    #[serde(default = "default_ttl")]
    pub dns_ttl: u32,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u32,
    #[serde(default = "default_tls_timeout")]
    pub tls_timeout_secs: u32,
    #[serde(default = "default_tcp_keep_alive")]
    pub tcp_keep_alive_secs: u32,
    #[serde(default = "default_keep_alive_timeout")]
    pub keep_alive_timeout_secs: u32,
    #[serde(default = "default_keep_alive_conns")]
    pub keep_alive_connections: u32,
    #[serde(default)]
    pub http_host_header: Option<String>,
    #[serde(default)]
    pub no_tls_verify: bool,
    #[serde(default)]
    pub no_happy_eyeballs: bool,
    /// Write-only Cloudflare API Token (never returned in GET).
    #[serde(default)]
    pub api_token: Option<String>,
    /// When true, stores `api_token` as the shared instance-global default (`__global__`);
    /// when false, stores it as an owner-specific override.
    #[serde(default = "default_true")]
    pub save_token_as_global: bool,
    #[serde(default)]
    pub clear_override_api_token: bool,
    #[serde(default)]
    pub clear_global_api_token: bool,
}

fn default_scheme() -> String {
    "http".into()
}
fn default_origin_host() -> String {
    "127.0.0.1".into()
}
fn default_true() -> bool {
    true
}
fn default_ttl() -> u32 {
    1
}
fn default_connect_timeout() -> u32 {
    30
}
fn default_tls_timeout() -> u32 {
    10
}
fn default_tcp_keep_alive() -> u32 {
    30
}
fn default_keep_alive_timeout() -> u32 {
    90
}
fn default_keep_alive_conns() -> u32 {
    100
}

fn collect_known_studio_owners(conn: &rusqlite::Connection) -> Vec<KnownStudioOwner> {
    let remote_cfgs = tunnels::list_cf_remote_configs(conn).unwrap_or_default();
    let mut out = Vec::new();
    for c in remote_cfgs {
        let Some(host) = c.composed_hostname().or(c.last_synced_hostname.clone()) else {
            continue;
        };
        let owner_name = if c.owner_type == CF_REMOTE_OWNER_WORKSPACE {
            workspaces::get(conn, &c.owner_id)
                .ok()
                .flatten()
                .map(|w| w.title)
                .unwrap_or_else(|| c.owner_id.clone())
        } else {
            proxy_repo::get_proxy(conn, &c.owner_id)
                .ok()
                .flatten()
                .map(|p| p.slug)
                .unwrap_or_else(|| c.owner_id.clone())
        };
        out.push(KnownStudioOwner {
            owner_type: c.owner_type,
            owner_id: c.owner_id,
            owner_name,
            hostname: host,
        });
    }
    out
}

// Persists remote tunnel settings, AEAD secrets, and audit trail in one validated boundary.
#[allow(clippy::too_many_arguments)]
async fn persist_remote_config_and_secrets(
    state: &SharedState,
    owner_type: &'static str,
    owner_id: &str,
    secret_owner_type: SecretOwnerType,
    existing_ctx: &ResolvedOwnerContext,
    body: &CloudflareRemotePutBody,
    user_id: i64,
    now: i64,
) -> Result<(), ApiError> {
    // Pre-validate subdomain & loopback host before any network call
    let clean_sub = match body.subdomain.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw_sub) => Some(validate_cf_subdomain(raw_sub).map_err(map_storage_err)?),
    };
    let clean_zone = match body.zone_name.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw_zone) => Some(validate_cf_zone_name(raw_zone).map_err(map_storage_err)?),
    };
    normalize_loopback_origin_host(&body.origin_host).map_err(map_storage_err)?;

    let resolved_acc = body
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing_ctx.account_id.clone());
    let resolved_tun = body
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing_ctx.tunnel_id.clone());

    // Verify any newly supplied API Token OUTSIDE the SQLite lock!
    // Over-privileged tokens are rejected BEFORE touching `secrets`.
    let new_token = body
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref tok) = new_token {
        let (api_base, policy) = resolve_cf_endpoint(state);
        let acc_for_probe = resolved_acc.clone();
        let tok_clone = tok.clone();
        tokio::task::spawn_blocking(move || {
            verify_least_privilege_api_token(
                &api_base,
                &tok_clone,
                acc_for_probe.as_deref(),
                policy,
            )
        })
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Cloudflare token verification worker failed",
            )
        })?
        .map_err(CfWireError::into_api_error)?;
    }

    // Immediate rejection when selecting a hostname/zone used externally outside MCP Studio
    if let (Some(sub), Some(zname)) = (clean_sub.as_deref(), clean_zone.as_deref()) {
        let target_host = format!("{sub}.{zname}");
        let effective_tok = new_token.clone().or_else(|| existing_ctx.api_token.clone());
        let known_owners = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            collect_known_studio_owners(db.conn())
        };
        if let Some(tok_for_check) = effective_tok {
            let (api_base, policy) = resolve_cf_endpoint(state);
            let acc_c = resolved_acc.clone();
            let tun_c = resolved_tun.clone();
            let zid_c = body.zone_id.clone();
            let zname_c = zname.to_string();
            let host_c = target_host.clone();
            let otype = owner_type;
            let oid = owner_id.to_string();
            tokio::task::spawn_blocking(move || {
                check_hostname_external_conflict(
                    &api_base,
                    &tok_for_check,
                    acc_c.as_deref(),
                    tun_c.as_deref(),
                    zid_c.as_deref(),
                    &zname_c,
                    &host_c,
                    otype,
                    &oid,
                    &known_owners,
                    policy,
                )
            })
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Cloudflare route ownership check worker failed",
                )
            })?
            .map_err(CfWireError::into_api_error)?;
        }
    }

    let cfg = CloudflareRemoteTunnelConfig {
        owner_type: owner_type.to_string(),
        owner_id: owner_id.to_string(),
        account_id: body.account_id.clone(),
        tunnel_id: body.tunnel_id.clone(),
        zone_id: body.zone_id.clone(),
        subdomain: body.subdomain.clone(),
        zone_name: body.zone_name.clone(),
        origin_scheme: body.origin_scheme.clone(),
        origin_host: body.origin_host.clone(),
        origin_port_override: body.origin_port_override,
        auto_sync_port: body.auto_sync_port,
        manage_dns: body.manage_dns,
        dns_proxied: body.dns_proxied,
        dns_ttl: body.dns_ttl,
        connect_timeout_secs: body.connect_timeout_secs,
        tls_timeout_secs: body.tls_timeout_secs,
        tcp_keep_alive_secs: body.tcp_keep_alive_secs,
        keep_alive_timeout_secs: body.keep_alive_timeout_secs,
        keep_alive_connections: body.keep_alive_connections,
        http_host_header: body.http_host_header.clone(),
        no_tls_verify: body.no_tls_verify,
        no_happy_eyeballs: body.no_happy_eyeballs,
        last_synced_at: None,
        last_synced_service: None,
        last_synced_hostname: None,
        last_sync_status: "never".into(),
        last_sync_error: None,
        updated_at: now,
    };

    let db = mcp_studio_core::lock(&state.runtime.db);
    let saved_cfg =
        tunnels::upsert_cf_remote_config(db.conn(), &cfg, now).map_err(map_storage_err)?;

    // Auto-propagate `[subdomain].[zone_name]` to the owner's primary tunnel hostname
    if let Some(composed) = saved_cfg.composed_hostname() {
        if owner_type == CF_REMOTE_OWNER_WORKSPACE {
            let existing_tun = tunnels::get_config(db.conn(), owner_id).map_err(map_storage_err)?;
            let next_tun = match existing_tun {
                Some(mut t) => {
                    t.provider = "cloudflare".into();
                    t.hostname = Some(composed);
                    t.public_url = None;
                    t.updated_at = now;
                    t
                }
                None => TunnelConfig {
                    workspace_id: owner_id.to_string(),
                    provider: "cloudflare".into(),
                    hostname: Some(composed),
                    public_url: None,
                    command: None,
                    auto_start: false,
                    health_path: "/health".into(),
                    trusted_proxy_cidrs_json: "[]".into(),
                    verify_public_url: false,
                    cf_access_team_domain: None,
                    cf_access_aud: None,
                    cf_access_jwks_url: None,
                    updated_at: now,
                },
            };
            tunnels::upsert_config(db.conn(), &next_tun, now).map_err(map_storage_err)?;
        } else if owner_type == CF_REMOTE_OWNER_PROXY {
            let existing_px_tun = proxy_repo::get_tunnel(db.conn(), owner_id).ok().flatten();
            let tun_id_to_keep = saved_cfg.tunnel_id.as_deref().or_else(|| {
                existing_px_tun
                    .as_ref()
                    .and_then(|t| t.tunnel_id.as_deref())
            });
            proxy_repo::upsert_tunnel(
                db.conn(),
                owner_id,
                "cloudflare",
                Some(&composed),
                tun_id_to_keep,
                now,
            )
            .map_err(map_proxy_err)?;
        }
    }

    if body.clear_override_api_token {
        secrets::delete_secret(
            db.conn(),
            secret_owner_type,
            owner_id,
            CF_API_TOKEN_SECRET_NAME,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret_error",
                "failed to clear override Cloudflare API token",
            )
        })?;
    }
    if body.clear_global_api_token {
        secrets::delete_secret(
            db.conn(),
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret_error",
                "failed to clear global Cloudflare API token",
            )
        })?;
    }

    if let Some(ref raw_tok) = new_token {
        let kv = secrets::current_key_version(db.conn()).unwrap_or(1);
        let (target_owner_type, target_owner_id) = if body.save_token_as_global {
            (SecretOwnerType::Tunnel, CF_GLOBAL_SECRET_OWNER_ID)
        } else {
            (secret_owner_type, owner_id)
        };
        secrets::put_secret(
            db.conn(),
            &state.runtime.master_key.key,
            kv,
            target_owner_type,
            target_owner_id,
            CF_API_TOKEN_SECRET_NAME,
            raw_tok.as_bytes(),
            now,
        )
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret_error",
                "failed to store encrypted Cloudflare API token",
            )
        })?;
    }

    let uid = user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        db.conn(),
        "user",
        Some(&uid),
        "tunnel.cloudflare_remote.update",
        Some(owner_type),
        Some(owner_id),
        now,
    );
    Ok(())
}

fn validate_ready_for_sync(
    ctx: &ResolvedOwnerContext,
    api_base_url: &str,
    ssrf_policy: SsrfPolicy,
) -> Result<SyncExecutionSpec, ApiError> {
    if ctx.provider != "cloudflare" {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_provider",
            "switch Tunnel Provider to 'cloudflare' before syncing to Cloudflare API",
        ));
    }
    if !ctx.allows_public_auth {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "public_requires_auth",
            "public exposure requires bearer/oauth authentication (or passthrough confirmation on proxy)",
        ));
    }
    let hostname = ctx.hostname.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_hostname",
            "enter a dedicated Subdomain and select a Domain first before syncing to Cloudflare",
        )
    })?;
    verify_hostname_subdomain_safety_without_dns(&hostname, &ctx.cfg)
        .map_err(CfWireError::into_api_error)?;
    let api_token = ctx.api_token.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "Cloudflare API Token is not configured yet",
        )
    })?;
    let account_id = ctx.account_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_account_id",
            "Cloudflare Account ID could not be resolved; paste a TUNNEL_TOKEN or enter Account ID explicitly",
        )
    })?;
    let tunnel_id = ctx.tunnel_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_tunnel_id",
            "Cloudflare Tunnel ID could not be resolved; paste a TUNNEL_TOKEN or enter Tunnel ID explicitly",
        )
    })?;
    let service_url = ctx.effective_service_url.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing_origin_port",
            "no active or preferred listener port is set yet; start the listener or enter a Port Override",
        )
    })?;
    verify_loopback_service_url(&service_url, &ctx.cfg).map_err(CfWireError::into_api_error)?;

    Ok(SyncExecutionSpec {
        api_base_url: api_base_url.to_string(),
        ssrf_policy,
        api_token,
        account_id,
        tunnel_id,
        hostname,
        service_url,
        cfg: ctx.cfg.clone(),
    })
}

async fn run_sync_and_record(
    state: &SharedState,
    ctx: ResolvedOwnerContext,
    api_base_url: &str,
    ssrf_policy: SsrfPolicy,
    actor_user_id: Option<i64>,
) -> Result<CloudflareSyncOutcome, ApiError> {
    let spec = validate_ready_for_sync(&ctx, api_base_url, ssrf_policy)?;
    let owner_type = ctx.owner_type;
    let owner_id = ctx.owner_id.clone();

    let sync_res = tokio::task::spawn_blocking(move || execute_cloudflare_sync(&spec))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Cloudflare sync background worker failed",
            )
        })?;

    let finished_now = now_ms();
    match sync_res {
        Ok(outcome) => {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = tunnels::record_cf_remote_sync_outcome(
                db.conn(),
                owner_type,
                &owner_id,
                outcome.zone_id.as_deref(),
                "synced",
                Some(&outcome.service_url),
                Some(&outcome.hostname),
                None,
                finished_now,
            ) {
                state.control.logger.warn(
                    "failed to persist Cloudflare sync outcome",
                    &[field("owner_id", &owner_id), field("error", &e.to_string())],
                );
            }
            let actor_type = if actor_user_id.is_some() {
                "user"
            } else {
                "system"
            };
            let uid_str = actor_user_id.map(|u| u.to_string());
            audit_conn_target(
                &state.control.logger,
                db.conn(),
                actor_type,
                uid_str.as_deref(),
                "tunnel.cloudflare_remote.sync",
                Some(owner_type),
                Some(&owner_id),
                finished_now,
            );
            Ok(outcome)
        }
        Err(wire_err) => {
            let db = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = tunnels::record_cf_remote_sync_outcome(
                db.conn(),
                owner_type,
                &owner_id,
                None,
                "error",
                None,
                None,
                Some(&wire_err.message),
                finished_now,
            ) {
                state.control.logger.warn(
                    "failed to persist Cloudflare sync error outcome",
                    &[field("owner_id", &owner_id), field("error", &e.to_string())],
                );
            }
            Err(wire_err.into_api_error())
        }
    }
}

async fn list_zones_for_context(
    state: &SharedState,
    ctx: &ResolvedOwnerContext,
) -> Result<(Vec<CloudflareZoneOption>, Vec<CloudflareDiscoveredRoute>), ApiError> {
    let api_token = ctx.api_token.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "save a least-privilege Cloudflare API Token first to load your authorized domains",
        )
    })?;
    let account_id = ctx.account_id.clone();
    let tunnel_id = ctx.tunnel_id.clone();
    let owner_type = ctx.owner_type;
    let owner_id = ctx.owner_id.clone();
    let known_owners = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        collect_known_studio_owners(db.conn())
    };
    let (api_base, policy) = resolve_cf_endpoint(state);
    tokio::task::spawn_blocking(move || {
        fetch_zones_and_routes_inventory(
            &api_base,
            &api_token,
            account_id.as_deref(),
            tunnel_id.as_deref(),
            owner_type,
            &owner_id,
            &known_owners,
            policy,
        )
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Cloudflare zone listing worker failed",
        )
    })?
    .map_err(CfWireError::into_api_error)
}

// ---------------------------------------------------------------- Live Port Auto-Sync Hooks (T-36.3)

pub fn maybe_spawn_auto_sync_workspace_port(
    state: SharedState,
    workspace_id: String,
    actual_port: u16,
) {
    let (api_base, policy) = resolve_cf_endpoint(&state);
    maybe_spawn_auto_sync_workspace_port_with_endpoint(
        state,
        workspace_id,
        actual_port,
        &api_base,
        policy,
    );
}

pub(crate) fn maybe_spawn_auto_sync_workspace_port_with_endpoint(
    state: SharedState,
    workspace_id: String,
    actual_port: u16,
    api_base: &str,
    policy: SsrfPolicy,
) {
    let Ok(mut ctx) = resolve_workspace_context(&state, &workspace_id) else {
        return;
    };
    if ctx.provider != "cloudflare"
        || !ctx.cfg.auto_sync_port
        || ctx.cfg.origin_port_override.is_some()
        || !ctx.allows_public_auth
        || ctx.api_token.is_none()
        || ctx.account_id.is_none()
        || ctx.tunnel_id.is_none()
    {
        return;
    }
    let Some(ref hostname) = ctx.hostname else {
        return;
    };
    let desired_service =
        format_origin_service_url(&ctx.cfg.origin_scheme, &ctx.cfg.origin_host, actual_port);
    if ctx.cfg.last_sync_status == "synced"
        && ctx.cfg.last_synced_service.as_deref() == Some(desired_service.as_str())
        && ctx.cfg.last_synced_hostname.as_deref() == Some(hostname.as_str())
    {
        return;
    }
    ctx.effective_port = Some(actual_port);
    ctx.effective_service_url = Some(desired_service);
    let base_owned = api_base.to_string();
    tokio::spawn(async move {
        if let Err(e) = run_sync_and_record(&state, ctx, &base_owned, policy, None).await {
            state.control.logger.warn(
                "auto-sync of workspace port to Cloudflare Tunnel failed",
                &[
                    field("workspace_id", &workspace_id),
                    field("code", e.code()),
                    field("error", e.message()),
                ],
            );
        }
    });
}

pub fn maybe_spawn_auto_sync_proxy_port(state: SharedState, proxy_id: String, actual_port: u16) {
    let Ok(mut ctx) = resolve_proxy_context(&state, &proxy_id) else {
        return;
    };
    if ctx.provider != "cloudflare"
        || !ctx.cfg.auto_sync_port
        || ctx.cfg.origin_port_override.is_some()
        || !ctx.allows_public_auth
        || ctx.api_token.is_none()
        || ctx.account_id.is_none()
        || ctx.tunnel_id.is_none()
    {
        return;
    }
    let Some(ref hostname) = ctx.hostname else {
        return;
    };
    let desired_service =
        format_origin_service_url(&ctx.cfg.origin_scheme, &ctx.cfg.origin_host, actual_port);
    if ctx.cfg.last_sync_status == "synced"
        && ctx.cfg.last_synced_service.as_deref() == Some(desired_service.as_str())
        && ctx.cfg.last_synced_hostname.as_deref() == Some(hostname.as_str())
    {
        return;
    }
    ctx.effective_port = Some(actual_port);
    ctx.effective_service_url = Some(desired_service);
    let (api_base, policy) = resolve_cf_endpoint(&state);
    tokio::spawn(async move {
        if let Err(e) = run_sync_and_record(&state, ctx, &api_base, policy, None).await {
            state.control.logger.warn(
                "auto-sync of proxy port to Cloudflare Tunnel failed",
                &[
                    field("proxy_id", &proxy_id),
                    field("code", e.code()),
                    field("error", e.message()),
                ],
            );
        }
    });
}

// ---------------------------------------------------------------- Global Cloudflare Settings

#[derive(Debug, Deserialize)]
pub struct CloudflareGlobalPutBody {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub clear_api_token: bool,
}

fn verify_tunnel_config_access(
    api_base_url: &str,
    api_token: &str,
    account_id: &str,
    tunnel_id: &str,
    policy: SsrfPolicy,
) -> Result<(), CfWireError> {
    let base = api_base_url.trim_end_matches('/');
    let cfg_url = format!("{base}/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations");
    let current_res = cf_json_request("GET", &cfg_url, api_token, None, policy)?;
    let config_src = current_res
        .get("source")
        .or_else(|| current_res.get("config_src"))
        .and_then(Value::as_str)
        .unwrap_or("cloudflare");
    if config_src.eq_ignore_ascii_case("local") {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tunnel_locally_managed",
            "this Cloudflare Tunnel is locally-managed (config.yml); migrate it to a remotely-managed tunnel in Cloudflare Zero Trust first",
        ));
    }
    Ok(())
}

fn probe_global_cf_status(
    api_base_url: &str,
    api_token: Option<&str>,
    account_id: Option<&str>,
    tunnel_id: Option<&str>,
    policy: SsrfPolicy,
) -> Value {
    let Some(tok) = api_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return json!({
            "state": "not_configured",
            "code": null,
            "summary": "Token not set",
            "reason": "Paste a scoped Cloudflare API Token (Account -> Cloudflare Tunnel: Edit, Zone -> Zone: Read, Zone -> DNS: Edit) to enable tunnel and DNS sync.",
            "checks": {
                "token_active": false,
                "least_privilege": false,
                "tunnel_access": "unchecked",
            }
        });
    };

    if let Err(err) = verify_least_privilege_api_token(api_base_url, tok, account_id, policy) {
        let is_overpriv = err.code == "overprivileged_api_token";
        return json!({
            "state": if is_overpriv { "overprivileged" } else { "auth_error" },
            "code": err.code,
            "summary": if is_overpriv { "Rejected: Overprivileged Token" } else { "Token Rejected" },
            "reason": err.message,
            "checks": {
                "token_active": is_overpriv,
                "least_privilege": false,
                "tunnel_access": "unchecked",
            }
        });
    }

    match (
        account_id.map(str::trim).filter(|s| !s.is_empty()),
        tunnel_id.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(acc), Some(tun)) => {
            match verify_tunnel_config_access(api_base_url, tok, acc, tun, policy) {
                Ok(()) => json!({
                    "state": "verified",
                    "code": null,
                    "summary": "Verified & Ready",
                    "reason": "API Token is active, strictly least-privilege, and authorized to manage this Cloudflare Tunnel.",
                    "checks": {
                        "token_active": true,
                        "least_privilege": true,
                        "tunnel_access": "verified",
                    }
                }),
                Err(err) => json!({
                    "state": "auth_error",
                    "code": err.code,
                    "summary": "Tunnel Access Rejected",
                    "reason": err.message,
                    "checks": {
                        "token_active": true,
                        "least_privilege": true,
                        "tunnel_access": "failed",
                    }
                }),
            }
        }
        _ => json!({
            "state": "partial",
            "code": "missing_ids",
            "summary": "Token Active (Set Account & Tunnel ID)",
            "reason": "Token passed active & least-privilege checks. Enter both Account ID and Tunnel ID to verify tunnel access.",
            "checks": {
                "token_active": true,
                "least_privilege": true,
                "tunnel_access": "unchecked",
            }
        }),
    }
}

async fn build_global_cf_status_payload(state: &SharedState) -> Result<Value, ApiError> {
    let (global, raw_token, sync_targets) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let global = tunnels::get_cf_global_settings(db.conn()).map_err(map_storage_err)?;
        let raw_token = secrets::get_secret(
            db.conn(),
            &state.runtime.master_key.key,
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
        )
        .ok()
        .flatten()
        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
        .filter(|s| !s.trim().is_empty());

        let remote_cfgs = tunnels::list_cf_remote_configs(db.conn()).unwrap_or_default();
        let mut targets = Vec::with_capacity(remote_cfgs.len());
        for c in remote_cfgs {
            let (owner_name, provider) = if c.owner_type == CF_REMOTE_OWNER_WORKSPACE {
                let title = workspaces::get(db.conn(), &c.owner_id)
                    .ok()
                    .flatten()
                    .map(|w| w.title)
                    .unwrap_or_else(|| c.owner_id.clone());
                let prov = tunnels::get_config(db.conn(), &c.owner_id)
                    .ok()
                    .flatten()
                    .map(|t| t.provider)
                    .unwrap_or_else(|| "none".into());
                (title, prov)
            } else {
                let slug = proxy_repo::get_proxy(db.conn(), &c.owner_id)
                    .ok()
                    .flatten()
                    .map(|p| p.slug)
                    .unwrap_or_else(|| c.owner_id.clone());
                let prov = proxy_repo::get_tunnel(db.conn(), &c.owner_id)
                    .ok()
                    .flatten()
                    .map(|t| t.provider)
                    .unwrap_or_else(|| "none".into());
                (slug, prov)
            };
            targets.push(json!({
                "owner_type": c.owner_type,
                "owner_id": c.owner_id,
                "owner_name": owner_name,
                "provider": provider,
                "hostname": c.composed_hostname().or(c.last_synced_hostname.clone()),
                "last_sync_status": c.last_sync_status,
                "last_synced_service": c.last_synced_service,
                "last_synced_hostname": c.last_synced_hostname,
                "last_sync_error": c.last_sync_error,
                "last_synced_at": c.last_synced_at,
            }));
        }
        (global, raw_token, targets)
    };

    let has_api_token = raw_token.is_some();
    let (api_base, policy) = resolve_cf_endpoint(state);
    let acc_clone = global.account_id.clone();
    let tun_clone = global.tunnel_id.clone();
    let verification = tokio::task::spawn_blocking(move || {
        probe_global_cf_status(
            &api_base,
            raw_token.as_deref(),
            acc_clone.as_deref(),
            tun_clone.as_deref(),
            policy,
        )
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Cloudflare status verification worker failed",
        )
    })?;

    Ok(json!({
        "account_id": global.account_id,
        "tunnel_id": global.tunnel_id,
        "has_api_token": has_api_token,
        "updated_at": global.updated_at,
        "verification": verification,
        "sync_targets": sync_targets,
    }))
}

/// `GET /api/v1/system/cloudflare`
pub async fn global_cf_settings_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let data = build_global_cf_status_payload(&state).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `POST /api/v1/system/cloudflare/verify`
pub async fn global_cf_settings_verify(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let data = build_global_cf_status_payload(&state).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `PUT /api/v1/system/cloudflare`
pub async fn global_cf_settings_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloudflareGlobalPutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let clean_acc = body
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_tun = body
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let new_token = body
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let existing_token = if new_token.is_none() && !body.clear_api_token {
        let db = mcp_studio_core::lock(&state.runtime.db);
        secrets::get_secret(
            db.conn(),
            &state.runtime.master_key.key,
            SecretOwnerType::Tunnel,
            CF_GLOBAL_SECRET_OWNER_ID,
            CF_API_TOKEN_SECRET_NAME,
        )
        .ok()
        .flatten()
        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
    } else {
        None
    };

    let effective_token = new_token.clone().or(existing_token);
    if let Some(tok_to_check) = effective_token {
        let (api_base, policy) = resolve_cf_endpoint(&state);
        let acc_probe = clean_acc.clone();
        let tun_probe = clean_tun.clone();
        tokio::task::spawn_blocking(move || -> Result<(), CfWireError> {
            verify_least_privilege_api_token(
                &api_base,
                &tok_to_check,
                acc_probe.as_deref(),
                policy,
            )?;
            if let (Some(acc), Some(tun)) = (acc_probe.as_deref(), tun_probe.as_deref()) {
                verify_tunnel_config_access(&api_base, &tok_to_check, acc, tun, policy)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Cloudflare token verification worker failed",
            )
        })?
        .map_err(CfWireError::into_api_error)?;
    }

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        tunnels::upsert_cf_global_settings(
            db.conn(),
            clean_acc.as_deref(),
            clean_tun.as_deref(),
            now,
        )
        .map_err(map_storage_err)?;

        if body.clear_api_token {
            secrets::delete_secret(
                db.conn(),
                SecretOwnerType::Tunnel,
                CF_GLOBAL_SECRET_OWNER_ID,
                CF_API_TOKEN_SECRET_NAME,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to clear global Cloudflare API token",
                )
            })?;
        }
        if let Some(ref raw_tok) = new_token {
            let kv = secrets::current_key_version(db.conn()).unwrap_or(1);
            secrets::put_secret(
                db.conn(),
                &state.runtime.master_key.key,
                kv,
                SecretOwnerType::Tunnel,
                CF_GLOBAL_SECRET_OWNER_ID,
                CF_API_TOKEN_SECRET_NAME,
                raw_tok.as_bytes(),
                now,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to store encrypted global Cloudflare API token",
                )
            })?;
        }

        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "tunnel.cloudflare_global.update",
            Some("system"),
            Some(CF_GLOBAL_SECRET_OWNER_ID),
            now,
        );
    }

    let data = build_global_cf_status_payload(&state).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

// ---------------------------------------------------------------- HTTP Handlers (Workspaces & Proxies)

/// `GET /api/v1/workspaces/{id}/tunnel/cloudflare`
pub async fn workspace_cf_remote_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_workspace_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `GET /api/v1/workspaces/{id}/tunnel/cloudflare/zones`
pub async fn workspace_cf_remote_zones(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_workspace_context(&state, &id)?;
    let (zones, routes) = list_zones_for_context(&state, &ctx).await?;
    Ok(Json(json!({ "data": { "zones": zones, "routes": routes } })).into_response())
}

/// `PUT /api/v1/workspaces/{id}/tunnel/cloudflare`
pub async fn workspace_cf_remote_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloudflareRemotePutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let existing_ctx = resolve_workspace_context(&state, &id)?;
    persist_remote_config_and_secrets(
        &state,
        CF_REMOTE_OWNER_WORKSPACE,
        &id,
        SecretOwnerType::Tunnel,
        &existing_ctx,
        &body,
        auth.user_id,
        now,
    )
    .await?;
    let ctx = resolve_workspace_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `POST /api/v1/workspaces/{id}/tunnel/cloudflare/sync`
pub async fn workspace_cf_remote_sync(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_workspace_context(&state, &id)?;
    let (api_base, policy) = resolve_cf_endpoint(&state);
    let outcome = run_sync_and_record(&state, ctx, &api_base, policy, Some(auth.user_id)).await?;
    let refreshed = resolve_workspace_context(&state, &id)?;
    Ok(Json(json!({
        "data": {
            "sync": outcome,
            "remote": refreshed.to_view_json(),
        }
    }))
    .into_response())
}

/// `GET /api/v1/proxies/{id}/tunnel/cloudflare`
pub async fn proxy_cf_remote_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_proxy_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `GET /api/v1/proxies/{id}/tunnel/cloudflare/zones`
pub async fn proxy_cf_remote_zones(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    session_from(&state, &headers, now_ms())?;
    let ctx = resolve_proxy_context(&state, &id)?;
    let (zones, routes) = list_zones_for_context(&state, &ctx).await?;
    Ok(Json(json!({ "data": { "zones": zones, "routes": routes } })).into_response())
}

/// `PUT /api/v1/proxies/{id}/tunnel/cloudflare`
pub async fn proxy_cf_remote_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloudflareRemotePutBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let existing_ctx = resolve_proxy_context(&state, &id)?;
    persist_remote_config_and_secrets(
        &state,
        CF_REMOTE_OWNER_PROXY,
        &id,
        SecretOwnerType::ProxyInstance,
        &existing_ctx,
        &body,
        auth.user_id,
        now,
    )
    .await?;
    let ctx = resolve_proxy_context(&state, &id)?;
    Ok(Json(json!({ "data": ctx.to_view_json() })).into_response())
}

/// `POST /api/v1/proxies/{id}/tunnel/cloudflare/sync`
pub async fn proxy_cf_remote_sync(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_proxy_context(&state, &id)?;
    let (api_base, policy) = resolve_cf_endpoint(&state);
    let outcome = run_sync_and_record(&state, ctx, &api_base, policy, Some(auth.user_id)).await?;
    let refreshed = resolve_proxy_context(&state, &id)?;
    Ok(Json(json!({
        "data": {
            "sync": outcome,
            "remote": refreshed.to_view_json(),
        }
    }))
    .into_response())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CloudflareCleanupOutcome {
    pub hostname: String,
    pub ingress_action: String,
    pub dns_action: String,
    pub preserved_sibling_rules: usize,
}

#[derive(Debug, Clone)]
pub struct CleanupExecutionSpec {
    pub api_base_url: String,
    pub api_token: String,
    pub account_id: Option<String>,
    pub tunnel_id: Option<String>,
    pub zone_id: Option<String>,
    pub hostname: String,
    pub expected_dns_comment: String,
    pub manage_dns: bool,
    pub ssrf_policy: SsrfPolicy,
}

#[derive(Debug, Deserialize)]
pub struct CleanupOrphanRouteBody {
    pub hostname: String,
    #[serde(default)]
    pub zone_id: Option<String>,
}

fn find_matching_zone_id(
    api_base_url: &str,
    api_token: &str,
    account_id: Option<&str>,
    preferred_zone_id: Option<&str>,
    hostname: &str,
    policy: SsrfPolicy,
) -> Result<Option<String>, CfWireError> {
    if let Some(zid) = preferred_zone_id
        .map(str::trim)
        .filter(|z| valid_cf_identifier(z))
    {
        return Ok(Some(zid.to_string()));
    }
    let zones = fetch_authorized_zones(api_base_url, api_token, account_id, policy)?;
    let matched = zones
        .into_iter()
        .filter(|z| hostname == z.name || hostname.ends_with(&format!(".{}", z.name)))
        .max_by_key(|z| z.name.len())
        .map(|z| z.id);
    Ok(matched)
}

/// Remove a managed Cloudflare Tunnel ingress rule and its owned DNS CNAME record.
///
/// Anti-hijacking guarantee:
/// - DNS records are deleted ONLY when `type == "CNAME"` AND `comment` exactly matches
///   `spec.expected_dns_comment` (`managed-by:mcp-studio:<owner_type>:<owner_id>`).
/// - If a conflicting DNS record exists that is NOT owned by `expected_dns_comment`, both
///   DNS deletion and ingress removal are skipped (`skipped_unowned`).
pub fn execute_cloudflare_cleanup(
    spec: &CleanupExecutionSpec,
) -> Result<CloudflareCleanupOutcome, CfWireError> {
    let hostname = spec.hostname.trim().trim_matches('.').to_ascii_lowercase();
    if hostname.is_empty() {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "hostname is required for Cloudflare cleanup",
        ));
    }

    let base = spec.api_base_url.trim_end_matches('/');

    // 1. Check & delete owned DNS CNAME record first so we never mutate tunnel ingress
    //    if another application owns the DNS record for this hostname.
    let dns_action = if !spec.manage_dns {
        "skipped".to_string()
    } else if let Some(zone_id) = find_matching_zone_id(
        base,
        &spec.api_token,
        spec.account_id.as_deref(),
        spec.zone_id.as_deref(),
        &hostname,
        spec.ssrf_policy,
    )? {
        let list_dns_url = format!(
            "{base}/zones/{zone_id}/dns_records?name={}",
            percent_encode_query_val(&hostname)
        );
        let records = cf_json_request(
            "GET",
            &list_dns_url,
            &spec.api_token,
            None,
            spec.ssrf_policy,
        )?;
        let arr = records.as_array().cloned().unwrap_or_default();

        let mut saw_matching_host = false;
        let mut owned_rec_id: Option<String> = None;
        for rec in &arr {
            let rec_name = rec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .trim_matches('.');
            if !rec_name.eq_ignore_ascii_case(&hostname) {
                continue;
            }
            saw_matching_host = true;
            let rec_type = rec
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            let rec_comment = rec
                .get("comment")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if rec_type == "CNAME"
                && rec_comment == spec.expected_dns_comment
                && let Some(id) = rec.get("id").and_then(Value::as_str)
                && valid_cf_identifier(id)
            {
                owned_rec_id = Some(id.to_string());
                break;
            }
        }

        if let Some(rec_id) = owned_rec_id {
            let del_url = format!("{base}/zones/{zone_id}/dns_records/{rec_id}");
            cf_json_request("DELETE", &del_url, &spec.api_token, None, spec.ssrf_policy)?;
            "deleted".to_string()
        } else if saw_matching_host {
            "skipped_unowned".to_string()
        } else {
            "not_found".to_string()
        }
    } else {
        "zone_not_found".to_string()
    };

    // 2. Remove tunnel ingress rule ONLY when DNS ownership was positively verified and deleted.
    let mut preserved_sibling_rules = 0usize;
    let ingress_action = if dns_action != "deleted" {
        if dns_action == "skipped_unowned" {
            "skipped_unowned".to_string()
        } else {
            "skipped_unverified_dns".to_string()
        }
    } else if let (Some(acc), Some(tun)) = (
        spec.account_id
            .as_deref()
            .map(str::trim)
            .filter(|a| valid_cf_identifier(a)),
        spec.tunnel_id
            .as_deref()
            .map(str::trim)
            .filter(|t| valid_cf_identifier(t)),
    ) {
        let cfg_url = format!("{base}/accounts/{acc}/cfd_tunnel/{tun}/configurations");
        let current_res =
            cf_json_request("GET", &cfg_url, &spec.api_token, None, spec.ssrf_policy)?;
        let config_src = current_res
            .get("source")
            .or_else(|| current_res.get("config_src"))
            .and_then(Value::as_str)
            .unwrap_or("cloudflare");
        if config_src.eq_ignore_ascii_case("local") {
            "skipped_local".to_string()
        } else {
            ensure_tunnel_config_safe_to_mutate(&current_res, true)?;
            let (updated_cfg, removed_count, siblings) =
                remove_cloudflare_ingress_rule(current_res.get("config"), &hostname);
            preserved_sibling_rules = siblings;
            if removed_count > 0 {
                let put_payload = json!({ "config": updated_cfg });
                cf_json_request(
                    "PUT",
                    &cfg_url,
                    &spec.api_token,
                    Some(&put_payload),
                    spec.ssrf_policy,
                )?;
                "removed".to_string()
            } else {
                "not_found".to_string()
            }
        }
    } else {
        "skipped_no_tunnel".to_string()
    };

    Ok(CloudflareCleanupOutcome {
        hostname,
        ingress_action,
        dns_action,
        preserved_sibling_rules,
    })
}

/// Snapshot the remote Cloudflare state for a proxy BEFORE local SQLite deletion removes
/// `cloudflare_remote_tunnel_config` and per-proxy secrets. Returns `None` if the proxy
/// never synced a remote Cloudflare hostname or has no API token configured.
pub fn prepare_proxy_cloudflare_cleanup(
    state: &SharedState,
    proxy_id: &str,
) -> Option<CleanupExecutionSpec> {
    let ctx = resolve_proxy_context(state, proxy_id).ok()?;
    let hostname = ctx
        .cfg
        .last_synced_hostname
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())?
        .to_ascii_lowercase();
    let api_token = ctx.api_token?;
    let (api_base_url, ssrf_policy) = resolve_cf_endpoint(state);
    Some(CleanupExecutionSpec {
        api_base_url,
        api_token,
        account_id: ctx.account_id,
        tunnel_id: ctx.tunnel_id,
        zone_id: ctx.cfg.zone_id,
        hostname,
        expected_dns_comment: managed_dns_comment(CF_REMOTE_OWNER_PROXY, &ctx.owner_id),
        manage_dns: ctx.cfg.manage_dns,
        ssrf_policy,
    })
}

/// Execute best-effort Cloudflare remote cleanup after local proxy deletion.
/// Failures are logged and surfaced in the returned JSON object without blocking deletion.
pub async fn run_proxy_cloudflare_cleanup(
    state: &SharedState,
    proxy_id: &str,
    spec: CleanupExecutionSpec,
) -> Value {
    let hostname = spec.hostname.clone();
    let res = tokio::task::spawn_blocking(move || execute_cloudflare_cleanup(&spec)).await;
    match res {
        Ok(Ok(outcome)) => {
            state.control.logger.info(
                "proxy cloudflare remote cleanup completed",
                &[
                    field("proxy_id", proxy_id),
                    field("hostname", &outcome.hostname),
                    field("ingress_action", &outcome.ingress_action),
                    field("dns_action", &outcome.dns_action),
                ],
            );
            json!({
                "status": "ok",
                "hostname": outcome.hostname,
                "ingress_action": outcome.ingress_action,
                "dns_action": outcome.dns_action,
                "preserved_sibling_rules": outcome.preserved_sibling_rules,
            })
        }
        Ok(Err(cf_err)) => {
            state.control.logger.warn(
                "proxy cloudflare remote cleanup failed",
                &[
                    field("proxy_id", proxy_id),
                    field("hostname", &hostname),
                    field("code", cf_err.code),
                    field("error", &cf_err.message),
                ],
            );
            json!({
                "status": "error",
                "hostname": hostname,
                "code": cf_err.code,
                "message": cf_err.message,
            })
        }
        Err(join_err) => {
            state.control.logger.warn(
                "proxy cloudflare remote cleanup worker failed",
                &[
                    field("proxy_id", proxy_id),
                    field("hostname", &hostname),
                    field("error", &join_err.to_string()),
                ],
            );
            json!({
                "status": "error",
                "hostname": hostname,
                "code": "internal_error",
                "message": "Cloudflare cleanup worker failed",
            })
        }
    }
}

async fn cleanup_orphan_for_context(
    state: &SharedState,
    ctx: &ResolvedOwnerContext,
    body: CleanupOrphanRouteBody,
    actor_user_id: i64,
) -> Result<CloudflareCleanupOutcome, ApiError> {
    let hostname = body.hostname.trim().trim_matches('.').to_ascii_lowercase();
    if hostname.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "hostname is required",
        ));
    }
    let api_token = ctx.api_token.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_missing",
            "save a least-privilege Cloudflare API Token first to clean up orphaned routes",
        )
    })?;
    let known_owners = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        collect_known_studio_owners(db.conn())
    };
    let (api_base, policy) = resolve_cf_endpoint(state);
    let account_id = ctx.account_id.clone();
    let tunnel_id = ctx.tunnel_id.clone();
    let preferred_zone_id = body.zone_id.clone();
    let self_comment = managed_dns_comment(ctx.owner_type, &ctx.owner_id);
    let hostname_bg = hostname.clone();

    let outcome = tokio::task::spawn_blocking(move || -> Result<CloudflareCleanupOutcome, CfWireError> {
        let base = api_base.trim_end_matches('/');
        let zone_id = find_matching_zone_id(
            base,
            &api_token,
            account_id.as_deref(),
            preferred_zone_id.as_deref(),
            &hostname_bg,
            policy,
        )?
        .ok_or_else(|| {
            CfWireError::new(
                StatusCode::NOT_FOUND,
                "zone_not_found",
                format!("no authorized Cloudflare zone matches '{hostname_bg}'"),
            )
        })?;

        let list_dns_url = format!(
            "{base}/zones/{zone_id}/dns_records?name={}",
            percent_encode_query_val(&hostname_bg)
        );
        let records = cf_json_request("GET", &list_dns_url, &api_token, None, policy)?;
        let arr = records.as_array().cloned().unwrap_or_default();

        let mut verified_orphan_comment: Option<String> = None;
        for rec in &arr {
            let rec_name = rec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .trim_matches('.');
            if !rec_name.eq_ignore_ascii_case(&hostname_bg) {
                continue;
            }
            let rec_type = rec
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if rec_type != "CNAME" {
                continue;
            }
            let rec_comment = rec
                .get("comment")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if rec_comment == self_comment {
                continue;
            }
            let Some(rest) = rec_comment.strip_prefix("managed-by:mcp-studio:") else {
                continue;
            };
            let is_active_owner = known_owners
                .iter()
                .any(|k| format!("{}:{}", k.owner_type, k.owner_id) == rest);
            if !is_active_owner {
                verified_orphan_comment = Some(rec_comment.to_string());
                break;
            }
        }

        let Some(orphan_comment) = verified_orphan_comment else {
            return Err(CfWireError::new(
                StatusCode::CONFLICT,
                "route_not_orphan",
                format!(
                    "'{hostname_bg}' is not an orphaned MCP Studio route (it may be external or still owned by an active workspace/proxy)"
                ),
            ));
        };

        let spec = CleanupExecutionSpec {
            api_base_url: api_base,
            api_token,
            account_id,
            tunnel_id,
            zone_id: Some(zone_id),
            hostname: hostname_bg,
            expected_dns_comment: orphan_comment,
            manage_dns: true,
            ssrf_policy: policy,
        };
        execute_cloudflare_cleanup(&spec)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Cloudflare orphan cleanup worker failed",
        )
    })?
    .map_err(CfWireError::into_api_error)?;

    let db = mcp_studio_core::lock(&state.runtime.db);
    let uid_str = actor_user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        db.conn(),
        "user",
        Some(uid_str.as_str()),
        "tunnel.cloudflare_remote.cleanup_orphan",
        Some(ctx.owner_type),
        Some(&ctx.owner_id),
        now_ms(),
    );

    Ok(outcome)
}

/// `POST /api/v1/workspaces/{id}/tunnel/cloudflare/cleanup-orphan`
pub async fn workspace_cf_remote_cleanup_orphan(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CleanupOrphanRouteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_workspace_context(&state, &id)?;
    let outcome = cleanup_orphan_for_context(&state, &ctx, body, auth.user_id).await?;
    Ok(Json(json!({ "data": outcome })).into_response())
}

/// `POST /api/v1/proxies/{id}/tunnel/cloudflare/cleanup-orphan`
pub async fn proxy_cf_remote_cleanup_orphan(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CleanupOrphanRouteBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ctx = resolve_proxy_context(&state, &id)?;
    let outcome = cleanup_orphan_for_context(&state, &ctx, body, auth.user_id).await?;
    Ok(Json(json!({ "data": outcome })).into_response())
}

// ---------------------------------------------------------------- Tests

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Body;
    use axum::extract::Query;
    use axum::http::{Method, Request, StatusCode, header};
    use axum::routing::{get, patch};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::config::Config;
    use crate::control;
    use crate::http;
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;

    const CP_HOST: &str = "127.0.0.1:8787";
    const LEAST_PRIV_TOKEN: &str = "cf_tok_least_priv_123";
    const OVERPRIV_USER_TOKENS: &str = "cf_tok_global_user_admin";
    const OVERPRIV_IAM_MEMBERS: &str = "cf_tok_account_iam_admin";
    const OVERPRIV_WORKERS: &str = "cf_tok_workers_all_access";

    fn encode_b64_test(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
            out.push(char::from(ALPHABET[usize::from(b0 >> 2)]));
            out.push(char::from(
                ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
            ));
            if chunk.len() > 1 {
                out.push(char::from(
                    ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))],
                ));
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(char::from(ALPHABET[usize::from(b2 & 0x3f)]));
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn f36_extracts_account_and_tunnel_id_from_tunnel_token_without_exposing_secret() {
        let raw_json = r#"{"a":"acc_9876543210abcdef","t":"11112222-3333-4444-5555-666677778888","s":"super-secret-bytes"}"#;
        let tok = encode_b64_test(raw_json.as_bytes());
        let (acc, tun) = extract_ids_from_tunnel_token(&tok).unwrap();
        assert_eq!(acc, "acc_9876543210abcdef");
        assert_eq!(tun, "11112222-3333-4444-5555-666677778888");

        // Reject unsafe path injection characters inside decoded payload
        let bad_json = r#"{"a":"../evil","t":"11112222","s":"sec"}"#;
        let bad_tok = encode_b64_test(bad_json.as_bytes());
        assert!(extract_ids_from_tunnel_token(&bad_tok).is_none());

        // Managed DNS comment always stays <= 100 chars for Cloudflare Free plan
        let long_id = "ws-".to_string() + &"a".repeat(140);
        let comment = managed_dns_comment("workspace", &long_id);
        assert!(comment.starts_with("managed-by:mcp-studio:workspace:"));
        assert!(comment.len() <= 100);
    }

    #[test]
    fn f36_safe_ingress_merge_preserves_siblings_top_level_fields_and_catchall() {
        let existing = json!({
            "warp-routing": { "enabled": true },
            "ingress": [
                {
                    "hostname": "other-app.example.com",
                    "service": "http://127.0.0.1:3000"
                },
                {
                    "hostname": "old-mcp.example.com",
                    "service": "http://127.0.0.1:9100"
                },
                {
                    "hostname": "mcp.example.com",
                    "path": "/metrics",
                    "service": "http://127.0.0.1:9090"
                },
                {
                    "service": "http_status:404"
                }
            ]
        });

        let mut cfg = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-1");
        cfg.connect_timeout_secs = 45;
        cfg.keep_alive_timeout_secs = 120;
        cfg.http_host_header = Some("internal.local".into());
        let origin_req = build_origin_request_json(&cfg);

        let (merged, preserved) = merge_cloudflare_ingress(
            Some(&existing),
            "mcp.example.com",
            Some("old-mcp.example.com"),
            "http://127.0.0.1:9155",
            &origin_req,
        );
        assert_eq!(preserved, 2);
        assert_eq!(merged["warp-routing"]["enabled"], true);

        let rules = merged["ingress"].as_array().unwrap();
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0]["hostname"], "other-app.example.com");
        assert_eq!(rules[1]["hostname"], "mcp.example.com");
        assert_eq!(rules[1]["path"], "/metrics");
        assert_eq!(rules[2]["hostname"], "mcp.example.com");
        assert_eq!(rules[2]["service"], "http://127.0.0.1:9155");
        assert_eq!(rules[2]["originRequest"]["connectTimeout"], 45);
        assert_eq!(rules[2]["originRequest"]["keepAliveTimeout"], 120);
        assert_eq!(
            rules[2]["originRequest"]["httpHostHeader"],
            "internal.local"
        );
        assert!(rules[3].get("hostname").is_none());
        assert_eq!(rules[3]["service"], "http_status:404");
    }

    #[derive(Default)]
    struct MockCfState {
        config_source: String,
        tunnel_config: Value,
        dns_records: Vec<Value>,
        put_calls: usize,
        dns_post_calls: usize,
        dns_patch_calls: usize,
        dns_delete_calls: usize,
    }

    fn bearer_from(headers: &HeaderMap) -> &str {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("")
    }

    fn is_known_active_token(tok: &str) -> bool {
        matches!(
            tok,
            LEAST_PRIV_TOKEN | OVERPRIV_USER_TOKENS | OVERPRIV_IAM_MEMBERS | OVERPRIV_WORKERS
        )
    }

    fn forbidden_json() -> (StatusCode, Json<Value>) {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "success": false,
                "errors": [{ "code": 9109, "message": "Unauthorized to access requested resource" }]
            })),
        )
    }

    async fn spawn_mock_cloudflare_api(initial: MockCfState) -> (String, Arc<Mutex<MockCfState>>) {
        let shared = Arc::new(Mutex::new(initial));
        let st_get_cfg = shared.clone();
        let st_put_cfg = shared.clone();
        let st_dns_get = shared.clone();
        let st_dns_post = shared.clone();
        let st_dns_patch = shared.clone();
        let st_dns_delete = shared.clone();

        let app = Router::new()
            .route(
                "/client/v4/user/tokens/verify",
                get(|headers: HeaderMap| async move {
                    let tok = bearer_from(&headers);
                    if is_known_active_token(tok) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "success": true,
                                "result": { "id": "tok_01", "status": "active" }
                            })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/user/tokens",
                get(|headers: HeaderMap| async move {
                    if bearer_from(&headers) == OVERPRIV_USER_TOKENS {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": [{ "id": "tok_admin" }] })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/members",
                get(|headers: HeaderMap| async move {
                    if bearer_from(&headers) == OVERPRIV_IAM_MEMBERS {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": [{ "id": "mem_1" }] })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/workers/scripts",
                get(|headers: HeaderMap| async move {
                    // Simulate Cloudflare's real behavior where `/workers/scripts` returns an empty
                    // `200 OK` list even for tunnel-only account tokens when no Workers exist.
                    if is_known_active_token(bearer_from(&headers)) {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": [] })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/workers/subdomain",
                get(|headers: HeaderMap| async move {
                    if bearer_from(&headers) == OVERPRIV_WORKERS {
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": { "subdomain": "dev" } })),
                        )
                    } else {
                        forbidden_json()
                    }
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/cfd_tunnel/{tun}/configurations",
                get(move |headers: HeaderMap| {
                    let st = st_get_cfg.clone();
                    async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let g = st.lock().unwrap();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "success": true,
                                "result": {
                                    "source": g.config_source,
                                    "config": g.tunnel_config,
                                }
                            })),
                        )
                    }
                })
                .put(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let st = st_put_cfg.clone();
                    async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let mut g = st.lock().unwrap();
                        g.tunnel_config = body.get("config").cloned().unwrap_or(Value::Null);
                        g.put_calls += 1;
                        (
                            StatusCode::OK,
                            Json(json!({
                                "success": true,
                                "result": { "config": g.tunnel_config }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/client/v4/zones",
                get(
                    |headers: HeaderMap,
                     Query(q): Query<std::collections::HashMap<String, String>>| async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let all = vec![
                            json!({ "id": "zone_agentdev_01", "name": "agentdev.web.id" }),
                            json!({ "id": "zone_studio_02", "name": "mcpstudio.dev" }),
                        ];
                        let res = match q.get("name").map(String::as_str) {
                            Some(filter_name) if !filter_name.is_empty() => all
                                .into_iter()
                                .filter(|z| z["name"].as_str() == Some(filter_name))
                                .collect::<Vec<_>>(),
                            _ => all,
                        };
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": res })),
                        )
                    },
                ),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records",
                get(
                    move |headers: HeaderMap,
                          Query(q): Query<std::collections::HashMap<String, String>>| {
                        let st = st_dns_get.clone();
                        async move {
                            if !is_known_active_token(bearer_from(&headers)) {
                                return forbidden_json();
                            }
                            let name = q.get("name").cloned().unwrap_or_default();
                            let g = st.lock().unwrap();
                            let filtered: Vec<Value> = g
                                .dns_records
                                .iter()
                                .filter(|r| {
                                    name.is_empty()
                                        || r.get("name")
                                            .and_then(Value::as_str)
                                            .is_some_and(|n| n.eq_ignore_ascii_case(&name))
                                })
                                .cloned()
                                .collect();
                            (
                                StatusCode::OK,
                                Json(json!({ "success": true, "result": filtered })),
                            )
                        }
                    },
                )
                .post(move |headers: HeaderMap, Json(mut body): Json<Value>| {
                    let st = st_dns_post.clone();
                    async move {
                        if !is_known_active_token(bearer_from(&headers)) {
                            return forbidden_json();
                        }
                        let mut g = st.lock().unwrap();
                        g.dns_post_calls += 1;
                        let id = format!("rec_{}", g.dns_post_calls);
                        body.as_object_mut().unwrap().insert("id".into(), json!(id));
                        g.dns_records.push(body.clone());
                        (
                            StatusCode::OK,
                            Json(json!({ "success": true, "result": body })),
                        )
                    }
                }),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records/{rid}",
                patch(
                    move |headers: HeaderMap,
                          Path((_zid, rid)): Path<(String, String)>,
                          Json(body): Json<Value>| {
                        let st = st_dns_patch.clone();
                        async move {
                            if !is_known_active_token(bearer_from(&headers)) {
                                return forbidden_json();
                            }
                            let mut g = st.lock().unwrap();
                            g.dns_patch_calls += 1;
                            for rec in &mut g.dns_records {
                                if rec.get("id").and_then(Value::as_str) == Some(rid.as_str())
                                    && let Some(obj) = rec.as_object_mut()
                                    && let Some(b_obj) = body.as_object()
                                {
                                    for (k, v) in b_obj {
                                        obj.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                            (
                                StatusCode::OK,
                                Json(json!({ "success": true, "result": body })),
                            )
                        }
                    },
                )
                .delete(
                    move |headers: HeaderMap, Path((_zid, rid)): Path<(String, String)>| {
                        let st = st_dns_delete.clone();
                        async move {
                            if !is_known_active_token(bearer_from(&headers)) {
                                return forbidden_json();
                            }
                            let mut g = st.lock().unwrap();
                            g.dns_delete_calls += 1;
                            g.dns_records
                                .retain(|r| r.get("id").and_then(Value::as_str) != Some(rid.as_str()));
                            (
                                StatusCode::OK,
                                Json(json!({ "success": true, "result": { "id": rid } })),
                            )
                        }
                    },
                ),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/client/v4"), shared)
    }

    #[tokio::test]
    async fn f36_end_to_end_least_privilege_token_zones_ownership_guards_and_auto_port_sync() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f36-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

        // Start mock Cloudflare API v4 with an existing user-owned sibling app ("blog.agentdev.web.id")
        // and an existing external user DNS record ("home.agentdev.web.id")
        let (mock_base, mock_state) = spawn_mock_cloudflare_api(MockCfState {
            config_source: "cloudflare".into(),
            tunnel_config: json!({
                "ingress": [
                    { "hostname": "blog.agentdev.web.id", "service": format!("{}://127.0.0.1:8080", "http") },
                    { "hostname": "manual-adopt.agentdev.web.id", "service": format!("{}://127.0.0.1:9999", "http") },
                    { "service": "http_status:404" }
                ]
            }),
            dns_records: vec![
                json!({
                    "id": "rec_ext_home",
                    "type": "CNAME",
                    "name": "home.agentdev.web.id",
                    "content": "other-service.example.net",
                    "proxied": true,
                    "ttl": 1,
                    "comment": "user-manual-home-server"
                }),
                json!({
                    "id": "rec_manual_same_tunnel",
                    "type": "CNAME",
                    "name": "manual-adopt.agentdev.web.id",
                    "content": "tun_uuid_9000.cfargotunnel.com",
                    "proxied": true,
                    "ttl": 1,
                    "comment": ""
                }),
            ],
            put_calls: 0,
            dns_post_calls: 0,
            dns_patch_calls: 0,
            dns_delete_calls: 0,
        })
        .await;

        let dev_policy = SsrfPolicy {
            allow_private_dev: true,
        };
        *mcp_studio_core::lock(&state.control.cf_test_endpoint) =
            Some((mock_base.clone(), dev_policy));

        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (cookie, csrf, ws_id) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();

            let ws = workspaces::create(
                db.conn(),
                &workspaces::NewWorkspace {
                    slug: "cf-remote-ws".into(),
                    title: "CF Remote WS".into(),
                    description: String::new(),
                    project_dir: dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: Some(19450),
                    mcp_name: "cf-remote".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap();
            (format!("mcp_studio_session={t}"), c, ws.id)
        };

        // Store TUNNEL_TOKEN via PUT /api/v1/workspaces/{id}/tunnel
        let raw_tun_token =
            encode_b64_test(br#"{"a":"acc_cf_42","t":"tun_uuid_9000","s":"secret_never_exposed"}"#);
        let app = control::router(state.clone());
        let put_tun = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "provider": "cloudflare",
                            "token": raw_tun_token,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_tun.status(), StatusCode::OK);

        // 1. Over-privileged API Tokens (User Tokens Admin, Account IAM Members, Workers All-Access)
        //    MUST be rejected with 422 `overprivileged_api_token` and NEVER stored in SQLite `secrets`!
        for bad_tok in [OVERPRIV_USER_TOKENS, OVERPRIV_IAM_MEMBERS, OVERPRIV_WORKERS] {
            let res_bad = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "api_token": bad_tok,
                                "save_token_as_global": true,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let err_bytes = res_bad.into_body().collect().await.unwrap().to_bytes();
            let err_json: Value = serde_json::from_slice(&err_bytes).unwrap();
            assert_eq!(err_json["error"]["code"], "overprivileged_api_token");
        }
        // Verify zero API token was persisted after all 3 over-privileged attempts
        {
            let ctx_check = resolve_workspace_context(&state, &ws_id).ok().unwrap();
            assert_eq!(ctx_check.api_token_source(), "none");
            assert!(ctx_check.api_token.is_none());
        }

        // 2. Non-loopback origin_host (e.g. LAN relay `192.168.1.50`) and reserved/apex subdomains
        //    MUST be rejected with 422 `invalid_config`
        let res_lan = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "origin_host": "192.168.1.50",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_lan.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 3. Save valid least-privilege API Token + fetch authorized domain dropdown list
        let put_tok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "api_token": LEAST_PRIV_TOKEN,
                            "save_token_as_global": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_tok.status(), StatusCode::OK);

        let zones_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/zones"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(zones_resp.status(), StatusCode::OK);
        let zones_bytes = zones_resp.into_body().collect().await.unwrap().to_bytes();
        let zones_json: Value = serde_json::from_slice(&zones_bytes).unwrap();
        assert_eq!(zones_json["data"]["zones"].as_array().unwrap().len(), 2);
        assert_eq!(zones_json["data"]["zones"][0]["name"], "agentdev.web.id");
        assert_eq!(zones_json["data"]["zones"][0]["external_count"], 3);
        let routes_arr = zones_json["data"]["routes"].as_array().unwrap();
        assert!(
            routes_arr
                .iter()
                .any(|r| r["hostname"] == "blog.agentdev.web.id" && r["ownership"] == "external")
        );
        assert!(
            routes_arr
                .iter()
                .any(|r| r["hostname"] == "home.agentdev.web.id" && r["ownership"] == "external")
        );
        assert!(routes_arr.iter().any(|r| {
            r["hostname"] == "manual-adopt.agentdev.web.id" && r["ownership"] == "external"
        }));

        // 4. Anti-hijacking Guard A: selecting `blog.agentdev.web.id` (marked External in Tunnel ingress)
        //    MUST immediately reject PUT with `409 external_resource_protected`!
        let put_hijack_ingress = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "zone_id": "zone_agentdev_01",
                            "zone_name": "agentdev.web.id",
                            "subdomain": "blog",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_hijack_ingress.status(), StatusCode::CONFLICT);
        let hijack_ing_json: Value = serde_json::from_slice(
            &put_hijack_ingress
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(
            hijack_ing_json["error"]["code"],
            "external_resource_protected"
        );
        assert_eq!(mock_state.lock().unwrap().put_calls, 0);

        // 5. Anti-hijacking Guard B: selecting `home.agentdev.web.id` (marked External in Zone DNS)
        //    MUST immediately reject PUT with `409 external_resource_protected` and perform ZERO ingress PUTs!
        let put_hijack_dns = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "zone_id": "zone_agentdev_01",
                            "zone_name": "agentdev.web.id",
                            "subdomain": "home",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_hijack_dns.status(), StatusCode::CONFLICT);
        let hijack_dns_json: Value = serde_json::from_slice(
            &put_hijack_dns
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(
            hijack_dns_json["error"]["code"],
            "external_resource_protected"
        );
        assert_eq!(mock_state.lock().unwrap().put_calls, 0);
        assert_eq!(mock_state.lock().unwrap().dns_patch_calls, 0);

        // 5b. Manual route without `managed-by:mcp-studio:...` comment (`manual-adopt.agentdev.web.id`)
        //     MUST be rejected with `409 external_resource_protected` (no auto-adopt hijack)!
        let put_adopt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "zone_id": "zone_agentdev_01",
                            "zone_name": "agentdev.web.id",
                            "subdomain": "manual-adopt",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_adopt.status(), StatusCode::CONFLICT);
        let adopt_err_json: Value =
            serde_json::from_slice(&put_adopt.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            adopt_err_json["error"]["code"],
            "external_resource_protected"
        );
        assert_eq!(mock_state.lock().unwrap().put_calls, 0);
        assert_eq!(mock_state.lock().unwrap().dns_patch_calls, 0);

        // 6. Configure dedicated subdomain `mcp` + selected domain `agentdev.web.id`, loopback `127.0.0.1`,
        //    and custom originRequest timeouts -> automatically composes `mcp.agentdev.web.id` and syncs!
        let put_cf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "zone_id": "zone_agentdev_01",
                            "zone_name": "agentdev.web.id",
                            "subdomain": "mcp",
                            "origin_scheme": "http",
                            "origin_host": "127.0.0.1",
                            "auto_sync_port": true,
                            "manage_dns": true,
                            "dns_proxied": true,
                            "dns_ttl": 1,
                            "connect_timeout_secs": 25,
                            "tls_timeout_secs": 12,
                            "tcp_keep_alive_secs": 40,
                            "keep_alive_timeout_secs": 150,
                            "keep_alive_connections": 64,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_cf.status(), StatusCode::OK);
        let put_cf_bytes = put_cf.into_body().collect().await.unwrap().to_bytes();
        let put_cf_str = String::from_utf8_lossy(&put_cf_bytes);
        assert!(!put_cf_str.contains(LEAST_PRIV_TOKEN));
        assert!(!put_cf_str.contains("secret_never_exposed"));
        let put_cf_json: Value = serde_json::from_slice(&put_cf_bytes).unwrap();
        assert_eq!(
            put_cf_json["data"]["resolved"]["hostname"],
            "mcp.agentdev.web.id"
        );
        assert_eq!(put_cf_json["data"]["resolved"]["dns_record_type"], "CNAME");
        assert_eq!(
            put_cf_json["data"]["resolved"]["effective_service_url"],
            "http://127.0.0.1:19450"
        );

        let sync_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare/sync"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sync_ok.status(), StatusCode::OK);
        let sync_ok_json: Value =
            serde_json::from_slice(&sync_ok.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(sync_ok_json["data"]["sync"]["dns_action"], "created");
        assert_eq!(sync_ok_json["data"]["sync"]["dns_record_type"], "CNAME");
        assert_eq!(sync_ok_json["data"]["sync"]["preserved_sibling_rules"], 2);

        let expected_comment = managed_dns_comment(CF_REMOTE_OWNER_WORKSPACE, &ws_id);
        {
            let g = mock_state.lock().unwrap();
            assert_eq!(g.put_calls, 1);
            assert_eq!(g.dns_post_calls, 1);
            let ingress = g.tunnel_config["ingress"].as_array().unwrap();
            assert_eq!(ingress.len(), 4);
            assert_eq!(ingress[0]["hostname"], "blog.agentdev.web.id");
            assert_eq!(ingress[1]["hostname"], "manual-adopt.agentdev.web.id");
            assert_eq!(ingress[2]["hostname"], "mcp.agentdev.web.id");
            assert_eq!(ingress[2]["service"], "http://127.0.0.1:19450");
            assert_eq!(ingress[2]["originRequest"]["connectTimeout"], 25);
            assert_eq!(ingress[2]["originRequest"]["keepAliveTimeout"], 150);
            assert_eq!(ingress[3]["service"], "http_status:404");

            // Created DNS record is index 2 (index 0 is untouched `home`, index 1 is `manual-adopt`)
            assert_eq!(g.dns_records.len(), 3);
            assert_eq!(g.dns_records[0]["name"], "home.agentdev.web.id");
            assert_eq!(g.dns_records[0]["content"], "other-service.example.net");
            assert_eq!(g.dns_records[2]["type"], "CNAME");
            assert_eq!(g.dns_records[2]["name"], "mcp.agentdev.web.id");
            assert_eq!(
                g.dns_records[2]["content"],
                "tun_uuid_9000.cfargotunnel.com"
            );
            assert_eq!(g.dns_records[2]["comment"], expected_comment);
        }

        // 7. Auto-sync port hook: same port (19450) is an O(1) no-op; fallback port (19599) updates
        //    OUR owned ingress rule in-place without touching DNS or sibling apps!
        maybe_spawn_auto_sync_workspace_port_with_endpoint(
            state.clone(),
            ws_id.clone(),
            19450,
            &mock_base,
            dev_policy,
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(mock_state.lock().unwrap().put_calls, 1);

        maybe_spawn_auto_sync_workspace_port_with_endpoint(
            state.clone(),
            ws_id.clone(),
            19599,
            &mock_base,
            dev_policy,
        );
        for _ in 0..40 {
            if mock_state.lock().unwrap().put_calls >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        {
            let g = mock_state.lock().unwrap();
            assert_eq!(g.put_calls, 2);
            assert_eq!(g.dns_patch_calls, 0);
            let ingress = g.tunnel_config["ingress"].as_array().unwrap();
            assert_eq!(ingress[2]["service"], "http://127.0.0.1:19599");
        }

        // 8. Locally-managed tunnel (`source = "local"`) is rejected cleanly with 422
        mock_state.lock().unwrap().config_source = "local".into();
        let ctx_local = resolve_workspace_context(&state, &ws_id).ok().unwrap();
        let err_local = run_sync_and_record(&state, ctx_local, &mock_base, dev_policy, Some(1))
            .await
            .err()
            .unwrap();
        assert_eq!(err_local.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err_local.code(), "tunnel_locally_managed");

        // 9. Global Cloudflare settings endpoint (`/api/v1/system/cloudflare`) verifies & stores
        //    shared Account ID, Tunnel ID, and least-privilege API token inherited across workspaces
        mock_state.lock().unwrap().config_source = "cloudflare".into();
        let put_global_overpriv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/system/cloudflare")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "account_id": "acc_cf_42",
                            "tunnel_id": "tun_uuid_9000",
                            "api_token": OVERPRIV_WORKERS,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            put_global_overpriv.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let put_global = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/system/cloudflare")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "account_id": "acc_cf_42",
                            "tunnel_id": "tun_uuid_9000",
                            "api_token": LEAST_PRIV_TOKEN,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_global.status(), StatusCode::OK);
        let global_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/system/cloudflare")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(global_get.status(), StatusCode::OK);
        let global_json: Value =
            serde_json::from_slice(&global_get.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(global_json["data"]["account_id"], "acc_cf_42");
        assert_eq!(global_json["data"]["tunnel_id"], "tun_uuid_9000");
        assert_eq!(global_json["data"]["has_api_token"], true);
        assert_eq!(global_json["data"]["verification"]["state"], "verified");
        assert_eq!(
            global_json["data"]["sync_targets"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let ctx_global = resolve_workspace_context(&state, &ws_id).ok().unwrap();
        assert_eq!(ctx_global.account_id.as_deref(), Some("acc_cf_42"));
        assert_eq!(ctx_global.account_id_source, "global");
        assert_eq!(ctx_global.tunnel_id.as_deref(), Some("tun_uuid_9000"));
        assert_eq!(ctx_global.tunnel_id_source, "global");

        std::fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn f36_remove_ingress_rule_preserves_siblings_path_rules_and_catchall() {
        let existing = json!({
            "warp-routing": { "enabled": true },
            "ingress": [
                {
                    "hostname": "blog.agentdev.web.id",
                    "service": "http://127.0.0.1:3000"
                },
                {
                    "hostname": "px-old.agentdev.web.id",
                    "path": "/metrics",
                    "service": "http://127.0.0.1:9090"
                },
                {
                    "hostname": "px-old.agentdev.web.id",
                    "service": "http://127.0.0.1:8089"
                },
                {
                    "service": "http_status:404"
                }
            ]
        });

        let (updated, removed, siblings) =
            remove_cloudflare_ingress_rule(Some(&existing), "px-old.agentdev.web.id");
        assert_eq!(removed, 1);
        assert_eq!(siblings, 2);
        assert_eq!(updated["warp-routing"]["enabled"], true);
        let rules = updated["ingress"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["hostname"], "blog.agentdev.web.id");
        assert_eq!(rules[1]["hostname"], "px-old.agentdev.web.id");
        assert_eq!(rules[1]["path"], "/metrics");
        assert_eq!(rules[2]["service"], "http_status:404");

        // Removing a non-existent hostname is a clean no-op
        let (unchanged, removed_none, siblings_none) =
            remove_cloudflare_ingress_rule(Some(&updated), "missing.agentdev.web.id");
        assert_eq!(removed_none, 0);
        assert_eq!(siblings_none, 2);
        assert_eq!(unchanged["ingress"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn f36_classify_route_ownership_detects_orphaned_studio_routes() {
        let active_owner = KnownStudioOwner {
            owner_type: "proxy".into(),
            owner_id: "px-active".into(),
            owner_name: "active-proxy".into(),
            hostname: "active.agentdev.web.id".into(),
        };
        let known = vec![active_owner];

        let (own_orphan, label_orphan) = classify_route_ownership(
            "stale.agentdev.web.id",
            Some("managed-by:mcp-studio:proxy:px-deleted-123"),
            Some("CNAME"),
            Some("tun_uuid_9000.cfargotunnel.com"),
            Some("tun_uuid_9000"),
            "workspace",
            "ws-1",
            &known,
        );
        assert_eq!(own_orphan, "mcp_studio_orphan");
        assert_eq!(label_orphan, "Orphaned (proxy:px-deleted-123)");

        let (own_other, label_other) = classify_route_ownership(
            "active.agentdev.web.id",
            Some("managed-by:mcp-studio:proxy:px-active"),
            Some("CNAME"),
            Some("tun_uuid_9000.cfargotunnel.com"),
            Some("tun_uuid_9000"),
            "workspace",
            "ws-1",
            &known,
        );
        assert_eq!(own_other, "mcp_studio_other");
        assert_eq!(label_other, "MCP Studio (active-proxy)");
    }

    #[tokio::test]
    async fn f36_proxy_delete_auto_cleans_cloudflare_and_orphan_endpoint_removes_stale_routes() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f36-cleanup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

        let (mock_base, mock_state) = spawn_mock_cloudflare_api(MockCfState {
            config_source: "cloudflare".into(),
            tunnel_config: json!({
                "ingress": [
                    { "hostname": "blog.agentdev.web.id", "service": "http://127.0.0.1:3000" },
                    { "hostname": "stale-px.agentdev.web.id", "service": "http://127.0.0.1:8089" },
                    { "service": "http_status:404" }
                ]
            }),
            dns_records: vec![
                json!({
                    "id": "rec_ext_home",
                    "type": "A",
                    "name": "home.agentdev.web.id",
                    "content": "203.0.113.10",
                    "comment": "Personal landing page"
                }),
                json!({
                    "id": "rec_orphan_px",
                    "type": "CNAME",
                    "name": "stale-px.agentdev.web.id",
                    "content": "tun_uuid_9000.cfargotunnel.com",
                    "proxied": true,
                    "ttl": 1,
                    "comment": "managed-by:mcp-studio:proxy:px-deleted-999"
                }),
            ],
            ..MockCfState::default()
        })
        .await;

        *mcp_studio_core::lock(&state.control.cf_test_endpoint) = Some((
            mock_base,
            SsrfPolicy {
                allow_private_dev: true,
            },
        ));

        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (cookie, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (format!("mcp_studio_session={t}"), c)
        };

        let app = control::router(state.clone());

        let put_global = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/system/cloudflare")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "account_id": "acc_cf_42",
                            "tunnel_id": "tun_uuid_9000",
                            "api_token": LEAST_PRIV_TOKEN,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_global.status(), StatusCode::OK);

        let ws_dir = dir.join("proj");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let ws_id = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::create(
                db.conn(),
                &workspaces::NewWorkspace {
                    slug: "cleanup-test-ws".into(),
                    title: "Cleanup Test WS".into(),
                    description: String::new(),
                    project_dir: ws_dir.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: Some(9188),
                    mcp_name: "cleanup-test".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                100,
            )
            .unwrap()
            .id
        };

        let px_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/proxies")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "title": "Live Proxy",
                            "slug": "live-px",
                            "target_url": "http://127.0.0.1:9999/mcp",
                            "preferred_port": 8089
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(px_create.status(), StatusCode::CREATED);
        let px_json: Value =
            serde_json::from_slice(&px_create.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let px_id = px_json["proxy"]["id"].as_str().unwrap().to_string();

        let put_px_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/proxies/{px_id}/auth"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "mode": "bearer" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_px_auth.status(), StatusCode::OK);

        let put_px_tun = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/proxies/{px_id}/tunnel"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "provider": "cloudflare",
                            "hostname": "live-px.agentdev.web.id",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_px_tun.status(), StatusCode::OK);

        let put_px_cf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/proxies/{px_id}/tunnel/cloudflare"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "zone_id": "zone_agentdev_01",
                            "zone_name": "agentdev.web.id",
                            "subdomain": "live-px",
                            "manage_dns": true,
                            "dns_proxied": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_px_cf.status(), StatusCode::OK);

        let sync_px_cf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/proxies/{px_id}/tunnel/cloudflare/sync"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sync_px_cf.status(), StatusCode::OK);

        {
            let g = mock_state.lock().unwrap();
            assert!(
                g.dns_records
                    .iter()
                    .any(|r| r["name"] == "live-px.agentdev.web.id")
            );
            assert!(
                g.tunnel_config["ingress"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["hostname"] == "live-px.agentdev.web.id")
            );
        }

        let del_px = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/proxies/{px_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_px.status(), StatusCode::OK);
        let del_px_json: Value =
            serde_json::from_slice(&del_px.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(del_px_json["deleted"], true);
        assert_eq!(del_px_json["cloudflare_cleanup"]["status"], "ok");
        assert_eq!(
            del_px_json["cloudflare_cleanup"]["hostname"],
            "live-px.agentdev.web.id"
        );
        assert_eq!(del_px_json["cloudflare_cleanup"]["dns_action"], "deleted");
        assert_eq!(
            del_px_json["cloudflare_cleanup"]["ingress_action"],
            "removed"
        );
        {
            let g = mock_state.lock().unwrap();
            assert!(
                !g.dns_records
                    .iter()
                    .any(|r| r["name"] == "live-px.agentdev.web.id")
            );
            assert!(
                !g.tunnel_config["ingress"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["hostname"] == "live-px.agentdev.web.id")
            );
            assert!(
                g.tunnel_config["ingress"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["hostname"] == "blog.agentdev.web.id")
            );
            assert!(
                g.dns_records
                    .iter()
                    .any(|r| r["name"] == "home.agentdev.web.id")
            );
        }

        let zones_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/zones"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(zones_res.status(), StatusCode::OK);
        let zones_json: Value =
            serde_json::from_slice(&zones_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let routes = zones_json["data"]["routes"].as_array().unwrap();
        let orphan_route = routes
            .iter()
            .find(|r| r["hostname"] == "stale-px.agentdev.web.id")
            .unwrap();
        assert_eq!(orphan_route["ownership"], "mcp_studio_orphan");
        assert_eq!(
            orphan_route["owner_label"],
            "Orphaned (proxy:px-deleted-999)"
        );

        let reject_ext = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/cleanup-orphan"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "hostname": "home.agentdev.web.id",
                            "zone_id": "zone_agentdev_01"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reject_ext.status(), StatusCode::CONFLICT);
        let reject_ext_json: Value =
            serde_json::from_slice(&reject_ext.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(reject_ext_json["error"]["code"], "route_not_orphan");

        let clean_orphan = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/tunnel/cloudflare/cleanup-orphan"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "hostname": "stale-px.agentdev.web.id",
                            "zone_id": "zone_agentdev_01"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clean_orphan.status(), StatusCode::OK);
        let clean_orphan_json: Value =
            serde_json::from_slice(&clean_orphan.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(clean_orphan_json["data"]["dns_action"], "deleted");
        assert_eq!(clean_orphan_json["data"]["ingress_action"], "removed");
        {
            let g = mock_state.lock().unwrap();
            assert_eq!(g.dns_delete_calls, 2);
            assert!(
                !g.dns_records
                    .iter()
                    .any(|r| r["name"] == "stale-px.agentdev.web.id")
            );
            assert!(
                !g.tunnel_config["ingress"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["hostname"] == "stale-px.agentdev.web.id")
            );
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f36_run_sync_and_record_preserves_wire_error_when_outcome_persist_fails() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f36-errpersist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

        let (mock_base, _mock_state) = spawn_mock_cloudflare_api(MockCfState {
            config_source: "local".into(),
            ..MockCfState::default()
        })
        .await;

        let mut remote_cfg =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-err-persist");
        remote_cfg.account_id = Some("acc_cf_42".into());
        remote_cfg.tunnel_id = Some("tun_uuid_9000".into());
        remote_cfg.zone_id = Some("zone_agentdev_01".into());
        remote_cfg.zone_name = Some("agentdev.web.id".into());
        remote_cfg.subdomain = Some("mcp".into());

        let ctx = ResolvedOwnerContext {
            owner_type: CF_REMOTE_OWNER_WORKSPACE,
            owner_id: "ws-err-persist".into(),
            provider: "cloudflare".into(),
            hostname: Some("mcp.agentdev.web.id".into()),
            allows_public_auth: true,
            cfg: remote_cfg,
            account_id: Some("acc_cf_42".into()),
            account_id_source: "explicit",
            tunnel_id: Some("tun_uuid_9000".into()),
            tunnel_id_source: "explicit",
            effective_port: Some(19450),
            effective_service_url: Some("http://127.0.0.1:19450".into()),
            has_override_api_token: false,
            has_global_api_token: true,
            api_token: Some(LEAST_PRIV_TOKEN.into()),
        };

        // Drop the table so recording the sync error outcome fails in SQLite;
        // run_sync_and_record must log a warning without swallowing the primary wire error.
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute("DROP TABLE cloudflare_remote_tunnel_config", [])
                .unwrap();
        }

        let dev_policy = SsrfPolicy {
            allow_private_dev: true,
        };
        let err = run_sync_and_record(&state, ctx, &mock_base, dev_policy, Some(1))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.code(), "tunnel_locally_managed");

        std::fs::remove_dir_all(&dir).ok();
    }
}
