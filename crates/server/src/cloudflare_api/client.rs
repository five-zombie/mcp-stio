//! Cloudflare REST API v4 HTTPS wire client, safe shared-ingress merge/remove helpers,
//! authorized zone inventory, and sync/cleanup execution engines.

use std::io::Read;

use axum::http::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};

use super::guards::{
    candidate_zone_names, classify_route_ownership, ensure_tunnel_config_safe_to_mutate,
    ingress_contains_hostname_rule, verify_hostname_subdomain_safety_without_dns,
    verify_least_privilege_api_token, verify_loopback_service_url,
    verify_single_label_subdomain_for_zone,
};
use super::{
    CF_HTTP_TIMEOUT, CF_MAX_RESPONSE_BYTES, CfWireError, KnownStudioOwner,
    build_origin_request_json, managed_dns_comment,
};
use crate::outbound::verify_resolved_ips;
use mcp_studio_core::proxy::{SsrfPolicy, validate_upstream_url};
use mcp_studio_storage::tunnels::{
    CloudflareRemoteTunnelConfig, valid_cf_identifier, validate_cf_zone_name,
};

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
                if origin_request.as_object().is_some_and(|m| !m.is_empty()) {
                    updated.insert("originRequest".into(), origin_request.clone());
                } else {
                    updated.remove("originRequest");
                }
                kept_rules.push(Value::Object(updated));
                updated_in_place = true;
            }
            continue;
        }

        sibling_count += 1;
        kept_rules.push(rule);
    }

    if !updated_in_place {
        let mut rule = serde_json::Map::new();
        rule.insert("hostname".into(), json!(norm_host));
        rule.insert("service".into(), json!(service_url));
        if origin_request.as_object().is_some_and(|m| !m.is_empty()) {
            rule.insert("originRequest".into(), origin_request.clone());
        }
        kept_rules.push(Value::Object(rule));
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

fn format_cf_error_messages(v: &Value) -> Option<String> {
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
}

pub(super) fn parse_cf_error_summary(http_code: u16, raw_body: &str) -> CfWireError {
    let fallback = || format!("Cloudflare API returned HTTP {http_code}");
    let detail = match serde_json::from_str::<Value>(raw_body) {
        Ok(v) => match format_cf_error_messages(&v) {
            Some(msg) => msg,
            None => fallback(),
        },
        Err(_) => fallback(),
    };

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

pub(super) fn cf_json_request(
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

pub(super) fn percent_encode_query_val(raw: &str) -> String {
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
pub(crate) fn fetch_zones_and_routes_inventory(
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

/// Resolve `(zone_id, zone_name)` against active Cloudflare zones and enforce that `hostname`
/// is strictly `<single_valid_non_reserved_subdomain>.<zone_name>`.
pub(super) fn resolve_and_verify_zone_for_hostname(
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
            let raw_name = first.get("name").and_then(Value::as_str).ok_or_else(|| {
                CfWireError::new(
                    StatusCode::BAD_GATEWAY,
                    "cloudflare_invalid_response",
                    format!(
                        "Cloudflare zone response for '{candidate}' is missing a valid zone name"
                    ),
                )
            })?;
            let resolved_name = validate_cf_zone_name(raw_name).map_err(|e| {
                CfWireError::new(
                    StatusCode::BAD_GATEWAY,
                    "cloudflare_invalid_response",
                    format!("Cloudflare returned invalid zone name for '{candidate}': {e}"),
                )
            })?;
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
    if !spec.cfg.dns_proxied {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "Cloudflare Tunnel DNS CNAME records must be Proxied (Orange Cloud); DNS Only mode is not supported",
        ));
    }
    let effective_dns_ttl = 1_u32;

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
            let ttl = match rec.get("ttl") {
                None | Some(Value::Null) => 1u32,
                Some(v) => match v.as_u64() {
                    Some(n) => match u32::try_from(n) {
                        Ok(ttl) if ttl >= 1 => ttl,
                        Ok(_) | Err(_) => {
                            return Err(CfWireError::new(
                                StatusCode::BAD_GATEWAY,
                                "cloudflare_invalid_response",
                                format!(
                                    "Cloudflare DNS record '{id}' returned out-of-range ttl: {n}"
                                ),
                            ));
                        }
                    },
                    None => {
                        return Err(CfWireError::new(
                            StatusCode::BAD_GATEWAY,
                            "cloudflare_invalid_response",
                            format!("Cloudflare DNS record '{id}' returned non-integer ttl"),
                        ));
                    }
                },
            };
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
        "proxied": true,
        "ttl": effective_dns_ttl,
        "comment": expected_comment,
    });

    let dns_action = if let Some((rec_id, cur_content, cur_proxied, cur_ttl, cur_comment)) =
        existing_owned_cname
    {
        if cur_content.eq_ignore_ascii_case(&target_cname)
            && cur_proxied
            && cur_ttl == effective_dns_ttl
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
        dns_proxied: true,
        preserved_sibling_rules,
    })
}

// ---------------------------------------------------------------- State Resolution (Workspace & Proxy)

pub(super) fn verify_tunnel_config_access(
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

pub(super) fn probe_global_cf_status(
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

pub(super) fn find_matching_zone_id(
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
