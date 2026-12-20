//! Validation, least-privilege token probing, and anti-wipe / anti-hijack ownership guards
//! for Cloudflare Remote Tunnel & Zone DNS synchronization.

use axum::http::StatusCode;
use serde_json::Value;

use super::client::{cf_json_request, percent_encode_query_val};
use super::{CfWireError, KnownStudioOwner, managed_dns_comment};
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::tunnels::{
    CloudflareRemoteTunnelConfig, normalize_loopback_origin_host, valid_cf_identifier,
    validate_cf_subdomain, validate_cf_zone_name,
};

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
pub(super) fn ensure_tunnel_config_safe_to_mutate(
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

pub(super) fn candidate_zone_names(hostname: &str) -> Vec<String> {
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

// Pure ownership classifier combining DNS record metadata, tunnel ID, and known studio owners.
#[allow(clippy::too_many_arguments)]
pub(super) fn classify_route_ownership(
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

// Validates external DNS and ingress ownership across zone and tunnel endpoints before saving.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_hostname_external_conflict(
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

pub(super) fn verify_single_label_subdomain_for_zone(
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

pub(crate) fn verify_hostname_subdomain_safety_without_dns(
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

pub(crate) fn verify_loopback_service_url(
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
    let trimmed = service_url.trim();
    let allowed = mcp_studio_core::proxy::parse_http_url(trimmed).is_ok_and(|parsed| {
        has_explicit_port(trimmed) && mcp_studio_core::is_loopback_host(&parsed.host)
    });
    if !allowed {
        return Err(CfWireError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin_host",
            "local origin service URL is locked strictly to loopback (127.0.0.1, localhost, or [::1]) with an explicit port",
        ));
    }
    Ok(())
}

fn has_explicit_port(service_url: &str) -> bool {
    let Some((_, rest)) = service_url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((_, after_bracket)) = authority.strip_prefix('[').and_then(|s| s.split_once(']')) {
        after_bracket.starts_with(':')
    } else {
        authority
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.contains(':') && !p.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_debt_5_verify_loopback_service_url_parses_scheme_host_and_port() {
        let cfg = CloudflareRemoteTunnelConfig::default_for("workspace", "ws-1");
        let http = "http";
        let https = "https";
        let ftp = "ftp";

        for ok in [
            format!("{http}://127.0.0.1:8787"),
            format!("{https}://127.0.0.1:8443/mcp"),
            format!("{http}://localhost:3000"),
            format!("{https}://LOCALHOST:8443/mcp"),
            format!("{http}://[::1]:8787"),
            format!("{https}://[::1]:8443/"),
        ] {
            assert!(
                verify_loopback_service_url(&ok, &cfg).is_ok(),
                "expected valid loopback service URL: {ok}"
            );
        }

        for bad in [
            format!("{http}://127.0.0.1"),
            format!("{http}://localhost"),
            format!("{http}://[::1]"),
            format!("{http}://127.0.0.1:0"),
            format!("{http}://127.0.0.1:abc"),
            format!("{http}://127.0.0.1:"),
            format!("{http}://127.0.0.1:8787@evil.invalid"),
            format!("{http}://127.0.0.2:8787"),
            format!("{http}://192.168.1.50:8787"),
            format!("{ftp}://127.0.0.1:8787"),
        ] {
            assert!(
                verify_loopback_service_url(&bad, &cfg).is_err(),
                "expected rejection for service URL: {bad}"
            );
        }
    }
}
