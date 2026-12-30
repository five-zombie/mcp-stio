//! CORS engine & Trusted Proxy CIDR evaluator (F5: T-5.6, T-5.7, T-5.8;
//! features/tunnel-domain.md).
//!
//! Locked rules:
//! - `off` mode: no CORS headers.
//! - `auto` mode: allow `tunnel.public_url`; effectively `off` when `public_url` is empty.
//! - `custom` mode: allow `allowed_origins` (plus optional subdomain wildcard).
//! - `Origin: null` is ALWAYS rejected.
//! - `*` + `allow_credentials: true` is never allowed.
//! - Always send `Vary: Origin` when evaluating CORS.
//! - `X-Forwarded-*` is trusted only when `peer_ip` matches a trusted CIDR.

use std::net::{IpAddr, Ipv4Addr};

use serde::Deserialize;

pub const DEFAULT_ALLOWED_METHODS: &str = "GET, POST, DELETE, OPTIONS";
pub const DEFAULT_ALLOWED_HEADERS: &[&str] = &[
    "Authorization",
    "Content-Type",
    "Accept",
    "Mcp-Session-Id",
    "MCP-Protocol-Version",
    "Last-Event-ID",
    "X-Agent-Id",
];
pub const DEFAULT_EXPOSE_HEADERS: &str = "Mcp-Session-Id, MCP-Protocol-Version";

#[derive(Debug, Clone, Deserialize)]
pub struct CorsConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_public_url: bool,
    #[serde(default)]
    pub allow_subdomain_wildcard: bool,
    #[serde(default)]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_headers: Option<Vec<String>>,
    #[serde(default)]
    pub expose_headers: Option<Vec<String>>,
    #[serde(default)]
    pub allow_credentials: bool,
    #[serde(default = "default_max_age")]
    pub max_age: u32,
}

fn default_mode() -> String {
    "auto".into()
}
fn default_true() -> bool {
    true
}
fn default_max_age() -> u32 {
    600
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            mode: "auto".into(),
            allowed_origins: Vec::new(),
            allow_public_url: true,
            allow_subdomain_wildcard: false,
            allowed_methods: None,
            allowed_headers: None,
            expose_headers: None,
            allow_credentials: false,
            max_age: 600,
        }
    }
}

impl CorsConfig {
    /// Parse a serialized `CorsConfig` strictly so corrupt policy JSON fails closed.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsDecision {
    pub allowed: bool,
    pub headers: Vec<(String, String)>,
}

/// Evaluate the `Origin` header for normal requests and `OPTIONS` preflights.
/// `extra_allowed_headers` carries workspace `require_headers` so preflights pass.
pub fn evaluate_cors(
    cfg: &CorsConfig,
    origin: Option<&str>,
    public_url: Option<&str>,
    extra_allowed_headers: &[String],
    is_preflight: bool,
) -> CorsDecision {
    let urls: Vec<String> = public_url.into_iter().map(str::to_string).collect();
    evaluate_cors_with_public_urls(cfg, origin, &urls, extra_allowed_headers, is_preflight)
}

/// Evaluate the `Origin` header against multiple active workspace public URLs (F19: T-19.1).
pub fn evaluate_cors_with_public_urls(
    cfg: &CorsConfig,
    origin: Option<&str>,
    public_urls: &[String],
    extra_allowed_headers: &[String],
    is_preflight: bool,
) -> CorsDecision {
    // No Origin header (e.g. non-browser client / curl) → not a browser CORS request.
    let Some(raw_origin) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
        return CorsDecision {
            allowed: true,
            headers: vec![("Vary".into(), "Origin".into())],
        };
    };

    // `Origin: null` is always rejected (threat model / tunnel-domain.md).
    if raw_origin.eq_ignore_ascii_case("null") {
        return CorsDecision {
            allowed: false,
            headers: vec![("Vary".into(), "Origin".into())],
        };
    }

    let origin_norm = raw_origin.trim_end_matches('/');
    let mut headers = vec![("Vary".into(), "Origin".into())];

    let (allowed, allow_origin_val) = match cfg.mode.as_str() {
        "off" => (false, None),
        "auto" => {
            if !cfg.allow_public_url {
                (false, None)
            } else {
                let matched = public_urls
                    .iter()
                    .filter_map(|u| extract_origin(u))
                    .any(|pub_origin| origin_norm.eq_ignore_ascii_case(&pub_origin));
                if matched {
                    (true, Some(origin_norm.to_string()))
                } else {
                    (false, None)
                }
            }
        }
        "custom" => {
            let mut matched = false;
            let mut wildcard_star = false;
            for pat in &cfg.allowed_origins {
                let p = pat.trim().trim_end_matches('/');
                if p.is_empty() {
                    continue;
                }
                if p == "*" {
                    if !cfg.allow_credentials {
                        matched = true;
                        wildcard_star = true;
                        break;
                    }
                    continue;
                }
                if p.eq_ignore_ascii_case(origin_norm) {
                    matched = true;
                    break;
                }
                if cfg.allow_subdomain_wildcard && matches_subdomain_wildcard(origin_norm, p) {
                    matched = true;
                    break;
                }
            }
            if matched {
                let val = if wildcard_star {
                    "*".to_string()
                } else {
                    origin_norm.to_string()
                };
                (true, Some(val))
            } else {
                (false, None)
            }
        }
        _ => (false, None),
    };

    if !allowed {
        return CorsDecision {
            allowed: false,
            headers,
        };
    }

    if let Some(val) = allow_origin_val {
        headers.push(("Access-Control-Allow-Origin".into(), val));
    }
    if cfg.allow_credentials {
        headers.push(("Access-Control-Allow-Credentials".into(), "true".into()));
    }

    let expose = match &cfg.expose_headers {
        Some(list) if !list.is_empty() => list.join(", "),
        _ => DEFAULT_EXPOSE_HEADERS.to_string(),
    };
    headers.push(("Access-Control-Expose-Headers".into(), expose));

    if is_preflight {
        let methods = match &cfg.allowed_methods {
            Some(list) if !list.is_empty() => list.join(", "),
            _ => DEFAULT_ALLOWED_METHODS.to_string(),
        };
        headers.push(("Access-Control-Allow-Methods".into(), methods));

        let mut allow_h: Vec<String> = match &cfg.allowed_headers {
            Some(list) if !list.is_empty() => list.clone(),
            _ => DEFAULT_ALLOWED_HEADERS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
        for extra in extra_allowed_headers {
            if !allow_h.iter().any(|h| h.eq_ignore_ascii_case(extra)) {
                allow_h.push(extra.clone());
            }
        }
        headers.push(("Access-Control-Allow-Headers".into(), allow_h.join(", ")));
        headers.push(("Access-Control-Max-Age".into(), cfg.max_age.to_string()));
    }

    CorsDecision {
        allowed: true,
        headers,
    }
}

/// Extract `scheme://host[:port]` from a public URL.
pub fn extract_origin(url: &str) -> Option<String> {
    let u = url.trim();
    let (scheme, rest) = u.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), authority))
}

/// Match `https://sub.example.com` against the pattern `https://*.example.com`.
fn matches_subdomain_wildcard(origin: &str, pattern: &str) -> bool {
    let Some((p_scheme, p_rest)) = pattern.split_once("://") else {
        return false;
    };
    let Some(suffix) = p_rest.strip_prefix("*.") else {
        return false;
    };
    let Some((o_scheme, o_host)) = origin.split_once("://") else {
        return false;
    };
    if !o_scheme.eq_ignore_ascii_case(p_scheme) {
        return false;
    }
    let dot_suffix = format!(".{}", suffix.to_ascii_lowercase());
    let o_lower = o_host.to_ascii_lowercase();
    o_lower.ends_with(&dot_suffix) && o_lower.len() > dot_suffix.len()
}

// ---------------------------------------------------------------- Trusted Proxy CIDR (T-5.8)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl Cidr {
    pub fn parse(raw: &str) -> Option<Cidr> {
        let raw = raw.trim();
        let (ip_str, prefix_str) = match raw.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (raw, None),
        };
        let ip: IpAddr = ip_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_str {
                    Some(p) => p.parse().ok()?,
                    None => 32,
                };
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                let net = u32::from(v4) & mask;
                Some(Cidr::V4 { net, mask })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_str {
                    Some(p) => p.parse().ok()?,
                    None => 128,
                };
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                let net = u128::from(v6) & mask;
                Some(Cidr::V6 { net, mask })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Cidr::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Cidr::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            (Cidr::V4 { net, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4: Ipv4Addr| (u32::from(v4) & mask) == net),
            (Cidr::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

pub fn parse_cidrs(raw: &[String]) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let c = Cidr::parse(s).ok_or_else(|| format!("invalid CIDR: '{s}'"))?;
        out.push(c);
    }
    Ok(out)
}

pub fn is_trusted_proxy(peer_ip: IpAddr, cidrs: &[Cidr]) -> bool {
    cidrs.iter().any(|c| c.contains(peer_ip))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedInfo {
    pub client_ip: IpAddr,
    pub proto: Option<String>,
    pub host: Option<String>,
    pub trusted: bool,
}

/// Resolve `X-Forwarded-*` headers ONLY if `peer_ip` is within `cidrs`.
/// From an untrusted source, all forwarded headers are ignored.
pub fn resolve_forwarded(
    peer_ip: IpAddr,
    cidrs: &[Cidr],
    x_forwarded_for: Option<&str>,
    x_forwarded_proto: Option<&str>,
    x_forwarded_host: Option<&str>,
) -> ForwardedInfo {
    if !is_trusted_proxy(peer_ip, cidrs) {
        return ForwardedInfo {
            client_ip: peer_ip,
            proto: None,
            host: None,
            trusted: false,
        };
    }

    let client_ip = match x_forwarded_for
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => peer_ip,
        },
        None => peer_ip,
    };
    let proto = x_forwarded_proto
        .map(str::trim)
        .filter(|s| matches!(*s, "http" | "https"))
        .map(str::to_string);
    let host = x_forwarded_host
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
        .map(str::to_string);

    ForwardedInfo {
        client_ip,
        proto,
        host,
        trusted: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_auto_custom_off_null_and_mcp_headers() {
        // Auto without public_url → effectively off
        let auto_cfg = CorsConfig::default();
        let d = evaluate_cors(&auto_cfg, Some("https://mcp.example.com"), None, &[], true);
        assert!(!d.allowed);
        assert!(d.headers.iter().any(|(k, v)| k == "Vary" && v == "Origin"));

        // Auto with a matching public_url → allowed + expose Mcp-Session-Id + require_headers
        let d = evaluate_cors(
            &auto_cfg,
            Some("https://mcp.example.com"),
            Some("https://mcp.example.com/mcp"),
            &["X-Custom-Req".into()],
            true,
        );
        assert!(d.allowed);
        assert!(d.headers.iter().any(|(k, v)| {
            k == "Access-Control-Allow-Origin" && v == "https://mcp.example.com"
        }));
        assert!(d.headers.iter().any(|(k, v)| {
            k == "Access-Control-Expose-Headers" && v.contains("Mcp-Session-Id")
        }));
        assert!(
            d.headers.iter().any(|(k, v)| {
                k == "Access-Control-Allow-Headers" && v.contains("X-Custom-Req")
            })
        );

        // Origin: null is always rejected
        let custom_star = CorsConfig {
            mode: "custom".into(),
            allowed_origins: vec!["*".into()],
            ..Default::default()
        };
        assert!(!evaluate_cors(&custom_star, Some("null"), None, &[], false).allowed);

        // * + allow_credentials is rejected
        let unsafe_star = CorsConfig {
            mode: "custom".into(),
            allowed_origins: vec!["*".into()],
            allow_credentials: true,
            ..Default::default()
        };
        assert!(
            !evaluate_cors(&unsafe_star, Some("https://evil.example"), None, &[], false).allowed
        );

        // Subdomain wildcard opt-in
        let wild = CorsConfig {
            mode: "custom".into(),
            allowed_origins: vec!["https://*.example.org".into()],
            allow_subdomain_wildcard: true,
            ..Default::default()
        };
        assert!(evaluate_cors(&wild, Some("https://app.example.org"), None, &[], false).allowed);
        assert!(!evaluate_cors(&wild, Some("https://example.org"), None, &[], false).allowed);
    }

    #[test]
    fn trusted_proxy_cidr_ipv4_ipv6_and_anti_spoofing() {
        let cidrs =
            parse_cidrs(&["10.0.0.0/8".into(), "127.0.0.1/32".into(), "::1/128".into()]).unwrap();
        assert!(parse_cidrs(&["not-a-cidr".into()]).is_err());

        // Trusted source → X-Forwarded-* headers are used
        let trusted = resolve_forwarded(
            "10.1.2.3".parse().unwrap(),
            &cidrs,
            Some("203.0.113.5, 10.1.2.3"),
            Some("https"),
            Some("mcp.example.com"),
        );
        assert!(trusted.trusted);
        assert_eq!(trusted.client_ip, "203.0.113.5".parse::<IpAddr>().unwrap());
        assert_eq!(trusted.proto.as_deref(), Some("https"));
        assert_eq!(trusted.host.as_deref(), Some("mcp.example.com"));

        // UNTRUSTED source → X-Forwarded-* headers are ignored completely (anti-spoofing)
        let untrusted = resolve_forwarded(
            "198.51.100.9".parse().unwrap(),
            &cidrs,
            Some("127.0.0.1"),
            Some("https"),
            Some("spoofed.example"),
        );
        assert!(!untrusted.trusted);
        assert_eq!(
            untrusted.client_ip,
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(untrusted.proto, None);
        assert_eq!(untrusted.host, None);
    }

    #[test]
    fn cors_auto_allows_multiple_active_domains() {
        let cfg = CorsConfig::default();
        let urls = vec![
            "https://primary.test.invalid".to_string(),
            "https://alias.test.invalid".to_string(),
        ];

        let d1 = evaluate_cors_with_public_urls(
            &cfg,
            Some("https://primary.test.invalid"),
            &urls,
            &[],
            true,
        );
        assert!(d1.allowed);
        assert!(d1.headers.iter().any(
            |(k, v)| k == "Access-Control-Allow-Origin" && v == "https://primary.test.invalid"
        ));

        let d2 = evaluate_cors_with_public_urls(
            &cfg,
            Some("https://alias.test.invalid"),
            &urls,
            &[],
            true,
        );
        assert!(d2.allowed);
        assert!(
            d2.headers
                .iter()
                .any(|(k, v)| k == "Access-Control-Allow-Origin"
                    && v == "https://alias.test.invalid")
        );

        let d3 = evaluate_cors_with_public_urls(
            &cfg,
            Some("https://foreign.test.invalid"),
            &urls,
            &[],
            true,
        );
        assert!(!d3.allowed);
    }

    #[test]
    fn t_f46a_2_cors_from_json_fails_closed_and_extract_origin_strips_query_and_fragment() {
        assert!(CorsConfig::from_json("{corrupt").is_err());
        assert!(CorsConfig::from_json("").is_err());
        let parsed = CorsConfig::from_json(r#"{"mode":"off"}"#).unwrap();
        assert_eq!(parsed.mode, "off");

        let origin = format!("https://{}", "example.test");
        assert_eq!(
            extract_origin(&format!("{origin}?foo=bar")),
            Some(origin.clone())
        );
        assert_eq!(
            extract_origin(&format!("{origin}#section")),
            Some(origin.clone())
        );
        assert_eq!(
            extract_origin("HTTPS://Example.TEST:8443?a=1#frag"),
            Some("https://Example.TEST:8443".to_string())
        );
        assert_eq!(extract_origin("https://?foo=bar"), None);
        assert_eq!(extract_origin("https://#frag"), None);

        let auto_cfg = CorsConfig::default();
        let matched = evaluate_cors(
            &auto_cfg,
            Some(&origin),
            Some(&format!("{origin}?foo=bar")),
            &[],
            false,
        );
        assert!(matched.allowed);
    }
}
