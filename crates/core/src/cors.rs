//! CORS engine & Trusted Proxy CIDR evaluator (F5: T-5.6, T-5.7, T-5.8;
//! features/tunnel-domain.md).
//!
//! Aturan terkunci:
//! - Mode `off`: tidak ada header CORS.
//! - Mode `auto`: izinkan `tunnel.public_url`; efektif `off` bila `public_url` kosong.
//! - Mode `custom`: izinkan `allowed_origins` (plus wildcard subdomain opt-in).
//! - `Origin: null` SELALU ditolak.
//! - `*` + `allow_credentials: true` tidak pernah diizinkan.
//! - Selalu kirim `Vary: Origin` saat mengevaluasi CORS.
//! - `X-Forwarded-*` hanya dipercaya bila `peer_ip` cocok dengan CIDR tepercaya.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
    pub fn from_json(raw: &str) -> Self {
        serde_json::from_str(raw).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsDecision {
    pub allowed: bool,
    pub headers: Vec<(String, String)>,
}

/// Evaluasi header `Origin` untuk request normal maupun preflight `OPTIONS`.
/// `extra_allowed_headers` memuat `require_headers` workspace agar preflight lolos.
pub fn evaluate_cors(
    cfg: &CorsConfig,
    origin: Option<&str>,
    public_url: Option<&str>,
    extra_allowed_headers: &[String],
    is_preflight: bool,
) -> CorsDecision {
    // Tanpa header Origin (mis. klien non-browser / curl) → bukan request CORS browser.
    let Some(raw_origin) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
        return CorsDecision {
            allowed: true,
            headers: vec![("Vary".into(), "Origin".into())],
        };
    };

    // `Origin: null` selalu ditolak (threat model / tunnel-domain.md).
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
            } else if let Some(pub_origin) = public_url.and_then(extract_origin) {
                if origin_norm.eq_ignore_ascii_case(&pub_origin) {
                    (true, Some(origin_norm.to_string()))
                } else {
                    (false, None)
                }
            } else {
                // Mode auto efektif off bila public_url kosong.
                (false, None)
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

/// Ekstrak `scheme://host[:port]` dari URL publik.
pub fn extract_origin(url: &str) -> Option<String> {
    let u = url.trim();
    let (scheme, rest) = u.split_once("://")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), authority))
}

/// Cocokkan `https://sub.example.com` terhadap pola `https://*.example.com`.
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
        let c = Cidr::parse(s).ok_or_else(|| format!("CIDR tidak valid: '{s}'"))?;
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

/// Resolusi header `X-Forwarded-*` HANYA jika `peer_ip` berada dalam `cidrs`.
/// Dari sumber tak tepercaya, seluruh header forwarded diabaikan.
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

    let client_ip = x_forwarded_for
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .unwrap_or(peer_ip);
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

#[allow(dead_code)]
fn _ipv6_dummy(_: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_auto_custom_off_null_dan_mcp_headers() {
        // Auto tanpa public_url → efektif off
        let auto_cfg = CorsConfig::default();
        let d = evaluate_cors(&auto_cfg, Some("https://mcp.example.com"), None, &[], true);
        assert!(!d.allowed);
        assert!(d.headers.iter().any(|(k, v)| k == "Vary" && v == "Origin"));

        // Auto dengan public_url cocok → diizinkan + expose Mcp-Session-Id + require_headers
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

        // Origin: null selalu ditolak
        let custom_star = CorsConfig {
            mode: "custom".into(),
            allowed_origins: vec!["*".into()],
            ..Default::default()
        };
        assert!(!evaluate_cors(&custom_star, Some("null"), None, &[], false).allowed);

        // * + allow_credentials ditolak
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
    fn trusted_proxy_cidr_ipv4_ipv6_dan_anti_spoofing() {
        let cidrs =
            parse_cidrs(&["10.0.0.0/8".into(), "127.0.0.1/32".into(), "::1/128".into()]).unwrap();
        assert!(parse_cidrs(&["bukan-cidr".into()]).is_err());

        // Sumber tepercaya → header X-Forwarded-* dipakai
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

        // Sumber TAK tepercaya → header X-Forwarded-* diabaikan total (anti-spoofing)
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
}
