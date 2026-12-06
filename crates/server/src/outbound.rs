//! Hardened outbound HTTP helpers (threat-model T2):
//! - URL validation (`validate_upstream_url`) before connecting
//! - DNS resolved IP validation (`check_ip_allowed`) on every hop (anti DNS-rebinding)
//! - `redirects(0)` on `ureq::AgentBuilder` with explicit manual redirect validation
//!   (GET only; POST never follows redirects so credentials/codes cannot leak)
//! - Bounded response body reads (`std::io::Read::take`).

use std::fmt;
use std::io::Read;
use std::net::ToSocketAddrs;
use std::time::Duration;

use mcp_studio_core::proxy::{
    MAX_REDIRECTS, ParsedUrl, SsrfPolicy, check_ip_allowed, validate_upstream_url,
};

#[derive(Debug, Clone)]
pub enum OutboundError {
    UnsafeUrl(String),
    Dns(String),
    HttpStatus(u16),
    TooManyRedirects,
    ResponseTooLarge,
    InvalidUtf8,
    Transport(String),
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutboundError::UnsafeUrl(e) => write!(f, "unsafe outbound URL: {e}"),
            OutboundError::Dns(e) => write!(f, "outbound DNS error: {e}"),
            OutboundError::HttpStatus(code) => write!(f, "HTTP {code}"),
            OutboundError::TooManyRedirects => write!(f, "too many redirects"),
            OutboundError::ResponseTooLarge => write!(f, "response exceeds the size limit"),
            OutboundError::InvalidUtf8 => write!(f, "response is not valid UTF-8"),
            OutboundError::Transport(e) => write!(f, "transport error: {e}"),
        }
    }
}

/// Resolve `host:port` and verify every returned IP address against `policy`.
pub fn verify_resolved_ips(host: &str, port: u16, policy: SsrfPolicy) -> Result<(), OutboundError> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| OutboundError::Dns(format!("DNS failed: {e}")))?;
    let mut resolved = false;
    for addr in addrs {
        resolved = true;
        check_ip_allowed(addr.ip(), policy).map_err(|e| OutboundError::UnsafeUrl(e.to_string()))?;
    }
    if !resolved {
        return Err(OutboundError::Dns("DNS returned no addresses".to_string()));
    }
    Ok(())
}

/// Perform an SSRF-hardened HTTP GET and return `(status_code, utf8_body)`.
///
/// Disables automatic redirects (`redirects(0)`) and manually validates each
/// redirect hop (URL + resolved IPs) up to `MAX_REDIRECTS`.
pub fn http_get_text(
    url: &str,
    timeout: Duration,
    max_bytes: usize,
    policy: SsrfPolicy,
) -> Result<(u16, String), OutboundError> {
    let mut current_url = url.to_string();
    let mut current_parsed = validate_upstream_url(&current_url, policy)
        .map_err(|e| OutboundError::UnsafeUrl(e.to_string()))?;

    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .build();

    for _hop in 0..=MAX_REDIRECTS {
        verify_resolved_ips(&current_parsed.host, current_parsed.port, policy)?;

        let resp = match agent.get(&current_url).set("connection", "close").call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => return Err(OutboundError::HttpStatus(code)),
            Err(ureq::Error::Transport(t)) => {
                return Err(OutboundError::Transport(
                    t.message()
                        .map(str::to_string)
                        .unwrap_or_else(|| t.to_string()),
                ));
            }
        };

        let status = resp.status();
        if (300..400).contains(&status) {
            let Some(loc) = resp.header("location") else {
                return Err(OutboundError::HttpStatus(status));
            };
            let next_url = resolve_redirect_url(&current_parsed, loc);
            let next_parsed = validate_upstream_url(&next_url, policy)
                .map_err(|e| OutboundError::UnsafeUrl(e.to_string()))?;
            current_url = next_url;
            current_parsed = next_parsed;
            continue;
        }
        let body = read_capped_utf8(resp, max_bytes)?;
        return Ok((status, body));
    }

    Err(OutboundError::TooManyRedirects)
}

/// Perform an SSRF-hardened HTTP POST (`application/x-www-form-urlencoded`) without
/// following redirects (protects OAuth codes and client credentials on token exchange).
pub fn http_post_form_text(
    url: &str,
    form_body: &str,
    timeout: Duration,
    max_bytes: usize,
    policy: SsrfPolicy,
) -> Result<String, OutboundError> {
    let parsed =
        validate_upstream_url(url, policy).map_err(|e| OutboundError::UnsafeUrl(e.to_string()))?;
    verify_resolved_ips(&parsed.host, parsed.port, policy)?;

    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .build();

    let resp = match agent
        .post(url)
        .set("connection", "close")
        .set("content-type", "application/x-www-form-urlencoded")
        .send_string(form_body)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => return Err(OutboundError::HttpStatus(code)),
        Err(ureq::Error::Transport(t)) => {
            return Err(OutboundError::Transport(
                t.message()
                    .map(str::to_string)
                    .unwrap_or_else(|| t.to_string()),
            ));
        }
    };

    if (300..400).contains(&resp.status()) {
        return Err(OutboundError::HttpStatus(resp.status()));
    }
    read_capped_utf8(resp, max_bytes)
}

fn resolve_redirect_url(current: &ParsedUrl, location: &str) -> String {
    if location.starts_with('/') && !location.starts_with("//") {
        let host = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        format!("{}://{}:{}{}", current.scheme, host, current.port, location)
    } else {
        location.to_string()
    }
}

fn read_capped_utf8(resp: ureq::Response, max_bytes: usize) -> Result<String, OutboundError> {
    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| OutboundError::Transport(format!("failed to read response: {e}")))?;
    if buf.len() > max_bytes {
        return Err(OutboundError::ResponseTooLarge);
    }
    String::from_utf8(buf).map_err(|_| OutboundError::InvalidUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn default_policy_blocks_loopback_and_metadata() {
        let prod = SsrfPolicy::default();
        let loopback_jwks = format!("http://{}:1/jwks", Ipv4Addr::LOCALHOST);
        let loopback_tok = format!("http://{}:1/token", Ipv4Addr::LOCALHOST);
        let metadata_url = format!(
            "http://{}/latest/meta-data/",
            Ipv4Addr::new(169, 254, 169, 254)
        );
        assert!(matches!(
            http_get_text(&loopback_jwks, Duration::from_secs(1), 1024, prod),
            Err(OutboundError::UnsafeUrl(_))
        ));
        assert!(matches!(
            http_get_text(&metadata_url, Duration::from_secs(1), 1024, prod),
            Err(OutboundError::UnsafeUrl(_))
        ));
        assert!(matches!(
            http_post_form_text(&loopback_tok, "a=b", Duration::from_secs(1), 1024, prod),
            Err(OutboundError::UnsafeUrl(_))
        ));
    }

    #[test]
    fn redirect_to_metadata_is_blocked() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let metadata_loc = format!(
            "http://{}/latest/meta-data/",
            Ipv4Addr::new(169, 254, 169, 254)
        );
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {metadata_loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let err = http_get_text(
            &format!("http://{addr}/start"),
            Duration::from_secs(2),
            1024,
            dev,
        )
        .unwrap_err();
        assert!(matches!(err, OutboundError::UnsafeUrl(_)));
    }
}
