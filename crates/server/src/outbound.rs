//! Hardened outbound HTTP helpers (threat-model T2):
//! - URL validation (`validate_upstream_url`) before connecting
//! - DNS resolved IP validation (`check_ip_allowed`) on every hop (anti DNS-rebinding)
//! - `redirects(0)` on `ureq::AgentBuilder` with explicit manual redirect validation
//!   (GET only; POST never follows redirects so credentials/codes cannot leak)
//! - Bounded response body reads (`std::io::Read::take`).

use std::fmt;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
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

/// Verify every candidate socket address against `policy` and return the pinned list.
pub fn verify_socket_addrs<I>(
    addrs: I,
    policy: SsrfPolicy,
) -> Result<Vec<SocketAddr>, OutboundError>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut verified = Vec::new();
    for addr in addrs {
        check_ip_allowed(addr.ip(), policy).map_err(|e| OutboundError::UnsafeUrl(e.to_string()))?;
        verified.push(addr);
    }
    if verified.is_empty() {
        return Err(OutboundError::Dns("DNS returned no addresses".to_string()));
    }
    Ok(verified)
}

/// Resolve `host:port`, verify every returned IP against `policy`, and return the pinned addresses.
pub fn resolve_and_verify_ips(
    host: &str,
    port: u16,
    policy: SsrfPolicy,
) -> Result<Vec<SocketAddr>, OutboundError> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| OutboundError::Dns(format!("DNS failed: {e}")))?;
    verify_socket_addrs(addrs, policy)
}

/// Resolve `host:port` and verify every returned IP address against `policy`.
pub fn verify_resolved_ips(host: &str, port: u16, policy: SsrfPolicy) -> Result<(), OutboundError> {
    resolve_and_verify_ips(host, port, policy).map(|_| ())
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

/// Compute lowercase hex HMAC-SHA256 signature for webhook payloads (`X-Mcp-Studio-Signature-256`).
pub fn hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let tag = ring::hmac::sign(&key, payload);
    hex::encode(tag.as_ref())
}

/// Perform an SSRF-hardened HTTP POST (`application/json`) without following redirects.
pub fn http_post_json_signed(
    url: &str,
    json_body: &str,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
    max_bytes: usize,
    policy: SsrfPolicy,
) -> Result<(u16, String), OutboundError> {
    let parsed =
        validate_upstream_url(url, policy).map_err(|e| OutboundError::UnsafeUrl(e.to_string()))?;
    verify_resolved_ips(&parsed.host, parsed.port, policy)?;

    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .build();

    let mut req = agent
        .post(url)
        .set("connection", "close")
        .set("content-type", "application/json");
    for (k, v) in extra_headers {
        req = req.set(k, v);
    }

    let resp = match req.send_string(json_body) {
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
        return Err(OutboundError::HttpStatus(status));
    }
    let body = read_capped_utf8(resp, max_bytes)?;
    Ok((status, body))
}

#[derive(Debug, Clone)]
pub struct WebhookDeliveryOutcome {
    pub status: u16,
    pub attempts: u32,
}

/// Deliver a JSON webhook with `X-Mcp-Studio-Event`, `X-Mcp-Studio-Delivery`, and
/// `X-Mcp-Studio-Signature-256: sha256=<hex>` headers, retrying on 5xx / transport failures
/// with bounded exponential backoff. Never retries `UnsafeUrl` or 4xx errors.
#[allow(clippy::too_many_arguments)]
pub fn deliver_webhook_with_retry(
    url: &str,
    event: &str,
    delivery_id: &str,
    payload_json: &str,
    signing_secret: Option<&[u8]>,
    policy: SsrfPolicy,
    max_attempts: u32,
    base_backoff_ms: u64,
) -> Result<WebhookDeliveryOutcome, OutboundError> {
    let attempts_cap = max_attempts.clamp(1, 5);
    let sig_header = signing_secret
        .filter(|s| !s.is_empty())
        .map(|s| format!("sha256={}", hmac_sha256_hex(s, payload_json.as_bytes())));

    let mut headers: Vec<(&str, &str)> = vec![
        ("X-Mcp-Studio-Event", event),
        ("X-Mcp-Studio-Delivery", delivery_id),
    ];
    if let Some(ref sig) = sig_header {
        headers.push(("X-Mcp-Studio-Signature-256", sig.as_str()));
    }

    let mut last_err = OutboundError::Transport("webhook delivery did not run".into());
    for attempt in 1..=attempts_cap {
        match http_post_json_signed(
            url,
            payload_json,
            &headers,
            Duration::from_secs(5),
            16 * 1024,
            policy,
        ) {
            Ok((status, _)) => {
                return Ok(WebhookDeliveryOutcome {
                    status,
                    attempts: attempt,
                });
            }
            Err(e @ OutboundError::UnsafeUrl(_)) => return Err(e),
            Err(OutboundError::HttpStatus(code)) if (400..500).contains(&code) => {
                return Err(OutboundError::HttpStatus(code));
            }
            Err(e) => {
                last_err = e;
                if attempt < attempts_cap && base_backoff_ms > 0 {
                    let shift = (attempt - 1).min(4);
                    let delay = base_backoff_ms.saturating_mul(1u64 << shift);
                    std::thread::sleep(Duration::from_millis(delay));
                }
            }
        }
    }
    Err(last_err)
}

pub(crate) fn resolve_redirect_url(current: &ParsedUrl, location: &str) -> String {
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

    #[test]
    fn webhook_hmac_signature_retry_on_5xx_and_ssrf_block() {
        let sig = hmac_sha256_hex(b"top-secret", br#"{"event":"quota.exceeded"}"#);
        assert_eq!(sig.len(), 64);
        assert_eq!(
            sig,
            hmac_sha256_hex(b"top-secret", br#"{"event":"quota.exceeded"}"#)
        );

        // Default SSRF policy blocks loopback/metadata immediately (no retry)
        let loopback = format!("http://{}:1/hook", Ipv4Addr::LOCALHOST);
        let err = deliver_webhook_with_retry(
            &loopback,
            "quota.exceeded",
            "del-1",
            "{}",
            Some(b"sec"),
            SsrfPolicy::default(),
            3,
            5,
        )
        .unwrap_err();
        assert!(matches!(err, OutboundError::UnsafeUrl(_)));

        // Mock receiver: 1st request returns 503, 2nd returns 200 and verifies HMAC header
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for i in 0..2 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = tx.send(req_str);
                let resp = if i == 0 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let payload = r#"{"event":"quota.exceeded","workspace_id":"ws-1"}"#;
        let expected_sig = format!(
            "sha256={}",
            hmac_sha256_hex(b"wh-sec-123", payload.as_bytes())
        );
        let out = deliver_webhook_with_retry(
            &format!("http://{addr}/hook"),
            "quota.exceeded",
            "del-2",
            payload,
            Some(b"wh-sec-123"),
            SsrfPolicy {
                allow_private_dev: true,
            },
            3,
            5,
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.attempts, 2);

        let first_req = rx.recv().unwrap();
        let second_req = rx.recv().unwrap();
        assert!(
            first_req.to_ascii_lowercase().contains(&format!(
                "x-mcp-studio-signature-256: {}",
                expected_sig.to_ascii_lowercase()
            )),
            "{first_req}"
        );
        assert!(
            second_req
                .to_ascii_lowercase()
                .contains("x-mcp-studio-event: quota.exceeded"),
            "{second_req}"
        );
    }
}
