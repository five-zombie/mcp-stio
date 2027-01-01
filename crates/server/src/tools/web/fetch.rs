//! In-memory HTTP `GET`/`HEAD` fetcher (`web.fetch`) with per-hop SSRF + DNS
//! verification, public GitHub blob-to-raw mapping, bounded reads, RAM reservation,
//! and native MCP image block encoding (`<= 1 MiB`).

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use mcp_studio_core::proxy::{MAX_REDIRECTS, ParsedUrl, SsrfPolicy};
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::resources::ResourceGovernor;

use crate::outbound::{OutboundError, verify_socket_addrs};
use crate::tools::encode_base64_rfc4648;

use super::media::{
    ContentKind, ImageKind, classify_content_type, decode_text_bytes, read_capped_bytes,
    slice_utf8_bytes, validate_image_payload,
};
use super::ram::{
    WebRamGuard, WebRamLedger, reserve_web_ram_with_budget, reserve_web_ram_with_governor,
};
use super::url::{
    normalize_github_blob_url_with_policy, resolve_redirect_url, same_origin, strip_url_fragment,
    validate_url_with_policy,
};
use super::{
    DEFAULT_TEXT_SLICE_BYTES, IMAGE_RAM_PEAK_FACTOR, MAX_FETCH_DEADLINE, MAX_TEXT_SLICE_BYTES,
    MAX_WEB_IMAGE_BYTES, MAX_WEB_TEXT_BYTES, WebError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FetchMethod {
    Get,
    Head,
}

impl FetchMethod {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            FetchMethod::Get => "GET",
            FetchMethod::Head => "HEAD",
        }
    }

    pub(super) fn parse(raw: Option<&str>) -> Result<Self, WebError> {
        let Some(val) = raw else {
            return Ok(FetchMethod::Get);
        };
        let norm = val.trim().to_ascii_uppercase();
        match norm.as_str() {
            "" | "GET" => Ok(FetchMethod::Get),
            "HEAD" => Ok(FetchMethod::Head),
            other => Err(WebError::InvalidParams(format!(
                "unsupported HTTP method '{other}'; only GET and HEAD are allowed"
            ))),
        }
    }
}

/// Execution context for HTTP fetches. Production always locks both `initial_policy`
/// and `redirect_policy` to `SsrfPolicy::default()` (`allow_private_dev = false`).
pub(super) struct FetchEnv<'a> {
    pub(super) ledger: &'a WebRamLedger,
    pub(super) governor: &'a ResourceGovernor,
    initial_policy: SsrfPolicy,
    redirect_policy: SsrfPolicy,
    budget_override: Option<u64>,
}

impl<'a> FetchEnv<'a> {
    pub(super) fn production(ledger: &'a WebRamLedger, governor: &'a ResourceGovernor) -> Self {
        Self {
            ledger,
            governor,
            initial_policy: SsrfPolicy::default(),
            redirect_policy: SsrfPolicy::default(),
            budget_override: None,
        }
    }

    pub(super) fn initial_policy(&self) -> SsrfPolicy {
        self.initial_policy
    }

    pub(super) fn redirect_policy(&self) -> SsrfPolicy {
        self.redirect_policy
    }

    pub(super) fn reserve(&self, bytes: u64) -> Result<WebRamGuard<'a>, WebError> {
        match self.budget_override {
            Some(budget) => reserve_web_ram_with_budget(self.ledger, self.governor, bytes, budget),
            None => reserve_web_ram_with_governor(self.ledger, self.governor, bytes),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(
        ledger: &'a WebRamLedger,
        governor: &'a ResourceGovernor,
        initial_policy: SsrfPolicy,
        redirect_policy: SsrfPolicy,
        budget_override: Option<u64>,
    ) -> Self {
        Self {
            ledger,
            governor,
            initial_policy,
            redirect_policy,
            budget_override,
        }
    }
}

#[derive(Debug)]
pub(super) enum FetchBody {
    Empty,
    Text(String),
    Image { kind: ImageKind, bytes: Vec<u8> },
}

#[derive(Debug)]
pub(super) struct FetchResponse<'a> {
    pub(super) requested_url: String,
    pub(super) final_url: String,
    pub(super) final_parsed: ParsedUrl,
    pub(super) github_rewritten: bool,
    pub(super) status: u16,
    pub(super) content_type: String,
    pub(super) content_length: Option<u64>,
    pub(super) redirect_count: usize,
    pub(super) body: FetchBody,
    pub(super) ram_guard: Option<WebRamGuard<'a>>,
}

fn parse_content_length_value(raw: &str) -> Result<u64, WebError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WebError::Io(
            "invalid Content-Length header: expected non-negative ASCII digits".to_string(),
        ));
    }
    trimmed
        .parse::<u64>()
        .map_err(|e| WebError::Io(format!("invalid Content-Length header: {e}")))
}

fn parse_content_length(resp: &ureq::Response) -> Result<Option<u64>, WebError> {
    let values = resp.all("content-length");
    match values.as_slice() {
        [] => Ok(None),
        [raw] => parse_content_length_value(raw).map(Some),
        _ => Err(WebError::Io(
            "invalid Content-Length header: multiple values are not allowed".to_string(),
        )),
    }
}

fn map_outbound_err(err: OutboundError) -> WebError {
    match err {
        OutboundError::UnsafeUrl(msg) => WebError::UnsafeUrl(msg),
        other => WebError::Io(other.to_string()),
    }
}

fn make_pinned_resolver(
    expected_host: String,
    expected_port: u16,
    pinned_addrs: Vec<SocketAddr>,
) -> impl ureq::Resolver + 'static {
    move |netloc: &str| {
        let Some((raw_host, raw_port)) = netloc.rsplit_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pinned resolver rejected malformed netloc",
            ));
        };
        let Ok(port) = raw_port.parse::<u16>() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pinned resolver rejected invalid port",
            ));
        };
        let host = raw_host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(raw_host)
            .trim_end_matches('.');
        if port != expected_port || !host.eq_ignore_ascii_case(&expected_host) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("pinned resolver rejected unexpected target '{netloc}'"),
            ));
        }
        if pinned_addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pinned resolver has no verified addresses",
            ));
        }
        Ok(pinned_addrs.clone())
    }
}

fn build_agent(timeout: Duration, resolver: impl ureq::Resolver + 'static) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(timeout)
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .timeout_write(timeout)
        .redirects(0)
        .resolver(resolver)
        .build()
}

fn map_transport_err(err: ureq::Transport) -> WebError {
    let detail = err
        .message()
        .map(str::to_string)
        .unwrap_or_else(|| err.to_string());
    let lower = detail.to_ascii_lowercase();
    if matches!(err.kind(), ureq::ErrorKind::Io)
        && (lower.contains("timed out") || lower.contains("timeout"))
    {
        WebError::Timeout(detail)
    } else {
        WebError::Io(detail)
    }
}

fn is_empty_status(status: u16) -> bool {
    matches!(status, 204 | 205 | 304) || (100..200).contains(&status)
}

fn check_deadline_remaining(
    deadline_at: Instant,
    max_request: Duration,
) -> Result<Duration, WebError> {
    let remaining = deadline_at.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(WebError::Timeout("request deadline exhausted".to_string()));
    }
    Ok(remaining.min(max_request))
}

/// Per-call options controlling SSRF-hardened HTTP fetches.
#[derive(Debug, Clone, Copy)]
pub(super) struct FetchOptions<'a> {
    pub(super) method: FetchMethod,
    pub(super) deadline_at: Instant,
    pub(super) max_per_request: Duration,
    pub(super) enforce_same_origin: Option<&'a ParsedUrl>,
    pub(super) allow_images: bool,
    pub(super) rewrite_github_blob: bool,
}

pub(super) fn system_resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, OutboundError> {
    (host, port)
        .to_socket_addrs()
        .map(Iterator::collect)
        .map_err(|e| OutboundError::Dns(format!("DNS failed: {e}")))
}

/// Execute an SSRF-hardened `GET` or `HEAD` fetch within `opts.deadline_at`.
///
/// Each hop validates URL syntax, SSRF policy, and resolved IPs before opening a socket.
/// When `opts.enforce_same_origin` is `Some(origin)`, any redirect leaving that origin fails
/// closed with `WebError::CrossOriginRedirect`.
/// When `opts.allow_images` is `false` (used by `web.crawl`), raster image responses are
/// rejected without downloading the body.
/// When `opts.rewrite_github_blob` is `true` (used by `web.fetch`), public GitHub blob URLs
/// map to `raw.githubusercontent.com`; `web.crawl` sets it to `false` to stay same-origin.
pub(super) fn execute_fetch<'a>(
    env: &FetchEnv<'a>,
    raw_url: &str,
    opts: FetchOptions<'_>,
) -> Result<FetchResponse<'a>, WebError> {
    execute_fetch_with_resolver(env, raw_url, opts, system_resolve)
}

pub(super) fn execute_fetch_with_resolver<'a, F>(
    env: &FetchEnv<'a>,
    raw_url: &str,
    opts: FetchOptions<'_>,
    mut resolve_fn: F,
) -> Result<FetchResponse<'a>, WebError>
where
    F: FnMut(&str, u16) -> Result<Vec<SocketAddr>, OutboundError>,
{
    let requested_url = strip_url_fragment(raw_url).to_string();
    let (mut current_url, github_rewritten) = if opts.rewrite_github_blob {
        match normalize_github_blob_url_with_policy(&requested_url, env.initial_policy)? {
            Some(raw_gh) => (raw_gh, true),
            None => (requested_url.clone(), false),
        }
    } else {
        (requested_url.clone(), false)
    };
    let mut current_parsed = validate_url_with_policy(&current_url, env.initial_policy)?;
    if let Some(origin) = opts.enforce_same_origin
        && !same_origin(origin, &current_parsed)
    {
        return Err(WebError::CrossOriginRedirect(current_url));
    }

    for hop in 0..=MAX_REDIRECTS {
        let hop_timeout = check_deadline_remaining(opts.deadline_at, opts.max_per_request)?;
        let active_policy = if hop == 0 {
            env.initial_policy
        } else {
            env.redirect_policy
        };
        let candidates =
            resolve_fn(&current_parsed.host, current_parsed.port).map_err(map_outbound_err)?;
        let pinned_addrs =
            verify_socket_addrs(candidates, active_policy).map_err(map_outbound_err)?;

        let agent = build_agent(
            hop_timeout,
            make_pinned_resolver(
                current_parsed.host.clone(),
                current_parsed.port,
                pinned_addrs,
            ),
        );
        let req = match opts.method {
            FetchMethod::Get => agent.get(&current_url),
            FetchMethod::Head => agent.head(&current_url),
        }
        .set("connection", "close");

        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return Err(map_transport_err(t)),
        };

        let status = resp.status();
        if (300..400).contains(&status)
            && let Some(loc) = resp.header("location")
        {
            if hop == MAX_REDIRECTS {
                return Err(WebError::TooManyRedirects);
            }
            let next_url = resolve_redirect_url(&current_parsed, loc);
            let next_parsed = validate_url_with_policy(&next_url, env.redirect_policy)?;
            if let Some(origin) = opts.enforce_same_origin
                && !same_origin(origin, &next_parsed)
            {
                return Err(WebError::CrossOriginRedirect(next_url));
            }
            current_url = next_url;
            current_parsed = next_parsed;
            continue;
        }

        let content_type = resp.header("content-type").unwrap_or("").trim().to_string();
        let content_length = parse_content_length(&resp)?;
        if opts.method == FetchMethod::Head || is_empty_status(status) {
            return Ok(FetchResponse {
                requested_url,
                final_url: current_url,
                final_parsed: current_parsed,
                github_rewritten,
                status,
                content_type,
                content_length,
                redirect_count: hop,
                body: FetchBody::Empty,
                ram_guard: None,
            });
        }

        let kind = classify_content_type(&content_type)?;
        let (body, ram_guard) = match kind {
            ContentKind::RasterImage => {
                if !opts.allow_images {
                    return Err(WebError::UnsupportedContentType(content_type));
                }
                if let Some(len) = content_length
                    && len > MAX_WEB_IMAGE_BYTES as u64
                {
                    return Err(WebError::ResponseTooLarge(MAX_WEB_IMAGE_BYTES));
                }
                let reserve_bytes =
                    (MAX_WEB_IMAGE_BYTES as u64).saturating_mul(IMAGE_RAM_PEAK_FACTOR);
                // Keep the guard attached to FetchResponse until Base64/JSON encoding finishes.
                let guard = env.reserve(reserve_bytes)?;
                let bytes = read_capped_bytes(resp.into_reader(), MAX_WEB_IMAGE_BYTES)?;
                let img_kind = validate_image_payload(&bytes)?;
                (
                    FetchBody::Image {
                        kind: img_kind,
                        bytes,
                    },
                    Some(guard),
                )
            }
            ContentKind::Text => {
                if let Some(len) = content_length
                    && len > MAX_WEB_TEXT_BYTES as u64
                {
                    return Err(WebError::ResponseTooLarge(MAX_WEB_TEXT_BYTES));
                }
                // Keep the guard attached to FetchResponse until slicing/JSON encoding finishes.
                let guard = env.reserve(MAX_WEB_TEXT_BYTES as u64)?;
                let bytes = read_capped_bytes(resp.into_reader(), MAX_WEB_TEXT_BYTES)?;
                let text = decode_text_bytes(&bytes, &content_type)?;
                drop(bytes);
                (FetchBody::Text(text), Some(guard))
            }
        };

        return Ok(FetchResponse {
            requested_url,
            final_url: current_url,
            final_parsed: current_parsed,
            github_rewritten,
            status,
            content_type,
            content_length,
            redirect_count: hop,
            body,
            ram_guard,
        });
    }

    Err(WebError::TooManyRedirects)
}

pub(super) fn parse_slice_args(args: &Value) -> Result<(usize, usize), WebError> {
    let offset_u64 = match args.get("offset") {
        None | Some(Value::Null) => 0,
        Some(v) => v.as_u64().ok_or_else(|| {
            WebError::InvalidParams("offset must be a non-negative integer".into())
        })?,
    };
    let offset = usize::try_from(offset_u64).unwrap_or(usize::MAX);
    let limit_u64 = match args.get("limit") {
        None | Some(Value::Null) => DEFAULT_TEXT_SLICE_BYTES as u64,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| WebError::InvalidParams("limit must be a positive integer".into()))?,
    };
    if limit_u64 == 0 {
        return Err(WebError::InvalidParams(
            "limit must be a positive integer".into(),
        ));
    }
    let limit = usize::try_from(limit_u64)
        .unwrap_or(MAX_TEXT_SLICE_BYTES)
        .min(MAX_TEXT_SLICE_BYTES);
    Ok((offset, limit))
}

pub(super) fn required_url_arg(args: &Value) -> Result<&str, WebError> {
    let raw = args
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() {
        return Err(WebError::InvalidParams("url is required".into()));
    }
    Ok(raw)
}

fn build_fetch_payload<'a>(
    resp: FetchResponse<'a>,
    method: FetchMethod,
    offset: usize,
    limit: usize,
    encode_b64: impl FnOnce(&[u8]) -> String,
) -> (Value, Option<WebRamGuard<'a>>) {
    let FetchResponse {
        requested_url,
        final_url,
        github_rewritten,
        status,
        content_type,
        content_length,
        redirect_count,
        body,
        ram_guard,
        ..
    } = resp;
    let ok = (200..400).contains(&status);
    let payload = match body {
        FetchBody::Empty => json!({
            "url": requested_url,
            "final_url": final_url,
            "github_rewritten": github_rewritten,
            "method": method.as_str(),
            "status": status,
            "ok": ok,
            "content_type": content_type,
            "content_length": content_length,
            "redirect_count": redirect_count,
            "mode": "empty",
            "content": "",
        }),
        FetchBody::Text(text) => {
            let (slice, actual_offset, total_bytes, truncated) =
                slice_utf8_bytes(&text, offset, limit);
            let mut payload = json!({
                "url": requested_url,
                "final_url": final_url,
                "github_rewritten": github_rewritten,
                "method": method.as_str(),
                "status": status,
                "ok": ok,
                "content_type": content_type,
                "content_length": content_length,
                "redirect_count": redirect_count,
                "mode": "text",
                "offset": actual_offset,
                "limit": limit,
                "total_bytes": total_bytes,
                "truncated": truncated,
                "content": slice,
            });
            if truncated && let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "next_offset".to_string(),
                    json!(actual_offset + slice.len()),
                );
            }
            drop(text);
            payload
        }
        FetchBody::Image { kind, bytes } => {
            let size_bytes = bytes.len();
            let b64 = encode_b64(&bytes);
            drop(bytes);
            let image_block = json!({
                "type": "image",
                "data": b64,
                "mimeType": kind.mime_type(),
            });
            json!({
                "url": requested_url,
                "final_url": final_url,
                "github_rewritten": github_rewritten,
                "method": method.as_str(),
                "status": status,
                "ok": ok,
                "content_type": content_type,
                "mime_type": kind.mime_type(),
                "size_bytes": size_bytes,
                "redirect_count": redirect_count,
                "mode": "image",
                "__mcp_image_blocks": [image_block],
            })
        }
    };
    (payload, ram_guard)
}

pub(super) fn handle_web_fetch(env: &FetchEnv<'_>, args: &Value) -> Result<Value, ToolFailure> {
    let url = required_url_arg(args).map_err(|e| e.to_tool_failure())?;
    let method = FetchMethod::parse(args.get("method").and_then(Value::as_str))
        .map_err(|e| e.to_tool_failure())?;
    let (offset, limit) = parse_slice_args(args).map_err(|e| e.to_tool_failure())?;
    let deadline_at = Instant::now() + MAX_FETCH_DEADLINE;

    let resp = execute_fetch(
        env,
        url,
        FetchOptions {
            method,
            deadline_at,
            max_per_request: MAX_FETCH_DEADLINE,
            enforce_same_origin: None,
            allow_images: true,
            rewrite_github_blob: true,
        },
    )
    .map_err(|e| e.to_tool_failure())?;

    let (payload, ram_guard) =
        build_fetch_payload(resp, method, offset, limit, encode_base64_rfc4648);
    drop(ram_guard);
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    fn test_governor() -> ResourceGovernor {
        let cfg = mcp_studio_core::resources::GovernorConfig {
            min_ram_floor_bytes: 32 * 1024 * 1024,
            max_cap_bytes: Some(64 * 1024 * 1024),
            ..mcp_studio_core::resources::GovernorConfig::default()
        };
        ResourceGovernor::new(cfg).expect("valid test governor")
    }

    fn loopback_url(port: u16, path: &str) -> String {
        let scheme = "http";
        let host = "127.0.0.1";
        format!("{scheme}://{host}:{port}{path}")
    }

    fn spawn_server<F>(
        max_requests: usize,
        handler: F,
    ) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>)
    where
        F: Fn(&str) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock listener");
        let port = listener.local_addr().expect("local addr").port();
        let count = Arc::new(AtomicUsize::new(0));
        let count_bg = Arc::clone(&count);
        let handle = thread::spawn(move || {
            for _ in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                count_bg.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                let (status, reason, headers, body) = handler(&req_str);
                let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
                let mut has_cl = false;
                for (k, v) in headers {
                    if k.eq_ignore_ascii_case("content-length") {
                        has_cl = true;
                    }
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_cl && !req_str.starts_with("HEAD ") {
                    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                head.push_str("Connection: close\r\n\r\n");
                let _ = stream.write_all(head.as_bytes());
                if !req_str.starts_with("HEAD ") {
                    let _ = stream.write_all(&body);
                }
                let _ = stream.flush();
            }
        });
        (port, count, handle)
    }

    fn req_path(req: &str) -> &str {
        req.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/")
    }

    #[test]
    fn web_fetch_supports_get_text_svg_pagination_and_head() {
        let (port, _, handle) = spawn_server(4, |req| match req_path(req) {
            "/doc" => (
                200,
                "OK",
                vec![("Content-Type", "text/plain; charset=utf-8".into())],
                b"0123456789abcdef".to_vec(),
            ),
            "/icon.svg" => (
                200,
                "OK",
                vec![("Content-Type", "image/svg+xml".into())],
                b"<svg><circle r=\"1\"/></svg>".to_vec(),
            ),
            _ => (
                200,
                "OK",
                vec![
                    ("Content-Type", "text/html".into()),
                    ("Content-Length", "42".into()),
                ],
                Vec::new(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        let page1 = handle_web_fetch(
            &env,
            &json!({ "url": loopback_url(port, "/doc"), "offset": 0, "limit": 6 }),
        )
        .expect("fetch page1");
        assert_eq!(page1["mode"], "text");
        assert_eq!(page1["content"], "012345");
        assert_eq!(page1["truncated"], true);
        assert_eq!(page1["next_offset"], 6);
        assert_eq!(page1["total_bytes"], 16);

        let page2 = handle_web_fetch(
            &env,
            &json!({ "url": loopback_url(port, "/doc"), "offset": 6, "limit": 100 }),
        )
        .expect("fetch page2");
        assert_eq!(page2["content"], "6789abcdef");
        assert_eq!(page2["truncated"], false);

        let svg = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/icon.svg") }))
            .expect("fetch svg as text");
        assert_eq!(svg["mode"], "text");
        assert_eq!(svg["content"], "<svg><circle r=\"1\"/></svg>");

        let head = handle_web_fetch(
            &env,
            &json!({ "url": loopback_url(port, "/meta"), "method": "HEAD" }),
        )
        .expect("fetch head");
        assert_eq!(head["mode"], "empty");
        assert_eq!(head["method"], "HEAD");
        assert_eq!(head["content_length"], 42);
        assert_eq!(ledger.inflight_bytes(), 0);

        handle.join().expect("server thread finished");
    }

    #[test]
    fn web_fetch_follows_up_to_three_redirects_and_rejects_fourth() {
        let (port, _, handle) = spawn_server(8, |req| match req_path(req) {
            "/r0" => (302, "Found", vec![("Location", "r1".into())], Vec::new()),
            "/r1" => (302, "Found", vec![("Location", "/r2".into())], Vec::new()),
            "/r2" => (302, "Found", vec![("Location", "/r3".into())], Vec::new()),
            "/r3" => (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                b"reached hop 3".to_vec(),
            ),
            "/loop0" => (
                302,
                "Found",
                vec![("Location", "/loop1".into())],
                Vec::new(),
            ),
            "/loop1" => (
                302,
                "Found",
                vec![("Location", "/loop2".into())],
                Vec::new(),
            ),
            "/loop2" => (
                302,
                "Found",
                vec![("Location", "/loop3".into())],
                Vec::new(),
            ),
            _ => (
                302,
                "Found",
                vec![("Location", "/loop4".into())],
                Vec::new(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        let ok = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/r0") }))
            .expect("3 redirects allowed");
        assert_eq!(ok["redirect_count"], 3);
        assert_eq!(ok["content"], "reached hop 3");

        let err = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/loop0") }))
            .expect_err("4th redirect must fail");
        assert_eq!(err.code, "too_many_redirects");
        assert_eq!(ledger.inflight_bytes(), 0);

        handle.join().expect("server thread finished");
    }

    #[test]
    fn web_fetch_blocks_redirects_to_metadata_and_loopback() {
        let secret_listener = TcpListener::bind("127.0.0.1:0").expect("bind secret listener");
        let secret_port = secret_listener.local_addr().expect("secret addr").port();
        secret_listener
            .set_nonblocking(true)
            .expect("set nonblocking");

        let meta_loc = format!("{}://{}/latest/meta-data/", "http", "169.254.169.254");
        let secret_loc = loopback_url(secret_port, "/secret");
        let (port, _, handle) = spawn_server(2, move |req| match req_path(req) {
            "/to-meta" => (
                302,
                "Found",
                vec![("Location", meta_loc.clone())],
                Vec::new(),
            ),
            _ => (
                302,
                "Found",
                vec![("Location", secret_loc.clone())],
                Vec::new(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };

        let meta_env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));
        let err_meta =
            handle_web_fetch(&meta_env, &json!({ "url": loopback_url(port, "/to-meta") }))
                .expect_err("metadata redirect must always be blocked");
        assert_eq!(err_meta.code, "unsafe_url");

        let loopback_redirect_env = FetchEnv::for_test(
            &ledger,
            &gov,
            dev,
            SsrfPolicy::default(),
            Some(16 * 1024 * 1024),
        );
        let err_loop = handle_web_fetch(
            &loopback_redirect_env,
            &json!({ "url": loopback_url(port, "/to-secret") }),
        )
        .expect_err("loopback redirect must be blocked under default policy");
        assert_eq!(err_loop.code, "unsafe_url");
        assert!(
            secret_listener.accept().is_err(),
            "secret loopback server must receive zero requests"
        );

        handle.join().expect("server thread finished");
    }

    #[test]
    fn web_fetch_returns_native_image_block_and_rejects_spoof_or_oversize() {
        let png = b"\x89PNG\r\n\x1a\nfake-png-body".to_vec();
        let png_b64 = encode_base64_rfc4648(&png);
        let big_body = vec![b'P'; MAX_WEB_IMAGE_BYTES + 1];
        let (port, _, handle) = spawn_server(4, move |req| match req_path(req) {
            "/ok.png" => (
                200,
                "OK",
                vec![("Content-Type", "image/png".into())],
                png.clone(),
            ),
            "/spoof.png" => (
                200,
                "OK",
                vec![("Content-Type", "image/png".into())],
                b"<svg></svg>".to_vec(),
            ),
            "/cl-big.png" => (
                200,
                "OK",
                vec![
                    ("Content-Type", "image/png".into()),
                    ("Content-Length", (MAX_WEB_IMAGE_BYTES + 10).to_string()),
                ],
                Vec::new(),
            ),
            _ => (
                200,
                "OK",
                vec![("Content-Type", "image/png".into())],
                big_body.clone(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        let ok = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/ok.png") }))
            .expect("valid png fetch");
        assert_eq!(ok["mode"], "image");
        assert_eq!(ok["mime_type"], "image/png");
        assert_eq!(ok["__mcp_image_blocks"][0]["type"], "image");
        assert_eq!(ok["__mcp_image_blocks"][0]["mimeType"], "image/png");
        assert_eq!(ok["__mcp_image_blocks"][0]["data"], png_b64);

        let spoof = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/spoof.png") }))
            .expect_err("spoofed png must fail");
        assert_eq!(spoof.code, "invalid_image");

        let cl_big = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/cl-big.png") }))
            .expect_err("oversized content-length must fail");
        assert_eq!(cl_big.code, "response_too_large");

        let stream_big = handle_web_fetch(
            &env,
            &json!({ "url": loopback_url(port, "/stream-big.png") }),
        )
        .expect_err("oversized image stream must fail");
        assert_eq!(stream_big.code, "response_too_large");
        assert_eq!(ledger.inflight_bytes(), 0);

        handle.join().expect("server thread finished");
    }

    #[test]
    fn web_fetch_rejects_disallowed_methods_and_reports_memory_pressure() {
        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(128));

        let bad_method = handle_web_fetch(
            &env,
            &json!({ "url": "https://example.test/", "method": "POST" }),
        )
        .expect_err("POST must be rejected");
        assert_eq!(bad_method.code, "invalid_params");

        let (port, _, handle) = spawn_server(1, |_| {
            (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                b"hello".to_vec(),
            )
        });
        let pressure = handle_web_fetch(&env, &json!({ "url": loopback_url(port, "/hello") }))
            .expect_err("tiny budget must trigger memory_pressure");
        assert_eq!(pressure.code, "memory_pressure");
        assert!(pressure.retry_after_ms.is_some());
        assert_eq!(ledger.inflight_bytes(), 0);

        handle.join().expect("server thread finished");
    }

    #[test]
    fn parse_content_length_value_accepts_digits_and_rejects_malformed_values() {
        assert_eq!(parse_content_length_value("0"), Ok(0));
        assert_eq!(parse_content_length_value("  42  "), Ok(42));
        let max_str = u64::MAX.to_string();
        assert_eq!(parse_content_length_value(&max_str), Ok(u64::MAX));

        for bad in [
            "",
            "   ",
            "abc",
            "+42",
            "-1",
            "12, 12",
            "18446744073709551616",
        ] {
            let err = parse_content_length_value(bad)
                .expect_err("malformed Content-Length must fail closed");
            assert_eq!(err.code(), "io_error", "raw={bad:?}");
        }
    }

    #[test]
    fn web_fetch_rejects_invalid_and_duplicate_content_length_fail_closed() {
        let (port, _, handle) = spawn_server(4, |req| match req_path(req) {
            "/head-bad" => (
                200,
                "OK",
                vec![
                    ("Content-Type", "text/html".into()),
                    ("Content-Length", "not-a-number".into()),
                ],
                Vec::new(),
            ),
            "/get-bad" => (
                200,
                "OK",
                vec![
                    ("Content-Type", "text/plain".into()),
                    ("Content-Length", "+42".into()),
                ],
                b"hello".to_vec(),
            ),
            "/head-dup" => (
                200,
                "OK",
                vec![
                    ("Content-Type", "text/html".into()),
                    ("Content-Length", "10".into()),
                    ("Content-Length", "20".into()),
                ],
                Vec::new(),
            ),
            _ => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                Vec::new(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        for (path, method) in [
            ("/head-bad", "HEAD"),
            ("/get-bad", "GET"),
            ("/head-dup", "HEAD"),
        ] {
            let err = handle_web_fetch(
                &env,
                &json!({ "url": loopback_url(port, path), "method": method }),
            )
            .expect_err("invalid Content-Length must fail closed");
            assert_eq!(err.code, "io_error", "path={path}, method={method}");
            assert!(
                err.message.contains("Content-Length"),
                "unexpected error message for {path}: {}",
                err.message
            );
        }

        let absent = handle_web_fetch(
            &env,
            &json!({ "url": loopback_url(port, "/head-absent"), "method": "HEAD" }),
        )
        .expect("absent Content-Length on HEAD remains allowed");
        assert!(absent["content_length"].is_null());
        assert_eq!(ledger.inflight_bytes(), 0);

        handle.join().expect("server thread finished");
    }

    #[test]
    fn t_f46a_3_pinned_resolver_blocks_unexpected_target_and_prevents_dns_rebinding() {
        use std::net::{IpAddr, Ipv4Addr};
        use ureq::Resolver;

        let pinned: SocketAddr = "93.184.216.34:443".parse().expect("valid addr");
        let resolver = make_pinned_resolver("target.test".to_string(), 443, vec![pinned]);
        assert_eq!(
            resolver.resolve("target.test:443").expect("exact match"),
            vec![pinned]
        );
        assert_eq!(
            resolver
                .resolve("TARGET.TEST.:443")
                .expect("case and trailing dot"),
            vec![pinned]
        );
        assert!(resolver.resolve("other.test:443").is_err());
        assert!(resolver.resolve("target.test:8443").is_err());
        assert!(resolver.resolve("target.test").is_err());
        assert!(resolver.resolve("target.test:abc").is_err());

        let v6_pinned: SocketAddr = "[::1]:8080".parse().expect("valid v6 addr");
        let v6_resolver = make_pinned_resolver("::1".to_string(), 8080, vec![v6_pinned]);
        assert_eq!(
            v6_resolver.resolve("[::1]:8080").expect("v6 bracketed"),
            vec![v6_pinned]
        );

        let empty_resolver = make_pinned_resolver("target.test".to_string(), 443, Vec::new());
        assert!(empty_resolver.resolve("target.test:443").is_err());

        // End-to-end DNS rebinding simulation: resolver yields good server on call 1 and
        // would rebind to evil listener on call 2; ureq must never trigger call 2 or connect to evil.
        let (good_port, good_hits, good_handle) = spawn_server(1, |_| {
            (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                b"pinned-good".to_vec(),
            )
        });
        let evil_listener = TcpListener::bind("127.0.0.1:0").expect("bind evil listener");
        let evil_port = evil_listener.local_addr().expect("evil addr").port();
        evil_listener
            .set_nonblocking(true)
            .expect("set nonblocking");

        let good_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), good_port);
        let evil_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), evil_port);
        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        let resolve_calls = AtomicUsize::new(0);
        let url = format!("http://rebind.test:{good_port}/data");
        let resp = execute_fetch_with_resolver(
            &env,
            &url,
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: false,
                rewrite_github_blob: true,
            },
            |_host, _port| {
                let n = resolve_calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(vec![good_addr])
                } else {
                    Ok(vec![evil_addr])
                }
            },
        )
        .expect("pinned fetch must succeed against initial verified address");
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(good_hits.load(Ordering::SeqCst), 1);
        assert!(
            evil_listener.accept().is_err(),
            "evil rebinding listener must receive zero connections"
        );
        match resp.body {
            FetchBody::Text(body) => assert_eq!(body, "pinned-good"),
            other => panic!("expected text body, got {other:?}"),
        }
        assert_eq!(ledger.inflight_bytes(), MAX_WEB_TEXT_BYTES as u64);
        drop(resp.ram_guard);
        assert_eq!(ledger.inflight_bytes(), 0);

        // Mixed DNS response containing any blocked IP must fail closed before connecting.
        let mixed_err = execute_fetch_with_resolver(
            &env,
            &format!("http://mixed.test:{good_port}/data"),
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: false,
                rewrite_github_blob: true,
            },
            |_host, _port| {
                Ok(vec![
                    good_addr,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), good_port),
                ])
            },
        )
        .expect_err("mixed DNS response with metadata IP must fail closed");
        assert_eq!(mixed_err.code(), "unsafe_url");
        assert_eq!(ledger.inflight_bytes(), 0);

        good_handle.join().expect("good server finished");
    }

    #[test]
    fn t_f46b_2_ram_guard_stays_active_through_encoding_and_envelope_and_releases_on_error() {
        let png = b"\x89PNG\r\n\x1a\nfake-png-body".to_vec();
        let png_b64 = encode_base64_rfc4648(&png);
        let (port, _, handle) = spawn_server(5, move |req| match req_path(req) {
            "/ok.png" => (
                200,
                "OK",
                vec![("Content-Type", "image/png".into())],
                png.clone(),
            ),
            "/ok.txt" => (
                200,
                "OK",
                vec![("Content-Type", "text/plain; charset=utf-8".into())],
                b"hello-world".to_vec(),
            ),
            "/head" => (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                Vec::new(),
            ),
            "/spoof.png" => (
                200,
                "OK",
                vec![("Content-Type", "image/png".into())],
                b"<svg></svg>".to_vec(),
            ),
            _ => (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                b"abc\0def".to_vec(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        // Image: guard remains held across Base64 encoding and JSON envelope construction.
        let expected_img_bytes = (MAX_WEB_IMAGE_BYTES as u64).saturating_mul(IMAGE_RAM_PEAK_FACTOR);
        let img_resp = execute_fetch(
            &env,
            &loopback_url(port, "/ok.png"),
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: true,
                rewrite_github_blob: true,
            },
        )
        .expect("image fetch succeeds");
        assert!(img_resp.ram_guard.is_some());
        assert_eq!(ledger.inflight_bytes(), expected_img_bytes);
        assert_eq!(gov.snapshot().claimed_bytes, expected_img_bytes);

        let encoded_with_guard = AtomicUsize::new(0);
        let (img_payload, img_guard) = build_fetch_payload(
            img_resp,
            FetchMethod::Get,
            0,
            DEFAULT_TEXT_SLICE_BYTES,
            |bytes| {
                assert_eq!(ledger.inflight_bytes(), expected_img_bytes);
                assert_eq!(gov.snapshot().claimed_bytes, expected_img_bytes);
                encoded_with_guard.store(1, Ordering::SeqCst);
                encode_base64_rfc4648(bytes)
            },
        );
        assert_eq!(encoded_with_guard.load(Ordering::SeqCst), 1);
        assert_eq!(img_payload["mode"], "image");
        assert_eq!(img_payload["__mcp_image_blocks"][0]["data"], png_b64);
        assert_eq!(ledger.inflight_bytes(), expected_img_bytes);
        assert_eq!(gov.snapshot().claimed_bytes, expected_img_bytes);
        drop(img_guard);
        assert_eq!(ledger.inflight_bytes(), 0);
        assert_eq!(gov.snapshot().claimed_bytes, 0);

        // Text: guard remains held across slicing and JSON envelope construction.
        let expected_txt_bytes = MAX_WEB_TEXT_BYTES as u64;
        let txt_resp = execute_fetch(
            &env,
            &loopback_url(port, "/ok.txt"),
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: true,
                rewrite_github_blob: true,
            },
        )
        .expect("text fetch succeeds");
        assert!(txt_resp.ram_guard.is_some());
        assert_eq!(ledger.inflight_bytes(), expected_txt_bytes);
        assert_eq!(gov.snapshot().claimed_bytes, expected_txt_bytes);

        let (txt_payload, txt_guard) =
            build_fetch_payload(txt_resp, FetchMethod::Get, 0, 5, encode_base64_rfc4648);
        assert_eq!(txt_payload["mode"], "text");
        assert_eq!(txt_payload["content"], "hello");
        assert_eq!(txt_payload["truncated"], true);
        assert_eq!(ledger.inflight_bytes(), expected_txt_bytes);
        assert_eq!(gov.snapshot().claimed_bytes, expected_txt_bytes);
        drop(txt_guard);
        assert_eq!(ledger.inflight_bytes(), 0);
        assert_eq!(gov.snapshot().claimed_bytes, 0);

        // HEAD: no body reservation is acquired.
        let head_resp = execute_fetch(
            &env,
            &loopback_url(port, "/head"),
            FetchOptions {
                method: FetchMethod::Head,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: true,
                rewrite_github_blob: true,
            },
        )
        .expect("head fetch succeeds");
        assert!(head_resp.ram_guard.is_none());
        assert_eq!(ledger.inflight_bytes(), 0);
        assert_eq!(gov.snapshot().claimed_bytes, 0);

        // Error paths after reservation immediately release both ledger and governor claims.
        let spoof_err = execute_fetch(
            &env,
            &loopback_url(port, "/spoof.png"),
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: true,
                rewrite_github_blob: true,
            },
        )
        .expect_err("spoofed image must fail");
        assert_eq!(spoof_err.code(), "invalid_image");
        assert_eq!(ledger.inflight_bytes(), 0);
        assert_eq!(gov.snapshot().claimed_bytes, 0);

        let nul_err = execute_fetch(
            &env,
            &loopback_url(port, "/nul.txt"),
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: None,
                allow_images: true,
                rewrite_github_blob: true,
            },
        )
        .expect_err("text payload with NUL byte must fail");
        assert_eq!(nul_err.code(), "unsupported_content_type");
        assert_eq!(ledger.inflight_bytes(), 0);
        assert_eq!(gov.snapshot().claimed_bytes, 0);

        handle.join().expect("server thread finished");
    }

    #[test]
    fn t_f46b_3_github_blob_rewrite_honors_flag_with_same_origin() {
        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let policy = SsrfPolicy::default();
        let env = FetchEnv::for_test(&ledger, &gov, policy, policy, Some(16 * 1024 * 1024));
        let blob_url = "https://github.com/five-zombie/mcp-stio/blob/main/README.md";
        let origin = validate_url_with_policy(blob_url, policy).expect("valid github origin");

        // With rewrite enabled and same-origin enforced, github.com -> raw.githubusercontent.com fails pre-DNS.
        let mut rewrite_hosts = Vec::new();
        let err_rewrite = execute_fetch_with_resolver(
            &env,
            blob_url,
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: Some(&origin),
                allow_images: false,
                rewrite_github_blob: true,
            },
            |host, _port| {
                rewrite_hosts.push(host.to_string());
                Err(OutboundError::Dns("unexpected resolve".to_string()))
            },
        )
        .expect_err("rewrite under same-origin constraint must fail with cross_origin_redirect");
        assert_eq!(err_rewrite.code(), "cross_origin_redirect");
        assert!(rewrite_hosts.is_empty());

        // With rewrite disabled (web.crawl mode), github.com stays same-origin and reaches the resolver.
        let mut no_rewrite_hosts = Vec::new();
        let err_no_rewrite = execute_fetch_with_resolver(
            &env,
            blob_url,
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at: Instant::now() + MAX_FETCH_DEADLINE,
                max_per_request: MAX_FETCH_DEADLINE,
                enforce_same_origin: Some(&origin),
                allow_images: false,
                rewrite_github_blob: false,
            },
            |host, _port| {
                no_rewrite_hosts.push(host.to_string());
                Err(OutboundError::Dns("offline test sentinel".to_string()))
            },
        )
        .expect_err("offline resolver sentinel returns io_error");
        assert_eq!(err_no_rewrite.code(), "io_error");
        assert_eq!(no_rewrite_hosts, vec!["github.com"]);
        assert_eq!(ledger.inflight_bytes(), 0);
    }

    #[test]
    fn t_f46b_5_parse_slice_args_rejects_zero_limit_and_caps_above_max() {
        let err = parse_slice_args(&json!({ "limit": 0 }))
            .expect_err("limit 0 must fail with invalid_params");
        assert_eq!(err.code(), "invalid_params");
        assert_eq!(
            err.to_string(),
            "invalid parameter: limit must be a positive integer"
        );

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let policy = SsrfPolicy::default();
        let env = FetchEnv::for_test(&ledger, &gov, policy, policy, Some(16 * 1024 * 1024));
        let fetch_err =
            handle_web_fetch(&env, &json!({ "url": "https://example.test/", "limit": 0 }))
                .expect_err("web.fetch must reject limit 0");
        assert_eq!(fetch_err.code, "invalid_params");

        assert_eq!(parse_slice_args(&json!({ "limit": 1 })), Ok((0, 1)));
        assert_eq!(
            parse_slice_args(&json!({ "offset": 12, "limit": MAX_TEXT_SLICE_BYTES + 500 })),
            Ok((12, MAX_TEXT_SLICE_BYTES))
        );
        assert_eq!(
            parse_slice_args(&json!({})),
            Ok((0, DEFAULT_TEXT_SLICE_BYTES))
        );
    }
}
