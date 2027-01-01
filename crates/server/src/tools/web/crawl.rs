//! Bounded, same-origin, in-memory web crawler (`web.crawl`) with a 70-second
//! total deadline, per-request timeout `min(10s, remaining)`, zero-regex HTML
//! link extraction, per-page `offset` with a strict shared `limit` byte budget,
//! and partial deadline/budget stops.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use std::net::SocketAddr;

use crate::outbound::OutboundError;

use super::fetch::{
    FetchBody, FetchEnv, FetchMethod, FetchOptions, execute_fetch_with_resolver, parse_slice_args,
    required_url_arg, system_resolve,
};
use super::media::slice_utf8_bytes_strict;
use super::url::{
    canonicalize_parsed_url, format_origin, resolve_redirect_url, same_origin,
    validate_url_with_policy,
};
use super::{
    DEFAULT_CRAWL_MAX_DEPTH, DEFAULT_CRAWL_MAX_PAGES, MAX_CRAWL_DEADLINE, MAX_CRAWL_DEPTH_CAP,
    MAX_CRAWL_PAGES_CAP, MAX_FETCH_DEADLINE, MAX_LINKS_PER_PAGE, WebError,
};

fn decode_basic_html_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

fn find_ascii_ci(haystack: &str, needle_lower: &str, start: usize) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() + start {
        return None;
    }
    for i in start..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

fn extract_href_from_tag(tag_attrs: &str) -> Option<String> {
    let bytes = tag_attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
        {
            i += 1;
        }
        if name_start == i {
            i += 1;
            continue;
        }
        let name = &tag_attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let raw = &tag_attrs[start..i];
            if i < bytes.len() {
                i += 1;
            }
            raw
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            &tag_attrs[start..i]
        };
        if name.eq_ignore_ascii_case("href") {
            let decoded = decode_basic_html_entities(val.trim());
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

/// Locate the closing `>` of an opening HTML tag while ignoring `>` inside quoted
/// attribute values (`'...'` or `"..."` after `=`).
fn find_tag_end(html: &str, start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut after_eq = false;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'=' => after_eq = true,
                b'"' | b'\'' if after_eq => {
                    quote = Some(b);
                    after_eq = false;
                }
                b'>' => return Some(i),
                _ if b.is_ascii_whitespace() => {}
                _ => after_eq = false,
            },
        }
        i += 1;
    }
    None
}

/// Zero-regex, bounded single-pass HTML `<a href=...>` extractor.
/// Skips HTML comments (`<!-- ... -->`), `<script>...</script>`, and `<style>...</style>`.
pub(super) fn extract_html_links(html: &str, max_links: usize) -> Vec<String> {
    if max_links == 0 {
        return Vec::new();
    }
    let bytes = html.as_bytes();
    let mut links = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && links.len() < max_links {
        let Some(rel_lt) = html[i..].find('<') else {
            break;
        };
        let lt = i + rel_lt;
        if html[lt..].starts_with("<!--") {
            match html[lt + 4..].find("-->") {
                Some(end) => i = lt + 4 + end + 3,
                None => break,
            }
            continue;
        }
        let Some(gt) = find_tag_end(html, lt + 1) else {
            break;
        };
        let inner = html[lt + 1..gt].trim_start();
        if let Some(after_script) = inner.get(..6).filter(|s| s.eq_ignore_ascii_case("script"))
            && inner
                .as_bytes()
                .get(after_script.len())
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b'/' || *b == b'>')
        {
            match find_ascii_ci(html, "</script", gt + 1) {
                Some(close_lt) => {
                    i = match html[close_lt..].find('>') {
                        Some(off) => close_lt + off + 1,
                        None => bytes.len(),
                    };
                }
                None => break,
            }
            continue;
        }
        if let Some(after_style) = inner.get(..5).filter(|s| s.eq_ignore_ascii_case("style"))
            && inner
                .as_bytes()
                .get(after_style.len())
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b'/' || *b == b'>')
        {
            match find_ascii_ci(html, "</style", gt + 1) {
                Some(close_lt) => {
                    i = match html[close_lt..].find('>') {
                        Some(off) => close_lt + off + 1,
                        None => bytes.len(),
                    };
                }
                None => break,
            }
            continue;
        }
        if let Some(first) = inner.as_bytes().first()
            && (*first == b'a' || *first == b'A')
            && inner
                .as_bytes()
                .get(1)
                .is_some_and(|b| b.is_ascii_whitespace())
            && let Some(href) = extract_href_from_tag(&inner[1..])
        {
            links.push(href);
        }
        i = gt + 1;
    }
    links
}

fn is_html_content_type(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.contains("text/html") || lower.contains("application/xhtml+xml")
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CrawlOptions {
    pub(super) max_depth: usize,
    pub(super) max_pages: usize,
    pub(super) offset: usize,
    pub(super) limit: usize,
    pub(super) total_deadline: Duration,
    pub(super) max_per_request: Duration,
}

fn parse_crawl_options(args: &Value) -> Result<CrawlOptions, WebError> {
    let (offset, limit) = parse_slice_args(args)?;
    let max_depth = match args.get("max_depth") {
        None | Some(Value::Null) => DEFAULT_CRAWL_MAX_DEPTH,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                WebError::InvalidParams("max_depth must be a non-negative integer".into())
            })?;
            usize::try_from(n)
                .unwrap_or(MAX_CRAWL_DEPTH_CAP)
                .min(MAX_CRAWL_DEPTH_CAP)
        }
    };
    let max_pages = match args.get("max_pages") {
        None | Some(Value::Null) => DEFAULT_CRAWL_MAX_PAGES,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                WebError::InvalidParams("max_pages must be a positive integer".into())
            })?;
            usize::try_from(n)
                .unwrap_or(MAX_CRAWL_PAGES_CAP)
                .clamp(1, MAX_CRAWL_PAGES_CAP)
        }
    };
    Ok(CrawlOptions {
        max_depth,
        max_pages,
        offset,
        limit,
        total_deadline: MAX_CRAWL_DEADLINE,
        max_per_request: MAX_FETCH_DEADLINE,
    })
}

/// Execute a bounded, same-origin BFS crawl returning partial results if the deadline hits.
/// GitHub blob URL rewriting is disabled so crawling stays on `github.com` rather than failing
/// with `cross_origin_redirect` to `raw.githubusercontent.com`.
pub(super) fn execute_crawl(
    env: &FetchEnv<'_>,
    raw_start_url: &str,
    opts: CrawlOptions,
) -> Result<Value, WebError> {
    execute_crawl_with_resolver(env, raw_start_url, opts, system_resolve)
}

fn execute_crawl_with_resolver<F>(
    env: &FetchEnv<'_>,
    raw_start_url: &str,
    opts: CrawlOptions,
    mut resolve_fn: F,
) -> Result<Value, WebError>
where
    F: FnMut(&str, u16) -> Result<Vec<SocketAddr>, OutboundError>,
{
    let start_parsed = validate_url_with_policy(raw_start_url, env.initial_policy())?;
    let start_url = canonicalize_parsed_url(&start_parsed);
    let origin = format_origin(&start_parsed);

    // Reserve memory for the retained crawl text budget up front and drop on return.
    let _budget_guard = env.reserve(opts.limit as u64)?;

    let deadline_at = Instant::now() + opts.total_deadline;
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    visited.insert(start_url.clone());
    queue.push_back((start_url.clone(), 0));

    let mut pages: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let mut remaining_text = opts.limit;
    let mut text_bytes_returned = 0usize;
    let mut budget_exhausted = false;
    let mut deadline_exceeded = false;

    while !queue.is_empty() {
        if pages.len() >= opts.max_pages {
            break;
        }
        if Instant::now() >= deadline_at {
            deadline_exceeded = true;
            break;
        }
        if remaining_text == 0 {
            budget_exhausted = true;
            break;
        }
        let Some((current_url, depth)) = queue.pop_front() else {
            break;
        };

        let resp = match execute_fetch_with_resolver(
            env,
            &current_url,
            FetchOptions {
                method: FetchMethod::Get,
                deadline_at,
                max_per_request: opts.max_per_request,
                enforce_same_origin: Some(&start_parsed),
                allow_images: false,
                rewrite_github_blob: false,
            },
            &mut resolve_fn,
        ) {
            Ok(r) => r,
            Err(WebError::Timeout(_)) if Instant::now() >= deadline_at => {
                deadline_exceeded = true;
                break;
            }
            Err(e @ WebError::MemoryPressure { .. }) => return Err(e),
            Err(e) => {
                errors.push(json!({
                    "url": current_url,
                    "depth": depth,
                    "code": e.code(),
                    "message": e.to_string(),
                }));
                continue;
            }
        };

        visited.insert(canonicalize_parsed_url(&resp.final_parsed));
        let ok = (200..400).contains(&resp.status);
        let mut links_discovered = 0usize;
        let (content, actual_offset, total_bytes, truncated) = match resp.body {
            FetchBody::Empty | FetchBody::Image { .. } => (String::new(), 0, 0, false),
            FetchBody::Text(text) => {
                if ok && depth < opts.max_depth && is_html_content_type(&resp.content_type) {
                    let raw_links = extract_html_links(&text, MAX_LINKS_PER_PAGE);
                    for href in raw_links {
                        let resolved = resolve_redirect_url(&resp.final_parsed, &href);
                        let Ok(parsed_next) =
                            validate_url_with_policy(&resolved, env.redirect_policy())
                        else {
                            continue;
                        };
                        if !same_origin(&start_parsed, &parsed_next) {
                            continue;
                        }
                        let canonical = canonicalize_parsed_url(&parsed_next);
                        if visited.insert(canonical.clone()) {
                            links_discovered += 1;
                            queue.push_back((canonical, depth + 1));
                        }
                    }
                }
                // `opts.offset` applies per crawled page while `opts.limit` bounds total bytes returned.
                let (slice, off, total, trunc) =
                    slice_utf8_bytes_strict(&text, opts.offset, remaining_text);
                if trunc {
                    budget_exhausted = true;
                }
                remaining_text = remaining_text.saturating_sub(slice.len());
                text_bytes_returned = text_bytes_returned.saturating_add(slice.len());
                let owned = slice.to_string();
                drop(text);
                (owned, off, total, trunc)
            }
        };

        pages.push(json!({
            "url": resp.requested_url,
            "final_url": resp.final_url,
            "depth": depth,
            "status": resp.status,
            "ok": ok,
            "content_type": resp.content_type,
            "redirect_count": resp.redirect_count,
            "offset": actual_offset,
            "total_bytes": total_bytes,
            "truncated": truncated,
            "links_discovered": links_discovered,
            "content": content,
        }));
        // Release the per-page RAM reservation immediately so pages do not accumulate claims.
        drop(resp.ram_guard);
    }

    let stopped_reason = if deadline_exceeded {
        "deadline_exceeded"
    } else if pages.len() >= opts.max_pages && !queue.is_empty() {
        "max_pages_reached"
    } else if remaining_text == 0 && !queue.is_empty() {
        "budget_exhausted"
    } else {
        "completed"
    };

    Ok(json!({
        "start_url": start_url,
        "origin": origin,
        "max_depth": opts.max_depth,
        "max_pages": opts.max_pages,
        "pages_fetched": pages.len(),
        "deadline_exceeded": deadline_exceeded,
        "stopped_reason": stopped_reason,
        "offset": opts.offset,
        "limit": opts.limit,
        "text_bytes_returned": text_bytes_returned,
        "budget_exhausted": budget_exhausted,
        "pages": pages,
        "errors": errors,
    }))
}

pub(super) fn handle_web_crawl(env: &FetchEnv<'_>, args: &Value) -> Result<Value, ToolFailure> {
    let start_url = required_url_arg(args).map_err(|e| e.to_tool_failure())?;
    let opts = parse_crawl_options(args).map_err(|e| e.to_tool_failure())?;
    execute_crawl(env, start_url, opts).map_err(|e| e.to_tool_failure())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::web::ram::WebRamLedger;
    use mcp_studio_core::proxy::SsrfPolicy;
    use mcp_studio_core::resources::ResourceGovernor;
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
    const STREAM_IO_TIMEOUT: Duration = Duration::from_millis(500);

    struct TestCrawlServer {
        port: u16,
        shutdown: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl TestCrawlServer {
        fn stop(mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                handle.join().expect("server thread finished");
            }
        }
    }

    impl Drop for TestCrawlServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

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

    fn spawn_crawl_server<F>(max_requests: usize, handler: F) -> TestCrawlServer
    where
        F: Fn(&str) -> (u16, &'static str, Vec<(&'static str, String)>, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind crawl listener");
        listener
            .set_nonblocking(true)
            .expect("set crawl listener non-blocking");
        let port = listener.local_addr().expect("local addr").port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let mut handled = 0usize;
            while handled < max_requests && !shutdown_bg.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                        continue;
                    }
                    Err(_) => break,
                };
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, reason, headers, body) = handler(&req);
                let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                ));
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                let _ = stream.flush();
                handled += 1;
            }
        });
        TestCrawlServer {
            port,
            shutdown,
            handle: Some(handle),
        }
    }

    fn req_path(req: &str) -> &str {
        req.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/")
    }

    #[test]
    fn extract_html_links_handles_quotes_entities_comments_scripts_and_cap() {
        let html = r#"
            <html><head>
            <style>.x { content: "<a href='/skip-style'>"; }</style>
            <script>var s = '<a href="/skip-script">';</script>
            </head><body>
            <!-- <a href="/skip-comment">ignored</a> -->
            <A class="nav" HREF="/one?a=1&amp;b=2#top">One</A>
            <a href='two.html'>Two</a>
            <a href=three>Three</a>
            <a href="/four">Four</a>
            </body></html>
        "#;
        let links = extract_html_links(html, 3);
        assert_eq!(links, vec!["/one?a=1&b=2#top", "two.html", "three"]);
    }

    #[test]
    fn crawl_respects_same_origin_dedup_max_depth_and_max_pages() {
        // Expect exactly 4 requests: `/`, `/docs/`, `/docs/v1/index.html`, `/docs/v1/page1.html`.
        let server = spawn_crawl_server(4, |req| {
            match req_path(req) {
            "/" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"<a href="/docs/">d</a><a href="https://other.example/x">ext</a>"#.into(),
            ),
            "/docs/" => (
                302,
                "Found",
                vec![("Location", "/docs/v1/index.html".into())],
                String::new(),
            ),
            "/docs/v1/index.html" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"<a href="page1.html#a">1</a><a href="page1.html#b">1dup</a><a href="page2.html">2</a>"#.into(),
            ),
            "/docs/v1/page1.html" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"<a href="deep.html">deep</a><p>p1</p>"#.into(),
            ),
            _ => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                "<p>p2</p>".into(),
            ),
        }
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));
        let res = execute_crawl(
            &env,
            &loopback_url(server.port, "/#frag"),
            CrawlOptions {
                max_depth: 2,
                max_pages: 3,
                offset: 0,
                limit: 32_768,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
        )
        .expect("crawl succeeds");

        assert_eq!(res["pages_fetched"], 3);
        assert_eq!(res["stopped_reason"], "max_pages_reached");
        assert_eq!(res["deadline_exceeded"], false);
        assert_eq!(res["pages"][0]["depth"], 0);
        assert_eq!(
            res["pages"][1]["final_url"],
            loopback_url(server.port, "/docs/v1/index.html")
        );
        assert_eq!(res["pages"][1]["depth"], 1);
        assert_eq!(
            res["pages"][2]["url"],
            loopback_url(server.port, "/docs/v1/page1.html")
        );
        assert_eq!(res["pages"][2]["depth"], 2);
        assert_eq!(ledger.inflight_bytes(), 0);

        server.stop();
    }

    #[test]
    fn crawl_returns_partial_pages_on_deadline_and_skips_cross_origin_redirect() {
        let server = spawn_crawl_server(3, |req| match req_path(req) {
            "/" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"<a href="/ext">ext</a><a href="/slow">slow</a>"#.into(),
            ),
            "/ext" => (
                302,
                "Found",
                vec![("Location", "https://external.example/landing".into())],
                String::new(),
            ),
            _ => {
                thread::sleep(Duration::from_millis(300));
                (
                    200,
                    "OK",
                    vec![("Content-Type", "text/html".into())],
                    "<p>too late</p>".into(),
                )
            }
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));
        let res = execute_crawl(
            &env,
            &loopback_url(server.port, "/"),
            CrawlOptions {
                max_depth: 2,
                max_pages: 5,
                offset: 0,
                limit: 64,
                total_deadline: Duration::from_millis(150),
                max_per_request: Duration::from_millis(150),
            },
        )
        .expect("partial crawl returned on deadline");

        assert_eq!(res["pages_fetched"], 1);
        assert_eq!(res["deadline_exceeded"], true);
        assert_eq!(res["stopped_reason"], "deadline_exceeded");
        assert_eq!(res["errors"][0]["code"], "cross_origin_redirect");
        assert_eq!(ledger.inflight_bytes(), 0);

        server.stop();
    }

    #[test]
    fn t_f46b_1_crawl_continues_after_per_page_timeout_before_global_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind concurrent crawl listener");
        listener
            .set_nonblocking(true)
            .expect("set concurrent crawl listener non-blocking");
        let port = listener.local_addr().expect("local addr").port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);

        // Spawn one thread per connection so `/fast` is served immediately while `/slow` sleeps.
        let accept_handle = thread::spawn(move || {
            let mut workers = Vec::new();
            let mut accepted = 0usize;
            while accepted < 3 && !shutdown_bg.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                        continue;
                    }
                    Err(_) => break,
                };
                accepted += 1;
                workers.push(thread::spawn(move || {
                    if stream.set_nonblocking(false).is_err() {
                        return;
                    }
                    let _ = stream.set_read_timeout(Some(STREAM_IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(STREAM_IO_TIMEOUT));
                    let mut buf = [0u8; 4096];
                    let n = match stream.read(&mut buf) {
                        Ok(n) if n > 0 => n,
                        Ok(_) | Err(_) => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let body = match req_path(&req) {
                        "/" => r#"<a href="/slow">slow</a><a href="/fast">fast</a>"#,
                        "/slow" => {
                            thread::sleep(Duration::from_millis(450));
                            "<p>slow-late</p>"
                        }
                        _ => "<p>fast-ok</p>",
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(body.as_bytes());
                    let _ = stream.flush();
                }));
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));
        let res = execute_crawl(
            &env,
            &loopback_url(port, "/"),
            CrawlOptions {
                max_depth: 2,
                max_pages: 5,
                offset: 0,
                limit: 32_768,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_millis(150),
            },
        )
        .expect("crawl continues after single-page timeout");

        shutdown.store(true, Ordering::Release);
        accept_handle.join().expect("server thread finished");

        assert_eq!(res["pages_fetched"], 2);
        assert_eq!(res["deadline_exceeded"], false);
        assert_eq!(res["stopped_reason"], "completed");
        assert_eq!(res["pages"][0]["url"], loopback_url(port, "/"));
        assert_eq!(res["pages"][1]["url"], loopback_url(port, "/fast"));
        assert!(
            res["pages"][1]["content"]
                .as_str()
                .expect("fast page content")
                .contains("fast-ok")
        );
        let errors = res["errors"].as_array().expect("errors array");
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["url"], loopback_url(port, "/slow"));
        assert_eq!(errors[0]["depth"], 1);
        assert_eq!(errors[0]["code"], "timeout");
        assert_eq!(ledger.inflight_bytes(), 0);
    }

    #[test]
    fn t_f46b_2_crawl_releases_page_ram_guard_between_iterations() {
        let server = spawn_crawl_server(3, |req| match req_path(req) {
            "/" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"<a href="/p1">1</a><a href="/p2">2</a>"#.into(),
            ),
            "/p1" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                "<p>page-one</p>".into(),
            ),
            _ => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                "<p>page-two</p>".into(),
            ),
        });

        // Fit only the shared text budget plus ONE per-page reservation at a time.
        let limit = 32_768usize;
        let single_page_budget =
            (limit as u64).saturating_add(crate::tools::web::MAX_WEB_TEXT_BYTES as u64);
        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(single_page_budget));

        let res = execute_crawl(
            &env,
            &loopback_url(server.port, "/"),
            CrawlOptions {
                max_depth: 1,
                max_pages: 3,
                offset: 0,
                limit,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
        )
        .expect("crawl succeeds when per-page guards are released each iteration");

        assert_eq!(res["pages_fetched"], 3);
        assert_eq!(res["stopped_reason"], "completed");
        assert_eq!(ledger.inflight_bytes(), 0);
        assert_eq!(gov.snapshot().claimed_bytes, 0);

        server.stop();
    }

    #[test]
    fn t_f46b_3_crawl_disables_github_blob_rewrite_and_stays_same_origin() {
        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let policy = SsrfPolicy::default();
        let env = FetchEnv::for_test(&ledger, &gov, policy, policy, Some(16 * 1024 * 1024));
        let blob_url = "https://github.com/five-zombie/mcp-stio/blob/main/README.md";
        let mut resolved_hosts = Vec::new();

        let res = execute_crawl_with_resolver(
            &env,
            blob_url,
            CrawlOptions {
                max_depth: 1,
                max_pages: 2,
                offset: 0,
                limit: 32_768,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
            |host, _port| {
                resolved_hosts.push(host.to_string());
                Err(OutboundError::Dns("offline test sentinel".to_string()))
            },
        )
        .expect("crawl returns structured error payload instead of aborting");

        assert_eq!(res["origin"], "https://github.com");
        assert_eq!(res["pages_fetched"], 0);
        assert_eq!(resolved_hosts, vec!["github.com"]);
        let errors = res["errors"].as_array().expect("errors array");
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["code"], "io_error");
        assert_ne!(errors[0]["code"], "cross_origin_redirect");
        assert_eq!(ledger.inflight_bytes(), 0);
    }

    #[test]
    fn t_f46b_4_extract_html_links_handles_quoted_gt_and_stray_text_apostrophe() {
        let html = r#"
            <html><body>
            <a title="a > b" href="/double">Double</a>
            <a title='x > "y"' href='/single'>Single</a>
            <script data-gt="1 > 0">var bad = '<a href="/skip-script">';</script>
            <p>if x < y's value > 0</p>
            <a href="/after-text">After</a>
            </body></html>
        "#;
        let links = extract_html_links(html, 10);
        assert_eq!(links, vec!["/double", "/single", "/after-text"]);
    }

    #[test]
    fn t_f46b_4_crawl_enforces_strict_utf8_budget_and_stops_when_exhausted() {
        let server = spawn_crawl_server(6, |req| match req_path(req) {
            "/emoji" => (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                "a🚀b".into(),
            ),
            "/only-emoji" => (
                200,
                "OK",
                vec![("Content-Type", "text/plain".into())],
                "🚀".into(),
            ),
            "/p1" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"xx<a href="/p2">p2</a>"#.into(),
            ),
            "/p2" => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                r#"yy<a href="/p3">p3</a>"#.into(),
            ),
            _ => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                "should-not-fetch".into(),
            ),
        });

        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));

        // Remaining budget (3) cannot fit the 4-byte emoji after 'a'; must not overshoot.
        let res_emoji = execute_crawl(
            &env,
            &loopback_url(server.port, "/emoji"),
            CrawlOptions {
                max_depth: 0,
                max_pages: 1,
                offset: 0,
                limit: 3,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
        )
        .expect("emoji crawl succeeds");
        assert_eq!(res_emoji["text_bytes_returned"], 1);
        assert_eq!(res_emoji["pages"][0]["content"], "a");
        assert_eq!(res_emoji["pages"][0]["truncated"], true);
        assert_eq!(res_emoji["budget_exhausted"], true);

        // Limit smaller than first multi-byte char returns empty slice without exceeding limit.
        let res_only = execute_crawl(
            &env,
            &loopback_url(server.port, "/only-emoji"),
            CrawlOptions {
                max_depth: 0,
                max_pages: 1,
                offset: 0,
                limit: 2,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
        )
        .expect("only-emoji crawl succeeds");
        assert_eq!(res_only["text_bytes_returned"], 0);
        assert_eq!(res_only["pages"][0]["content"], "");
        assert_eq!(res_only["pages"][0]["truncated"], true);
        assert_eq!(res_only["budget_exhausted"], true);

        // Per-page offset=2 skips `xx`/`yy` and yields 20 bytes on /p1 and /p2 each,
        // exhausting limit=40 before /p3 is fetched.
        let res_exact = execute_crawl(
            &env,
            &loopback_url(server.port, "/p1"),
            CrawlOptions {
                max_depth: 2,
                max_pages: 5,
                offset: 2,
                limit: 40,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
        )
        .expect("exact exhaustion crawl succeeds");
        assert_eq!(res_exact["pages_fetched"], 2);
        assert_eq!(res_exact["pages"][0]["content"], r#"<a href="/p2">p2</a>"#);
        assert_eq!(res_exact["pages"][1]["content"], r#"<a href="/p3">p3</a>"#);
        assert_eq!(res_exact["text_bytes_returned"], 40);
        assert_eq!(res_exact["budget_exhausted"], true);
        assert_eq!(res_exact["stopped_reason"], "budget_exhausted");
        assert_eq!(ledger.inflight_bytes(), 0);

        server.stop();
    }

    #[test]
    fn t_f46b_4_crawl_deduplicates_case_and_default_port_urls() {
        let server = spawn_crawl_server(3, |req| match req_path(req) {
            "/docs" => {
                let host_hdr = req
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("Host: ")
                            .or_else(|| l.strip_prefix("host: "))
                    })
                    .unwrap_or("example.test")
                    .trim();
                let port_suffix = host_hdr
                    .rsplit_once(':')
                    .map(|(_, p)| format!(":{p}"))
                    .unwrap_or_default();
                let body = format!(
                    r#"<a href="/docs#dup">rel</a><a href="HTTP://Example.TEST{port_suffix}/docs#abs">abs</a><a href="/other">other</a>"#
                );
                (200, "OK", vec![("Content-Type", "text/html".into())], body)
            }
            _ => (
                200,
                "OK",
                vec![("Content-Type", "text/html".into())],
                "<p>other-ok</p>".into(),
            ),
        });

        let port = server.port;
        let ledger = WebRamLedger::new();
        let gov = test_governor();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let env = FetchEnv::for_test(&ledger, &gov, dev, dev, Some(16 * 1024 * 1024));
        let start = format!("HTTP://EXAMPLE.TEST:{port}/docs#top");
        let addr: SocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .expect("valid loopback addr");
        let res = execute_crawl_with_resolver(
            &env,
            &start,
            CrawlOptions {
                max_depth: 1,
                max_pages: 5,
                offset: 0,
                limit: 32_768,
                total_deadline: Duration::from_secs(5),
                max_per_request: Duration::from_secs(2),
            },
            move |_host, _port| Ok(vec![addr]),
        )
        .expect("case-insensitive crawl succeeds");

        assert_eq!(res["start_url"], format!("http://example.test:{port}/docs"));
        assert_eq!(res["pages_fetched"], 2);
        assert_eq!(
            res["pages"][0]["url"],
            format!("http://example.test:{port}/docs")
        );
        assert_eq!(
            res["pages"][1]["url"],
            format!("http://example.test:{port}/other")
        );
        assert_eq!(res["stopped_reason"], "completed");
        assert_eq!(ledger.inflight_bytes(), 0);

        server.stop();
    }
}
