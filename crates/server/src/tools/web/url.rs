//! URL normalization, relative/protocol-relative redirect resolution,
//! origin comparison, SSRF validation, and public GitHub blob-to-raw mapping.

use mcp_studio_core::proxy::{ParsedUrl, SsrfPolicy, validate_upstream_url};

use super::WebError;

/// Strip `#fragment` from a URL for crawl deduplication and canonical fetches.
pub(crate) fn strip_url_fragment(url: &str) -> &str {
    let trimmed = url.trim();
    match trimmed.find('#') {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    }
}

/// Format the origin (`scheme://host[:port]`) omitting default ports 80/443.
pub(crate) fn format_origin(parsed: &ParsedUrl) -> String {
    let is_default_port = (parsed.scheme == "http" && parsed.port == 80)
        || (parsed.scheme == "https" && parsed.port == 443);
    let host_disp = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    if is_default_port {
        format!("{}://{}", parsed.scheme, host_disp)
    } else {
        format!("{}://{}:{}", parsed.scheme, host_disp, parsed.port)
    }
}

/// Return `true` when two parsed URLs share the exact scheme, host, and port.
pub(crate) fn same_origin(a: &ParsedUrl, b: &ParsedUrl) -> bool {
    a.scheme == b.scheme && a.host == b.host && a.port == b.port
}

/// Normalize dot-segments (`.` and `..`) in a URL path.
fn normalize_path_segments(path: &str) -> String {
    let leading_slash = path.starts_with('/');
    let trailing_slash = path.ends_with('/') && path.len() > 1;
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return "/".to_string();
    }
    let mut out = String::new();
    if leading_slash {
        out.push('/');
    }
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Extract an RFC 3986 URI scheme prefix (before the first `:`, provided no `/`, `?`, or `#`
/// precedes it). Returns `None` for scheme-less relative or protocol-relative references.
fn extract_uri_scheme(loc: &str) -> Option<&str> {
    let mut chars = loc.char_indices();
    let (_, first) = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    for (idx, ch) in chars {
        if ch == ':' {
            return Some(&loc[..idx]);
        }
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')) {
            return None;
        }
    }
    None
}

/// Resolve an absolute, protocol-relative (`//host/path`), root-relative (`/path`),
/// query-relative (`?q=...`), fragment-only (`#...`), or path-relative redirect/link
/// target against `base`.
pub(crate) fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> String {
    let loc = strip_url_fragment(location);
    if loc.is_empty() {
        let base_path = strip_url_fragment(&base.path);
        return format!("{}{}", format_origin(base), base_path);
    }
    if let Some(scheme) = extract_uri_scheme(loc) {
        let rest = &loc[scheme.len()..];
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            return format!("{}{}", scheme.to_ascii_lowercase(), rest);
        }
        // Preserve non-HTTP(S) schemes verbatim so URL validation rejects them fail-closed.
        return loc.to_string();
    }
    if let Some(rest) = loc.strip_prefix("//") {
        let (authority, tail) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        // Keep empty authority (`///path`, `//`, `//?q`) intact so URL validation rejects it.
        if authority.is_empty() {
            return format!("{}://{}", base.scheme, rest);
        }
        let (path_part, query_part) = match tail.find('?') {
            Some(idx) => (&tail[..idx], &tail[idx..]),
            None => (tail, ""),
        };
        let norm_path = if path_part.is_empty() {
            String::new()
        } else {
            normalize_path_segments(path_part)
        };
        return format!("{}://{}{}{}", base.scheme, authority, norm_path, query_part);
    }
    let origin = format_origin(base);
    if loc.starts_with('/') {
        let (path_part, query_part) = match loc.find('?') {
            Some(idx) => (&loc[..idx], &loc[idx..]),
            None => (loc, ""),
        };
        return format!(
            "{}{}{}",
            origin,
            normalize_path_segments(path_part),
            query_part
        );
    }
    let base_no_frag = strip_url_fragment(&base.path);
    let base_path_only = match base_no_frag.find('?') {
        Some(idx) => &base_no_frag[..idx],
        None => base_no_frag,
    };
    if loc.starts_with('?') {
        return format!("{}{}{}", origin, base_path_only, loc);
    }
    let dir = match base_path_only.rfind('/') {
        Some(idx) => &base_path_only[..=idx],
        None => "/",
    };
    let (rel_path, query_part) = match loc.find('?') {
        Some(idx) => (&loc[..idx], &loc[idx..]),
        None => (loc, ""),
    };
    let joined = format!("{dir}{rel_path}");
    format!(
        "{}{}{}",
        origin,
        normalize_path_segments(&joined),
        query_part
    )
}

/// Validate a URL against an explicit `SsrfPolicy` after stripping `#fragment`.
pub(crate) fn validate_url_with_policy(
    raw: &str,
    policy: SsrfPolicy,
) -> Result<ParsedUrl, WebError> {
    let clean = strip_url_fragment(raw);
    validate_upstream_url(clean, policy).map_err(|e| WebError::UnsafeUrl(e.to_string()))
}

/// Validate a URL against `SsrfPolicy::default()` (`allow_private_dev = false`).
#[cfg(test)]
pub(crate) fn validate_public_url(raw: &str) -> Result<ParsedUrl, WebError> {
    validate_url_with_policy(raw, SsrfPolicy::default())
}

/// Map a public GitHub blob URL (`https://github.com/OWNER/REPO/blob/REF/PATH`)
/// to its raw content URL (`https://raw.githubusercontent.com/OWNER/REPO/REF/PATH`).
/// Returns `Err(WebError::UnsafeUrl)` on SSRF/invalid URLs (fail-closed) and `Ok(None)`
/// for non-matching hosts, non-HTTPS schemes, non-default ports, non-blob paths, or
/// paths containing empty / dot segments.
pub(crate) fn normalize_github_blob_url_with_policy(
    raw: &str,
    policy: SsrfPolicy,
) -> Result<Option<String>, WebError> {
    let parsed = validate_url_with_policy(raw, policy)?;
    if parsed.scheme != "https" || parsed.port != 443 || parsed.host != "github.com" {
        return Ok(None);
    }
    let path_only = match parsed.path.find('?') {
        Some(idx) => &parsed.path[..idx],
        None => parsed.path.as_str(),
    };
    let Some(trimmed) = path_only.strip_prefix('/') else {
        return Ok(None);
    };
    let mut parts = trimmed.splitn(5, '/');
    let (Some(owner), Some(repo), Some(kind), Some(git_ref), Some(file_path)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Ok(None);
    };
    if kind != "blob"
        || owner.is_empty()
        || repo.is_empty()
        || git_ref.is_empty()
        || file_path.is_empty()
        || file_path.ends_with('/')
        || file_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Ok(None);
    }
    Ok(Some(format!(
        "https://raw.githubusercontent.com/{owner}/{repo}/{git_ref}/{file_path}"
    )))
}

#[cfg(test)]
pub(crate) fn normalize_github_blob_url(raw: &str) -> Result<Option<String>, WebError> {
    normalize_github_blob_url_with_policy(raw, SsrfPolicy::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(url: &str) -> ParsedUrl {
        mcp_studio_core::proxy::parse_http_url(url).expect("valid test URL")
    }

    fn gh_url(scheme: &str, host: &str, path: &str) -> String {
        format!("{scheme}://{host}{path}")
    }

    #[test]
    fn strip_fragment_removes_hash_suffix() {
        assert_eq!(
            strip_url_fragment("https://example.test/docs/page?a=1#section-2"),
            "https://example.test/docs/page?a=1"
        );
        assert_eq!(
            strip_url_fragment("  https://example.test/a  "),
            "https://example.test/a"
        );
    }

    #[test]
    fn resolve_redirect_handles_relative_protocol_relative_and_absolute() {
        let base = parsed("https://example.test/docs/v1/intro.html?lang=en#top");
        assert_eq!(
            resolve_redirect_url(&base, "https://other.test/next#frag"),
            "https://other.test/next"
        );
        assert_eq!(
            resolve_redirect_url(&base, "//cdn.example.test/assets/a.png#x"),
            "https://cdn.example.test/assets/a.png"
        );
        assert_eq!(
            resolve_redirect_url(&base, "/root/../api/v2/items?limit=10"),
            "https://example.test/api/v2/items?limit=10"
        );
        assert_eq!(
            resolve_redirect_url(&base, "guide/start.html"),
            "https://example.test/docs/v1/guide/start.html"
        );
        assert_eq!(
            resolve_redirect_url(&base, "../v2/index.html"),
            "https://example.test/docs/v2/index.html"
        );
        assert_eq!(
            resolve_redirect_url(&base, "?page=2#sec"),
            "https://example.test/docs/v1/intro.html?page=2"
        );
        assert_eq!(
            resolve_redirect_url(&base, "#only-fragment"),
            "https://example.test/docs/v1/intro.html?lang=en"
        );
    }

    #[test]
    fn same_origin_checks_scheme_host_and_port() {
        let a = parsed("https://example.test/a");
        let b = parsed("https://example.test:443/b");
        let c = parsed("http://example.test/a");
        let d = parsed("https://sub.example.test/a");
        let e = parsed("https://example.test:8443/a");
        assert!(same_origin(&a, &b));
        assert!(!same_origin(&a, &c));
        assert!(!same_origin(&a, &d));
        assert!(!same_origin(&a, &e));
    }

    #[test]
    fn ssrf_blocks_loopback_private_and_metadata_urls() {
        let scheme = "http";
        for (host, path) in [
            ("127.0.0.1", "/secret"),
            ("localhost:8080", "/admin"),
            ("sub.localhost", "/admin"),
            ("10.0.0.1", "/internal"),
            ("192.168.1.5", "/router"),
            ("100.64.0.1", "/cgnat"),
            ("0.0.0.0", "/unspecified"),
            ("169.254.169.254", "/latest/meta-data/"),
            ("100.100.100.200", "/latest/meta-data/"),
            ("metadata.google.internal", "/computeMetadata/v1/"),
            ("metadata.goog", "/"),
            ("[::1]", "/loopback"),
            ("[::ffff:127.0.0.1]", "/mapped-loopback"),
            ("[::ffff:10.0.0.1]", "/mapped-private"),
            ("[::ffff:169.254.169.254]", "/mapped-metadata"),
        ] {
            let bad = gh_url(scheme, host, path);
            let err = validate_public_url(&bad).expect_err("SSRF URL must be blocked");
            assert_eq!(err.code(), "unsafe_url", "url={bad}");
        }
        assert!(validate_public_url("https://example.test/public").is_ok());
    }

    #[test]
    fn resolve_redirect_handles_uppercase_non_http_and_protocol_relative_edges() {
        let base = parsed("https://example.test/docs/v1/intro.html?lang=en#top");
        assert_eq!(
            resolve_redirect_url(&base, "HTTP://other.test/next#frag"),
            "http://other.test/next"
        );
        assert_eq!(
            resolve_redirect_url(&base, "HTTPS://other.test/secure"),
            "https://other.test/secure"
        );
        for bad_scheme in [
            "ftp://files.example.test/a",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            let resolved = resolve_redirect_url(&base, bad_scheme);
            assert_eq!(resolved, bad_scheme);
            let err = validate_public_url(&resolved).expect_err("non-HTTP scheme must fail closed");
            assert_eq!(err.code(), "unsafe_url");
        }
        assert_eq!(
            resolve_redirect_url(&base, "//cdn.example.test/assets/../js/app.js?v=1#frag"),
            "https://cdn.example.test/js/app.js?v=1"
        );
        assert_eq!(
            resolve_redirect_url(&base, "//cdn.example.test"),
            "https://cdn.example.test"
        );
        for empty_target in ["///bad/path", "//", "//?q=1"] {
            let resolved = resolve_redirect_url(&base, empty_target);
            assert_eq!(
                validate_public_url(&resolved)
                    .expect_err("empty authority must fail closed")
                    .code(),
                "unsafe_url",
                "target={empty_target}, resolved={resolved}"
            );
        }
    }

    #[test]
    fn github_blob_maps_to_raw_githubusercontent_and_fails_closed() {
        let gh = "github.com";
        let raw_gh = "raw.githubusercontent.com";
        assert_eq!(
            normalize_github_blob_url(&gh_url(
                "https",
                gh,
                "/five-zombie/mcp-stio/blob/main/README.md#install"
            )),
            Ok(Some(gh_url(
                "https",
                raw_gh,
                "/five-zombie/mcp-stio/main/README.md"
            )))
        );
        assert_eq!(
            normalize_github_blob_url(&gh_url(
                "HTTPS",
                "GitHub.com",
                "/five-zombie/mcp-stio/blob/main/Cargo.toml"
            )),
            Ok(Some(gh_url(
                "https",
                raw_gh,
                "/five-zombie/mcp-stio/main/Cargo.toml"
            )))
        );
        assert_eq!(
            normalize_github_blob_url(&gh_url(
                "http",
                gh,
                "/five-zombie/mcp-stio/blob/main/README.md"
            )),
            Ok(None)
        );
        assert_eq!(
            normalize_github_blob_url(&gh_url(
                "https",
                "github.com:8443",
                "/five-zombie/mcp-stio/blob/main/README.md"
            )),
            Ok(None)
        );
        assert_eq!(
            normalize_github_blob_url(&gh_url("https", gh, "/five-zombie/mcp-stio/tree/main/src")),
            Ok(None)
        );
        let dot_path = format!("/five-zombie/mcp-stio/blob/main/{}/Cargo.toml", "..");
        assert_eq!(
            normalize_github_blob_url(&gh_url("https", gh, &dot_path)),
            Ok(None)
        );
        assert_eq!(
            normalize_github_blob_url(&gh_url("https", gh, "/five-zombie/mcp-stio/blob/main/dir/")),
            Ok(None)
        );
        assert_eq!(
            normalize_github_blob_url(&gh_url(
                "https",
                "example.test",
                "/five-zombie/mcp-stio/blob/main/README.md"
            )),
            Ok(None)
        );
        let loopback = gh_url(
            "http",
            "127.0.0.1",
            "/five-zombie/mcp-stio/blob/main/README.md",
        );
        let ssrf_err = normalize_github_blob_url(&loopback)
            .expect_err("SSRF URL must fail closed instead of returning None");
        assert_eq!(ssrf_err.code(), "unsafe_url");
    }
}
