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

/// Canonicalize a parsed HTTP(S) URL for crawl deduplication:
/// lowercase scheme/host (already normalized by `parse_http_url`), omit default ports 80/443,
/// strip `#fragment`, and ensure a leading `/` on empty or query-only tails.
pub(crate) fn canonicalize_parsed_url(parsed: &ParsedUrl) -> String {
    let path_no_frag = strip_url_fragment(&parsed.path);
    if path_no_frag.is_empty() {
        return format!("{}/", format_origin(parsed));
    }
    if path_no_frag.starts_with('?') {
        return format!("{}/{}", format_origin(parsed), path_no_frag);
    }
    format!("{}{}", format_origin(parsed), path_no_frag)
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
            // Preserve invalid HTTP(S) URLs verbatim so downstream validation rejects them fail-closed.
            return match mcp_studio_core::proxy::parse_http_url(loc) {
                Ok(parsed) => canonicalize_parsed_url(&parsed),
                Err(_) => format!("{}{}", scheme.to_ascii_lowercase(), rest),
            };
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
        let candidate = format!("{}://{}{}{}", base.scheme, authority, norm_path, query_part);
        return match mcp_studio_core::proxy::parse_http_url(&candidate) {
            Ok(parsed) if norm_path.is_empty() && query_part.is_empty() => format_origin(&parsed),
            Ok(parsed) => canonicalize_parsed_url(&parsed),
            Err(_) => candidate,
        };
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

const MAX_GITHUB_OWNER_LEN: usize = 39;

/// Match canonical GitHub user/organization login rules: 1..=39 ASCII
/// alphanumeric characters or single internal hyphens (no leading/trailing/double `-`).
fn is_valid_github_owner(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= MAX_GITHUB_OWNER_LEN
        && !seg.starts_with('-')
        && !seg.ends_with('-')
        && !seg.contains("--")
        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_github_repo(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_github_ref(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('.')
        && !seg.ends_with('.')
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Map a public GitHub blob URL (`https://github.com/OWNER/REPO/blob/REF/PATH`)
/// to its raw content URL (`https://raw.githubusercontent.com/OWNER/REPO/REF/PATH`).
/// Returns `Err(WebError::UnsafeUrl)` on SSRF/invalid URLs (fail-closed) and `Ok(None)`
/// for non-matching hosts, non-HTTPS schemes, non-default ports, non-blob paths, or
/// segments containing empty, dot, whitespace, or illegal characters.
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
        || !is_valid_github_owner(owner)
        || !is_valid_github_repo(repo)
        || !is_valid_github_ref(git_ref)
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
        assert_eq!(
            resolve_redirect_url(&base, "HTTPS://OTHER.TEST:443/next?a=1#frag"),
            "https://other.test/next?a=1"
        );
        assert_eq!(
            resolve_redirect_url(&base, "HTTP://OTHER.TEST:80?a=1#frag"),
            "http://other.test/?a=1"
        );
        assert_eq!(
            resolve_redirect_url(&base, "https://OTHER.TEST:8443/next#frag"),
            "https://other.test:8443/next"
        );
        assert_eq!(
            resolve_redirect_url(&base, "//CDN.EXAMPLE.TEST:443/assets/../js/app.js?v=1#frag"),
            "https://cdn.example.test/js/app.js?v=1"
        );
        // Invalid authority/credentials remain intact so URL validation fails closed.
        let cred_err = validate_public_url(&resolve_redirect_url(
            &base,
            "https://user:pass@other.test/secret",
        ))
        .expect_err("embedded credentials must still fail closed");
        assert_eq!(cred_err.code(), "unsafe_url");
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

    #[test]
    fn t_f46b_3_github_blob_rejects_dot_segments_and_illegal_chars_in_owner_repo_ref() {
        let gh = "github.com";
        let raw_gh = "raw.githubusercontent.com";

        // Valid owner (single char, hyphenated, 39-char cap), repo (including `.github`),
        // and refs (SemVer/build metadata) still rewrite.
        let max_owner = "a".repeat(MAX_GITHUB_OWNER_LEN);
        let max_owner_path = format!("/{max_owner}/mcp-stio/blob/main/README.md");
        let max_owner_expected = format!("/{max_owner}/mcp-stio/main/README.md");
        let over_max_owner_path = format!(
            "/{}/mcp-stio/blob/main/README.md",
            "a".repeat(MAX_GITHUB_OWNER_LEN + 1)
        );
        for (path, expected) in [
            (
                "/five-zombie/.github/blob/v1.2.3+build.1/README.md",
                "/five-zombie/.github/v1.2.3+build.1/README.md",
            ),
            (
                "/five-zombie/mcp_stio/blob/release-2026_12/Cargo.toml",
                "/five-zombie/mcp_stio/release-2026_12/Cargo.toml",
            ),
            (
                "/a/mcp-stio/blob/main/README.md",
                "/a/mcp-stio/main/README.md",
            ),
            (max_owner_path.as_str(), max_owner_expected.as_str()),
        ] {
            assert_eq!(
                normalize_github_blob_url(&gh_url("https", gh, path)),
                Ok(Some(gh_url("https", raw_gh, expected))),
                "path={path}"
            );
        }

        // Empty, dot, traversal, invalid owner hyphens/length, percent-encoded, backslash,
        // illegal char, and non-ASCII whitespace segments return Ok(None).
        for bad_path in [
            "//mcp-stio/blob/main/README.md",
            "/./mcp-stio/blob/main/README.md",
            "/../mcp-stio/blob/main/README.md",
            "/-/mcp-stio/blob/main/README.md",
            "/-owner/mcp-stio/blob/main/README.md",
            "/owner-/mcp-stio/blob/main/README.md",
            "/bad--owner/mcp-stio/blob/main/README.md",
            over_max_owner_path.as_str(),
            "/bad_owner/mcp-stio/blob/main/README.md",
            "/bad.owner/mcp-stio/blob/main/README.md",
            "/bad%20owner/mcp-stio/blob/main/README.md",
            "/five-zombie//blob/main/README.md",
            "/five-zombie/./blob/main/README.md",
            "/five-zombie/../blob/main/README.md",
            "/five-zombie/mcp%2fstio/blob/main/README.md",
            "/five-zombie/mcp\\stio/blob/main/README.md",
            "/five-zombie/mcp-stio/blob//README.md",
            "/five-zombie/mcp-stio/blob/./README.md",
            "/five-zombie/mcp-stio/blob/../main/README.md",
            "/five-zombie/mcp-stio/blob/a..b/README.md",
            "/five-zombie/mcp-stio/blob/.hidden/README.md",
            "/five-zombie/mcp-stio/blob/ref./README.md",
            "/five-zombie/mcp-stio/blob/main%20x/README.md",
            "/five-zombie/mcp-stio/blob/..%2fmain/README.md",
            "/five-zombie/mcp-stio/blob/main\\x/README.md",
            "/five-zombie/mcp-stio/blob/main@1/README.md",
            "/five-zombie/mcp-stio/blob/main\u{00a0}x/README.md",
        ] {
            assert_eq!(
                normalize_github_blob_url(&gh_url("https", gh, bad_path)),
                Ok(None),
                "bad_path={bad_path:?}"
            );
        }

        // ASCII whitespace is rejected fail-closed as unsafe_url by URL parsing.
        let ascii_ws = gh_url("https", gh, "/five-zombie/mcp-stio/blob/main x/README.md");
        assert_eq!(
            normalize_github_blob_url(&ascii_ws)
                .expect_err("ASCII whitespace in URL must fail closed")
                .code(),
            "unsafe_url"
        );
    }
}
