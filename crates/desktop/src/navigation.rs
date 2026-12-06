//! Strict webview navigation policy & OS external browser handoff (F21: T-21.1).
//!
//! Rules:
//! - In-webview navigation is strictly confined to the local loopback Control Plane
//!   origin (`http://<host>:<port>/...`) plus `about:blank`.
//! - Any external `http://` or `https://` URL (different host, scheme, or port) is
//!   blocked from navigating the webview and handed off to the OS default browser.
//! - Dangerous schemes (`file:`, `javascript:`, `data:`, `blob:`, `vbscript:`, etc.)
//!   are unconditionally denied.

use std::process::Command;

use crate::config::is_loopback_host;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavigationDecision {
    AllowInWebview,
    OpenExternalBrowser(String),
    Deny(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavigationPolicy {
    allowed_host: String,
    allowed_port: u16,
}

impl NavigationPolicy {
    pub fn evaluate_external(raw_url: &str) -> NavigationDecision {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return NavigationDecision::Deny("empty URL".into());
        }
        if trimmed.eq_ignore_ascii_case("about:blank") {
            return NavigationDecision::AllowInWebview;
        }
        let Some((scheme, _)) = trimmed.split_once("://") else {
            return NavigationDecision::Deny("non-http URL".into());
        };
        let sc = scheme.to_ascii_lowercase();
        if sc == "http" || sc == "https" {
            NavigationDecision::OpenExternalBrowser(trimmed.to_string())
        } else {
            NavigationDecision::Deny(format!("disallowed scheme '{sc}'"))
        }
    }
    pub fn for_local_control_plane(host: &str, port: u16) -> Self {
        Self {
            allowed_host: host.trim().to_ascii_lowercase(),
            allowed_port: port,
        }
    }

    pub fn allowed_port(&self) -> u16 {
        self.allowed_port
    }

    /// Evaluate whether `url` may load inside the embedded webview, should open in the
    /// OS browser, or must be denied outright.
    pub fn evaluate(&self, raw_url: &str) -> NavigationDecision {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return NavigationDecision::Deny("empty URL".into());
        }
        if trimmed.eq_ignore_ascii_case("about:blank") {
            return NavigationDecision::AllowInWebview;
        }

        let Some((scheme, rest)) = trimmed.split_once("://") else {
            return NavigationDecision::Deny("unsupported or non-HTTP URL scheme".into());
        };
        let scheme_low = scheme.to_ascii_lowercase();
        if scheme_low != "http" && scheme_low != "https" {
            return NavigationDecision::Deny(format!("disallowed URL scheme '{scheme_low}'"));
        }

        // Reject embedded credentials (`user:pass@host`) and control characters.
        if trimmed.chars().any(|c| c.is_control()) {
            return NavigationDecision::Deny("control characters in URL".into());
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return NavigationDecision::Deny("malformed URL authority".into());
        }

        let (host, port) = match parse_authority(authority, &scheme_low) {
            Some(hp) => hp,
            None => return NavigationDecision::Deny("invalid host or port in URL".into()),
        };

        if scheme_low == "http" && port == self.allowed_port && self.host_matches_local(&host) {
            return NavigationDecision::AllowInWebview;
        }

        NavigationDecision::OpenExternalBrowser(trimmed.to_string())
    }

    fn host_matches_local(&self, candidate: &str) -> bool {
        let cand = candidate.trim().to_ascii_lowercase();
        if cand == self.allowed_host {
            return true;
        }
        // Treat 127.0.0.1 and localhost interchangeably when both are loopback on the exact port.
        let both_v4_loopback = matches!(cand.as_str(), "127.0.0.1" | "localhost")
            && matches!(self.allowed_host.as_str(), "127.0.0.1" | "localhost");
        let both_v6_loopback = matches!(cand.as_str(), "::1" | "[::1]")
            && matches!(self.allowed_host.as_str(), "::1" | "[::1]");
        (both_v4_loopback || both_v6_loopback) && is_loopback_host(&cand)
    }
}

fn parse_authority(authority: &str, scheme: &str) -> Option<(String, u16)> {
    let default_port = if scheme == "https" { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = format!("[{}]", &rest[..close]);
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            let p_str = after.strip_prefix(':')?;
            p_str.parse::<u16>().ok()?
        };
        return Some((host, port));
    }

    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return None;
        }
        let port = p_str.parse::<u16>().ok()?;
        Some((h.to_string(), port))
    } else {
        Some((authority.to_string(), default_port))
    }
}

/// Open an `http://` or `https://` URL in the OS default browser without shell interpolation.
pub fn open_in_os_browser(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err("refusing to open non-HTTP(S) URL in external browser".into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("refusing to open URL containing control characters".into());
    }

    #[cfg(target_os = "linux")]
    let status = Command::new("xdg-open").arg(trimmed).spawn();

    #[cfg(target_os = "macos")]
    let status = Command::new("open").arg(trimmed).spawn();

    #[cfg(target_os = "windows")]
    let status = Command::new("cmd")
        .args(["/C", "start", "", trimmed])
        .spawn();

    status
        .map(|_| ())
        .map_err(|e| format!("failed to launch OS browser: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_url(scheme: &str, authority: &str, path: &str) -> String {
        format!("{scheme}://{authority}{path}")
    }

    #[test]
    fn navigation_policy_locks_webview_to_local_control_plane_origin() {
        let policy = NavigationPolicy::for_local_control_plane("127.0.0.1", 8787);

        // Local origin allowed
        assert_eq!(
            policy.evaluate(&mk_url("http", "127.0.0.1:8787", "/")),
            NavigationDecision::AllowInWebview
        );
        assert_eq!(
            policy.evaluate(&mk_url(
                "http",
                "127.0.0.1:8787",
                "/workspaces/ws-1?tab=logs"
            )),
            NavigationDecision::AllowInWebview
        );
        assert_eq!(
            policy.evaluate(&mk_url("http", "localhost:8787", "/api/v1/healthz")),
            NavigationDecision::AllowInWebview
        );
        assert_eq!(
            policy.evaluate("about:blank"),
            NavigationDecision::AllowInWebview
        );

        // External hosts or different ports open in OS browser (never inside webview)
        let ext = mk_url("https", "github.com", "/five-zombie/mcp-studio");
        assert_eq!(
            policy.evaluate(&ext),
            NavigationDecision::OpenExternalBrowser(ext)
        );
        let other_port = mk_url("http", "127.0.0.1:9999", "/other-service");
        assert_eq!(
            policy.evaluate(&other_port),
            NavigationDecision::OpenExternalBrowser(other_port)
        );

        // Dangerous schemes and credentials denied outright
        assert!(matches!(
            policy.evaluate("file:///etc/passwd"),
            NavigationDecision::Deny(_)
        ));
        assert!(matches!(
            policy.evaluate("javascript:alert(1)"),
            NavigationDecision::Deny(_)
        ));
        assert!(matches!(
            policy.evaluate("data:text/html,<script>alert(1)</script>"),
            NavigationDecision::Deny(_)
        ));
        assert!(matches!(
            policy.evaluate(&mk_url("http", "user:pass@127.0.0.1:8787", "/")),
            NavigationDecision::Deny(_)
        ));
    }

    #[test]
    fn open_in_os_browser_rejects_non_http_schemes() {
        assert!(open_in_os_browser("file:///etc/passwd").is_err());
        assert!(open_in_os_browser("javascript:alert(1)").is_err());
        assert!(open_in_os_browser("https://example.com/\nfoo").is_err());
    }
}
