//! Pure Proxy / Gateway domain logic (F6: T-6.1–T-6.9):
//! - T-6.9: SSRF guard (scheme/host/IP, blokir metadata/link-local/loopback,
//!   redirect limit + anti-credential-leak across hosts).
//! - T-6.1/T-6.2: Tool namespace (`<upstream>.<tool>`) & name validation.
//! - T-6.3: Upstream header validation & sensitive header detection.
//! - T-6.4: Circuit breaker state machine & anti-double-mutation retry policy.
//! - T-6.5: SSE JSON-RPC parser for the HTTP+SSE bridge.
//! - T-6.6: Bounded TTL read-only cache with hit/miss/invalidation stats.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MAX_REDIRECTS: usize = 3;
pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
pub const DEFAULT_CIRCUIT_COOLDOWN_MS: i64 = 30_000;
pub const DEFAULT_CACHE_TTL_MS: i64 = 30_000;
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 256;

const FORBIDDEN_UPSTREAM_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "proxy-connection",
    "te",
    "trailer",
];

const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
];

#[derive(Debug, Clone, Copy, Default)]
pub struct SsrfPolicy {
    /// For local development/test only: allow loopback/private, but
    /// cloud metadata & link-local (169.254.0.0/16, fe80::/10) remain BLOCKED.
    pub allow_private_dev: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    InvalidUrl,
    UnsupportedScheme,
    CredentialsInUrl,
    BlockedHost(&'static str),
    BlockedIp(&'static str),
}

impl std::fmt::Display for SsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SsrfError::InvalidUrl => write!(f, "invalid upstream URL"),
            SsrfError::UnsupportedScheme => write!(f, "upstream URL scheme must be http or https"),
            SsrfError::CredentialsInUrl => {
                write!(f, "credentials must not be embedded in the upstream URL")
            }
            SsrfError::BlockedHost(r) => write!(f, "upstream host blocked (SSRF): {r}"),
            SsrfError::BlockedIp(r) => write!(f, "upstream IP address blocked (SSRF): {r}"),
        }
    }
}

impl std::error::Error for SsrfError {}

/// Parse a simple `http(s)://host[:port][/path]` URL without external dependencies.
pub fn parse_http_url(raw: &str) -> Result<ParsedUrl, SsrfError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(SsrfError::InvalidUrl);
    }
    let (scheme, rest) = trimmed.split_once("://").ok_or(SsrfError::InvalidUrl)?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "http" && scheme_lc != "https" {
        return Err(SsrfError::UnsupportedScheme);
    }
    let default_port = if scheme_lc == "https" { 443 } else { 80 };

    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(SsrfError::InvalidUrl);
    }
    if authority.contains('@') {
        return Err(SsrfError::CredentialsInUrl);
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or(SsrfError::InvalidUrl)?;
        let h = &authority[1..close];
        if h.is_empty() {
            return Err(SsrfError::InvalidUrl);
        }
        let after = &authority[close + 1..];
        let p = if after.is_empty() {
            default_port
        } else if let Some(ps) = after.strip_prefix(':') {
            parse_port(ps)?
        } else {
            return Err(SsrfError::InvalidUrl);
        };
        (h.to_ascii_lowercase(), p)
    } else {
        match authority.rsplit_once(':') {
            Some((h, ps)) if !h.contains(':') => {
                if h.is_empty() {
                    return Err(SsrfError::InvalidUrl);
                }
                (h.to_ascii_lowercase(), parse_port(ps)?)
            }
            _ => (authority.to_ascii_lowercase(), default_port),
        }
    };

    let host_clean = host.trim_end_matches('.').to_string();
    if host_clean.is_empty() {
        return Err(SsrfError::InvalidUrl);
    }
    Ok(ParsedUrl {
        scheme: scheme_lc,
        host: host_clean,
        port,
        path: path.to_string(),
    })
}

fn parse_port(s: &str) -> Result<u16, SsrfError> {
    let p: u16 = s.parse().map_err(|_| SsrfError::InvalidUrl)?;
    if p == 0 {
        return Err(SsrfError::InvalidUrl);
    }
    Ok(p)
}

/// Check whether an IP is forbidden by the SSRF policy (T-6.9 / threat-model T2).
/// Link-local & cloud metadata are ALWAYS blocked even when `allow_private_dev = true`.
pub fn check_ip_allowed(ip: IpAddr, policy: SsrfPolicy) -> Result<(), SsrfError> {
    match ip {
        IpAddr::V4(v4) => check_ipv4(v4, policy),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return check_ipv4(mapped, policy);
            }
            check_ipv6(v6, policy)
        }
    }
}

fn check_ipv4(ip: Ipv4Addr, policy: SsrfPolicy) -> Result<(), SsrfError> {
    let o = ip.octets();
    if ip.is_link_local() {
        return Err(SsrfError::BlockedIp("link-local / metadata"));
    }
    if o == [100, 100, 100, 200] {
        return Err(SsrfError::BlockedIp("cloud metadata"));
    }
    if o[0] == 0 || ip.is_broadcast() || ip.is_multicast() {
        return Err(SsrfError::BlockedIp("unspecified/multicast/broadcast"));
    }
    if !policy.allow_private_dev {
        if ip.is_loopback() {
            return Err(SsrfError::BlockedIp("loopback"));
        }
        if ip.is_private() {
            return Err(SsrfError::BlockedIp("private network"));
        }
        if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
            return Err(SsrfError::BlockedIp("shared address space (CGNAT)"));
        }
    }
    Ok(())
}

fn check_ipv6(ip: Ipv6Addr, policy: SsrfPolicy) -> Result<(), SsrfError> {
    let seg = ip.segments();
    if (seg[0] & 0xffc0) == 0xfe80 {
        return Err(SsrfError::BlockedIp("ipv6 link-local"));
    }
    if (seg[0] & 0xffc0) == 0xfec0 {
        return Err(SsrfError::BlockedIp("ipv6 site-local"));
    }
    if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return Err(SsrfError::BlockedIp("ipv6 cloud metadata"));
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(SsrfError::BlockedIp("ipv6 unspecified/multicast"));
    }
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return Err(SsrfError::BlockedIp("ipv6 discard-only"));
    }
    // Block IPv4 transition prefixes unconditionally so embedded IPv4 addresses cannot bypass SSRF checks.
    if seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
        && !ip.is_loopback()
    {
        return Err(SsrfError::BlockedIp("ipv6 ipv4-compatible"));
    }
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        return Err(SsrfError::BlockedIp("ipv6 nat64"));
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return Err(SsrfError::BlockedIp("ipv6 nat64 local-use"));
    }
    if seg[0] == 0x2002 {
        return Err(SsrfError::BlockedIp("ipv6 6to4"));
    }
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return Err(SsrfError::BlockedIp("ipv6 teredo"));
    }
    if !policy.allow_private_dev {
        if ip.is_loopback() {
            return Err(SsrfError::BlockedIp("ipv6 loopback"));
        }
        if (seg[0] & 0xfe00) == 0xfc00 {
            return Err(SsrfError::BlockedIp("ipv6 unique local"));
        }
    }
    Ok(())
}

/// Detect non-canonical numeric IPv4 notations (decimal integer, hex, octal, or short dotted forms)
/// that bypass `IpAddr::from_str` yet may be parsed by OS resolvers (`inet_aton`/`getaddrinfo`).
fn is_non_canonical_ipv4_host(host: &str) -> bool {
    let Some(last_label) = host.rsplit('.').next() else {
        return false;
    };
    if last_label.is_empty() {
        return false;
    }
    if let Some(hex_part) = last_label
        .strip_prefix("0x")
        .or_else(|| last_label.strip_prefix("0X"))
    {
        return hex_part.is_empty() || hex_part.bytes().all(|b| b.is_ascii_hexdigit());
    }
    last_label.bytes().all(|b| b.is_ascii_digit())
}

/// Validate an upstream URL against SSRF rules (T-6.9).
pub fn validate_upstream_url(raw: &str, policy: SsrfPolicy) -> Result<ParsedUrl, SsrfError> {
    let parsed = parse_http_url(raw)?;
    let host = parsed.host.as_str();

    if BLOCKED_METADATA_HOSTS.contains(&host) || host.ends_with(".internal") {
        return Err(SsrfError::BlockedHost("metadata/internal host"));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        check_ip_allowed(ip, policy)?;
        return Ok(parsed);
    }

    if !policy.allow_private_dev
        && (crate::is_loopback_addr_or_localhost(host)
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host == "ip6-localhost")
    {
        return Err(SsrfError::BlockedHost("loopback/local hostname"));
    }

    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(SsrfError::InvalidUrl);
    }

    if is_non_canonical_ipv4_host(host) {
        return Err(SsrfError::InvalidUrl);
    }

    Ok(parsed)
}

/// Credentials (Authorization/secret header) are forwarded on redirect ONLY when
/// the origin (scheme + host + port) is identical.
pub fn should_forward_credentials(from: &ParsedUrl, to: &ParsedUrl) -> bool {
    from.scheme == to.scheme && from.host == to.host && from.port == to.port
}

// ------------------------------------------------------------------ Namespace

/// Validate an upstream name (`[a-z0-9][a-z0-9_-]{0,63}`, must not be `ticket`).
pub fn validate_upstream_name(name: &str) -> bool {
    let s = name.trim();
    if s.is_empty() || s.len() > 64 || s == "ticket" || s == "mcp" {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Build a namespaced tool name: `<upstream>.<tool>`.
pub fn namespace_tool(upstream_name: &str, tool_name: &str) -> String {
    format!("{upstream_name}.{tool_name}")
}

/// Split `<upstream>.<tool>` into `(upstream, tool)`.
pub fn split_namespaced_tool(full_name: &str) -> Option<(&str, &str)> {
    let (prefix, rest) = full_name.split_once('.')?;
    if prefix.is_empty() || rest.is_empty() {
        return None;
    }
    Some((prefix, rest))
}

// ------------------------------------------------------------------ Headers

pub fn is_forbidden_upstream_header(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc.is_empty()
        || FORBIDDEN_UPSTREAM_HEADERS.contains(&lc.as_str())
        || !lc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn has_crlf(val: &str) -> bool {
    val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Detect sensitive headers that MUST be stored encrypted in the `secrets` table.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc == "authorization"
        || lc == "proxy-authorization"
        || lc == "cookie"
        || lc == "set-cookie"
        || lc.contains("token")
        || lc.contains("secret")
        || lc.contains("key")
        || lc.contains("password")
        || lc.contains("auth")
}

// ------------------------------------------------------------------ Circuit Breaker & Retry

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open { opened_at: i64 },
    HalfOpen,
}

#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    pub state: CircuitState,
    pub consecutive_failures: u32,
    pub failure_threshold: u32,
    pub cooldown_ms: i64,
    pub open_count: u64,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new(
            DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            DEFAULT_CIRCUIT_COOLDOWN_MS,
        )
    }
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown_ms: i64) -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            failure_threshold: failure_threshold.max(1),
            cooldown_ms: cooldown_ms.max(1000),
            open_count: 0,
        }
    }

    pub fn allow(&mut self, now_ms: i64) -> bool {
        match self.state {
            CircuitState::Closed | CircuitState::HalfOpen => true,
            CircuitState::Open { opened_at } => {
                if now_ms.saturating_sub(opened_at) >= self.cooldown_ms {
                    self.state = CircuitState::HalfOpen;
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = CircuitState::Closed;
    }

    pub fn record_failure(&mut self, now_ms: i64) -> bool {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let should_open = matches!(self.state, CircuitState::HalfOpen)
            || self.consecutive_failures >= self.failure_threshold;
        if should_open {
            let newly_opened = !matches!(self.state, CircuitState::Open { .. });
            self.state = CircuitState::Open { opened_at: now_ms };
            if newly_opened {
                self.open_count = self.open_count.saturating_add(1);
            }
            return newly_opened;
        }
        false
    }

    pub fn status_label(&self) -> &'static str {
        match self.state {
            CircuitState::Closed => "closed",
            CircuitState::Open { .. } => "open",
            CircuitState::HalfOpen => "half_open",
        }
    }
}

/// Retry is ONLY allowed for read-only tools or calls that carry an
/// explicit `idempotency_key` — prevents double-mutation effects (T-6.4 / T-6.6).
pub fn is_retryable_call(is_read_only: bool, idempotency_key: Option<&str>) -> bool {
    is_read_only || idempotency_key.is_some_and(|k| !k.trim().is_empty())
}

// ------------------------------------------------------------------ Read-Only Cache (T-6.6)

#[derive(Debug, Clone)]
struct CacheEntry {
    workspace_id: String,
    upstream_id: String,
    value: Value,
    expires_at: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub invalidations: u64,
    pub entries: usize,
}

pub struct ReadCache {
    ttl_ms: i64,
    max_entries: usize,
    entries: HashMap<String, CacheEntry>,
    hits: u64,
    misses: u64,
    invalidations: u64,
}

impl Default for ReadCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL_MS, DEFAULT_CACHE_MAX_ENTRIES)
    }
}

impl ReadCache {
    pub fn new(ttl_ms: i64, max_entries: usize) -> Self {
        Self {
            ttl_ms: ttl_ms.max(1000),
            max_entries: max_entries.max(8),
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
            invalidations: 0,
        }
    }

    pub fn make_key(workspace_id: &str, upstream_id: &str, tool: &str, args: &Value) -> String {
        let mut h = Sha256::new();
        h.update(workspace_id.as_bytes());
        h.update(b"\x1f");
        h.update(upstream_id.as_bytes());
        h.update(b"\x1f");
        h.update(tool.as_bytes());
        h.update(b"\x1f");
        h.update(args.to_string().as_bytes());
        hex::encode(h.finalize())
    }

    pub fn get(&mut self, key: &str, now_ms: i64) -> Option<Value> {
        if let Some(entry) = self.entries.get(key) {
            if now_ms < entry.expires_at {
                self.hits = self.hits.saturating_add(1);
                return Some(entry.value.clone());
            }
            self.entries.remove(key);
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    pub fn put(
        &mut self,
        key: String,
        workspace_id: &str,
        upstream_id: &str,
        value: Value,
        now_ms: i64,
    ) {
        if self.entries.len() >= self.max_entries {
            self.entries.retain(|_, v| now_ms < v.expires_at);
            if self.entries.len() >= self.max_entries
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(
            key,
            CacheEntry {
                workspace_id: workspace_id.to_string(),
                upstream_id: upstream_id.to_string(),
                value,
                expires_at: now_ms.saturating_add(self.ttl_ms),
            },
        );
    }

    pub fn invalidate_upstream(&mut self, upstream_id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, v| v.upstream_id != upstream_id);
        let removed = before.saturating_sub(self.entries.len());
        self.invalidations = self.invalidations.saturating_add(removed as u64);
        removed
    }

    pub fn invalidate_workspace(&mut self, workspace_id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, v| v.workspace_id != workspace_id);
        let removed = before.saturating_sub(self.entries.len());
        self.invalidations = self.invalidations.saturating_add(removed as u64);
        removed
    }

    /// Cooperatively reclaim cached read-only responses according to [`crate::resources::PressureLevel`]:
    /// - `Normal`: remove expired entries only
    /// - `Tight`: remove expired + evict 50% earliest-expiring remaining entries
    /// - `Contention`: remove expired + evict 75% earliest-expiring remaining entries
    /// - `Critical`: evict 100% of cached entries
    pub fn reclaim(
        &mut self,
        level: crate::resources::PressureLevel,
        now_ms: i64,
        allow_shrink: bool,
    ) -> usize {
        use crate::resources::PressureLevel;
        let before = self.entries.len();
        if before == 0 {
            return 0;
        }
        match level {
            PressureLevel::Normal => {
                self.entries.retain(|_, v| now_ms < v.expires_at);
            }
            PressureLevel::Tight | PressureLevel::Contention => {
                self.entries.retain(|_, v| now_ms < v.expires_at);
                let remaining = self.entries.len();
                let evict_count = if level == PressureLevel::Tight {
                    remaining / 2
                } else {
                    remaining.saturating_mul(3).div_ceil(4)
                };
                if evict_count > 0 {
                    let mut by_expiry: Vec<(i64, String)> = self
                        .entries
                        .iter()
                        .map(|(k, v)| (v.expires_at, k.clone()))
                        .collect();
                    by_expiry.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                    for (_, key) in by_expiry.into_iter().take(evict_count) {
                        self.entries.remove(&key);
                    }
                }
            }
            PressureLevel::Critical => {
                self.entries.clear();
            }
        }
        let removed = before.saturating_sub(self.entries.len());
        self.invalidations = self.invalidations.saturating_add(removed as u64);
        if allow_shrink && removed > 0 {
            self.entries.shrink_to_fit();
        }
        removed
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits,
            misses: self.misses,
            invalidations: self.invalidations,
            entries: self.entries.len(),
        }
    }
}

// ------------------------------------------------------------------ SSE Bridge (T-6.5)

/// Parse a `text/event-stream` response (HTTP+SSE) into the last JSON-RPC payload.
pub fn parse_sse_jsonrpc(body: &str) -> Option<Value> {
    let mut last_json: Option<Value> = None;
    let mut data_buf = String::new();
    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !data_buf.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(&data_buf) {
                    last_json = Some(v);
                }
                data_buf.clear();
            }
            continue;
        }
        if let Some(payload) = line.strip_prefix("data:") {
            if !data_buf.is_empty() {
                data_buf.push('\n');
            }
            data_buf.push_str(payload.trim_start());
        }
    }
    if !data_buf.is_empty()
        && let Ok(v) = serde_json::from_str::<Value>(&data_buf)
    {
        last_json = Some(v);
    }
    last_json
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn u(scheme: &str, host: &str, path: &str) -> String {
        format!("{scheme}://{host}{path}")
    }

    #[test]
    fn ssrf_rejects_metadata_link_local_loopback_private_and_credentials() {
        let prod = SsrfPolicy::default();
        let meta_v4 = u("http", "169.254.169.254", "/latest/meta-data");
        let meta_mapped = u("http", "[::ffff:169.254.169.254]", "/");
        let meta_gcp = u("http", "metadata.google.internal", "/computeMetadata");
        let loop_v4 = u("http", "127.0.0.1:9000", "/mcp");
        let local_h = u("http", "localhost:9000", "/mcp");
        let priv_10 = u("http", "10.0.0.1", "/mcp");
        let priv_192 = u("http", "192.168.1.5", "/mcp");
        let loop_v6 = u("http", "[::1]:8080", "/mcp");
        let ll_v6 = u("http", "[fe80::1]", "/mcp");
        let imds_v6 = u("http", "[fd00:ec2::254]", "/latest");

        assert!(validate_upstream_url(&u("https", "mcp.example.com", "/mcp"), prod).is_ok());
        assert!(validate_upstream_url(&meta_v4, prod).is_err());
        assert!(validate_upstream_url(&meta_gcp, prod).is_err());
        assert!(validate_upstream_url(&loop_v4, prod).is_err());
        assert!(validate_upstream_url(&local_h, prod).is_err());
        assert!(validate_upstream_url(&priv_10, prod).is_err());
        assert!(validate_upstream_url(&priv_192, prod).is_err());
        assert!(validate_upstream_url(&loop_v6, prod).is_err());
        assert!(validate_upstream_url(&ll_v6, prod).is_err());
        assert!(validate_upstream_url(&imds_v6, prod).is_err());
        assert!(validate_upstream_url(&u("file", "", "/etc/passwd"), prod).is_err());
        assert!(
            validate_upstream_url(&u("https", "user:pass@mcp.example.com", "/mcp"), prod).is_err()
        );

        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        assert!(validate_upstream_url(&loop_v4, dev).is_ok());
        assert!(validate_upstream_url(&meta_v4, dev).is_err());
        assert!(validate_upstream_url(&meta_gcp, dev).is_err());
        assert!(validate_upstream_url(&meta_mapped, dev).is_err());

        let a = parse_http_url(&u("https", "a.example.com", "/mcp")).unwrap();
        let a2 = parse_http_url(&u("https", "a.example.com", "/v2/mcp")).unwrap();
        let b = parse_http_url(&u("https", "b.example.com", "/mcp")).unwrap();
        assert!(should_forward_credentials(&a, &a2));
        assert!(!should_forward_credentials(&a, &b));
    }

    #[test]
    fn circuit_breaker_and_retry_guard() {
        let mut cb = CircuitBreaker::new(2, 5_000);
        assert!(cb.allow(1000));
        assert!(!cb.record_failure(1000));
        assert!(cb.record_failure(1100));
        assert_eq!(cb.status_label(), "open");
        assert!(!cb.allow(2000));
        assert!(cb.allow(6200));
        assert_eq!(cb.status_label(), "half_open");
        cb.record_success();
        assert_eq!(cb.status_label(), "closed");

        assert!(is_retryable_call(true, None));
        assert!(!is_retryable_call(false, None));
        assert!(!is_retryable_call(false, Some("   ")));
        assert!(is_retryable_call(false, Some("idem-1")));
    }

    #[test]
    fn read_cache_ttl_invalidation_and_sse_parser() {
        let mut cache = ReadCache::new(5_000, 16);
        let key = ReadCache::make_key("ws1", "up1", "search", &json!({"q": "rust"}));
        assert!(cache.get(&key, 1000).is_none());
        cache.put(key.clone(), "ws1", "up1", json!({"ok": true}), 1000);
        assert_eq!(cache.get(&key, 2000), Some(json!({"ok": true})));
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.invalidate_upstream("up1"), 1);
        assert!(cache.get(&key, 2100).is_none());

        let sse =
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}\n\n";
        let parsed = parse_sse_jsonrpc(sse).unwrap();
        assert_eq!(parsed["id"], 1);
    }

    #[test]
    fn namespace_and_header_validation() {
        assert!(validate_upstream_name("github"));
        assert!(validate_upstream_name("jira-prod_1"));
        assert!(!validate_upstream_name("ticket"));
        assert!(!validate_upstream_name("Bad Name"));
        assert_eq!(
            namespace_tool("github", "list_issues"),
            "github.list_issues"
        );
        assert_eq!(
            split_namespaced_tool("github.list_issues"),
            Some(("github", "list_issues"))
        );
        assert!(is_sensitive_header_name("Authorization"));
        assert!(is_sensitive_header_name("X-API-Key"));
        assert!(!is_sensitive_header_name("X-Tenant-Id"));
        assert!(is_forbidden_upstream_header("Host"));
        assert!(has_crlf("ok\r\nX-Injected: 1"));
    }

    #[test]
    fn read_cache_tiered_reclaim_evicts_by_pressure_level() {
        use crate::resources::PressureLevel;
        let mut cache = ReadCache::new(10_000, 64);
        for i in 0..8 {
            let key = ReadCache::make_key("ws1", "up1", &format!("t{i}"), &json!({}));
            // First 2 entries expire at 11_000; remaining 6 expire later.
            let ts = if i < 2 {
                1_000
            } else {
                5_000 + (i as i64) * 100
            };
            cache.put(key, "ws1", "up1", json!({"i": i}), ts);
        }

        // Normal at now=12_000: removes only the 2 expired entries (6 remain).
        assert_eq!(cache.reclaim(PressureLevel::Normal, 12_000, false), 2);
        assert_eq!(cache.stats().entries, 6);

        // Tight: evicts 50% earliest-expiring of the 6 remaining (3 removed, 3 left).
        assert_eq!(cache.reclaim(PressureLevel::Tight, 12_000, false), 3);
        assert_eq!(cache.stats().entries, 3);

        // Critical: evicts 100% remaining (3 removed, 0 left).
        assert_eq!(cache.reclaim(PressureLevel::Critical, 12_000, true), 3);
        assert_eq!(cache.stats().entries, 0);
    }

    #[test]
    fn t_debt_5_validate_upstream_url_blocks_loopback_variants() {
        let strict = SsrfPolicy {
            allow_private_dev: false,
        };
        let scheme = "http";
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "127.0.0.2", "[::1]"] {
            let url = format!("{scheme}://{host}:8080/mcp");
            assert!(
                validate_upstream_url(&url, strict).is_err(),
                "expected SSRF block for {url}"
            );
        }
    }

    #[test]
    fn t_f46a_1_ssrf_blocks_zero_net_special_ipv6_and_noncanonical_ipv4() {
        let strict = SsrfPolicy::default();
        let dev = SsrfPolicy {
            allow_private_dev: true,
        };
        let scheme = "http";

        for host in [
            "0.0.0.0",
            "0.1.2.3",
            "[::ffff:0.1.2.3]",
            "[::127.0.0.1]",
            "[::169.254.169.254]",
            "[::1.2.3.4]",
            "[64:ff9b::127.0.0.1]",
            "[64:ff9b::93.184.216.34]",
            "[64:ff9b:1::1]",
            "[2002:7f00:1::]",
            "[2001:0000:4136:e378:8000:63bf:3fff:fdd2]",
            "[fec0::1]",
            "[100::1]",
        ] {
            let url = format!("{scheme}://{host}/probe");
            assert!(
                matches!(
                    validate_upstream_url(&url, strict),
                    Err(SsrfError::BlockedIp(_))
                ),
                "strict policy must block {url}"
            );
            assert!(
                matches!(
                    validate_upstream_url(&url, dev),
                    Err(SsrfError::BlockedIp(_))
                ),
                "dev policy must also block {url}"
            );
        }

        // Loopback ::1 remains allowed only in dev mode.
        let v6_loop = format!("{scheme}://[::1]:8080/probe");
        assert!(matches!(
            validate_upstream_url(&v6_loop, strict),
            Err(SsrfError::BlockedIp(_))
        ));
        assert!(validate_upstream_url(&v6_loop, dev).is_ok());

        for obfuscated in [
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "0177.0.0.1",
            "127.1",
            "127.0.1",
            "127.00.00.01",
            "127.0.0.0x1",
            "0x7f.0.0.1",
            "2130706433.",
            "1.2.3.0x",
        ] {
            let url = format!("{scheme}://{obfuscated}/probe");
            assert_eq!(
                validate_upstream_url(&url, strict),
                Err(SsrfError::InvalidUrl),
                "non-canonical IPv4 must fail closed: {url}"
            );
            assert_eq!(
                validate_upstream_url(&url, dev),
                Err(SsrfError::InvalidUrl),
                "non-canonical IPv4 must fail closed even in dev mode: {url}"
            );
        }

        // Public canonical IPv4, public IPv6, and regular hostnames remain allowed.
        let hex_sub = ["0x1", "example", "test"].join(".");
        for ok_host in [
            "93.184.216.34",
            "[2606:2800:220:1:248:1893:25c8:1946]",
            hex_sub.as_str(),
            "mcp.example.test",
        ] {
            let url = format!("https://{ok_host}/mcp");
            assert!(
                validate_upstream_url(&url, strict).is_ok(),
                "should allow {url}"
            );
        }
    }
}
