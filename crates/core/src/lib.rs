//! Core (graph-state): ticket state machine, live plan (D23), anti-livelock
//! (D24), queue. Pure rules live here so they are easy to test
//! deterministically; SQLite access lives in the `storage` crate.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod capability;
pub mod commands;
pub mod commit_parity;
pub mod cors;
pub mod disputes;
pub mod editor;
pub mod jobs;
pub mod plans;
pub mod policy;
pub mod probes;
pub mod profile;
pub mod proxy;
pub mod queue;
pub mod reputation;
pub mod resources;
pub mod sessions;
pub mod srp;
pub mod ticket_refactor;
pub mod tickets;
pub mod versioning;

use std::sync::{Mutex, MutexGuard};

/// Default loopback bind host for Control Plane, Workspaces, and Proxy Hub listeners.
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";

/// Canonical loopback DNS hostname.
pub const LOCALHOST_HOST: &str = "localhost";

/// Standard loopback host aliases (no brackets or port): `127.0.0.1`, `localhost`, and `::1`.
pub const LOOPBACK_HOSTS: [&str; 3] = [DEFAULT_BIND_HOST, LOCALHOST_HOST, "::1"];

/// Returns `true` when `host` (without brackets, port, or surrounding whitespace) matches one
/// of the three literal aliases in [`LOOPBACK_HOSTS`] (case-insensitive for `localhost`).
///
/// Use this strict check for tunnel origin validation, `Host`/`Origin` header matching, and
/// redirect URI loopback rules. For bind/exposure checks that must accept the full
/// `127.0.0.0/8` range and `::1` (with `.trim()`), use [`is_loopback_addr_or_localhost`].
pub fn is_loopback_host(host: &str) -> bool {
    host == DEFAULT_BIND_HOST || host == "::1" || host.eq_ignore_ascii_case(LOCALHOST_HOST)
}

/// Returns `true` when `host` (trimmed, without brackets or port) is `localhost`
/// (case-insensitive) or parses as any loopback IP address (`127.0.0.0/8` or `::1`).
///
/// Unlike [`is_loopback_host`], this helper accepts the full `127.0.0.0/8` loopback range
/// (such as `127.0.0.2`). Used for workspace/proxy bind exposure guards and SSRF checks.
pub fn is_loopback_addr_or_localhost(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case(LOCALHOST_HOST) {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Lock a Mutex with poison recovery (no `unwrap` — coding-rules).
///
/// Another thread panicking must not take down the whole server: data inside
/// the lock is still recovered (`into_inner`), and further invariants are
/// upheld by SQLite transactions and the explicit state machine.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Terminate and reap a child process cleanly without leaking zombies.
/// Already-exited processes (`InvalidInput`) are ignored; unexpected OS errors are reported.
pub fn terminate_child(child: &mut std::process::Child) {
    if let Err(e) = child.kill()
        && e.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("mcp-studio: failed to kill child process: {e}");
    }
    if let Err(e) = child.wait()
        && e.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("mcp-studio: failed to reap child process: {e}");
    }
}

/// Remove a temporary/staged file during cleanup, ignoring `NotFound`.
pub fn remove_temp_file(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!(
            "mcp-studio: failed to remove temp file {}: {e}",
            path.display()
        );
    }
}

/// Remove a temporary directory tree during cleanup, ignoring `NotFound`.
pub fn remove_temp_dir(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_dir_all(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!(
            "mcp-studio: failed to remove temp dir {}: {e}",
            path.display()
        );
    }
}

/// Flush directory metadata to disk where supported by the OS/filesystem.
pub fn sync_dir_best_effort(dir: &std::fs::File) {
    if let Err(e) = dir.sync_all()
        && !matches!(
            e.kind(),
            std::io::ErrorKind::Unsupported
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::InvalidInput
        )
    {
        eprintln!("mcp-studio: directory fsync warning: {e}");
    }
}

/// Normalize a relative path to POSIX `/` separators, trimming whitespace
/// and any leading `/` or `./` prefixes (including interleaved forms like `/./`).
///
/// This helper does not reject `..` traversal or NUL bytes; security-sensitive
/// filesystem boundaries must validate traversal explicitly.
pub fn normalize_rel_slashes(raw: &str) -> String {
    let s = raw.trim().replace('\\', "/");
    let mut slice = s.as_str();
    loop {
        let trimmed = slice.trim_start_matches('/');
        if let Some(stripped) = trimmed.strip_prefix("./") {
            slice = stripped;
        } else {
            return trimmed.to_string();
        }
    }
}

/// Return the POSIX parent directory portion of `rel`, or `""` if it has no `/`.
pub fn parent_dir(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("")
}

/// Return the final filename stem (without its last extension) of a POSIX path.
pub fn file_stem(rel: &str) -> &str {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(name)
}

/// Return the Rust crate `src` root directory (`"src"` or `"<crate>/src"`) for `origin`.
pub fn crate_src_root(origin: &str) -> &str {
    if origin.starts_with("src/") {
        return "src";
    }
    if let Some(idx) = origin.find("/src/") {
        return &origin[..idx + "/src".len()];
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_debt_5_loopback_helpers_preserve_strict_vs_range_semantics() {
        assert_eq!(LOOPBACK_HOSTS, ["127.0.0.1", "localhost", "::1"]);

        for ok in ["127.0.0.1", "localhost", "LOCALHOST", "LocalHost", "::1"] {
            assert!(is_loopback_host(ok), "expected strict loopback: {ok}");
            assert!(
                is_loopback_addr_or_localhost(ok),
                "expected range loopback: {ok}"
            );
        }
        for strict_no_range_yes in ["127.0.0.2", " 127.0.0.1 ", " LOCALHOST ", " ::1 "] {
            assert!(
                !is_loopback_host(strict_no_range_yes),
                "expected strict reject: {strict_no_range_yes:?}"
            );
            assert!(
                is_loopback_addr_or_localhost(strict_no_range_yes),
                "expected range accept: {strict_no_range_yes:?}"
            );
        }
        for bad in ["[::1]", "0.0.0.0", "192.168.1.50", "example.com", ""] {
            assert!(!is_loopback_host(bad), "expected strict reject: {bad}");
            assert!(
                !is_loopback_addr_or_localhost(bad),
                "expected range reject: {bad}"
            );
        }
    }

    #[test]
    fn shared_posix_path_helpers_match_expected_semantics() {
        assert_eq!(
            normalize_rel_slashes("  ././foo\\bar/baz.rs "),
            "foo/bar/baz.rs"
        );
        assert_eq!(normalize_rel_slashes("///a/b.rs"), "a/b.rs");
        assert_eq!(normalize_rel_slashes("/./a.rs"), "a.rs");
        assert_eq!(normalize_rel_slashes("//././a.rs"), "a.rs");
        assert_eq!(normalize_rel_slashes("./"), "");
        assert_eq!(normalize_rel_slashes("///"), "");
        assert_eq!(parent_dir("a/b/c.rs"), "a/b");
        assert_eq!(parent_dir("lib.rs"), "");
        assert_eq!(file_stem("a/b/mod.rs"), "mod");
        assert_eq!(file_stem("Makefile"), "Makefile");
        assert_eq!(file_stem("a/b/foo.test.ts"), "foo.test");
        assert_eq!(crate_src_root("src/lib.rs"), "src");
        assert_eq!(
            crate_src_root("crates/core/src/srp/mod.rs"),
            "crates/core/src"
        );
        assert_eq!(crate_src_root("tests/integration.rs"), "");
    }
}
