//! Preflight before commit (T-2.4, F2d, I2-B.1).
//!
//! MVP: reject clearly broken code via a syntax check (`ast-engine`).
//! For Go files (`I2-B.1`), when `tree-sitter-go` reports an `ERROR`/`MISSING`
//! node, run `gofmt -e` with a bounded timeout as the authoritative Go parser
//! verifier before rejecting the commit, and include the `tree-sitter-go`
//! crate/grammar version in syntax error messages.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use mcp_studio_ast_engine::{
    AstLanguage, AstTree, SyntaxError, go_grammar_info, parse_and_check_syntax_in,
};

const GOFMT_TIMEOUT_MS: u64 = 3_000;
const MAX_GOFMT_STDERR_BYTES: usize = 64 * 1024;

struct ChildReaper(Option<Child>);

impl Drop for ChildReaper {
    fn drop(&mut self) {
        if let Some(mut ch) = self.0.take() {
            crate::terminate_child(&mut ch);
        }
    }
}

enum GofmtCheck {
    Valid,
    Invalid(String),
    TimedOut,
    Unavailable(String),
}

fn run_gofmt_syntax_check(source: &str, gofmt_bin: &str, timeout: Duration) -> GofmtCheck {
    let mut child = match Command::new(gofmt_bin)
        .arg("-e")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(ch) => ch,
        Err(e) => return GofmtCheck::Unavailable(e.to_string()),
    };

    let stdin_pipe = child.stdin.take();
    let stderr_pipe = child.stderr.take();

    if let Some(mut stdin) = stdin_pipe {
        let payload = source.as_bytes().to_vec();
        thread::spawn(move || {
            if let Err(e) = stdin.write_all(&payload)
                && e.kind() != std::io::ErrorKind::BrokenPipe
            {
                eprintln!("mcp-studio: gofmt -e stdin write warning: {e}");
            }
        });
    }

    let (tx_err, rx_err) = mpsc::channel();
    if let Some(err) = stderr_pipe {
        thread::spawn(move || {
            let mut buf = Vec::new();
            if let Err(e) = err
                .take(MAX_GOFMT_STDERR_BYTES as u64)
                .read_to_end(&mut buf)
            {
                eprintln!("mcp-studio: failed reading gofmt -e stderr: {e}");
            }
            if tx_err.send(buf).is_err() {
                // Caller timed out and dropped receiver.
            }
        });
    }

    let mut guard = ChildReaper(Some(child));
    let deadline = Instant::now() + timeout;
    let status = loop {
        let Some(ch) = guard.0.as_mut() else {
            return GofmtCheck::Unavailable("gofmt process handle missing".to_string());
        };
        match ch.try_wait() {
            Ok(Some(st)) => {
                guard.0.take();
                break st;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(guard);
                    return GofmtCheck::TimedOut;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                drop(guard);
                return GofmtCheck::Unavailable(format!("wait failed: {e}"));
            }
        }
    };

    if status.success() {
        return GofmtCheck::Valid;
    }

    let stderr_text = read_gofmt_stderr(&rx_err, Duration::from_millis(200));
    GofmtCheck::Invalid(stderr_text)
}

fn read_gofmt_stderr(rx_err: &mpsc::Receiver<Vec<u8>>, timeout: Duration) -> String {
    match rx_err.recv_timeout(timeout) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_string(),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            eprintln!(
                "mcp-studio: gofmt -e stderr read exceeded {}ms deadline",
                timeout.as_millis()
            );
            "(stderr read deadline exceeded)".to_string()
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => "(stderr channel closed)".to_string(),
    }
}

/// Evaluate a `tree-sitter-go` syntax check result with an authoritative bounded
/// `gofmt -e` fallback (`I2-B.1`).
///
/// - Fast path: if `ts_res` is `Ok(())`, returns `Ok(())` without spawning `gofmt`.
/// - Fallback: when `tree-sitter-go` reports an error, verifies `source` via `gofmt -e`;
///   if `gofmt -e` exits 0, the tree-sitter error was a false positive and preflight passes.
/// - Error reporting: always includes `tree-sitter-go` crate/grammar version.
pub fn verify_go_syntax_with_fallback(
    source: &str,
    ts_res: Result<(), SyntaxError>,
    gofmt_bin: &str,
    timeout: Duration,
) -> Result<(), String> {
    let Err(ts_err) = ts_res else {
        return Ok(());
    };
    let ts_msg = ts_err.to_string();
    let base_msg = if ts_msg.contains("tree-sitter-go") {
        ts_msg
    } else {
        format!("{ts_msg} [{}]", go_grammar_info())
    };

    match run_gofmt_syntax_check(source, gofmt_bin, timeout) {
        GofmtCheck::Valid => Ok(()),
        GofmtCheck::Invalid(stderr) => {
            if stderr.is_empty() {
                Err(format!("{base_msg}; gofmt -e rejected syntax"))
            } else {
                Err(format!("{base_msg}; gofmt -e: {stderr}"))
            }
        }
        GofmtCheck::TimedOut => Err(format!(
            "{base_msg}; gofmt -e fallback timed out after {}ms",
            timeout.as_millis()
        )),
        GofmtCheck::Unavailable(reason) => Err(format!(
            "{base_msg}; gofmt -e fallback unavailable: {reason}"
        )),
    }
}

/// `Ok(())` if `bytes` are valid UTF-8 with valid Rust syntax; otherwise an
/// error message explaining why (for the commit pipeline to reject).
pub fn syntax_preflight(bytes: &[u8]) -> Result<(), String> {
    syntax_preflight_in(bytes, AstLanguage::Rust)
}

/// `Ok(())` if `bytes` are valid UTF-8 with valid syntax in `lang`.
pub fn syntax_preflight_in(bytes: &[u8], lang: AstLanguage) -> Result<(), String> {
    syntax_preflight_tree_in(bytes, lang).map(|_| ())
}

/// Variant of [`syntax_preflight_in`] that returns the parsed tree-sitter [`AstTree`]
/// so downstream commit gates (e.g. SRP analyzer) can reuse it without reparsing.
/// Returns `Ok(None)` only when Go syntax succeeded via the `gofmt -e` fallback.
pub fn syntax_preflight_tree_in(
    bytes: &[u8],
    lang: AstLanguage,
) -> Result<Option<AstTree>, String> {
    let source =
        std::str::from_utf8(bytes).map_err(|_| "file contents are not valid UTF-8".to_string())?;
    match parse_and_check_syntax_in(source, lang) {
        Ok(tree) => Ok(Some(tree)),
        Err(ts_err) => {
            if lang == AstLanguage::Go {
                verify_go_syntax_with_fallback(
                    source,
                    Err(ts_err),
                    "gofmt",
                    Duration::from_millis(GOFMT_TIMEOUT_MS),
                )?;
                return Ok(None);
            }
            Err(ts_err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_code_passes() {
        assert!(syntax_preflight(b"pub fn add(a: i32) -> i32 { a }\n").is_ok());
    }

    #[test]
    fn broken_code_rejected() {
        assert!(syntax_preflight(b"fn f() { let x = ; }\n").is_err());
    }

    #[test]
    fn non_utf8_rejected() {
        assert!(syntax_preflight(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn i2_b1_valid_go_passes_and_false_positive_recovers_via_gofmt_fallback() {
        let valid_go = "package main\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n";
        let direct_res = syntax_preflight_in(valid_go.as_bytes(), AstLanguage::Go);
        assert!(
            direct_res.is_ok(),
            "valid Go code must pass direct syntax preflight: {direct_res:?}"
        );

        // Simulate a tree-sitter-go ERROR false positive on valid Go source:
        // authoritative `gofmt -e` accepts it so preflight passes.
        let simulated_ts_err = Err(SyntaxError {
            message: "error node: ERROR".to_string(),
            start_byte: 14,
            end_byte: 30,
        });
        let fallback_res = verify_go_syntax_with_fallback(
            valid_go,
            simulated_ts_err,
            "gofmt",
            Duration::from_millis(GOFMT_TIMEOUT_MS),
        );
        assert!(
            fallback_res.is_ok(),
            "valid Go code must pass when gofmt -e overrides a tree-sitter-go false positive: {fallback_res:?}"
        );
    }

    #[test]
    fn i2_b1_broken_go_rejected_with_grammar_version_and_gofmt_details() {
        let broken_go = b"package main\n\nfunc Broken( {\n";
        let err = syntax_preflight_in(broken_go, AstLanguage::Go).unwrap_err();
        assert!(
            err.contains("tree-sitter-go v"),
            "error must include tree-sitter-go crate version: {err}"
        );
        assert!(
            err.contains("gofmt -e"),
            "error must include gofmt -e confirmation: {err}"
        );
        assert!(
            !err.contains("fallback unavailable") && !err.contains("timed out"),
            "broken Go must be rejected by gofmt -e itself, not fallback failure: {err}"
        );
    }

    #[test]
    fn i2_b1_missing_gofmt_fallback_still_reports_grammar_version() {
        let valid_go = "package main\nfunc main() {}\n";
        let simulated_ts_err = Err(SyntaxError {
            message: "error node: ERROR".to_string(),
            start_byte: 0,
            end_byte: 5,
        });
        let err = verify_go_syntax_with_fallback(
            valid_go,
            simulated_ts_err,
            "__nonexistent_gofmt_binary_for_test__",
            Duration::from_millis(500),
        )
        .unwrap_err();
        assert!(err.contains("tree-sitter-go v"), "err={err}");
        assert!(err.contains("gofmt -e fallback unavailable"), "err={err}");
    }

    #[cfg(unix)]
    #[test]
    fn i2_b1_gofmt_fallback_enforces_bounded_timeout() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-preflight-timeout-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_gofmt = dir.join("fake-gofmt");
        // Write the script from a child shell so this test process never holds a
        // writable fd to it, avoiding Linux ETXTBSY races when sibling tests fork.
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\nsleep 5\\n' > \"$1\" && chmod 755 \"$1\"",
                "--",
            ])
            .arg(&fake_gofmt)
            .status()
            .unwrap();
        assert!(status.success(), "failed to create fake-gofmt script");

        let simulated_ts_err = Err(SyntaxError {
            message: "error node: ERROR".to_string(),
            start_byte: 0,
            end_byte: 5,
        });
        let started = Instant::now();
        let err = verify_go_syntax_with_fallback(
            "package main\nfunc main() {}\n",
            simulated_ts_err,
            fake_gofmt.to_str().unwrap(),
            Duration::from_millis(120),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout must terminate slow gofmt quickly"
        );
        assert!(err.contains("timed out"), "err={err}");
        assert!(err.contains("tree-sitter-go v"), "err={err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_gofmt_stderr_handles_ok_timeout_and_disconnected() {
        let (tx, rx) = mpsc::channel();
        tx.send(b"syntax err\n".to_vec()).unwrap();
        assert_eq!(
            read_gofmt_stderr(&rx, Duration::from_millis(100)),
            "syntax err"
        );

        let (_tx_hold, rx_timeout) = mpsc::channel::<Vec<u8>>();
        let timeout_msg = read_gofmt_stderr(&rx_timeout, Duration::from_millis(20));
        assert_eq!(timeout_msg, "(stderr read deadline exceeded)");
        assert!(!timeout_msg.contains("timed out"));
        assert!(!timeout_msg.contains("fallback unavailable"));

        let (tx_drop, rx_closed) = mpsc::channel::<Vec<u8>>();
        drop(tx_drop);
        assert_eq!(
            read_gofmt_stderr(&rx_closed, Duration::from_millis(100)),
            "(stderr channel closed)"
        );
    }
}
