//! Compact unified diff, self-healing snippet anchor matching, and optional
//! in-memory language formatting (`rustfmt`, `gofmt`, `prettier`) for the Virtual Editor.

use std::io::Write;
use std::process::{Command, Stdio};

use mcp_studio_ast_engine::AstLanguage;
use serde::Serialize;
use sha2::{Digest, Sha256};

const DEFAULT_CONTEXT_LINES: usize = 3;
const MIN_NEAREST_SIMILARITY: f64 = 0.55;

/// Hex-encoded SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compact unified diff summary returned after virtual buffer mutations and commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompactDiff {
    pub path: String,
    pub before_hash: String,
    pub after_hash: String,
    pub unified_diff: String,
    pub lines_added: usize,
    pub lines_removed: usize,
}

/// Nearest candidate block returned when a snippet anchor misses by a few lines/tokens.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NearestMatchHint {
    pub line_start: usize,
    pub line_end: usize,
    pub similarity: f64,
    pub actual_snippet: String,
}

/// Outcome of [`apply_snippet_patch`].
#[derive(Debug, Clone, PartialEq)]
pub enum SnippetPatchOutcome {
    Applied {
        start_byte: usize,
        end_byte: usize,
        updated: String,
        diff: CompactDiff,
    },
    HashMismatch {
        expected: String,
        actual: String,
    },
    AnchorNotFound {
        hint: Option<NearestMatchHint>,
    },
    AmbiguousAnchor {
        occurrences: usize,
    },
}

/// Apply a snippet replacement (`target` -> `replacement`) against `current` text, optionally
/// verifying `expected_hash` first and emitting a [`NearestMatchHint`] when the anchor misses.
pub fn apply_snippet_patch(
    path: &str,
    current: &str,
    target: &str,
    replacement: &str,
    expected_hash: Option<&str>,
) -> SnippetPatchOutcome {
    let before_hash = sha256_bytes(current.as_bytes());
    if let Some(exp) = expected_hash
        && !exp.trim().is_empty()
        && exp.trim() != before_hash
    {
        return SnippetPatchOutcome::HashMismatch {
            expected: exp.trim().to_string(),
            actual: before_hash,
        };
    }

    if target.is_empty() {
        return SnippetPatchOutcome::AnchorNotFound { hint: None };
    }

    let matches: Vec<(usize, &str)> = current.match_indices(target).collect();
    if matches.len() == 1 {
        let (start_byte, _) = matches[0];
        let end_byte = start_byte + target.len();
        let mut updated = String::with_capacity(current.len() - target.len() + replacement.len());
        updated.push_str(&current[..start_byte]);
        updated.push_str(replacement);
        updated.push_str(&current[end_byte..]);
        let diff = build_unified_diff(path, current, &updated, DEFAULT_CONTEXT_LINES);
        return SnippetPatchOutcome::Applied {
            start_byte,
            end_byte,
            updated,
            diff,
        };
    }

    if matches.len() > 1 {
        return SnippetPatchOutcome::AmbiguousAnchor {
            occurrences: matches.len(),
        };
    }

    let hint = find_nearest_block(current, target, MIN_NEAREST_SIMILARITY);
    SnippetPatchOutcome::AnchorNotFound { hint }
}

/// Find the closest line-window match in `content` for `needle` using normalized token/char
/// similarity so an agent can self-heal a slightly stale patch anchor without re-reading the file.
pub fn find_nearest_block(
    content: &str,
    needle: &str,
    min_similarity: f64,
) -> Option<NearestMatchHint> {
    let haystack_lines: Vec<&str> = content.lines().collect();
    let needle_lines: Vec<&str> = needle.lines().collect();
    if haystack_lines.is_empty() || needle_lines.is_empty() {
        return None;
    }

    let win = needle_lines.len().min(haystack_lines.len());
    let needle_norm = normalize_ws(needle);
    if needle_norm.is_empty() {
        return None;
    }

    let mut best: Option<(usize, usize, f64)> = None;
    for start in 0..=(haystack_lines.len() - win) {
        let candidate = haystack_lines[start..start + win].join("\n");
        let cand_norm = normalize_ws(&candidate);
        let sim = normalized_similarity(&needle_norm, &cand_norm);
        if sim >= min_similarity && best.is_none_or(|(_, _, b_sim)| sim > b_sim) {
            best = Some((start, start + win, sim));
        }
    }

    best.map(|(s, e, sim)| {
        let mut snippet = haystack_lines[s..e].join("\n");
        if snippet.len() > 1024 {
            let mut cut = 1024;
            while !snippet.is_char_boundary(cut) && cut > 0 {
                cut -= 1;
            }
            snippet.truncate(cut);
            snippet.push_str("\n...");
        }
        NearestMatchHint {
            line_start: s + 1,
            line_end: e,
            similarity: (sim * 1000.0).round() / 1000.0,
            actual_snippet: snippet,
        }
    })
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalized_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let a_chars: Vec<char> = a.chars().take(512).collect();
    let b_chars: Vec<char> = b.chars().take(512).collect();
    let max_len = a_chars.len().max(b_chars.len());
    if max_len == 0 {
        return 1.0;
    }
    let dist = levenshtein_chars(&a_chars, &b_chars);
    1.0 - (dist as f64 / max_len as f64)
}

fn levenshtein_chars(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Build a compact unified diff (`--- a/path`, `+++ b/path`) with `context_lines` of context.
pub fn build_unified_diff(
    path: &str,
    before: &str,
    after: &str,
    context_lines: usize,
) -> CompactDiff {
    let before_hash = sha256_bytes(before.as_bytes());
    let after_hash = sha256_bytes(after.as_bytes());

    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let ops = lcs_line_diff(&old_lines, &new_lines);

    let mut lines_added = 0usize;
    let mut lines_removed = 0usize;
    for op in &ops {
        match op {
            DiffOp::Insert(_) => lines_added += 1,
            DiffOp::Delete(_) => lines_removed += 1,
            DiffOp::Equal(_) => {}
        }
    }

    if lines_added == 0 && lines_removed == 0 {
        return CompactDiff {
            path: path.to_string(),
            before_hash,
            after_hash,
            unified_diff: String::new(),
            lines_added: 0,
            lines_removed: 0,
        };
    }

    let mut coords: Vec<(usize, usize)> = Vec::with_capacity(ops.len());
    let mut old_ln = 1usize;
    let mut new_ln = 1usize;
    for op in &ops {
        coords.push((old_ln, new_ln));
        match op {
            DiffOp::Equal(_) => {
                old_ln += 1;
                new_ln += 1;
            }
            DiffOp::Delete(_) => {
                old_ln += 1;
            }
            DiffOp::Insert(_) => {
                new_ln += 1;
            }
        }
    }

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_lines);
        let end = (idx + context_lines + 1).min(ops.len());
        if let Some(last) = hunks.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        hunks.push((start, end));
    }

    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    for (h_start, h_end) in hunks {
        let (old_start, new_start) = coords[h_start];
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(l) => {
                    out.push(' ');
                    out.push_str(l);
                    out.push('\n');
                }
                DiffOp::Delete(l) => {
                    out.push('-');
                    out.push_str(l);
                    out.push('\n');
                }
                DiffOp::Insert(l) => {
                    out.push('+');
                    out.push_str(l);
                    out.push('\n');
                }
            }
        }
    }

    CompactDiff {
        path: path.to_string(),
        before_hash,
        after_hash,
        unified_diff: out,
        lines_added,
        lines_removed,
    }
}

fn lcs_line_diff<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0usize;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < old.len()
        && suffix + prefix < new.len()
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for &l in &old[..prefix] {
        ops.push(DiffOp::Equal(l));
    }

    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];

    if old_mid.len().saturating_mul(new_mid.len()) > 250_000 {
        for &l in old_mid {
            ops.push(DiffOp::Delete(l));
        }
        for &l in new_mid {
            ops.push(DiffOp::Insert(l));
        }
    } else {
        let m = old_mid.len();
        let n = new_mid.len();
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if old_mid[i] == new_mid[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let mut i = 0usize;
        let mut j = 0usize;
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                ops.push(DiffOp::Equal(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                ops.push(DiffOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    }

    for &l in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(l));
    }
    ops
}

fn prettier_buffer_filename(lang: AstLanguage, path: Option<&str>) -> &'static str {
    let ext = path
        .and_then(|p| p.rsplit(['/', '\\']).next())
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase());
    match lang {
        AstLanguage::Tsx => "buffer.tsx",
        AstLanguage::JavaScript => match ext.as_deref() {
            Some("jsx") => "buffer.jsx",
            Some("mjs") => "buffer.mjs",
            Some("cjs") => "buffer.cjs",
            _ => "buffer.js",
        },
        AstLanguage::TypeScript => match ext.as_deref() {
            Some("mts") => "buffer.mts",
            Some("cts") => "buffer.cts",
            _ => "buffer.ts",
        },
        _ => "buffer.ts",
    }
}

fn formatter_command_for(
    lang: AstLanguage,
    path: Option<&str>,
) -> Option<(&'static str, Vec<&'static str>)> {
    match lang {
        AstLanguage::Rust => Some(("rustfmt", vec!["--emit", "stdout"])),
        AstLanguage::Go => Some(("gofmt", vec![])),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => Some((
            "prettier",
            vec!["--stdin-filepath", prettier_buffer_filename(lang, path)],
        )),
        AstLanguage::Python => Some(("ruff", vec!["format", "--stdin-filename", "buffer.py", "-"])),
        AstLanguage::GdScript => Some(("gdformat", vec!["-"])),
    }
}

/// Format UTF-8 source bytes in memory using the language's standard formatter (`rustfmt`,
/// `gofmt`, `prettier`, `ruff`) when installed. Falls back cleanly to the original bytes if
/// the binary is unavailable or returns non-zero.
pub fn format_bytes_in_memory(bytes: &[u8], lang: Option<AstLanguage>) -> Vec<u8> {
    format_bytes_in_memory_for_path(bytes, lang, None)
}

/// Format UTF-8 source bytes in memory using the original relative `path` extension when
/// available so `prettier` selects the right parser for `.ts`/`.tsx`/`.js`/`.jsx` (`T-SH.9`).
pub fn format_bytes_in_memory_for_path(
    bytes: &[u8],
    lang: Option<AstLanguage>,
    path: Option<&str>,
) -> Vec<u8> {
    let Some(lang) = lang else {
        return bytes.to_vec();
    };
    let Ok(source) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let Some((bin, args)) = formatter_command_for(lang, path) else {
        return bytes.to_vec();
    };

    let mut child = match Command::new(bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return bytes.to_vec(),
        Err(err) => {
            eprintln!("mcp-studio-core: failed to spawn formatter '{bin}': {err}");
            return bytes.to_vec();
        }
    };

    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(source.as_bytes()).is_err()
    {
        // Best-effort process cleanup on broken stdin pipe.
        crate::terminate_child(&mut child);
        return bytes.to_vec();
    }

    match child.wait_with_output() {
        Ok(out) if out.status.success() && !out.stdout.is_empty() => out.stdout,
        _ => bytes.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_patch_applies_and_produces_compact_diff() {
        let src = "fn one() {}\nfn two() {\n    let x = 1;\n}\nfn three() {}\n";
        let res = apply_snippet_patch(
            "src/lib.rs",
            src,
            "fn two() {\n    let x = 1;\n}",
            "fn two() {\n    let x = 42;\n}",
            None,
        );
        match res {
            SnippetPatchOutcome::Applied { updated, diff, .. } => {
                assert!(updated.contains("let x = 42;"));
                assert_eq!(diff.lines_added, 1);
                assert_eq!(diff.lines_removed, 1);
                assert!(diff.unified_diff.contains("-    let x = 1;"));
                assert!(diff.unified_diff.contains("+    let x = 42;"));
            }
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    #[test]
    fn snippet_patch_returns_nearest_line_hint_on_miss() {
        let src = "fn alpha() {}\nfn beta(a: i32, b: i32) -> i32 {\n    a + b\n}\nfn gamma() {}\n";
        let res = apply_snippet_patch(
            "src/lib.rs",
            src,
            "fn beta(a: i32, b: i32) -> i32 {\n    a - b\n}",
            "fn beta(a: i32, b: i32) -> i32 {\n    a * b\n}",
            None,
        );
        match res {
            SnippetPatchOutcome::AnchorNotFound { hint: Some(h) } => {
                assert_eq!(h.line_start, 2);
                assert_eq!(h.line_end, 4);
                assert!(h.similarity > 0.85);
                assert!(h.actual_snippet.contains("a + b"));
            }
            other => panic!("expected AnchorNotFound with hint, got {other:?}"),
        }
    }

    #[test]
    fn snippet_patch_detects_hash_mismatch() {
        let res = apply_snippet_patch(
            "a.rs",
            "fn a() {}",
            "fn a() {}",
            "fn b() {}",
            Some("deadbeef"),
        );
        assert!(matches!(res, SnippetPatchOutcome::HashMismatch { .. }));
    }

    #[test]
    fn t_sh_9_formatter_uses_exact_ts_tsx_js_extension() {
        let cases = [
            (AstLanguage::TypeScript, Some("src/mod.ts"), "buffer.ts"),
            (AstLanguage::TypeScript, Some("src/mod.mts"), "buffer.mts"),
            (AstLanguage::TypeScript, Some("src/mod.cts"), "buffer.cts"),
            (AstLanguage::Tsx, Some("src/App.tsx"), "buffer.tsx"),
            (AstLanguage::JavaScript, Some("src/index.js"), "buffer.js"),
            (AstLanguage::JavaScript, Some("src/View.JSX"), "buffer.jsx"),
            (AstLanguage::JavaScript, Some("src/esm.mjs"), "buffer.mjs"),
            (AstLanguage::JavaScript, Some("src/cjs.cjs"), "buffer.cjs"),
            (AstLanguage::JavaScript, None, "buffer.js"),
        ];
        for (lang, path, expected) in cases {
            let (bin, args) = formatter_command_for(lang, path).expect("prettier command");
            assert_eq!(bin, "prettier");
            assert_eq!(args, vec!["--stdin-filepath", expected]);
        }
        assert_eq!(
            formatter_command_for(AstLanguage::Rust, Some("src/lib.rs")),
            Some(("rustfmt", vec!["--emit", "stdout"]))
        );
        assert_eq!(
            formatter_command_for(AstLanguage::Go, Some("main.go")),
            Some(("gofmt", vec![]))
        );
        assert_eq!(
            formatter_command_for(AstLanguage::Python, Some("app.py")),
            Some(("ruff", vec!["format", "--stdin-filename", "buffer.py", "-"]))
        );
        assert_eq!(
            formatter_command_for(AstLanguage::GdScript, Some("player.gd")),
            Some(("gdformat", vec!["-"]))
        );
    }
}
