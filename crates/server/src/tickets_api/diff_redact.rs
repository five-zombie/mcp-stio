//! Ticket unified diff secret redaction and UTF-8 safe truncation.

pub(super) const MAX_TICKET_DIFF_BYTES: usize = 256 * 1024;
pub(super) const MAX_SINGLE_FILE_DIFF_BYTES: usize = 96 * 1024;

fn redact_secret_assignment_line(content: &str) -> Option<String> {
    // Handle `KEY = value` or `KEY: value` patterns when `KEY` matches sensitive key rules.
    for sep in ['=', ':'] {
        if let Some((lhs, rhs)) = content.split_once(sep) {
            let key_clean = lhs
                .trim()
                .trim_start_matches("export ")
                .trim_start_matches("let ")
                .trim_start_matches("const ")
                .trim_start_matches("var ")
                .trim_matches(|c: char| c == '"' || c == '\'' || c == '`');
            if !key_clean.is_empty()
                && key_clean.len() <= 64
                && key_clean
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                && crate::logging::is_sensitive_key(key_clean)
            {
                let rhs_trim = rhs.trim();
                if rhs_trim.is_empty() || rhs_trim == "{" || rhs_trim == "[" {
                    return None;
                }
                let trailing_comma = if rhs_trim.ends_with(',') { "," } else { "" };
                let core_val = rhs_trim.trim_end_matches(',').trim();
                let masked = if core_val.starts_with('"')
                    && core_val.ends_with('"')
                    && core_val.len() >= 2
                {
                    r#""[REDACTED]""#
                } else if core_val.starts_with('\'')
                    && core_val.ends_with('\'')
                    && core_val.len() >= 2
                {
                    "'[REDACTED]'"
                } else {
                    "[REDACTED]"
                };
                let sep_pad = if sep == ':' && rhs.starts_with(' ') {
                    ": "
                } else if sep == '=' {
                    "="
                } else {
                    ":"
                };
                return Some(format!("{lhs}{sep_pad}{masked}{trailing_comma}"));
            }
        }
    }
    None
}

fn redact_inline_tokens(line: &str) -> (String, bool) {
    let mut out = line.to_string();
    let mut changed = false;
    for prefix in ["Bearer ", "bearer ", "mcs_", "ghp_", "gho_", "sk-"] {
        if let Some(idx) = out.find(prefix) {
            let start_tok = if prefix.ends_with(' ') {
                idx + prefix.len()
            } else {
                idx
            };
            let end_tok = out[start_tok..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                .map(|off| start_tok + off)
                .unwrap_or(out.len());
            if end_tok > start_tok {
                out.replace_range(start_tok..end_tok, "[REDACTED]");
                changed = true;
            }
        }
    }
    (out, changed)
}

/// Redact sensitive secrets (`API_KEY=...`, `Bearer ...`, private keys) inside unified diff lines (`T-33.1`).
pub(crate) fn redact_unified_diff(raw_diff: &str) -> (String, bool) {
    let mut out_lines: Vec<String> = Vec::new();
    let mut any_redacted = false;
    let mut in_private_key = false;

    for raw_line in raw_diff.lines() {
        if raw_line.starts_with("--- ")
            || raw_line.starts_with("+++ ")
            || raw_line.starts_with("@@ ")
        {
            out_lines.push(raw_line.to_string());
            continue;
        }
        let (prefix, body) = match raw_line.chars().next() {
            Some(c @ ('+' | '-' | ' ')) => (Some(c), &raw_line[c.len_utf8()..]),
            _ => (None, raw_line),
        };
        let trimmed = body.trim();
        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            in_private_key = true;
            any_redacted = true;
            out_lines.push(match prefix {
                Some(p) => format!("{p}{body}"),
                None => body.to_string(),
            });
            continue;
        }
        if in_private_key {
            if trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----") {
                in_private_key = false;
                out_lines.push(match prefix {
                    Some(p) => format!("{p}{body}"),
                    None => body.to_string(),
                });
            } else {
                out_lines.push(match prefix {
                    Some(p) => format!("{p}[REDACTED_PRIVATE_KEY]"),
                    None => "[REDACTED_PRIVATE_KEY]".to_string(),
                });
            }
            continue;
        }

        let (step1, c1) = match redact_secret_assignment_line(body) {
            Some(masked) => (masked, true),
            None => (body.to_string(), false),
        };
        let (step2, c2) = redact_inline_tokens(&step1);
        if c1 || c2 {
            any_redacted = true;
        }
        out_lines.push(match prefix {
            Some(p) => format!("{p}{step2}"),
            None => step2,
        });
    }

    (out_lines.join("\n"), any_redacted)
}

pub(super) fn truncate_diff_utf8(diff: &str, max_bytes: usize) -> (String, bool) {
    if diff.len() <= max_bytes {
        return (diff.to_string(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !diff.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(nl) = diff[..cut].rfind('\n')
        && nl > 0
    {
        cut = nl;
    }
    (diff[..cut].to_string(), true)
}
