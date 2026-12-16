//! Stitcher (T-2.3, F2c, D17): merges block changes from multiple
//! tickets on the same file.
//!
//! Edits are expressed as byte-range replacements **relative to the base
//! trunk** (`BlockEdit.start/end`). When ticket B commits, ticket A's changes
//! may already have been applied to trunk; `committed` holds A's edits
//! (relative to the same base) and `pending` holds B's edits. The same unit
//! must not be changed twice (first-committer-wins) → `Conflict` with a
//! rebase delta. Different units have their offsets shifted and are merged.
//!
//! All functions are pure (no I/O) so they are deterministic and easy to test.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mcp_studio_ast_engine::{AstLanguage, list_imports_in};

/// A block replacement `[start, end)` (relative to the base trunk) with
/// `replacement`. `block` is the AST unit identity (e.g. `fn::add`); two
/// edits with the same `block` are considered a conflict even if their byte ranges differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEdit {
    pub ticket_id: String,
    pub block: String,
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StitchError {
    /// The same unit was changed twice: first-committer-wins; `delta` carries
    /// rebase material (content already in trunk vs the rejected content).
    Conflict {
        block: String,
        committed_by: String,
        delta: String,
    },
    /// Edit range is outside the base trunk contents.
    OutOfRange {
        block: String,
        start: usize,
        end: usize,
        len: usize,
    },
    /// Two edits touch the same bytes (different units but overlapping).
    Overlap {
        first: String,
        first_start: usize,
        first_end: usize,
        second: String,
        second_start: usize,
        second_end: usize,
    },
    /// Offset shift result was negative (should not happen; guarded explicitly).
    RebaseUnderflow { block: String },
}

impl fmt::Display for StitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StitchError::Conflict { block, .. } => {
                write!(f, "stitch conflict on unit '{block}': first-committer-wins")
            }
            StitchError::OutOfRange {
                block,
                start,
                end,
                len,
            } => write!(
                f,
                "unit '{block}' range [{start},{end}) is outside trunk contents ({len} bytes)"
            ),
            StitchError::Overlap {
                first,
                first_start,
                first_end,
                second,
                second_start,
                second_end,
            } => {
                write!(
                    f,
                    "edits for units '{first}' [{first_start}..{first_end}) and '{second}' [{second_start}..{second_end}) overlap in bytes"
                )
            }
            StitchError::RebaseUnderflow { block } => {
                write!(f, "rebasing unit '{block}' produced a negative offset")
            }
        }
    }
}

impl std::error::Error for StitchError {}

/// Apply edits (relative to `base`) to `base`. Ranges must be in-bounds and
/// must not overlap.
pub fn apply_edits(base: &[u8], edits: &[BlockEdit]) -> Result<Vec<u8>, StitchError> {
    let mut sorted: Vec<&BlockEdit> = edits.iter().collect();
    sorted.sort_by(|a, b| {
        (a.start, a.end, a.block.as_str()).cmp(&(b.start, b.end, b.block.as_str()))
    });

    let mut prev_start = 0usize;
    let mut prev_end = 0usize;
    let mut prev_block: Option<&str> = None;
    let mut added_bytes = 0usize;
    let mut removed_bytes = 0usize;
    for e in &sorted {
        if e.start > e.end || e.end > base.len() {
            return Err(StitchError::OutOfRange {
                block: e.block.clone(),
                start: e.start,
                end: e.end,
                len: base.len(),
            });
        }
        if e.start < prev_end {
            return Err(StitchError::Overlap {
                first: prev_block.unwrap_or_default().to_string(),
                first_start: prev_start,
                first_end: prev_end,
                second: e.block.clone(),
                second_start: e.start,
                second_end: e.end,
            });
        }
        prev_start = e.start;
        prev_end = e.end;
        prev_block = Some(e.block.as_str());
        added_bytes = added_bytes.saturating_add(e.replacement.len());
        removed_bytes = removed_bytes.saturating_add(e.end - e.start);
    }

    let capacity = base
        .len()
        .saturating_sub(removed_bytes)
        .saturating_add(added_bytes);
    let mut out = Vec::with_capacity(capacity);
    let mut pos = 0usize;
    for e in &sorted {
        out.extend_from_slice(&base[pos..e.start]);
        out.extend_from_slice(e.replacement.as_bytes());
        pos = e.end;
    }
    out.extend_from_slice(&base[pos..]);
    Ok(out)
}

/// Merge `pending` (ticket edits) on top of a trunk that already contains
/// `committed`. Both are relative to `base`.
///
/// - Same unit in committed and pending → `Conflict` + delta.
/// - Different units but overlapping bytes → `Overlap`.
/// - Different and disjoint units → merged after offset adjustment.
pub fn stitch(
    base: &[u8],
    committed: &[BlockEdit],
    pending: &[BlockEdit],
) -> Result<Vec<u8>, StitchError> {
    // Detect unit-identity conflicts first (committed vs pending, then
    // among pending) so this does not depend on offsets.
    let mut by_block: BTreeMap<&str, &BlockEdit> = BTreeMap::new();
    for c in committed {
        by_block.insert(c.block.as_str(), c);
    }
    for p in pending {
        if let Some(c) = by_block.get(p.block.as_str()) {
            return Err(StitchError::Conflict {
                block: p.block.clone(),
                committed_by: c.ticket_id.clone(),
                delta: render_delta(c, p),
            });
        }
        if let Some(prev) = by_block.insert(p.block.as_str(), p) {
            return Err(StitchError::Conflict {
                block: p.block.clone(),
                committed_by: prev.ticket_id.clone(),
                delta: render_delta(prev, p),
            });
        }
    }

    // Current trunk = base + committed.
    let current = apply_edits(base, committed)?;

    // Shift pending offsets by committed changes (insert/delete) that fall
    // before their range. Committed edits that overlap bytes with pending
    // (different units) are still rejected.
    let mut placed = Vec::with_capacity(pending.len());
    for p in pending {
        if p.start > p.end || p.end > base.len() {
            return Err(StitchError::OutOfRange {
                block: p.block.clone(),
                start: p.start,
                end: p.end,
                len: base.len(),
            });
        }
        let mut shift: i128 = 0;
        for c in committed {
            if c.end <= p.start {
                let delta = (c.replacement.len() as i128) - ((c.end - c.start) as i128);
                shift = shift.saturating_add(delta);
            } else if c.start >= p.end {
                // after pending: no shift
            } else {
                return Err(StitchError::Overlap {
                    first: c.block.clone(),
                    first_start: c.start,
                    first_end: c.end,
                    second: p.block.clone(),
                    second_start: p.start,
                    second_end: p.end,
                });
            }
        }
        let new_start = (p.start as i128).saturating_add(shift);
        let new_end = (p.end as i128).saturating_add(shift);
        if new_start < 0
            || new_end < 0
            || new_start > usize::MAX as i128
            || new_end > usize::MAX as i128
        {
            return Err(StitchError::RebaseUnderflow {
                block: p.block.clone(),
            });
        }
        placed.push(BlockEdit {
            ticket_id: p.ticket_id.clone(),
            block: p.block.clone(),
            start: new_start as usize,
            end: new_end as usize,
            replacement: p.replacement.clone(),
        });
    }

    apply_edits(&current, &placed)
}

/// Render rebase material: what is already in trunk vs what was rejected.
fn render_delta(committed: &BlockEdit, pending: &BlockEdit) -> String {
    format!(
        "unit '{}' was already changed by ticket {}; rebase against the delta:\n\
         already-committed (ticket {}):\n{}\n\
         rejected (ticket {}):\n{}",
        pending.block,
        committed.ticket_id,
        committed.ticket_id,
        committed.replacement,
        pending.ticket_id,
        pending.replacement
    )
}

/// True when `block` identifies a semantic import or re-export unit that may be
/// merged across parallel agents when individual items do not conflict (F20: T-20.3).
pub fn is_semantic_import_block(block: &str) -> bool {
    block.starts_with("import::") || block.starts_with("reexport::")
}

/// Language-aware semantic stitcher (F20: T-20.3).
///
/// Extends [`stitch`] with deterministic cross-language merging for shared import and
/// re-export blocks (`import::*`, `reexport::*`) across Rust, TypeScript/TSX/JavaScript,
/// Python, Go, and GDScript:
/// - Disjoint additions to the same import/re-export block are merged and sorted
///   deterministically (order-independent between commit orders `A->B` and `B->A`).
/// - Identical additions by both agents are deduplicated cleanly.
/// - Conflicting modifications to the exact same import/re-export item (e.g. different
///   alias or target for the same symbol/const) fail deterministically with
///   [`StitchError::Conflict`] + rebase delta.
/// - Nested symbols (`Service::greet` vs `Service::audit`, `impl Foo` methods, etc.)
///   with distinct unit keys merge cleanly; identical nested symbols conflict as usual.
pub fn stitch_semantic(
    base: &[u8],
    committed: &[BlockEdit],
    pending: &[BlockEdit],
    lang: AstLanguage,
) -> Result<Vec<u8>, StitchError> {
    let base_str = match std::str::from_utf8(base) {
        Ok(s) => s,
        Err(_) => return stitch(base, committed, pending),
    };

    let mut merged_committed: Vec<BlockEdit> = committed.to_vec();
    let mut remaining_pending: Vec<BlockEdit> = Vec::with_capacity(pending.len());

    for p in pending {
        if is_semantic_import_block(&p.block)
            && let Some(pos) = merged_committed
                .iter()
                .position(|c| c.block == p.block && c.start == p.start && c.end == p.end)
        {
            if p.start > p.end
                || p.end > base_str.len()
                || !base_str.is_char_boundary(p.start)
                || !base_str.is_char_boundary(p.end)
            {
                return Err(StitchError::OutOfRange {
                    block: p.block.clone(),
                    start: p.start,
                    end: p.end,
                    len: base.len(),
                });
            }
            let base_slice = &base_str[p.start..p.end];
            let c = &merged_committed[pos];
            match try_merge_import_block(base_slice, &c.replacement, &p.replacement, lang) {
                Some(merged_text) => {
                    merged_committed[pos] = BlockEdit {
                        ticket_id: format!("{}+{}", c.ticket_id, p.ticket_id),
                        block: c.block.clone(),
                        start: c.start,
                        end: c.end,
                        replacement: merged_text,
                    };
                    continue;
                }
                None => {
                    return Err(StitchError::Conflict {
                        block: p.block.clone(),
                        committed_by: c.ticket_id.clone(),
                        delta: render_delta(c, p),
                    });
                }
            }
        }
        remaining_pending.push(p.clone());
    }

    stitch(base, &merged_committed, &remaining_pending)
}

/// Unified pure deterministic stitching entrypoint shared by `buffer.preview` and
/// `buffer.commit` (`I2-A.1`).
///
/// Sorts units by byte offset, rejects overlapping units with explicit conflicting byte ranges,
/// merges compatible semantic import/re-export blocks when `lang` is known, and guarantees
/// bit-for-bit identical output between preview and commit.
pub fn stitch_buffer(
    base: &[u8],
    committed: &[BlockEdit],
    pending: &[BlockEdit],
    lang: Option<AstLanguage>,
) -> Result<Vec<u8>, StitchError> {
    match lang {
        Some(l) => stitch_semantic(base, committed, pending, l),
        None => stitch(base, committed, pending),
    }
}

/// Compose a sequential patch `[current_start, current_end) -> replacement` expressed against
/// the current stitched buffer (`apply_edits(base, existing)`) into a canonical sorted, disjoint
/// list of base-relative [`BlockEdit`]s for the same ticket (`I2-A.1`).
///
/// Invariant: `apply_edits(base, &compose_live_edit(...)?)` is byte-for-byte identical to
/// splicing `replacement` at `[current_start, current_end)` of `apply_edits(base, existing)`.
pub fn compose_live_edit(
    base: &[u8],
    existing: &[BlockEdit],
    current_start: usize,
    current_end: usize,
    replacement: &str,
    ticket_id: &str,
    block_hint: &str,
) -> Result<Vec<BlockEdit>, StitchError> {
    let mut sorted: Vec<BlockEdit> = existing.to_vec();
    sorted.sort_by(|a, b| {
        (a.start, a.end, a.block.as_str()).cmp(&(b.start, b.end, b.block.as_str()))
    });

    let mut prev_start = 0usize;
    let mut prev_end = 0usize;
    let mut prev_block: Option<&str> = None;
    let mut spans: Vec<(usize, usize, i128, i128)> = Vec::with_capacity(sorted.len());
    let mut delta: i128 = 0;

    for e in &sorted {
        if e.start > e.end || e.end > base.len() {
            return Err(StitchError::OutOfRange {
                block: e.block.clone(),
                start: e.start,
                end: e.end,
                len: base.len(),
            });
        }
        if e.start < prev_end {
            return Err(StitchError::Overlap {
                first: prev_block.unwrap_or_default().to_string(),
                first_start: prev_start,
                first_end: prev_end,
                second: e.block.clone(),
                second_start: e.start,
                second_end: e.end,
            });
        }
        let delta_before = delta;
        let c_start_i = (e.start as i128).saturating_add(delta_before);
        let c_start = usize::try_from(c_start_i).map_err(|_| StitchError::RebaseUnderflow {
            block: e.block.clone(),
        })?;
        let c_end = c_start.checked_add(e.replacement.len()).ok_or_else(|| {
            StitchError::RebaseUnderflow {
                block: e.block.clone(),
            }
        })?;
        let step_delta = (e.replacement.len() as i128) - ((e.end - e.start) as i128);
        let delta_after = delta_before.saturating_add(step_delta);
        spans.push((c_start, c_end, delta_before, delta_after));
        delta = delta_after;
        prev_start = e.start;
        prev_end = e.end;
        prev_block = Some(e.block.as_str());
    }

    let current_len_i = (base.len() as i128).saturating_add(delta);
    let current_len = usize::try_from(current_len_i).map_err(|_| StitchError::RebaseUnderflow {
        block: block_hint.to_string(),
    })?;
    if current_start > current_end || current_end > current_len {
        return Err(StitchError::OutOfRange {
            block: block_hint.to_string(),
            start: current_start,
            end: current_end,
            len: current_len,
        });
    }

    // Partition `sorted` monotonically into `before` (0..first_touched),
    // `touched` (first_touched..after_start), and `after` (after_start..len).
    let mut first_touched = 0usize;
    while first_touched < sorted.len() {
        let e = &sorted[first_touched];
        let (c_start, c_end, _, _) = spans[first_touched];
        let strictly_before = if current_start < current_end {
            c_end <= current_start
        } else {
            c_end < current_start || (c_end == current_start && e.start < e.end && c_start < c_end)
        };
        if strictly_before {
            first_touched += 1;
        } else {
            break;
        }
    }

    let mut after_start = first_touched;
    while after_start < sorted.len() {
        let e = &sorted[after_start];
        let (c_start, c_end, _, _) = spans[after_start];
        let strictly_after = if current_start < current_end {
            c_start >= current_end
        } else {
            c_start > current_end || (c_start == current_end && e.start < e.end && c_start < c_end)
        };
        if strictly_after {
            break;
        }
        after_start += 1;
    }

    let delta_before_touched = if first_touched == 0 {
        0i128
    } else {
        spans[first_touched - 1].3
    };

    let (b_start, b_end, composed_repl, composed_block) = if first_touched == after_start {
        let bs = usize::try_from((current_start as i128).saturating_sub(delta_before_touched))
            .map_err(|_| StitchError::RebaseUnderflow {
                block: block_hint.to_string(),
            })?;
        let be = usize::try_from((current_end as i128).saturating_sub(delta_before_touched))
            .map_err(|_| StitchError::RebaseUnderflow {
                block: block_hint.to_string(),
            })?;
        let blk = if !block_hint.is_empty() {
            block_hint.to_string()
        } else {
            format!("range:{bs}:{be}")
        };
        (bs, be, replacement.to_string(), blk)
    } else {
        let first_idx = first_touched;
        let last_idx = after_start - 1;
        let first_edit = &sorted[first_idx];
        let last_edit = &sorted[last_idx];
        let (c_first, _, _, _) = spans[first_idx];
        let (c_last, c_last_end, _, delta_after_last) = spans[last_idx];

        let (bs, prefix) = if current_start <= c_first {
            let bs = usize::try_from((current_start as i128).saturating_sub(delta_before_touched))
                .map_err(|_| StitchError::RebaseUnderflow {
                    block: block_hint.to_string(),
                })?;
            (bs, "")
        } else {
            let rel_s = current_start - c_first;
            if rel_s > first_edit.replacement.len()
                || !first_edit.replacement.is_char_boundary(rel_s)
            {
                return Err(StitchError::OutOfRange {
                    block: first_edit.block.clone(),
                    start: current_start,
                    end: current_end,
                    len: current_len,
                });
            }
            (first_edit.start, &first_edit.replacement[..rel_s])
        };

        let (be, suffix) = if current_end >= c_last_end {
            let be = usize::try_from((current_end as i128).saturating_sub(delta_after_last))
                .map_err(|_| StitchError::RebaseUnderflow {
                    block: block_hint.to_string(),
                })?;
            (be, "")
        } else {
            let rel_e = current_end - c_last;
            if rel_e > last_edit.replacement.len() || !last_edit.replacement.is_char_boundary(rel_e)
            {
                return Err(StitchError::OutOfRange {
                    block: last_edit.block.clone(),
                    start: current_start,
                    end: current_end,
                    len: current_len,
                });
            }
            (last_edit.end, &last_edit.replacement[rel_e..])
        };

        let mut merged_repl =
            String::with_capacity(prefix.len() + replacement.len() + suffix.len());
        merged_repl.push_str(prefix);
        merged_repl.push_str(replacement);
        merged_repl.push_str(suffix);

        let blk = if !block_hint.is_empty() {
            block_hint.to_string()
        } else if first_idx == last_idx {
            first_edit.block.clone()
        } else if bs == 0 && be == base.len() {
            "__file__".to_string()
        } else {
            format!("range:{bs}:{be}")
        };
        (bs, be, merged_repl, blk)
    };

    if b_start > b_end || b_end > base.len() {
        return Err(StitchError::OutOfRange {
            block: composed_block,
            start: b_start,
            end: b_end,
            len: base.len(),
        });
    }

    let mut out = Vec::with_capacity(first_touched + 1 + (sorted.len() - after_start));
    out.extend(sorted[..first_touched].iter().cloned());
    out.push(BlockEdit {
        ticket_id: ticket_id.to_string(),
        block: composed_block.clone(),
        start: b_start,
        end: b_end,
        replacement: composed_repl,
    });
    out.extend(sorted[after_start..].iter().cloned());

    // Coalesce same-ticket edits that share the exact same `block` unit key into one contiguous
    // span so a ticket never self-conflicts with `first-committer-wins` at commit time.
    let first_same = out.iter().position(|e| e.block == composed_block);
    let last_same = out.iter().rposition(|e| e.block == composed_block);
    if let (Some(lo), Some(hi)) = (first_same, last_same)
        && lo < hi
    {
        let span_start = out[lo].start;
        let span_end = out[hi].end;
        let shifted: Vec<BlockEdit> = out[lo..=hi]
            .iter()
            .map(|e| BlockEdit {
                ticket_id: e.ticket_id.clone(),
                block: e.block.clone(),
                start: e.start - span_start,
                end: e.end - span_start,
                replacement: e.replacement.clone(),
            })
            .collect();
        let stitched_span = apply_edits(&base[span_start..span_end], &shifted)?;
        let span_text = String::from_utf8(stitched_span).map_err(|_| StitchError::OutOfRange {
            block: composed_block.clone(),
            start: span_start,
            end: span_end,
            len: base.len(),
        })?;
        out.splice(
            lo..=hi,
            std::iter::once(BlockEdit {
                ticket_id: ticket_id.to_string(),
                block: composed_block,
                start: span_start,
                end: span_end,
                replacement: span_text,
            }),
        );
    }

    Ok(out)
}

/// Attempt a deterministic 3-way semantic merge of an import or re-export block.
/// Returns `None` if a semantic conflict is detected.
fn try_merge_import_block(
    base: &str,
    committed: &str,
    pending: &str,
    lang: AstLanguage,
) -> Option<String> {
    if committed == pending {
        return Some(committed.to_string());
    }
    if committed == base {
        return Some(pending.to_string());
    }
    if pending == base {
        return Some(committed.to_string());
    }

    // 1. Single-statement grouped import/re-export (e.g. `use a::{X};`,
    //    `import { a } from "./m";`, `export { a } from "./m";`, `from pkg import a`,
    //    or Go grouped `import (...)`).
    if let Some(merged) = try_merge_grouped_decl(base, committed, pending, lang) {
        return Some(merged);
    }

    // 2. Multi-statement import/re-export block (one declaration per line/statement).
    try_merge_statement_list(base, committed, pending, lang)
}

/// Merge a single grouped declaration (brace list, Python `from ... import ...`, or Go `import (...)`).
fn try_merge_grouped_decl(
    base: &str,
    committed: &str,
    pending: &str,
    lang: AstLanguage,
) -> Option<String> {
    match lang {
        AstLanguage::Rust => {
            let (b_pre, b_items, b_suf) = split_delimited_group(base, '{', '}')?;
            let (c_pre, c_items, c_suf) = split_delimited_group(committed, '{', '}')?;
            let (p_pre, p_items, p_suf) = split_delimited_group(pending, '{', '}')?;
            if b_pre != c_pre || b_pre != p_pre || b_suf != c_suf || b_suf != p_suf {
                return None;
            }
            let merged = merge_semantic_items(&b_items, &c_items, &p_items)?;
            Some(format!("{b_pre}{{{}}}{b_suf}", merged.join(", ")))
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            let (b_pre, b_items, b_suf) = split_delimited_group(base, '{', '}')?;
            let (c_pre, c_items, c_suf) = split_delimited_group(committed, '{', '}')?;
            let (p_pre, p_items, p_suf) = split_delimited_group(pending, '{', '}')?;
            if b_pre != c_pre || b_pre != p_pre || b_suf != c_suf || b_suf != p_suf {
                return None;
            }
            let merged = merge_semantic_items(&b_items, &c_items, &p_items)?;
            Some(format!("{b_pre}{{ {} }}{b_suf}", merged.join(", ")))
        }
        AstLanguage::Python => {
            let (b_pre, b_items, b_suf) = split_python_from_import(base)?;
            let (c_pre, c_items, c_suf) = split_python_from_import(committed)?;
            let (p_pre, p_items, p_suf) = split_python_from_import(pending)?;
            if b_pre != c_pre || b_pre != p_pre || b_suf != c_suf || b_suf != p_suf {
                return None;
            }
            let merged = merge_semantic_items(&b_items, &c_items, &p_items)?;
            Some(format!("{b_pre}{}{b_suf}", merged.join(", ")))
        }
        AstLanguage::Go => {
            let (b_pre, b_items, b_suf) = split_go_import_group(base)?;
            let (c_pre, c_items, c_suf) = split_go_import_group(committed)?;
            let (p_pre, p_items, p_suf) = split_go_import_group(pending)?;
            if b_pre != c_pre || b_pre != p_pre || b_suf != c_suf || b_suf != p_suf {
                return None;
            }
            let merged = merge_semantic_items(&b_items, &c_items, &p_items)?;
            let body: String = merged.iter().map(|i| format!("\t{i}\n")).collect();
            Some(format!("{b_pre}\n{body}{b_suf}"))
        }
        AstLanguage::GdScript => None,
    }
}

fn split_delimited_group(
    src: &str,
    open: char,
    close: char,
) -> Option<(String, Vec<String>, String)> {
    let trimmed = src.trim();
    if trimmed.contains('\n') {
        return None;
    }
    let o = trimmed.find(open)?;
    let c = trimmed.rfind(close)?;
    if o >= c {
        return None;
    }
    let prefix = trimmed[..o].to_string();
    let suffix = trimmed[c + 1..].to_string();
    let items: Vec<String> = trimmed[o + 1..c]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        return None;
    }
    Some((prefix, items, suffix))
}

fn split_python_from_import(src: &str) -> Option<(String, Vec<String>, String)> {
    let trimmed = src.trim();
    if trimmed.contains('\n') {
        return None;
    }
    if let Some(idx) = trimmed.find(" import ") {
        let prefix = trimmed[..idx + " import ".len()].to_string();
        let rest = trimmed[idx + " import ".len()..].trim();
        let (wrapped, inner) = if rest.starts_with('(') && rest.ends_with(')') {
            (true, &rest[1..rest.len() - 1])
        } else {
            (false, rest)
        };
        let items: Vec<String> = inner
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if items.is_empty() {
            return None;
        }
        return if wrapped {
            Some((format!("{prefix}("), items, ")".to_string()))
        } else {
            Some((prefix, items, String::new()))
        };
    }
    None
}

fn split_go_import_group(src: &str) -> Option<(String, Vec<String>, String)> {
    let trimmed = src.trim();
    let o = trimmed.find("import (")?;
    let c = trimmed.rfind(')')?;
    if o + "import (".len() >= c {
        return None;
    }
    let prefix = trimmed[..o + "import (".len()].to_string();
    let suffix = trimmed[c..].to_string();
    let items: Vec<String> = trimmed[o + "import (".len()..c]
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if items.is_empty() {
        return None;
    }
    Some((prefix, items, suffix))
}

/// Merge multi-statement import / re-export blocks (e.g. multiple `use`, `import`, `const ... = preload(...)`).
fn try_merge_statement_list(
    base: &str,
    committed: &str,
    pending: &str,
    lang: AstLanguage,
) -> Option<String> {
    let parse_stmts = |s: &str| -> Option<Vec<String>> {
        if let Ok(decls) = list_imports_in(s, lang)
            && !decls.is_empty()
        {
            return Some(decls.into_iter().map(|d| d.raw).collect());
        }
        let lines: Vec<String> = s
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if lines.is_empty() { None } else { Some(lines) }
    };

    let b_stmts = parse_stmts(base)?;
    let c_stmts = parse_stmts(committed)?;
    let p_stmts = parse_stmts(pending)?;

    let merged = merge_semantic_items(&b_stmts, &c_stmts, &p_stmts)?;
    let trailing_newline =
        base.ends_with('\n') || committed.ends_with('\n') || pending.ends_with('\n');
    let mut out = merged.join("\n");
    if trailing_newline {
        out.push('\n');
    }
    Some(out)
}

/// Canonical conflict key for an import/re-export item so conflicting aliases or
/// conflicting targets for the same binding are caught deterministically.
fn semantic_item_key(item: &str) -> String {
    let trimmed = item.trim().trim_end_matches(';').trim();
    // GDScript `const Foo = preload("res://...")` -> conflict key is `const::Foo`
    if let Some(rest) = trimmed.strip_prefix("const ")
        && let Some((lhs, _)) = rest.split_once('=')
    {
        return format!("const::{}", lhs.trim());
    }
    // `X as Y` (Rust, TS/JS, Python) -> conflict key is the source symbol `X`
    if let Some((lhs, _rhs)) = trimmed.split_once(" as ") {
        return lhs.trim().to_string();
    }
    // Go aliased import: `alias "pkg/path"` -> conflict key is `"pkg/path"`
    if let Some(quote_idx) = trimmed.find('"')
        && quote_idx > 0
    {
        return trimmed[quote_idx..].trim().to_string();
    }
    trimmed.to_string()
}

/// 3-way set merge of ordered semantic items with deterministic conflict detection.
fn merge_semantic_items(
    base: &[String],
    committed: &[String],
    pending: &[String],
) -> Option<Vec<String>> {
    let base_map: BTreeMap<String, String> = base
        .iter()
        .map(|s| (semantic_item_key(s), s.clone()))
        .collect();
    let comm_map: BTreeMap<String, String> = committed
        .iter()
        .map(|s| (semantic_item_key(s), s.clone()))
        .collect();
    let pend_map: BTreeMap<String, String> = pending
        .iter()
        .map(|s| (semantic_item_key(s), s.clone()))
        .collect();

    let all_keys: BTreeSet<String> = base_map
        .keys()
        .chain(comm_map.keys())
        .chain(pend_map.keys())
        .cloned()
        .collect();

    let mut resolved: BTreeMap<String, String> = BTreeMap::new();
    for key in all_keys {
        let b = base_map.get(&key);
        let c = comm_map.get(&key);
        let p = pend_map.get(&key);

        match (b, c, p) {
            // Unchanged or identically changed by both agents
            (_, Some(cv), Some(pv)) if cv == pv => {
                resolved.insert(key, cv.clone());
            }
            // Both deleted
            (_, None, None) => {}
            // Committed unchanged, pending changed or deleted
            (Some(bv), Some(cv), pv) if bv == cv => {
                if let Some(v) = pv {
                    resolved.insert(key, v.clone());
                }
            }
            // Pending unchanged, committed changed or deleted
            (Some(bv), cv, Some(pv)) if bv == pv => {
                if let Some(v) = cv {
                    resolved.insert(key, v.clone());
                }
            }
            // Only committed added a brand new key
            (None, Some(cv), None) => {
                resolved.insert(key, cv.clone());
            }
            // Only pending added a brand new key
            (None, None, Some(pv)) => {
                resolved.insert(key, pv.clone());
            }
            // Any divergent edit/delete or divergent additions for the same key -> conflict!
            _ => return None,
        }
    }

    // Preserve base order for surviving keys, then append newly added keys sorted lexicographically
    // so merge output is 100% order-independent (A->B == B->A).
    let mut out = Vec::with_capacity(resolved.len());
    let mut emitted: BTreeSet<String> = BTreeSet::new();
    for item in base {
        let k = semantic_item_key(item);
        if let Some(val) = resolved.get(&k)
            && emitted.insert(k)
        {
            out.push(val.clone());
        }
    }
    let mut added: Vec<String> = resolved
        .into_iter()
        .filter(|(k, _)| !emitted.contains(k))
        .map(|(_, v)| v)
        .collect();
    added.sort();
    out.extend(added);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "fn a() {}\nfn b() {}\n";

    fn edit(ticket: &str, block: &str, base: &str, old: &str, new: &str) -> BlockEdit {
        let start = base.find(old).expect("old text exists in base");
        BlockEdit {
            ticket_id: ticket.to_string(),
            block: block.to_string(),
            start,
            end: start + old.len(),
            replacement: new.to_string(),
        }
    }

    #[test]
    fn different_units_merged() {
        let committed = vec![edit("A", "fn::a", BASE, "fn a() {}", "fn a() { A }")];
        let pending = vec![edit("B", "fn::b", BASE, "fn b() {}", "fn b() { B }")];

        let out = stitch(BASE.as_bytes(), &committed, &pending).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "fn a() { A }\nfn b() { B }\n"
        );
    }

    #[test]
    fn different_units_without_committed_equals_pending() {
        let pending = vec![
            edit("B", "fn::a", BASE, "fn a() {}", "fn a() { B }"),
            edit("B", "fn::b", BASE, "fn b() {}", "fn b() { B }"),
        ];
        let out = stitch(BASE.as_bytes(), &[], &pending).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "fn a() { B }\nfn b() { B }\n"
        );
    }

    #[test]
    fn same_unit_rejected_with_delta() {
        let committed = vec![edit("A", "fn::a", BASE, "fn a() {}", "fn a() { A1 }")];
        let pending = vec![edit("B", "fn::a", BASE, "fn a() {}", "fn a() { B }")];

        let err = stitch(BASE.as_bytes(), &committed, &pending).unwrap_err();
        match err {
            StitchError::Conflict {
                block,
                committed_by,
                delta,
            } => {
                assert_eq!(block, "fn::a");
                assert_eq!(committed_by, "A");
                assert!(delta.contains("A1"), "delta contains committed content");
                assert!(
                    delta.contains("fn a() { B }"),
                    "delta contains rejected content"
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn offset_shifted_after_previous_commit() {
        let base = b"abcdef";
        let committed = vec![BlockEdit {
            ticket_id: "A".into(),
            block: "x".into(),
            start: 0,
            end: 1,
            replacement: "XX".into(),
        }];
        let pending = vec![BlockEdit {
            ticket_id: "B".into(),
            block: "y".into(),
            start: 3,
            end: 4,
            replacement: "Y".into(),
        }];

        let out = stitch(base, &committed, &pending).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "XXbcYef");
    }

    #[test]
    fn overlapping_different_units_rejected() {
        let base = b"abcdef";
        let committed = vec![BlockEdit {
            ticket_id: "A".into(),
            block: "x".into(),
            start: 0,
            end: 4,
            replacement: "XY".into(),
        }];
        let pending = vec![BlockEdit {
            ticket_id: "B".into(),
            block: "y".into(),
            start: 2,
            end: 6,
            replacement: "Z".into(),
        }];

        let err = stitch(base, &committed, &pending).unwrap_err();
        assert!(matches!(
            err,
            StitchError::Overlap {
                first_start: 0,
                first_end: 4,
                second_start: 2,
                second_end: 6,
                ..
            }
        ));
        let msg = err.to_string();
        assert!(
            msg.contains("[0..4)") && msg.contains("[2..6)"),
            "msg={msg}"
        );
    }

    #[test]
    fn range_out_of_bounds_rejected() {
        let pending = vec![BlockEdit {
            ticket_id: "B".into(),
            block: "z".into(),
            start: 1,
            end: 9,
            replacement: "x".into(),
        }];
        let err = stitch(b"abc", &[], &pending).unwrap_err();
        assert!(matches!(err, StitchError::OutOfRange { .. }));
    }

    #[test]
    fn apply_edits_rejects_overlap() {
        let edits = vec![
            BlockEdit {
                ticket_id: "A".into(),
                block: "x".into(),
                start: 0,
                end: 3,
                replacement: "X".into(),
            },
            BlockEdit {
                ticket_id: "A".into(),
                block: "y".into(),
                start: 2,
                end: 4,
                replacement: "Y".into(),
            },
        ];
        let err = apply_edits(b"abcdef", &edits).unwrap_err();
        assert!(matches!(
            err,
            StitchError::Overlap {
                first_start: 0,
                first_end: 3,
                second_start: 2,
                second_end: 4,
                ..
            }
        ));
        let msg = err.to_string();
        assert!(
            msg.contains("[0..3)") && msg.contains("[2..4)"),
            "msg={msg}"
        );
    }

    #[test]
    fn i2_a1_compose_live_edit_matches_sequential_patches_and_overlap_merges() {
        let base = b"package main\n\nfunc alpha() int { return 1 }\nfunc beta() int { return 2 }\nfunc gamma() int { return 3 }\n";
        let mut live = String::from_utf8(base.to_vec()).unwrap();
        let mut edits: Vec<BlockEdit> = Vec::new();

        // Apply 3 sequential patches that each grow the buffer and shift downstream offsets.
        for (needle, repl) in [
            ("return 1", "return 100000"),
            ("return 2", "return 200000"),
            ("return 3", "return 300000"),
        ] {
            let start = live.find(needle).unwrap();
            let end = start + needle.len();
            edits = compose_live_edit(base, &edits, start, end, repl, "t1", "").unwrap();
            live.replace_range(start..end, repl);
            let stitched = stitch_buffer(base, &[], &edits, Some(AstLanguage::Go)).unwrap();
            assert_eq!(stitched, live.as_bytes());
        }
        assert_eq!(
            edits.len(),
            3,
            "disjoint patches remain 3 base-relative units"
        );

        // Follow-up overlapping patch spanning across two edited units collapses cleanly.
        let s = live.find("100000").unwrap();
        let e = live.find("200000").unwrap() + "200000".len();
        edits = compose_live_edit(
            base,
            &edits,
            s,
            e,
            "11 }\nfunc beta() int { return 22",
            "t1",
            "",
        )
        .unwrap();
        live.replace_range(s..e, "11 }\nfunc beta() int { return 22");
        let stitched = stitch_buffer(base, &[], &edits, Some(AstLanguage::Go)).unwrap();
        assert_eq!(stitched, live.as_bytes());
    }

    #[test]
    fn i2_a1_compose_live_edit_on_empty_new_file_avoids_duplicate_file_unit() {
        let base = b"";
        let e1 = compose_live_edit(base, &[], 0, 0, "fn a() {}\n", "t1", "__file__").unwrap();
        let e2 = compose_live_edit(base, &e1, 10, 10, "fn b() {}\n", "t1", "__file__").unwrap();
        let e3 = compose_live_edit(base, &e2, 0, 0, "// top\n", "t1", "__file__").unwrap();
        assert_eq!(e3.len(), 1);
        assert_eq!(e3[0].block, "__file__");
        let out = stitch_buffer(base, &[], &e3, Some(AstLanguage::Rust)).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "// top\nfn a() {}\nfn b() {}\n"
        );
    }

    #[test]
    fn aud_t4_03_stitch_semantic_rejects_mid_utf8_boundary_without_panic() {
        // 'é' occupies 2 bytes [0..2]; start=1 falls inside the multi-byte UTF-8 sequence.
        let base = "é\nuse a::{X};\n".as_bytes();
        let committed = vec![BlockEdit {
            ticket_id: "t1".into(),
            block: "import::group".into(),
            start: 1,
            end: 5,
            replacement: "use a::{X, Y};\n".into(),
        }];
        let pending = vec![BlockEdit {
            ticket_id: "t2".into(),
            block: "import::group".into(),
            start: 1,
            end: 5,
            replacement: "use a::{X, Z};\n".into(),
        }];
        let err = stitch_semantic(base, &committed, &pending, AstLanguage::Rust).unwrap_err();
        assert!(matches!(err, StitchError::OutOfRange { .. }));
    }
}
