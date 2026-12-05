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

use std::collections::BTreeMap;
use std::fmt;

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
    Overlap { first: String, second: String },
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
            StitchError::Overlap { first, second } => {
                write!(
                    f,
                    "edits for units '{first}' and '{second}' overlap in bytes"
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
    sorted.sort_by_key(|a| (a.start, a.end));

    let mut prev_end = 0usize;
    let mut prev_block: Option<&str> = None;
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
                second: e.block.clone(),
            });
        }
        prev_end = e.end;
        prev_block = Some(e.block.as_str());
    }

    let mut out = Vec::with_capacity(base.len());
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
        let mut shift: i64 = 0;
        for c in committed {
            if c.end <= p.start {
                shift += c.replacement.len() as i64 - (c.end - c.start) as i64;
            } else if c.start >= p.end {
                // after pending: no shift
            } else {
                return Err(StitchError::Overlap {
                    first: c.block.clone(),
                    second: p.block.clone(),
                });
            }
        }
        let new_start = p.start as i64 + shift;
        let new_end = p.end as i64 + shift;
        if new_start < 0 || new_end < 0 {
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
        assert!(matches!(err, StitchError::Overlap { .. }));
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
        assert!(matches!(err, StitchError::Overlap { .. }));
    }
}
