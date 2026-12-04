//! Stitcher (T-2.3, F2c, D17): menggabungkan perubahan blok dari beberapa
//! tiket pada berkas yang sama.
//!
//! Edit dinyatakan sebagai penggantian rentang byte **relatif terhadap trunk
//! basis** (`BlockEdit.start/end`). Saat tiket B commit, mungkin sudah ada
//! perubahan tiket A yang diterapkan ke trunk; `committed` adalah edit A
//! (relatif basis yang sama) dan `pending` adalah edit B. Unit yang sama
//! tidak boleh diubah dua kali (first-committer-wins) → `Conflict` dengan
//! delta untuk rebase. Unit berbeda digeser offset-nya lalu digabung.
//!
//! Semua fungsi murni (tanpa I/O) agar deterministik dan mudah diuji.

use std::collections::BTreeMap;
use std::fmt;

/// Satu penggantian blok `[start, end)` (relatif trunk basis) dengan
/// `replacement`. `block` adalah identitas unit AST (mis. `fn::add`); dua
/// edit dengan `block` sama dianggap konflik meski rentang bytenya beda.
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
    /// Unit yang sama diubah dua kali: first-committer-wins; `delta` membawa
    /// materi rebase (isi yang sudah masuk trunk vs isi yang ditolak).
    Conflict {
        block: String,
        committed_by: String,
        delta: String,
    },
    /// Rentang edit di luar isi trunk basis.
    OutOfRange {
        block: String,
        start: usize,
        end: usize,
        len: usize,
    },
    /// Dua edit menyentuh byte yang sama (unit berbeda namun tumpang tindih).
    Overlap { first: String, second: String },
    /// Hasil pergeseran offset negatif (tidak seharusnya; dijaga eksplisit).
    RebaseUnderflow { block: String },
}

impl fmt::Display for StitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StitchError::Conflict { block, .. } => {
                write!(
                    f,
                    "konflik stitch pada unit '{block}': first-committer-wins"
                )
            }
            StitchError::OutOfRange {
                block,
                start,
                end,
                len,
            } => write!(
                f,
                "rentang unit '{block}' [{start},{end}) di luar isi trunk ({len} byte)"
            ),
            StitchError::Overlap { first, second } => {
                write!(f, "edit unit '{first}' dan '{second}' tumpang tindih byte")
            }
            StitchError::RebaseUnderflow { block } => {
                write!(f, "rebase unit '{block}' menghasilkan offset negatif")
            }
        }
    }
}

impl std::error::Error for StitchError {}

/// Terapkan edit (relatif `base`) ke `base`. Rentang wajib di dalam batas dan
/// tidak boleh tumpang tindih.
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

/// Gabungkan `pending` (edit tiket) di atas trunk yang sudah berisi
/// `committed`. Keduanya relatif terhadap `base`.
///
/// - Unit sama antara committed dan pending → `Conflict` + delta.
/// - Unit berbeda namun tumpang tindih byte → `Overlap`.
/// - Unit berbeda dan disjoint → digabung setelah offset disesuaikan.
pub fn stitch(
    base: &[u8],
    committed: &[BlockEdit],
    pending: &[BlockEdit],
) -> Result<Vec<u8>, StitchError> {
    // Deteksi konflik identitas unit lebih dulu (committed vs pending, lalu
    // antar-pending) agar tidak bergantung pada offset.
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

    // Trunk saat ini = base + committed.
    let current = apply_edits(base, committed)?;

    // Geser offset pending mengikuti perubahan (insert/delete) committed yang
    // berada sebelum rentangnya. Edit committed yang bertumpang byte dengan
    // pending (unit berbeda) tetap ditolak.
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
                // setelah pending: tidak menggeser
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

/// Render materi rebase: apa yang sudah masuk trunk vs apa yang ditolak.
fn render_delta(committed: &BlockEdit, pending: &BlockEdit) -> String {
    format!(
        "unit '{}' sudah diubah tiket {}; rebase terhadap delta:\n\
         sudah-commit (tiket {}):\n{}\n\
         ditolak (tiket {}):\n{}",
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
        let start = base.find(old).expect("teks lama ada di basis");
        BlockEdit {
            ticket_id: ticket.to_string(),
            block: block.to_string(),
            start,
            end: start + old.len(),
            replacement: new.to_string(),
        }
    }

    #[test]
    fn unit_berbeda_digabung() {
        let committed = vec![edit("A", "fn::a", BASE, "fn a() {}", "fn a() { A }")];
        let pending = vec![edit("B", "fn::b", BASE, "fn b() {}", "fn b() { B }")];

        let out = stitch(BASE.as_bytes(), &committed, &pending).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "fn a() { A }\nfn b() { B }\n"
        );
    }

    #[test]
    fn unit_berbeda_tanpa_committed_sama_dengan_pending() {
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
    fn unit_sama_ditolak_dengan_delta() {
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
                assert!(delta.contains("A1"), "delta memuat isi committed");
                assert!(delta.contains("fn a() { B }"), "delta memuat isi ditolak");
            }
            other => panic!("harus Conflict, dapat {other:?}"),
        }
    }

    #[test]
    fn offset_digeser_setelah_commit_sebelumnya() {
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
    fn tumpang_tindih_unit_berbeda_ditolak() {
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
    fn rentang_luar_batas_ditolak() {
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
    fn apply_edits_menolak_tumpang_tindih() {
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
