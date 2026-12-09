//! Virtual editor (Phase 2). F2b provides a per-ticket buffer + SSD delta
//! journal (D18). F2c provides the stitcher (merge/reject blocks), per-file
//! quiesce gate (D17), and commit pipeline (atomic publish). F2d adds
//! syntax preflight, copy-on-write branch, and symbol-based editing.

pub mod buffer;
pub mod commit;
pub mod diff;
pub mod gate;
pub mod preflight;
pub mod stitcher;
pub mod symbol;
