//! Commit pipeline (T-2.3, F2c, D17): bridge between the stitcher, the
//! per-file quiesce gate, and atomic publish.
//!
//! Cycle: `begin` hold (quiesce) → preflight → stitch → atomic publish
//! (write temp file + rename) → release hold → discard ticket buffer.
//! On failure, the hold is released and the trunk is untouched; the buffer stays
//! alive so the agent can fix it. `preflight` is injected as a closure:
//! the real syntax/compile check implementation lives in F2d.

use std::fmt;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::buffer::{BufferStore, safe_relative};
use super::diff::format_bytes_in_memory;
use super::gate::{Begin, BlockedOp, QuiesceGate};
use super::stitcher::{BlockEdit, StitchError, stitch, stitch_semantic};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum CommitError {
    Stitch(StitchError),
    Preflight(String),
    Publish(String),
    Buffer(String),
    BadPath(String),
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitError::Stitch(e) => write!(f, "{e}"),
            CommitError::Preflight(m) => write!(f, "preflight failed: {m}"),
            CommitError::Publish(m) => write!(f, "publish failed: {m}"),
            CommitError::Buffer(m) => write!(f, "buffer: {m}"),
            CommitError::BadPath(p) => write!(f, "invalid path: '{p}'"),
        }
    }
}

impl std::error::Error for CommitError {}

impl From<StitchError> for CommitError {
    fn from(e: StitchError) -> Self {
        CommitError::Stitch(e)
    }
}

/// Commit request for a single file and a single ticket.
pub struct CommitRequest<'a> {
    pub ticket_id: &'a str,
    pub path: &'a str,
    /// Base trunk contents that `edits` and `committed_since_base` are relative to.
    pub base_trunk: &'a [u8],
    /// This ticket's edits (relative to `base_trunk`).
    pub edits: Vec<BlockEdit>,
    /// Edits from other tickets already committed to trunk since `base_trunk` (rebase).
    pub committed_since_base: Vec<BlockEdit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    Published {
        path: String,
        bytes: usize,
        /// Edit/read accesses held during quiesce, ready to resume.
        resumed: Vec<BlockedOp>,
        /// Another commit waiting on this file that may now proceed.
        promoted: Option<String>,
    },
    /// File removed atomically from disk after passing `QuiesceGate` (D31 / T-11.5).
    Deleted {
        path: String,
        /// Edit/read accesses held during quiesce, ready to resume.
        resumed: Vec<BlockedOp>,
        /// Another commit waiting on this file that may now proceed.
        promoted: Option<String>,
    },
    /// The file is held by another commit; try again later.
    Deferred,
}

/// Line-ending convention when publishing files to disk (`T-10.4` / `agent-interface-config.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LineEnding {
    /// Follow existing file convention (`\r\n` vs `\n`), falling back to OS native for new files.
    #[default]
    Native,
    /// Force Unix LF (`\n`).
    Lf,
    /// Force Windows CRLF (`\r\n`).
    Crlf,
}

impl LineEnding {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "native" => Some(Self::Native),
            "lf" => Some(Self::Lf),
            "crlf" => Some(Self::Crlf),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Lf => "lf",
            Self::Crlf => "crlf",
        }
    }
}

/// Normalize UTF-8 text line endings according to `mode` (binary non-UTF-8 bytes pass through untouched).
pub fn normalize_line_endings(bytes: &[u8], base_trunk: &[u8], mode: LineEnding) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let target_crlf = match mode {
        LineEnding::Lf => false,
        LineEnding::Crlf => true,
        LineEnding::Native => {
            base_trunk.windows(2).any(|w| w == b"\r\n")
                || (!base_trunk.contains(&b'\n') && cfg!(windows))
        }
    };
    let normalized = text.replace("\r\n", "\n");
    if target_crlf {
        normalized.replace('\n', "\r\n").into_bytes()
    } else {
        normalized.into_bytes()
    }
}

/// Commit pipeline for a single project root.
pub struct CommitPipeline {
    root: PathBuf,
    gate: QuiesceGate,
    line_ending: LineEnding,
    auto_format: bool,
}

impl CommitPipeline {
    pub fn new(root: impl Into<PathBuf>, hold_timeout_ms: i64) -> Self {
        CommitPipeline {
            root: root.into(),
            gate: QuiesceGate::new(hold_timeout_ms),
            line_ending: LineEnding::Native,
            auto_format: false,
        }
    }

    pub fn with_line_ending(mut self, mode: LineEnding) -> Self {
        self.line_ending = mode;
        self
    }

    pub fn with_auto_format(mut self, enabled: bool) -> Self {
        self.auto_format = enabled;
        self
    }

    pub fn set_line_ending(&mut self, mode: LineEnding) {
        self.line_ending = mode;
    }

    pub fn set_auto_format(&mut self, enabled: bool) {
        self.auto_format = enabled;
    }

    pub fn line_ending(&self) -> LineEnding {
        self.line_ending
    }

    pub fn gate(&self) -> &QuiesceGate {
        &self.gate
    }

    pub fn gate_mut(&mut self) -> &mut QuiesceGate {
        &mut self.gate
    }

    /// Run a commit. `preflight` receives the stitched contents and may
    /// reject them (e.g. syntax/compile check).
    pub fn commit<F>(
        &mut self,
        store: &mut BufferStore,
        req: &CommitRequest<'_>,
        preflight: F,
        now_ms: i64,
    ) -> Result<CommitOutcome, CommitError>
    where
        F: FnOnce(&[u8]) -> Result<(), String>,
    {
        match self.gate.begin(req.path, req.ticket_id, now_ms) {
            Begin::Deferred => return Ok(CommitOutcome::Deferred),
            Begin::Acquired { .. } => {}
        }

        // Pin the ticket buffer (if any) during quiesce so it is not evicted.
        // `has_buffer` guarantees the ticket exists, so a pin failure here can only
        // come from a race; a commit that already passed quiesce is not
        // aborted because of it (best-effort).
        let has_buffer = store.paths(req.ticket_id).is_ok();
        if has_buffer {
            // Best-effort pin while committing; has_buffer already checked existence above.
            if let Err(e) = store.set_pinned(req.ticket_id, true) {
                eprintln!("mcp-studio-core: failed to pin buffer during commit: {e}");
            }
        }

        let line_ending = self.line_ending;
        let auto_format = self.auto_format;
        let stitched = (|| -> Result<Vec<u8>, CommitError> {
            let detected_lang = mcp_studio_ast_engine::AstLanguage::from_path(req.path);
            let stitched = match detected_lang {
                Some(lang) => {
                    stitch_semantic(req.base_trunk, &req.committed_since_base, &req.edits, lang)?
                }
                None => stitch(req.base_trunk, &req.committed_since_base, &req.edits)?,
            };
            preflight(&stitched).map_err(CommitError::Preflight)?;
            let formatted = if auto_format {
                format_bytes_in_memory(&stitched, detected_lang)
            } else {
                stitched
            };
            let final_bytes = normalize_line_endings(&formatted, req.base_trunk, line_ending);
            publish_atomic(&self.root, req.path, &final_bytes)?;
            Ok(final_bytes)
        })();

        match stitched {
            Ok(bytes) => {
                let released = self.gate.finish(req.path, req.ticket_id, now_ms);
                if has_buffer {
                    // Commit succeeded: work is now in trunk; discard the journal.
                    store
                        .discard(req.ticket_id)
                        .map_err(|e| CommitError::Buffer(e.to_string()))?;
                }
                Ok(CommitOutcome::Published {
                    path: req.path.to_string(),
                    bytes: bytes.len(),
                    resumed: released.resumed,
                    promoted: released.promoted,
                })
            }
            Err(e) => {
                // Failed: release hold, unpin, trunk unchanged, buffer stays alive.
                // `finish`/`set_pinned(false)` best-effort during error cleanup:
                // their failure must not replace the original commit error.
                self.gate.finish(req.path, req.ticket_id, now_ms);
                if has_buffer {
                    // Best-effort unpin during commit cleanup; buffer may already be discarded.
                    if let Err(e) = store.set_pinned(req.ticket_id, false) {
                        eprintln!(
                            "mcp-studio-core: failed to unpin buffer during commit cleanup: {e}"
                        );
                    }
                }
                Err(e)
            }
        }
    }

    /// Atomically remove `rel_path` from disk under `QuiesceGate` and discard any associated
    /// buffer journal (`D31 / T-11.5`).
    pub fn delete_file(
        &mut self,
        store: &mut BufferStore,
        ticket_id: &str,
        rel_path: &str,
        now_ms: i64,
    ) -> Result<CommitOutcome, CommitError> {
        let rel =
            safe_relative(rel_path).ok_or_else(|| CommitError::BadPath(rel_path.to_string()))?;
        let target = self.root.join(&rel);

        match self.gate.begin(rel_path, ticket_id, now_ms) {
            Begin::Deferred => return Ok(CommitOutcome::Deferred),
            Begin::Acquired { .. } => {}
        }

        let has_buffer = store.paths(ticket_id).is_ok();
        if has_buffer {
            // Best-effort pin while deleting; has_buffer already checked existence above.
            if let Err(e) = store.set_pinned(ticket_id, true) {
                eprintln!("mcp-studio-core: failed to pin buffer during delete: {e}");
            }
        }

        let remove_res = (|| -> Result<(), CommitError> {
            std::fs::remove_file(&target).map_err(|e| CommitError::Publish(e.to_string()))?;
            #[cfg(unix)]
            if let Some(dir) = target.parent()
                && let Ok(d) = File::open(dir)
            {
                // Best-effort directory fsync so the unlink is crash-safe.
                crate::sync_dir_best_effort(&d);
            }
            Ok(())
        })();

        match remove_res {
            Ok(()) => {
                let released = self.gate.finish(rel_path, ticket_id, now_ms);
                if has_buffer {
                    store
                        .discard(ticket_id)
                        .map_err(|e| CommitError::Buffer(e.to_string()))?;
                }
                Ok(CommitOutcome::Deleted {
                    path: rel_path.to_string(),
                    resumed: released.resumed,
                    promoted: released.promoted,
                })
            }
            Err(e) => {
                // Best-effort gate release & unpin on error cleanup; original error propagates.
                self.gate.finish(rel_path, ticket_id, now_ms);
                if has_buffer {
                    // Best-effort unpin during delete cleanup; buffer may already be discarded.
                    if let Err(e) = store.set_pinned(ticket_id, false) {
                        eprintln!(
                            "mcp-studio-core: failed to unpin buffer during delete cleanup: {e}"
                        );
                    }
                }
                Err(e)
            }
        }
    }
}

/// Write `bytes` to `root/rel_path` atomically: temp file + rename.
/// Path traversal (`..`, absolute) is rejected.
pub fn publish_atomic(root: &Path, rel_path: &str, bytes: &[u8]) -> Result<(), CommitError> {
    let rel = safe_relative(rel_path).ok_or_else(|| CommitError::BadPath(rel_path.to_string()))?;
    let target = root.join(rel);
    let dir = target
        .parent()
        .ok_or_else(|| CommitError::BadPath(rel_path.to_string()))?;
    std::fs::create_dir_all(dir).map_err(|e| CommitError::Publish(e.to_string()))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CommitError::BadPath(rel_path.to_string()))?;
    let tmp = dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let write = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write {
        crate::remove_temp_file(&tmp);
        return Err(CommitError::Publish(e.to_string()));
    }
    if let Err(e) = std::fs::rename(&tmp, &target) {
        crate::remove_temp_file(&tmp);
        return Err(CommitError::Publish(e.to_string()));
    }
    // fsync directory so the rename is crash-safe (best-effort).
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        // Best-effort directory fsync; some filesystems (e.g. tmpfs) do not support dir sync.
        crate::sync_dir_best_effort(&d);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::editor::buffer::{BufferConfig, MapTrunk};
    use std::time::{SystemTime, UNIX_EPOCH};

    const BASE: &str = "fn a() {}\nfn b() {}\n";

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mcp-commit-{tag}-{}-{nanos}", std::process::id()))
    }

    fn edit(ticket: &str, block: &str, old: &str, new: &str) -> BlockEdit {
        let start = BASE.find(old).expect("old text exists in base");
        BlockEdit {
            ticket_id: ticket.to_string(),
            block: block.to_string(),
            start,
            end: start + old.len(),
            replacement: new.to_string(),
        }
    }

    /// Prepare a ticket buffer against BASE so pin/discard is exercised.
    fn store_with_ticket(root: &Path, ticket: &str) -> BufferStore {
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", BASE.as_bytes());
        let mut store =
            BufferStore::new(root.join("buffers"), "ws", BufferConfig::default()).unwrap();
        store.open(ticket, &trunk).unwrap();
        store
            .begin_file(ticket, "src/a.rs", BASE.as_bytes())
            .unwrap();
        store
    }

    #[test]
    fn commit_writes_atomically_and_discards_journal() {
        let root = temp_root("ok");
        let mut store = store_with_ticket(&root, "t1");
        let journal = root.join("buffers").join("ws").join("t1.journal");
        assert!(journal.exists());

        let mut pipe = CommitPipeline::new(&root, 1_000);
        let req = CommitRequest {
            ticket_id: "t1",
            path: "src/a.rs",
            base_trunk: BASE.as_bytes(),
            edits: vec![
                edit("t1", "fn::a", "fn a() {}", "fn a() { A }"),
                edit("t1", "fn::b", "fn b() {}", "fn b() { B }"),
            ],
            committed_since_base: Vec::new(),
        };
        let out = pipe.commit(&mut store, &req, |_| Ok(()), 0).unwrap();
        match out {
            CommitOutcome::Published { bytes, .. } => {
                assert_eq!(bytes, "fn a() { A }\nfn b() { B }\n".len())
            }
            other => panic!("expected Published, got {other:?}"),
        }

        let written = std::fs::read_to_string(root.join("src/a.rs")).unwrap();
        assert_eq!(written, "fn a() { A }\nfn b() { B }\n");
        assert!(
            !journal.exists(),
            "journal discarded after successful commit"
        );
        assert!(!pipe.gate().is_held("src/a.rs"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn conflict_preserves_trunk_and_buffer() {
        let root = temp_root("conflict");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/a.rs"), BASE).unwrap();
        let mut store = store_with_ticket(&root, "t1");
        let journal = root.join("buffers").join("ws").join("t1.journal");

        let mut pipe = CommitPipeline::new(&root, 1_000);
        let req = CommitRequest {
            ticket_id: "t1",
            path: "src/a.rs",
            base_trunk: BASE.as_bytes(),
            edits: vec![edit("t1", "fn::a", "fn a() {}", "fn a() { B }")],
            // Another ticket already changed the same unit.
            committed_since_base: vec![edit("t2", "fn::a", "fn a() {}", "fn a() { A }")],
        };
        let err = pipe.commit(&mut store, &req, |_| Ok(()), 0).unwrap_err();
        assert!(matches!(
            err,
            CommitError::Stitch(StitchError::Conflict { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(root.join("src/a.rs")).unwrap(),
            BASE
        );
        assert!(journal.exists(), "buffer stays alive for rebase");
        assert!(!pipe.gate().is_held("src/a.rs"), "hold released on failure");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_failure_writes_nothing() {
        let root = temp_root("preflight");
        let mut store = store_with_ticket(&root, "t1");
        let journal = root.join("buffers").join("ws").join("t1.journal");

        let mut pipe = CommitPipeline::new(&root, 1_000);
        let req = CommitRequest {
            ticket_id: "t1",
            path: "src/a.rs",
            base_trunk: BASE.as_bytes(),
            edits: vec![edit("t1", "fn::a", "fn a() {}", "fn a() { A }")],
            committed_since_base: Vec::new(),
        };
        let err = pipe
            .commit(&mut store, &req, |_| Err("syntax error".into()), 0)
            .unwrap_err();
        assert!(matches!(err, CommitError::Preflight(_)));
        assert!(!root.join("src/a.rs").exists(), "trunk is untouched");
        assert!(journal.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_traversal_rejected() {
        let root = temp_root("traversal");
        std::fs::create_dir_all(&root).unwrap();
        let mut store = store_with_ticket(&root, "t1");
        let mut pipe = CommitPipeline::new(&root, 1_000);
        let req = CommitRequest {
            ticket_id: "t1",
            path: "../evil.rs",
            base_trunk: BASE.as_bytes(),
            edits: Vec::new(),
            committed_since_base: Vec::new(),
        };
        let err = pipe.commit(&mut store, &req, |_| Ok(()), 0).unwrap_err();
        assert!(matches!(err, CommitError::BadPath(_)));
        assert!(!root.parent().unwrap().join("evil.rs").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn publish_atomic_replaces_content() {
        let root = temp_root("publish");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/a.rs"), b"old").unwrap();

        publish_atomic(&root, "src/a.rs", b"new").unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("src/a.rs")).unwrap(),
            "new"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn normalizes_line_endings_native_lf_and_crlf() {
        let crlf_base = b"fn a() {}\r\nfn b() {}\r\n";
        let mixed = b"fn a() {}\nfn b() {}\r\n";
        assert_eq!(
            normalize_line_endings(mixed, crlf_base, LineEnding::Native),
            b"fn a() {}\r\nfn b() {}\r\n"
        );
        assert_eq!(
            normalize_line_endings(mixed, b"fn a() {}\n", LineEnding::Native),
            b"fn a() {}\nfn b() {}\n"
        );
        assert_eq!(
            normalize_line_endings(mixed, crlf_base, LineEnding::Lf),
            b"fn a() {}\nfn b() {}\n"
        );
        assert_eq!(
            normalize_line_endings(mixed, b"fn a() {}\n", LineEnding::Crlf),
            b"fn a() {}\r\nfn b() {}\r\n"
        );
    }

    #[test]
    fn f11_delete_file_passes_quiesce_gate_and_discards_journal() {
        let root = temp_root("delete");
        std::fs::create_dir_all(root.join("src")).unwrap();
        let file_path = root.join("src/a.rs");
        std::fs::write(&file_path, BASE).unwrap();

        let mut store = store_with_ticket(&root, "t1");
        let journal = root.join("buffers").join("ws").join("t1.journal");
        assert!(journal.exists());

        let mut pipe = CommitPipeline::new(&root, 1_000);
        // Simulate another commit currently holding `src/a.rs` -> delete_file defers cleanly.
        assert!(matches!(
            pipe.gate_mut().begin("src/a.rs", "other_ticket", 0),
            Begin::Acquired { .. }
        ));
        let deferred = pipe.delete_file(&mut store, "t1", "src/a.rs", 10).unwrap();
        assert_eq!(deferred, CommitOutcome::Deferred);
        assert!(file_path.exists(), "file must remain while gate is held");
        let _ = pipe.gate_mut().finish("src/a.rs", "other_ticket", 20);

        // Once gate is free -> delete_file unlinks atomically and discards buffer journal.
        let out = pipe.delete_file(&mut store, "t1", "src/a.rs", 30).unwrap();
        assert!(matches!(out, CommitOutcome::Deleted { ref path, .. } if path == "src/a.rs"));
        assert!(!file_path.exists(), "file must be deleted from disk");
        assert!(
            !journal.exists(),
            "journal must be discarded after atomic delete"
        );
        assert!(!pipe.gate().is_held("src/a.rs"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
