//! Commit pipeline (T-2.3, F2c, D17): bridge between the stitcher, the
//! per-file quiesce gate, and atomic publish.
//!
//! Cycle: `begin` hold (quiesce) → preflight → stitch → atomic publish
//! (write temp file + rename) → release hold → discard ticket buffer.
//! On failure, the hold is released and the trunk is untouched; the buffer stays
//! alive so the agent can fix it. `preflight` is injected as a closure:
//! the real syntax/compile check implementation lives in F2d.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use super::buffer::{BufferStore, safe_relative};
use super::diff::format_bytes_in_memory_for_path;
use super::gate::{Begin, BlockedOp, QuiesceGate};
use super::stitcher::{BlockEdit, StitchError, stitch_buffer};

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

/// Conflict policy for streaming binary asset copy (`F42` / `T-42.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CopyConflictPolicy {
    /// Fail with `destination_exists` if the destination file already exists (default).
    #[default]
    Reject,
    /// Replace the existing destination file atomically, recording `before_hash`.
    Overwrite,
    /// Allocate a unique `<stem>-<n>.<ext>` filename without overwriting the existing file.
    Rename,
}

impl CopyConflictPolicy {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Reject),
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "reject" => Ok(Self::Reject),
                "overwrite" => Ok(Self::Overwrite),
                "rename" => Ok(Self::Rename),
                _ => Err("on_conflict must be 'reject', 'overwrite', or 'rename'".to_string()),
            },
        }
    }
}

/// Result of `CommitPipeline::copy_file_streaming`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyOutcome {
    Copied {
        dest_path: String,
        bytes: u64,
        sha256: String,
        before_hash: Option<String>,
        replaced: bool,
        renamed: bool,
        resumed: Vec<BlockedOp>,
        promoted: Option<String>,
    },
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

    /// Run a commit using the built-in CLI formatter when `auto_format` is enabled.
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
        self.commit_with_formatter(
            store,
            req,
            preflight,
            |bytes, lang, path| format_bytes_in_memory_for_path(bytes, lang, Some(path)),
            now_ms,
        )
    }

    /// Run a commit with a custom in-memory formatter invoked when `auto_format` is enabled.
    pub fn commit_with_formatter<F, G>(
        &mut self,
        store: &mut BufferStore,
        req: &CommitRequest<'_>,
        preflight: F,
        format_fn: G,
        now_ms: i64,
    ) -> Result<CommitOutcome, CommitError>
    where
        F: FnOnce(&[u8]) -> Result<(), String>,
        G: FnOnce(&[u8], Option<mcp_studio_ast_engine::AstLanguage>, &str) -> Vec<u8>,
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
            let stitched = stitch_buffer(
                req.base_trunk,
                &req.committed_since_base,
                &req.edits,
                detected_lang,
            )?;
            preflight(&stitched).map_err(CommitError::Preflight)?;
            let formatted = if auto_format {
                format_fn(&stitched, detected_lang, req.path)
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

    /// Stream-copy a file (including binary assets such as images/videos/PDFs) from
    /// `source_abs` to `root/dest_rel` under `QuiesceGate` without loading the file into RAM
    /// or `BufferStore` (`F42` / `T-42.4`).
    pub fn copy_file_streaming(
        &mut self,
        source_abs: &Path,
        dest_rel: &str,
        ticket_id: &str,
        conflict_policy: CopyConflictPolicy,
        now_ms: i64,
    ) -> Result<CopyOutcome, CommitError> {
        let rel =
            safe_relative(dest_rel).ok_or_else(|| CommitError::BadPath(dest_rel.to_string()))?;
        let norm_dest = rel.to_string_lossy().replace('\\', "/");

        match self.gate.begin(&norm_dest, ticket_id, now_ms) {
            Begin::Deferred => return Ok(CopyOutcome::Deferred),
            Begin::Acquired { .. } => {}
        }

        let res =
            copy_file_streaming_inner(&self.root, source_abs, &norm_dest, &rel, conflict_policy);
        let released = self.gate.finish(&norm_dest, ticket_id, now_ms);

        match res {
            Ok(copied) => Ok(CopyOutcome::Copied {
                dest_path: copied.dest_path,
                bytes: copied.bytes,
                sha256: copied.sha256,
                before_hash: copied.before_hash,
                replaced: copied.replaced,
                renamed: copied.renamed,
                resumed: released.resumed,
                promoted: released.promoted,
            }),
            Err(e) => Err(e),
        }
    }
}

fn sha256_file_streaming(path: &Path) -> Result<String, CommitError> {
    let mut f = File::open(path).map_err(|e| CommitError::Publish(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| CommitError::Publish(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn split_rel_stem_ext(norm_dest: &str) -> (&str, Option<&str>) {
    let name = match norm_dest.rsplit_once('/') {
        Some((_, n)) => n,
        None => norm_dest,
    };
    match name.rsplit_once('.') {
        Some((_, ext)) => (&norm_dest[..norm_dest.len() - ext.len() - 1], Some(ext)),
        None => (norm_dest, None),
    }
}

fn candidate_renamed_rel(norm_dest: &str, idx: u32) -> String {
    let (stem_path, ext) = split_rel_stem_ext(norm_dest);
    match ext {
        Some(e) => format!("{stem_path}-{idx}.{e}"),
        None => format!("{stem_path}-{idx}"),
    }
}

struct StreamCopyResult {
    dest_path: String,
    bytes: u64,
    sha256: String,
    before_hash: Option<String>,
    replaced: bool,
    renamed: bool,
}

fn copy_file_streaming_inner(
    root: &Path,
    source_abs: &Path,
    norm_dest: &str,
    rel: &Path,
    conflict_policy: CopyConflictPolicy,
) -> Result<StreamCopyResult, CommitError> {
    let target = root.join(rel);
    let dir = target
        .parent()
        .ok_or_else(|| CommitError::BadPath(norm_dest.to_string()))?;
    std::fs::create_dir_all(dir).map_err(|e| CommitError::Publish(e.to_string()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CommitError::BadPath(norm_dest.to_string()))?;

    let existing_meta = match std::fs::symlink_metadata(&target) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(CommitError::BadPath(format!(
                "destination '{norm_dest}' is a symlink"
            )));
        }
        Ok(m) => Some(m),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(CommitError::Publish(e.to_string())),
    };

    let (before_hash, replaced) = match (&existing_meta, conflict_policy) {
        (Some(_), CopyConflictPolicy::Reject) => {
            return Err(CommitError::Publish(format!(
                "destination_exists: '{norm_dest}' already exists"
            )));
        }
        (Some(_), CopyConflictPolicy::Overwrite) => (Some(sha256_file_streaming(&target)?), true),
        (Some(_), CopyConflictPolicy::Rename) => (None, false),
        (None, _) => (None, false),
    };

    let tmp = dir.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let stream_res = (|| -> Result<(u64, String), CommitError> {
        let mut src = File::open(source_abs).map_err(|e| CommitError::Publish(e.to_string()))?;
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| CommitError::Publish(e.to_string()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| CommitError::Publish(e.to_string()))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .map_err(|e| CommitError::Publish(e.to_string()))?;
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        out.sync_all()
            .map_err(|e| CommitError::Publish(e.to_string()))?;
        Ok((total, hex::encode(hasher.finalize())))
    })();

    let (bytes, sha256) = match stream_res {
        Ok(v) => v,
        Err(e) => {
            crate::remove_temp_file(&tmp);
            return Err(e);
        }
    };

    let (final_dest, renamed) = match conflict_policy {
        CopyConflictPolicy::Reject => match std::fs::hard_link(&tmp, &target) {
            Ok(()) => {
                crate::remove_temp_file(&tmp);
                (norm_dest.to_string(), false)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                crate::remove_temp_file(&tmp);
                return Err(CommitError::Publish(format!(
                    "destination_exists: '{norm_dest}' already exists"
                )));
            }
            Err(e) => {
                crate::remove_temp_file(&tmp);
                return Err(CommitError::Publish(e.to_string()));
            }
        },
        CopyConflictPolicy::Overwrite => {
            if let Err(e) = std::fs::rename(&tmp, &target) {
                crate::remove_temp_file(&tmp);
                return Err(CommitError::Publish(e.to_string()));
            }
            (norm_dest.to_string(), false)
        }
        CopyConflictPolicy::Rename => {
            let mut chosen = None;
            for idx in 0_u32..=9999 {
                let candidate_rel = if idx == 0 {
                    norm_dest.to_string()
                } else {
                    candidate_renamed_rel(norm_dest, idx)
                };
                let candidate_abs = root.join(&candidate_rel);
                match std::fs::hard_link(&tmp, &candidate_abs) {
                    Ok(()) => {
                        crate::remove_temp_file(&tmp);
                        chosen = Some((candidate_rel, idx > 0));
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        crate::remove_temp_file(&tmp);
                        return Err(CommitError::Publish(e.to_string()));
                    }
                }
            }
            match chosen {
                Some(pair) => pair,
                None => {
                    crate::remove_temp_file(&tmp);
                    return Err(CommitError::Publish(
                        "could not allocate unique renamed destination path".to_string(),
                    ));
                }
            }
        }
    };

    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        crate::sync_dir_best_effort(&d);
    }

    Ok(StreamCopyResult {
        dest_path: final_dest,
        bytes,
        sha256,
        before_hash,
        replaced,
        renamed,
    })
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

    #[test]
    fn f42_copy_file_streaming_policies_sha256_and_gate() {
        let root = temp_root("copy-streaming");
        let src_dir = root.join("src_assets");
        std::fs::create_dir_all(&src_dir).unwrap();
        let src_v1 = src_dir.join("logo.png");
        let src_v2 = src_dir.join("logo_v2.png");
        let bytes_v1: Vec<u8> = [
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0x00, 0xFE, 0x01, 0x80, 0x7F,
        ]
        .to_vec();
        let bytes_v2: Vec<u8> = [
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xAA, 0xBB, 0xCC, 0xDD,
        ]
        .to_vec();
        std::fs::write(&src_v1, &bytes_v1).unwrap();
        std::fs::write(&src_v2, &bytes_v2).unwrap();
        let expected_v1 = hex::encode(Sha256::digest(&bytes_v1));
        let expected_v2 = hex::encode(Sha256::digest(&bytes_v2));

        let mut pipe = CommitPipeline::new(&root, 1_000);

        // 1. Path traversal rejected before touching disk.
        let err = pipe
            .copy_file_streaming(
                &src_v1,
                "../escape.png",
                "t1",
                CopyConflictPolicy::Reject,
                10,
            )
            .unwrap_err();
        assert!(matches!(err, CommitError::BadPath(_)), "{err:?}");

        // 2. First copy succeeds and preserves source file.
        let out = pipe
            .copy_file_streaming(
                &src_v1,
                "public/logo.png",
                "t1",
                CopyConflictPolicy::Reject,
                20,
            )
            .unwrap();
        match out {
            CopyOutcome::Copied {
                dest_path,
                bytes,
                sha256,
                before_hash,
                replaced,
                renamed,
                ..
            } => {
                assert_eq!(dest_path, "public/logo.png");
                assert_eq!(bytes, bytes_v1.len() as u64);
                assert_eq!(sha256, expected_v1);
                assert_eq!(before_hash, None);
                assert!(!replaced);
                assert!(!renamed);
            }
            CopyOutcome::Deferred => panic!("expected Copied"),
        }
        assert_eq!(
            std::fs::read(root.join("public/logo.png")).unwrap(),
            bytes_v1
        );
        assert_eq!(std::fs::read(&src_v1).unwrap(), bytes_v1);
        assert!(!pipe.gate().is_held("public/logo.png"));

        // 3. Reject policy fails with destination_exists without overwriting.
        let dup = pipe
            .copy_file_streaming(
                &src_v2,
                "public/logo.png",
                "t1",
                CopyConflictPolicy::Reject,
                30,
            )
            .unwrap_err();
        assert!(dup.to_string().contains("destination_exists"), "{dup}");
        assert_eq!(
            std::fs::read(root.join("public/logo.png")).unwrap(),
            bytes_v1
        );

        // 4. Rename policy allocates public/logo-1.png and keeps original intact.
        let renamed_out = pipe
            .copy_file_streaming(
                &src_v2,
                "public/logo.png",
                "t1",
                CopyConflictPolicy::Rename,
                40,
            )
            .unwrap();
        match renamed_out {
            CopyOutcome::Copied {
                dest_path,
                bytes,
                sha256,
                before_hash,
                replaced,
                renamed,
                ..
            } => {
                assert_eq!(dest_path, "public/logo-1.png");
                assert_eq!(bytes, bytes_v2.len() as u64);
                assert_eq!(sha256, expected_v2);
                assert_eq!(before_hash, None);
                assert!(!replaced);
                assert!(renamed);
            }
            CopyOutcome::Deferred => panic!("expected Copied"),
        }
        assert_eq!(
            std::fs::read(root.join("public/logo.png")).unwrap(),
            bytes_v1
        );
        assert_eq!(
            std::fs::read(root.join("public/logo-1.png")).unwrap(),
            bytes_v2
        );

        // 5. Overwrite policy replaces file atomically and records before_hash.
        let ov = pipe
            .copy_file_streaming(
                &src_v2,
                "public/logo.png",
                "t1",
                CopyConflictPolicy::Overwrite,
                50,
            )
            .unwrap();
        match ov {
            CopyOutcome::Copied {
                dest_path,
                bytes,
                sha256,
                before_hash,
                replaced,
                renamed,
                ..
            } => {
                assert_eq!(dest_path, "public/logo.png");
                assert_eq!(bytes, bytes_v2.len() as u64);
                assert_eq!(sha256, expected_v2);
                assert_eq!(before_hash, Some(expected_v1.clone()));
                assert!(replaced);
                assert!(!renamed);
            }
            CopyOutcome::Deferred => panic!("expected Copied"),
        }
        assert_eq!(
            std::fs::read(root.join("public/logo.png")).unwrap(),
            bytes_v2
        );

        // 6. QuiesceGate deferral when another ticket holds the destination.
        assert!(matches!(
            pipe.gate_mut().begin("public/logo.png", "other_ticket", 55),
            Begin::Acquired { .. }
        ));
        let deferred = pipe
            .copy_file_streaming(
                &src_v1,
                "public/logo.png",
                "t1",
                CopyConflictPolicy::Overwrite,
                60,
            )
            .unwrap();
        assert_eq!(deferred, CopyOutcome::Deferred);
        assert_eq!(
            std::fs::read(root.join("public/logo.png")).unwrap(),
            bytes_v2
        );
        let _ = pipe
            .gate_mut()
            .finish("public/logo.png", "other_ticket", 65);

        // 7. Missing source cleans up without leaving temp files.
        assert!(
            pipe.copy_file_streaming(
                &src_dir.join("missing.png"),
                "public/missing.png",
                "t1",
                CopyConflictPolicy::Reject,
                70,
            )
            .is_err()
        );
        let leftovers: Vec<_> = std::fs::read_dir(root.join("public"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
