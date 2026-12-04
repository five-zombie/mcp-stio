//! Commit pipeline (T-2.3, F2c, D17): jembatan antara stitcher, gerbang
//! quiesce per berkas, dan publish atomik.
//!
//! Siklus: `begin` hold (quiesce) → preflight → stitch → publish atomik
//! (tulis file sementara + rename) → lepas hold → buang buffer tiket.
//! Pada kegagalan, hold dilepas dan trunk tidak tersentuh; buffer tetap hidup
//! agar agen dapat memperbaiki. `preflight` disuntikkan sebagai closure:
//! implementasi syntax/compile check nyata ada di F2d.

use std::fmt;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::buffer::{BufferStore, safe_relative};
use super::gate::{Begin, BlockedOp, QuiesceGate};
use super::stitcher::{BlockEdit, StitchError, stitch};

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
            CommitError::Preflight(m) => write!(f, "preflight gagal: {m}"),
            CommitError::Publish(m) => write!(f, "publish gagal: {m}"),
            CommitError::Buffer(m) => write!(f, "buffer: {m}"),
            CommitError::BadPath(p) => write!(f, "path tidak valid: '{p}'"),
        }
    }
}

impl std::error::Error for CommitError {}

impl From<StitchError> for CommitError {
    fn from(e: StitchError) -> Self {
        CommitError::Stitch(e)
    }
}

/// Permintaan commit satu berkas untuk satu tiket.
pub struct CommitRequest<'a> {
    pub ticket_id: &'a str,
    pub path: &'a str,
    /// Isi trunk basis yang menjadi acuan `edits` dan `committed_since_base`.
    pub base_trunk: &'a [u8],
    /// Edit tiket ini (relatif `base_trunk`).
    pub edits: Vec<BlockEdit>,
    /// Edit tiket lain yang sudah masuk trunk sejak `base_trunk` (rebase).
    pub committed_since_base: Vec<BlockEdit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    Published {
        path: String,
        bytes: usize,
        /// Akses edit/read yang tertahan selama quiesce, siap dilanjutkan.
        resumed: Vec<BlockedOp>,
        /// Commit lain yang menunggu berkas ini dan kini boleh jalan.
        promoted: Option<String>,
    },
    /// Berkas sedang di-hold commit lain; coba lagi nanti.
    Deferred,
}

/// Pipeline commit untuk satu root proyek.
pub struct CommitPipeline {
    root: PathBuf,
    gate: QuiesceGate,
}

impl CommitPipeline {
    pub fn new(root: impl Into<PathBuf>, hold_timeout_ms: i64) -> Self {
        CommitPipeline {
            root: root.into(),
            gate: QuiesceGate::new(hold_timeout_ms),
        }
    }

    pub fn gate(&self) -> &QuiesceGate {
        &self.gate
    }

    pub fn gate_mut(&mut self) -> &mut QuiesceGate {
        &mut self.gate
    }

    /// Jalankan commit. `preflight` menerima isi hasil stitch dan boleh
    /// menolaknya (mis. syntax/compile check).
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

        // Buffer tiket (bila ada) di-pin selama quiesce agar tidak di-evict.
        // `has_buffer` menjamin tiket ada, jadi kegagalan pin di sini hanya
        // bisa berasal dari kondisi balapan; commit yang sudah lolos quiesce
        // tidak dibatalkan karenanya (best-effort).
        let has_buffer = store.paths(req.ticket_id).is_ok();
        if has_buffer {
            let _ = store.set_pinned(req.ticket_id, true);
        }

        let stitched = (|| -> Result<Vec<u8>, CommitError> {
            let stitched = stitch(req.base_trunk, &req.committed_since_base, &req.edits)?;
            preflight(&stitched).map_err(CommitError::Preflight)?;
            publish_atomic(&self.root, req.path, &stitched)?;
            Ok(stitched)
        })();

        match stitched {
            Ok(bytes) => {
                let released = self.gate.finish(req.path, req.ticket_id, now_ms);
                if has_buffer {
                    // Commit sukses: kerja sudah jadi trunk; buang journal.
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
                // Gagal: lepas hold, unpin, trunk tidak berubah, buffer hidup.
                // `finish`/`set_pinned(false)` best-effort saat cleanup error:
                // kegagalannya tidak boleh menggantikan error asli commit.
                let _ = self.gate.finish(req.path, req.ticket_id, now_ms);
                if has_buffer {
                    let _ = store.set_pinned(req.ticket_id, false);
                }
                Err(e)
            }
        }
    }
}

/// Tulis `bytes` ke `root/rel_path` secara atomik: file sementara + rename.
/// Path traversal (`..`, absolut) ditolak.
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
        let _ = std::fs::remove_file(&tmp); // cleanup best-effort; error asli dipropagasi
        return Err(CommitError::Publish(e.to_string()));
    }
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp); // cleanup best-effort; error asli dipropagasi
        return Err(CommitError::Publish(e.to_string()));
    }
    // fsync direktori agar rename tahan crash (best-effort).
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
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
        let start = BASE.find(old).expect("teks lama ada di basis");
        BlockEdit {
            ticket_id: ticket.to_string(),
            block: block.to_string(),
            start,
            end: start + old.len(),
            replacement: new.to_string(),
        }
    }

    /// Siapkan buffer tiket terhadap BASE agar pin/discard teruji.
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
    fn commit_menulis_atomik_dan_membuang_journal() {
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
            other => panic!("harus Published, dapat {other:?}"),
        }

        let written = std::fs::read_to_string(root.join("src/a.rs")).unwrap();
        assert_eq!(written, "fn a() { A }\nfn b() { B }\n");
        assert!(!journal.exists(), "journal dibuang setelah commit sukses");
        assert!(!pipe.gate().is_held("src/a.rs"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn konflik_menjaga_trunk_dan_buffer() {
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
            // Tiket lain sudah mengubah unit yang sama.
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
        assert!(journal.exists(), "buffer tetap hidup untuk rebase");
        assert!(!pipe.gate().is_held("src/a.rs"), "hold dilepas saat gagal");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_gagal_tidak_menulis() {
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
        assert!(!root.join("src/a.rs").exists(), "trunk tidak tersentuh");
        assert!(journal.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_traversal_ditolak() {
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
    fn publish_atomic_mengganti_isi() {
        let root = temp_root("publish");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/a.rs"), b"lama").unwrap();

        publish_atomic(&root, "src/a.rs", b"baru").unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("src/a.rs")).unwrap(),
            "baru"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
