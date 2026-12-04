//! Gate G2c (F2c): determinisme dua agen pada satu berkas.
//!
//! Membuktikan exit criteria F2c secara end-to-end lewat API publik editor:
//! - simbol berbeda di berkas yang sama tergabung benar;
//! - simbol sama ditolak (first-committer-wins + delta rebase);
//! - trunk tidak pernah setengah jadi (baca ditahan selama quiesce);
//! - commit berkas lain tidak tertahan;
//! - hasil tidak bergantung urutan commit dan replay deterministik.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_studio_core::editor::buffer::{BufferConfig, BufferStore, MapTrunk};
use mcp_studio_core::editor::commit::{CommitError, CommitOutcome, CommitPipeline, CommitRequest};
use mcp_studio_core::editor::gate::{Access, AccessResult, Begin};
use mcp_studio_core::editor::stitcher::{BlockEdit, StitchError};

const TRUNK: &str = "fn a() {}\nfn b() {}\n";
const FILE: &str = "src/lib.rs";

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("mcp-g2c-{tag}-{}-{nanos}", std::process::id()))
}

/// Edit unit terhadap `TRUNK` (basis sama untuk semua tiket).
fn edit(ticket: &str, block: &str, old: &str, new: &str) -> BlockEdit {
    let start = TRUNK.find(old).expect("teks lama ada di trunk");
    BlockEdit {
        ticket_id: ticket.to_string(),
        block: block.to_string(),
        start,
        end: start + old.len(),
        replacement: new.to_string(),
    }
}

fn edit_a(ticket: &str) -> BlockEdit {
    edit(ticket, "fn::a", "fn a() {}", "fn a() { A }")
}

fn edit_b(ticket: &str) -> BlockEdit {
    edit(ticket, "fn::b", "fn b() {}", "fn b() { B }")
}

/// Lingkungan satu skenario: proyek di disk + buffer dua tiket + pipeline.
struct Env {
    root: PathBuf,
    store: BufferStore,
    pipe: CommitPipeline,
}

impl Env {
    fn new(tag: &str) -> Env {
        let root = temp_root(tag);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join(FILE), TRUNK).unwrap();

        let mut store =
            BufferStore::new(root.join("buffers"), "ws", BufferConfig::default()).unwrap();
        let mut trunk = MapTrunk::new();
        trunk.insert(FILE, TRUNK.as_bytes());
        for ticket in ["t1", "t2"] {
            store.open(ticket, &trunk).unwrap();
            store.begin_file(ticket, FILE, TRUNK.as_bytes()).unwrap();
        }
        let pipe = CommitPipeline::new(root.clone(), 1_000);
        Env { root, store, pipe }
    }

    fn commit(
        &mut self,
        ticket: &str,
        path: &str,
        edits: Vec<BlockEdit>,
        committed_since_base: Vec<BlockEdit>,
    ) -> Result<CommitOutcome, CommitError> {
        let req = CommitRequest {
            ticket_id: ticket,
            path,
            base_trunk: TRUNK.as_bytes(),
            edits,
            committed_since_base,
        };
        self.pipe.commit(&mut self.store, &req, |_| Ok(()), 0)
    }

    fn read(&self) -> String {
        std::fs::read_to_string(self.root.join(FILE)).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Skenario simbol berbeda: hasil akhir harus memuat kedua perubahan.
fn run_disjoint(order: [&str; 2]) -> String {
    let mut env = Env::new("disjoint");
    let mut registry: BTreeMap<String, Vec<BlockEdit>> = BTreeMap::new();
    for ticket in order {
        let e = if ticket == "t1" {
            edit_a("t1")
        } else {
            edit_b("t2")
        };
        let committed = registry.get(FILE).cloned().unwrap_or_default();
        let out = env
            .commit(ticket, FILE, vec![e.clone()], committed)
            .unwrap();
        assert!(matches!(out, CommitOutcome::Published { .. }));
        registry.entry(FILE.to_string()).or_default().push(e);
    }
    env.read()
}

#[test]
fn dua_agen_simbol_beda_tergabung_dan_urutan_independen() {
    let ab = run_disjoint(["t1", "t2"]);
    let ba = run_disjoint(["t2", "t1"]);
    assert_eq!(ab, "fn a() { A }\nfn b() { B }\n");
    assert_eq!(ab, ba, "hasil tidak bergantung urutan commit");
}

#[test]
fn replay_deterministik_seratus_kali() {
    let expected = "fn a() { A }\nfn b() { B }\n";
    for _ in 0..100 {
        assert_eq!(run_disjoint(["t1", "t2"]), expected);
        assert_eq!(run_disjoint(["t2", "t1"]), expected);
    }
}

/// Hasil skenario simbol sama: (isi akhir, pemenang, ditolak, delta).
fn run_same(order: [&str; 2]) -> (String, String, String, String) {
    let mut env = Env::new("same");
    let mut registry: Vec<BlockEdit> = Vec::new();
    let mut winner = String::new();
    let mut rejected = String::new();
    let mut delta = String::new();
    for ticket in order {
        let e = if ticket == "t1" {
            edit_a("t1")
        } else {
            edit(ticket, "fn::a", "fn a() {}", "fn a() { B }")
        };
        match env.commit(ticket, FILE, vec![e.clone()], registry.clone()) {
            Ok(CommitOutcome::Published { .. }) => {
                winner = ticket.to_string();
                registry.push(e);
            }
            Err(CommitError::Stitch(StitchError::Conflict { delta: d, .. })) => {
                rejected = ticket.to_string();
                delta = d;
            }
            other => panic!("hasil tak terduga: {other:?}"),
        }
    }
    (env.read(), winner, rejected, delta)
}

#[test]
fn simbol_sama_first_committer_wins_dengan_delta() {
    let (content_ab, winner_ab, rejected_ab, delta_ab) = run_same(["t1", "t2"]);
    assert_eq!(winner_ab, "t1", "commit pertama menang");
    assert_eq!(rejected_ab, "t2", "yang kedua ditolak");
    assert_eq!(
        content_ab, "fn a() { A }\nfn b() {}\n",
        "hanya commit pertama yang masuk trunk"
    );
    assert!(
        delta_ab.contains("fn a() { A }") && delta_ab.contains("fn a() { B }"),
        "delta memuat isi yang sudah masuk dan yang ditolak"
    );

    // Urutan dibalik → pemenang ikut berubah, tetap deterministik.
    let (content_ba, winner_ba, rejected_ba, _) = run_same(["t2", "t1"]);
    assert_eq!(winner_ba, "t2");
    assert_eq!(rejected_ba, "t1");
    assert_eq!(content_ba, "fn a() { B }\nfn b() {}\n");
}

#[test]
fn quiesce_menahan_berkas_sama_dan_tidak_memblokir_berkas_lain() {
    let root = temp_root("quiesce");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join(FILE), TRUNK).unwrap();
    std::fs::write(root.join("src/other.rs"), "fn c() {}\n").unwrap();

    let mut pipe = CommitPipeline::new(&root, 1_000);

    // t1 mulai meng-hold FILE (quiesce).
    assert!(matches!(
        pipe.gate_mut().begin(FILE, "t1", 0),
        Begin::Acquired { .. }
    ));
    // Baca oleh agen lain pada FILE ditahan (belum melihat apa pun).
    assert_eq!(
        pipe.gate_mut().access(FILE, "t2", Access::Read, 1),
        AccessResult::Blocked
    );

    let mut store = BufferStore::new(root.join("buffers"), "ws", BufferConfig::default()).unwrap();
    let mut trunk = MapTrunk::new();
    trunk.insert(FILE, TRUNK.as_bytes());
    store.open("t2", &trunk).unwrap();
    store.begin_file("t2", FILE, TRUNK.as_bytes()).unwrap();

    // Commit t2 ke FILE yang sedang di-hold → Deferred, trunk tak tersentuh.
    let same = CommitRequest {
        ticket_id: "t2",
        path: FILE,
        base_trunk: TRUNK.as_bytes(),
        edits: vec![edit_b("t2")],
        committed_since_base: Vec::new(),
    };
    assert_eq!(
        pipe.commit(&mut store, &same, |_| Ok(()), 2).unwrap(),
        CommitOutcome::Deferred
    );
    assert_eq!(
        std::fs::read_to_string(root.join(FILE)).unwrap(),
        TRUNK,
        "trunk tidak setengah jadi saat hold"
    );

    // Commit tiket lain ke berkas berbeda tidak tertahan oleh hold FILE.
    let other_edit = {
        let base = "fn c() {}\n";
        let start = base.find("fn c() {}").unwrap();
        BlockEdit {
            ticket_id: "t3".into(),
            block: "fn::c".into(),
            start,
            end: start + "fn c() {}".len(),
            replacement: "fn c() { C }".into(),
        }
    };
    let other = CommitRequest {
        ticket_id: "t3",
        path: "src/other.rs",
        base_trunk: b"fn c() {}\n",
        edits: vec![other_edit],
        committed_since_base: Vec::new(),
    };
    assert!(matches!(
        pipe.commit(&mut store, &other, |_| Ok(()), 3).unwrap(),
        CommitOutcome::Published { .. }
    ));
    assert_eq!(
        std::fs::read_to_string(root.join("src/other.rs")).unwrap(),
        "fn c() { C }\n"
    );

    // t1 selesai: hold dilepas, akses tertahan dilanjutkan, t2 dipromosikan.
    let released = pipe.gate_mut().finish(FILE, "t1", 4);
    assert_eq!(released.resumed.len(), 1, "baca tertahan dilanjutkan");
    assert_eq!(released.promoted, Some("t2".to_string()));
    assert!(
        pipe.gate().is_held(FILE),
        "hold dialihkan ke commit yang menunggu"
    );

    let _ = std::fs::remove_dir_all(&root);
}
