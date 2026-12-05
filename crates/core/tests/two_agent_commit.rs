//! Gate G2c (F2c): determinism for two agents on one file.
//!
//! Proves F2c exit criteria end-to-end through the editor's public API:
//! - different symbols in the same file merge correctly;
//! - same symbol is rejected (first-committer-wins + rebase delta);
//! - trunk is never half-written (reads held during quiesce);
//! - a commit on another file is not blocked;
//! - result does not depend on commit order and replay is deterministic.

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

/// Unit edit against `TRUNK` (same base for all tickets).
fn edit(ticket: &str, block: &str, old: &str, new: &str) -> BlockEdit {
    let start = TRUNK.find(old).expect("old text exists in trunk");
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

/// Environment for one scenario: project on disk + two ticket buffers + pipeline.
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

/// Different-symbol scenario: final result must contain both changes.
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
fn two_agents_different_symbols_merged_and_order_independent() {
    let ab = run_disjoint(["t1", "t2"]);
    let ba = run_disjoint(["t2", "t1"]);
    assert_eq!(ab, "fn a() { A }\nfn b() { B }\n");
    assert_eq!(ab, ba, "result does not depend on commit order");
}

#[test]
fn deterministic_replay_hundred_times() {
    let expected = "fn a() { A }\nfn b() { B }\n";
    for _ in 0..100 {
        assert_eq!(run_disjoint(["t1", "t2"]), expected);
        assert_eq!(run_disjoint(["t2", "t1"]), expected);
    }
}

/// Same-symbol scenario result: (final content, winner, rejected, delta).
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
            other => panic!("unexpected result: {other:?}"),
        }
    }
    (env.read(), winner, rejected, delta)
}

#[test]
fn same_symbol_first_committer_wins_with_delta() {
    let (content_ab, winner_ab, rejected_ab, delta_ab) = run_same(["t1", "t2"]);
    assert_eq!(winner_ab, "t1", "first commit wins");
    assert_eq!(rejected_ab, "t2", "the second was rejected");
    assert_eq!(
        content_ab, "fn a() { A }\nfn b() {}\n",
        "only the first commit entered trunk"
    );
    assert!(
        delta_ab.contains("fn a() { A }") && delta_ab.contains("fn a() { B }"),
        "delta contains both what entered and what was rejected"
    );

    // Order reversed → the winner changes too, still deterministic.
    let (content_ba, winner_ba, rejected_ba, _) = run_same(["t2", "t1"]);
    assert_eq!(winner_ba, "t2");
    assert_eq!(rejected_ba, "t1");
    assert_eq!(content_ba, "fn a() { B }\nfn b() {}\n");
}

#[test]
fn quiesce_holds_same_file_and_does_not_block_other_files() {
    let root = temp_root("quiesce");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join(FILE), TRUNK).unwrap();
    std::fs::write(root.join("src/other.rs"), "fn c() {}\n").unwrap();

    let mut pipe = CommitPipeline::new(&root, 1_000);

    // t1 starts holding FILE (quiesce).
    assert!(matches!(
        pipe.gate_mut().begin(FILE, "t1", 0),
        Begin::Acquired { .. }
    ));
    // Reads by other agents on FILE are held (they see nothing yet).
    assert_eq!(
        pipe.gate_mut().access(FILE, "t2", Access::Read, 1),
        AccessResult::Blocked
    );

    let mut store = BufferStore::new(root.join("buffers"), "ws", BufferConfig::default()).unwrap();
    let mut trunk = MapTrunk::new();
    trunk.insert(FILE, TRUNK.as_bytes());
    store.open("t2", &trunk).unwrap();
    store.begin_file("t2", FILE, TRUNK.as_bytes()).unwrap();

    // Commit t2 to the held FILE → Deferred, trunk untouched.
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
        "trunk is not half-done during hold"
    );

    // Committing other tickets to different files is not blocked by the FILE hold.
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

    // t1 finishes: hold released, held access resumed, t2 promoted.
    let released = pipe.gate_mut().finish(FILE, "t1", 4);
    assert_eq!(released.resumed.len(), 1, "held read resumed");
    assert_eq!(released.promoted, Some("t2".to_string()));
    assert!(
        pipe.gate().is_held(FILE),
        "hold transferred to the waiting commit"
    );

    let _ = std::fs::remove_dir_all(&root);
}
