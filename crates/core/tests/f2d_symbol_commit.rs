//! F2d end-to-end: preflight commit (T-2.4) + symbol editing (T-2.6/T-2.7)
//! melewati `CommitPipeline` sungguhan.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_studio_core::editor::buffer::{BufferConfig, BufferStore, MapTrunk};
use mcp_studio_core::editor::commit::{CommitError, CommitOutcome, CommitPipeline, CommitRequest};
use mcp_studio_core::editor::preflight::syntax_preflight;
use mcp_studio_core::editor::stitcher::BlockEdit;
use mcp_studio_core::editor::symbol::{
    InsertPosition, SymbolEditError, plan_delete, plan_insert, plan_rename, plan_replace,
};

const TRUNK: &str =
    "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\nfn helper() {\n    let _ = add(1, 2);\n}\n";
const FILE: &str = "src/lib.rs";

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("mcp-f2d-{tag}-{}-{nanos}", std::process::id()))
}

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
        store.open("t1", &trunk).unwrap();
        store.begin_file("t1", FILE, TRUNK.as_bytes()).unwrap();

        let pipe = CommitPipeline::new(root.clone(), 1_000);
        Env { root, store, pipe }
    }

    fn commit_edits(&mut self, edits: Vec<BlockEdit>) -> Result<CommitOutcome, CommitError> {
        let req = CommitRequest {
            ticket_id: "t1",
            path: FILE,
            base_trunk: TRUNK.as_bytes(),
            edits,
            committed_since_base: Vec::new(),
        };
        // Real preflight: check Rust syntax before writing trunk.
        self.pipe.commit(&mut self.store, &req, syntax_preflight, 0)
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

#[test]
fn preflight_rejects_corrupt_code_and_trunk_intact() {
    let mut env = Env::new("preflight");
    let bad = "pub fn add(a: i32, b: i32) -> i32 { a + }";
    let e = plan_replace(TRUNK, "add", bad, "t1").unwrap();

    let err = env.commit_edits(vec![e]).unwrap_err();
    assert!(matches!(err, CommitError::Preflight(_)));
    assert_eq!(env.read(), TRUNK, "invalid code does not enter trunk");
    assert!(
        env.store.paths("t1").is_ok(),
        "buffer stays alive for fixing"
    );
}

#[test]
fn valid_replace_commit_passes_preflight() {
    let mut env = Env::new("replace");
    let new = "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }";
    let e = plan_replace(TRUNK, "add", new, "t1").unwrap();

    assert!(matches!(
        env.commit_edits(vec![e]).unwrap(),
        CommitOutcome::Published { .. }
    ));
    let out = env.read();
    assert!(out.contains(new));
    assert!(out.contains("fn helper()"), "other units untouched");
}

#[test]
fn rename_updates_definition_and_references_atomic() {
    let mut env = Env::new("rename");
    let edits = plan_rename(TRUNK, "add", "plus", "t1").unwrap();
    assert_eq!(edits.len(), 2, "definition name + 1 reference");

    assert!(matches!(
        env.commit_edits(edits).unwrap(),
        CommitOutcome::Published { .. }
    ));
    let out = env.read();
    assert!(out.contains("fn plus(a: i32, b: i32)"));
    assert!(out.contains("plus(1, 2)"));
    assert!(!out.contains("add"));
}

#[test]
fn delete_rejected_while_still_referenced() {
    let err = plan_delete(TRUNK, "add", false, "t1").unwrap_err();
    assert!(matches!(
        err,
        SymbolEditError::ReferencesExist { count: 1, .. }
    ));
}

#[test]
fn insert_before_symbol_then_commit() {
    let mut env = Env::new("insert");
    let e = plan_insert(TRUNK, "helper", InsertPosition::Before, "// ====\n", "t1").unwrap();

    assert!(matches!(
        env.commit_edits(vec![e]).unwrap(),
        CommitOutcome::Published { .. }
    ));
    assert!(env.read().contains("// ====\nfn helper()"));
}
