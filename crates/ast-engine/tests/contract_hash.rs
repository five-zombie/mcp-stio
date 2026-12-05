//! `public_contract_hash` (D24 #3): internal refactors do not affect the hash,
//! public-surface changes do.

use mcp_studio_ast_engine::{ContractHash, public_contract_hash, public_contract_hash_detail};

const BASE: &str = r#"
pub struct Point {
    pub x: i32,
    y: i32,
}

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

fn internal(a: f64) -> f64 {
    a * 2.0
}

pub trait Shape {
    fn area(&self) -> f64;
    fn name(&self) -> String;
}
"#;

fn hash(src: &str, symbol: &str) -> Option<String> {
    public_contract_hash(src, symbol).expect("parse")
}

#[test]
fn private_and_missing_symbols_have_no_public_contract() {
    assert_eq!(hash(BASE, "internal"), None);
    assert_eq!(hash(BASE, "does_not_exist"), None);
}

#[test]
fn detail_distinguishes_public_private_and_missing() {
    assert!(matches!(
        public_contract_hash_detail(BASE, "add").unwrap(),
        ContractHash::Public(_)
    ));
    assert_eq!(
        public_contract_hash_detail(BASE, "internal").unwrap(),
        ContractHash::NonPublic
    );
    assert_eq!(
        public_contract_hash_detail(BASE, "does_not_exist").unwrap(),
        ContractHash::NotFound
    );
}

#[test]
fn internal_refactor_keeps_hash() {
    let base = hash(BASE, "add").expect("add pub");

    // Rename parameters + change the body; the public surface stays identical.
    let refactored = BASE.replace(
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}",
        "pub fn add(first: i32, second: i32) -> i32 {\n    first + second + 1\n}",
    );
    assert_eq!(hash(&refactored, "add"), Some(base));
}

#[test]
fn signature_change_changes_hash() {
    let base = hash(BASE, "add").expect("add pub");

    let diff_param = BASE.replace("pub fn add(a: i32, b: i32)", "pub fn add(a: i64, b: i32)");
    assert_ne!(hash(&diff_param, "add"), Some(base.clone()));

    let diff_return = BASE.replace(
        "pub fn add(a: i32, b: i32) -> i32",
        "pub fn add(a: i32, b: i32) -> i64",
    );
    assert_ne!(hash(&diff_return, "add"), Some(base.clone()));

    let extra_param = BASE.replace(
        "pub fn add(a: i32, b: i32)",
        "pub fn add(a: i32, b: i32, c: i32)",
    );
    assert_ne!(hash(&extra_param, "add"), Some(base));
}

#[test]
fn struct_hash_ignores_private_fields_but_not_public_ones() {
    let base = hash(BASE, "Point").expect("Point pub");

    // Change a private field type → no change.
    let private_change = BASE.replace("    y: i32,\n", "    y: i64,\n");
    assert_eq!(hash(&private_change, "Point"), Some(base.clone()));

    // Change a public field type → changes.
    let public_change = BASE.replace("    pub x: i32,\n", "    pub x: i64,\n");
    assert_ne!(hash(&public_change, "Point"), Some(base.clone()));

    // Add a public field → changes.
    let add_public = BASE.replace("    y: i32,\n", "    y: i32,\n    pub z: bool,\n");
    assert_ne!(hash(&add_public, "Point"), Some(base));
}

#[test]
fn tuple_struct_public_fields_affect_the_contract() {
    let base = "pub struct Pair(pub i32, pub bool);\n";
    let changed = "pub struct Pair(pub i64, pub bool);\n";
    let more = "pub struct Pair(pub i32, pub bool, pub char);\n";
    let base_hash = hash(base, "Pair").expect("Pair pub");
    assert_ne!(hash(changed, "Pair"), Some(base_hash.clone()));
    assert_ne!(hash(more, "Pair"), Some(base_hash));
}

#[test]
fn tuple_struct_private_fields_do_not_affect_the_contract() {
    let base = "pub struct Pair(i32, bool);\n";
    let changed = "pub struct Pair(i64, bool);\n";
    assert_eq!(hash(base, "Pair"), hash(changed, "Pair"));
}

#[test]
fn trait_methods_are_part_of_the_contract() {
    let base = hash(BASE, "Shape").expect("Shape pub");
    let changed = BASE.replace("fn name(&self) -> String;", "fn name(&self) -> &str;");
    assert_ne!(hash(&changed, "Shape"), Some(base));
}

#[test]
fn removing_visibility_removes_the_public_contract() {
    let base = hash(BASE, "add").expect("add pub");
    assert!(base.len() == 64, "sha256 hex");
    let privatized = BASE.replace("pub fn add(", "fn add(");
    assert_eq!(hash(&privatized, "add"), None);
}
