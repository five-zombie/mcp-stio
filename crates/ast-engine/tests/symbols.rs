//! Symbol extraction + references + AST boundaries (Rust grammar).

use mcp_studio_ast_engine::{SymbolKind, SymbolSource, TreeSitterSource};

const FIXTURE: &str = r#"
pub const X: i32 = 3;

pub struct Point {
    pub x: i32,
    y: i32,
}

impl Point {
    pub fn init(x: i32, y: i32) -> Self {
        Point { x, y }
    }

    fn helper(&self) {}
}

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

fn internal(a: f64) -> f64 {
    a * 2.0
}

pub enum Color {
    Red,
    Green,
    Blue,
}

pub mod utils {
    pub fn util() {}
}

pub trait Shape {
    fn area(&self) -> f64;
}
"#;

#[test]
fn lists_top_level_and_method_symbols() {
    let src = TreeSitterSource::new();
    let names: Vec<String> = src
        .list_symbols(FIXTURE)
        .expect("parse")
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(
        names,
        vec![
            "Point",
            "Point::init",
            "Point::helper",
            "add",
            "internal",
            "Color",
            "utils",
            "Shape",
        ]
    );
}

#[test]
fn classifies_kind_and_visibility() {
    let src = TreeSitterSource::new();
    let symbols = src.list_symbols(FIXTURE).expect("parse");
    let get = |name: &str| {
        symbols
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("symbol {name} not found"))
    };

    assert_eq!(get("Point").kind, SymbolKind::Struct);
    assert!(get("Point").is_public);
    assert_eq!(get("Point::init").kind, SymbolKind::Function);
    assert!(get("Point::init").is_public);
    assert!(!get("Point::helper").is_public);
    assert_eq!(get("add").kind, SymbolKind::Function);
    assert!(get("add").is_public);
    assert!(!get("internal").is_public);
    assert_eq!(get("Color").kind, SymbolKind::Enum);
    assert_eq!(get("utils").kind, SymbolKind::Module);
    assert_eq!(get("Shape").kind, SymbolKind::Trait);
}

#[test]
fn finds_definition_by_name() {
    let src = TreeSitterSource::new();
    let found = src.find_definition(FIXTURE, "add").expect("parse");
    assert_eq!(found.map(|s| s.name), Some("add".to_string()));
    assert!(
        src.find_definition(FIXTURE, "missing")
            .expect("parse")
            .is_none()
    );
}

#[test]
fn references_exclude_the_definition() {
    let src = TreeSitterSource::new();
    // `add` is not used anywhere → zero references (the definition is not counted).
    assert!(
        src.find_references(FIXTURE, "add")
            .expect("parse")
            .is_empty()
    );

    // `Point` is used in `impl Point` and `Point { .. }` → two references.
    let refs = src.find_references(FIXTURE, "Point").expect("parse");
    assert_eq!(refs.len(), 2, "refs={refs:?}");
}

#[test]
fn finds_enclosing_symbol() {
    let src = TreeSitterSource::new();
    let offset = FIXTURE.find("a + b").expect("body add");
    let sym = src.enclosing_symbol(FIXTURE, offset).expect("parse");
    assert_eq!(sym.map(|s| s.name), Some("add".to_string()));

    let init_offset = FIXTURE.find("Point { x, y }").expect("body init");
    let sym = src.enclosing_symbol(FIXTURE, init_offset).expect("parse");
    assert_eq!(sym.map(|s| s.name), Some("Point::init".to_string()));
}

#[test]
fn ast_boundaries_cover_top_level_items() {
    let src = TreeSitterSource::new();
    let boundaries = src.ast_boundaries(FIXTURE).expect("parse");
    // X, Point, impl, add, internal, Color, utils, Shape.
    assert_eq!(boundaries.len(), 8);
    let first = &FIXTURE[boundaries[0].start_byte..boundaries[0].end_byte];
    assert!(first.starts_with("pub const X"));
}
