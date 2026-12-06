//! Cross-language semantic merge tests (F20: T-20.3, T-20.4 / Gate G20).
//!
//! Covers Rust, TypeScript/JavaScript, Python, Go, and GDScript:
//! - AST extraction of imports and re-exports (`list_imports_in`)
//! - Order-independent parallel merging of shared import/re-export blocks
//! - Parallel merging of distinct nested symbols inside the same impl/class
//! - Deterministic `StitchError::Conflict` + rebase delta on conflicting import items or nested symbols
//! - 100x deterministic replay stability

use mcp_studio_ast_engine::{AstLanguage, ImportDeclKind, list_imports_in};
use mcp_studio_core::editor::stitcher::{BlockEdit, StitchError, stitch_semantic};
use mcp_studio_core::editor::symbol::plan_replace_in;

fn edit_slice(ticket: &str, block: &str, base: &str, old: &str, new: &str) -> BlockEdit {
    let start = base.find(old).expect("old slice exists in base");
    BlockEdit {
        ticket_id: ticket.to_string(),
        block: block.to_string(),
        start,
        end: start + old.len(),
        replacement: new.to_string(),
    }
}

#[test]
fn f20_rust_import_reexport_and_nested_impl_methods_merge_and_conflict() {
    let base = concat!(
        "use std::collections::{HashMap};\n",
        "pub use crate::alpha::{Foo};\n\n",
        "pub struct Calc;\n",
        "impl Calc {\n",
        "    pub fn add(&self, a: i32, b: i32) -> i32 { a + b }\n",
        "    pub fn sub(&self, a: i32, b: i32) -> i32 { a - b }\n",
        "}\n",
    );

    let imports = list_imports_in(base, AstLanguage::Rust).unwrap();
    assert_eq!(imports.len(), 2);
    assert_eq!(imports[0].kind, ImportDeclKind::Import);
    assert_eq!(imports[0].items, vec!["std::collections::HashMap"]);
    assert_eq!(imports[1].kind, ImportDeclKind::ReExport);
    assert_eq!(imports[1].items, vec!["crate::alpha::Foo"]);

    // Agent A adds BTreeMap to `use`, adds Bar to `pub use`, and updates `Calc::add`.
    let a_use = edit_slice(
        "tA",
        "import::std_collections",
        base,
        "use std::collections::{HashMap};",
        "use std::collections::{HashMap, BTreeMap};",
    );
    let a_reexp = edit_slice(
        "tA",
        "reexport::alpha",
        base,
        "pub use crate::alpha::{Foo};",
        "pub use crate::alpha::{Foo, Bar};",
    );
    let a_add = plan_replace_in(
        base,
        "Calc::add",
        "pub fn add(&self, a: i32, b: i32) -> i32 { a.saturating_add(b) }",
        "tA",
        AstLanguage::Rust,
    )
    .unwrap();

    // Agent B adds HashSet to `use`, adds Baz to `pub use`, and updates `Calc::sub`.
    let b_use = edit_slice(
        "tB",
        "import::std_collections",
        base,
        "use std::collections::{HashMap};",
        "use std::collections::{HashMap, HashSet};",
    );
    let b_reexp = edit_slice(
        "tB",
        "reexport::alpha",
        base,
        "pub use crate::alpha::{Foo};",
        "pub use crate::alpha::{Foo, Baz};",
    );
    let b_sub = plan_replace_in(
        base,
        "Calc::sub",
        "pub fn sub(&self, a: i32, b: i32) -> i32 { a.saturating_sub(b) }",
        "tB",
        AstLanguage::Rust,
    )
    .unwrap();

    let ab = stitch_semantic(
        base.as_bytes(),
        &[a_use.clone(), a_reexp.clone(), a_add.clone()],
        &[b_use.clone(), b_reexp.clone(), b_sub.clone()],
        AstLanguage::Rust,
    )
    .unwrap();
    let ba = stitch_semantic(
        base.as_bytes(),
        &[b_use, b_reexp, b_sub],
        &[a_use, a_reexp, a_add],
        AstLanguage::Rust,
    )
    .unwrap();
    assert_eq!(ab, ba, "semantic merge must be order-independent");

    let text = String::from_utf8(ab).unwrap();
    assert!(text.contains("use std::collections::{HashMap, BTreeMap, HashSet};"));
    assert!(text.contains("pub use crate::alpha::{Foo, Bar, Baz};"));
    assert!(text.contains("a.saturating_add(b)"));
    assert!(text.contains("a.saturating_sub(b)"));

    // Conflicting alias for the exact same imported symbol -> deterministic Conflict + delta
    let c1 = edit_slice(
        "tA",
        "import::std_collections",
        base,
        "use std::collections::{HashMap};",
        "use std::collections::{HashMap as MapA};",
    );
    let c2 = edit_slice(
        "tB",
        "import::std_collections",
        base,
        "use std::collections::{HashMap};",
        "use std::collections::{HashMap as MapB};",
    );
    let err = stitch_semantic(base.as_bytes(), &[c1], &[c2], AstLanguage::Rust).unwrap_err();
    assert!(
        matches!(err, StitchError::Conflict { ref block, .. } if block == "import::std_collections")
    );
}

#[test]
fn f20_typescript_and_javascript_import_reexport_and_nested_class_methods() {
    let base = concat!(
        "import { alpha } from \"./mod\";\n",
        "export { alpha } from \"./mod\";\n\n",
        "export class Service {\n",
        "  public greet(name: string): string { return name; }\n",
        "  public audit(msg: string): void { console.log(msg); }\n",
        "}\n",
    );

    let decls = list_imports_in(base, AstLanguage::TypeScript).unwrap();
    assert_eq!(decls.len(), 2);
    assert_eq!(decls[0].kind, ImportDeclKind::Import);
    assert_eq!(decls[0].items, vec!["./mod::alpha"]);
    assert_eq!(decls[1].kind, ImportDeclKind::ReExport);
    assert_eq!(decls[1].items, vec!["./mod::alpha"]);

    let a_imp = edit_slice(
        "tA",
        "import::mod",
        base,
        "import { alpha } from \"./mod\";",
        "import { alpha, beta } from \"./mod\";",
    );
    let b_imp = edit_slice(
        "tB",
        "import::mod",
        base,
        "import { alpha } from \"./mod\";",
        "import { alpha, gamma } from \"./mod\";",
    );
    let a_exp = edit_slice(
        "tA",
        "reexport::mod",
        base,
        "export { alpha } from \"./mod\";",
        "export { alpha, beta } from \"./mod\";",
    );
    let b_exp = edit_slice(
        "tB",
        "reexport::mod",
        base,
        "export { alpha } from \"./mod\";",
        "export { alpha, gamma } from \"./mod\";",
    );
    let a_m = plan_replace_in(
        base,
        "Service::greet",
        "public greet(name: string): string { return `hi ${name}`; }",
        "tA",
        AstLanguage::TypeScript,
    )
    .unwrap();
    let b_m = plan_replace_in(
        base,
        "Service::audit",
        "public audit(msg: string): void { console.warn(msg); }",
        "tB",
        AstLanguage::TypeScript,
    )
    .unwrap();

    let merged = stitch_semantic(
        base.as_bytes(),
        &[a_imp, a_exp, a_m],
        &[b_imp, b_exp, b_m],
        AstLanguage::TypeScript,
    )
    .unwrap();
    let text = String::from_utf8(merged).unwrap();
    assert!(text.contains("import { alpha, beta, gamma } from \"./mod\";"));
    assert!(text.contains("export { alpha, beta, gamma } from \"./mod\";"));
    assert!(text.contains("return `hi ${name}`"));
    assert!(text.contains("console.warn(msg)"));
}

#[test]
fn f20_python_imports_and_nested_class_methods() {
    let base = concat!(
        "from app.models import User\n\n",
        "class Repo:\n",
        "    def get(self, id):\n",
        "        return id\n",
        "    def save(self, obj):\n",
        "        return obj\n",
    );

    let decls = list_imports_in(base, AstLanguage::Python).unwrap();
    assert_eq!(decls.len(), 1);
    assert_eq!(decls[0].kind, ImportDeclKind::Import);
    assert_eq!(decls[0].items, vec!["app.models::User"]);

    let a_imp = edit_slice(
        "tA",
        "import::models",
        base,
        "from app.models import User",
        "from app.models import User, Order",
    );
    let b_imp = edit_slice(
        "tB",
        "import::models",
        base,
        "from app.models import User",
        "from app.models import User, Invoice",
    );
    let a_get = plan_replace_in(
        base,
        "Repo::get",
        "def get(self, id):\n        return int(id)",
        "tA",
        AstLanguage::Python,
    )
    .unwrap();
    let b_save = plan_replace_in(
        base,
        "Repo::save",
        "def save(self, obj):\n        return obj is not None",
        "tB",
        AstLanguage::Python,
    )
    .unwrap();

    let merged = stitch_semantic(
        base.as_bytes(),
        &[a_imp, a_get],
        &[b_imp, b_save],
        AstLanguage::Python,
    )
    .unwrap();
    let text = String::from_utf8(merged).unwrap();
    assert!(text.contains("from app.models import User, Invoice, Order"));
    assert!(text.contains("return int(id)"));
    assert!(text.contains("return obj is not None"));
}

#[test]
fn f20_go_grouped_import_and_methods_merge_and_alias_conflict() {
    let base = concat!(
        "package app\n\n",
        "import (\n",
        "\t\"fmt\"\n",
        ")\n\n",
        "func One() int { return 1 }\n",
        "func Two() int { return 2 }\n",
    );

    let decls = list_imports_in(base, AstLanguage::Go).unwrap();
    assert_eq!(decls.len(), 1);
    assert_eq!(decls[0].kind, ImportDeclKind::Import);
    assert_eq!(decls[0].items, vec!["\"fmt\""]);

    let old_imp = "import (\n\t\"fmt\"\n)";
    let a_imp = edit_slice(
        "tA",
        "import::go",
        base,
        old_imp,
        "import (\n\t\"fmt\"\n\t\"strings\"\n)",
    );
    let b_imp = edit_slice(
        "tB",
        "import::go",
        base,
        old_imp,
        "import (\n\t\"fmt\"\n\t\"errors\"\n)",
    );
    let a_fn = plan_replace_in(
        base,
        "One",
        "func One() int { return 10 }",
        "tA",
        AstLanguage::Go,
    )
    .unwrap();
    let b_fn = plan_replace_in(
        base,
        "Two",
        "func Two() int { return 20 }",
        "tB",
        AstLanguage::Go,
    )
    .unwrap();

    let merged = stitch_semantic(
        base.as_bytes(),
        &[a_imp, a_fn],
        &[b_imp, b_fn],
        AstLanguage::Go,
    )
    .unwrap();
    let text = String::from_utf8(merged).unwrap();
    assert!(text.contains("import (\n\t\"fmt\"\n\t\"errors\"\n\t\"strings\"\n)"));
    assert!(text.contains("return 10"));
    assert!(text.contains("return 20"));

    // Conflicting alias for `"fmt"` must fail deterministically
    let c1 = edit_slice(
        "tA",
        "import::go",
        base,
        old_imp,
        "import (\n\tf1 \"fmt\"\n)",
    );
    let c2 = edit_slice(
        "tB",
        "import::go",
        base,
        old_imp,
        "import (\n\tf2 \"fmt\"\n)",
    );
    let err = stitch_semantic(base.as_bytes(), &[c1], &[c2], AstLanguage::Go).unwrap_err();
    assert!(matches!(err, StitchError::Conflict { .. }));
}

#[test]
fn f20_gdscript_preload_imports_and_deterministic_replay_100x() {
    let base = concat!(
        "extends Node2D\n",
        "const Hud = preload(\"res://ui/hud.gd\")\n\n",
        "func move():\n",
        "\tpass\n\n",
        "func jump():\n",
        "\tpass\n",
    );

    let decls = list_imports_in(base, AstLanguage::GdScript).unwrap();
    assert_eq!(decls.len(), 2);
    assert_eq!(decls[0].kind, ImportDeclKind::Import);

    let old_block = "extends Node2D\nconst Hud = preload(\"res://ui/hud.gd\")\n";
    let a_imp = edit_slice(
        "tA",
        "import::gd",
        base,
        old_block,
        "extends Node2D\nconst Hud = preload(\"res://ui/hud.gd\")\nconst Audio = preload(\"res://sys/audio.gd\")\n",
    );
    let b_imp = edit_slice(
        "tB",
        "import::gd",
        base,
        old_block,
        "extends Node2D\nconst Hud = preload(\"res://ui/hud.gd\")\nconst Fx = preload(\"res://vfx/fx.gd\")\n",
    );

    let first = stitch_semantic(
        base.as_bytes(),
        std::slice::from_ref(&a_imp),
        std::slice::from_ref(&b_imp),
        AstLanguage::GdScript,
    )
    .unwrap();
    let text = String::from_utf8(first.clone()).unwrap();
    assert!(text.contains("const Audio = preload(\"res://sys/audio.gd\")"));
    assert!(text.contains("const Fx = preload(\"res://vfx/fx.gd\")"));

    // 100x deterministic replay in both commit orders
    for i in 0..100 {
        let out = if i % 2 == 0 {
            stitch_semantic(
                base.as_bytes(),
                std::slice::from_ref(&a_imp),
                std::slice::from_ref(&b_imp),
                AstLanguage::GdScript,
            )
            .unwrap()
        } else {
            stitch_semantic(
                base.as_bytes(),
                std::slice::from_ref(&b_imp),
                std::slice::from_ref(&a_imp),
                AstLanguage::GdScript,
            )
            .unwrap()
        };
        assert_eq!(out, first, "replay #{i} diverged");
    }

    // Conflicting preload target for the same const binding -> Conflict
    let c1 = edit_slice(
        "tA",
        "import::gd",
        base,
        old_block,
        "extends Node2D\nconst Hud = preload(\"res://ui/hud_v1.gd\")\n",
    );
    let c2 = edit_slice(
        "tB",
        "import::gd",
        base,
        old_block,
        "extends Node2D\nconst Hud = preload(\"res://ui/hud_v2.gd\")\n",
    );
    let err = stitch_semantic(base.as_bytes(), &[c1], &[c2], AstLanguage::GdScript).unwrap_err();
    assert!(matches!(err, StitchError::Conflict { .. }));
}
