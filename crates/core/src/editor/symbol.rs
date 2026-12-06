//! Symbol-based editing (T-2.6 replace/insert, T-2.7 rename/delete, F2d):
//! translates symbol operations into trunk-relative `BlockEdit`s consumed by
//! the stitcher/commit pipeline.
//!
//! Pure against the trunk AST (no I/O, no disk writes). Rebase/conflict
//! detection is handled by the stitcher. MVP note: reference search uses the
//! simple name; a qualified method symbol (`Type::method`) uses its last
//! segment.

use std::fmt;

use mcp_studio_ast_engine::{
    AstLanguage, Symbol, definition_name_range_in, find_references_in, list_symbols_in,
};

use super::stitcher::BlockEdit;

/// Insertion point relative to a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertPosition {
    Before,
    After,
}

/// Typed symbol-operation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolEditError {
    NotFound { symbol: String },
    Ambiguous { symbol: String, count: usize },
    ReferencesExist { symbol: String, count: usize },
    InvalidName { name: String },
    Ast(String),
}

impl fmt::Display for SymbolEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SymbolEditError::NotFound { symbol } => write!(f, "symbol '{symbol}' not found"),
            SymbolEditError::Ambiguous { symbol, count } => {
                write!(f, "symbol '{symbol}' is ambiguous ({count} definitions)")
            }
            SymbolEditError::ReferencesExist { symbol, count } => write!(
                f,
                "symbol '{symbol}' is still referenced {count} time(s); deletion requires explicit force"
            ),
            SymbolEditError::InvalidName { name } => {
                write!(f, "name '{name}' is not valid for rename")
            }
            SymbolEditError::Ast(m) => write!(f, "AST parse failed: {m}"),
        }
    }
}

impl std::error::Error for SymbolEditError {}

fn ast(e: mcp_studio_ast_engine::AstError) -> SymbolEditError {
    SymbolEditError::Ast(e.to_string())
}

/// Unit identity for the stitch contract block.
fn unit_key(name: &str) -> String {
    format!("sym::{name}")
}

/// Simple name for reference lookup (strips `Type::` qualification).
fn search_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// An exact-name symbol that is unique in the file for `lang`.
fn resolve_unique_in(
    trunk: &str,
    symbol: &str,
    lang: AstLanguage,
) -> Result<Symbol, SymbolEditError> {
    let matches: Vec<Symbol> = list_symbols_in(trunk, lang)
        .map_err(ast)?
        .into_iter()
        .filter(|s| s.name == symbol)
        .collect();
    match matches.len() {
        0 => Err(SymbolEditError::NotFound {
            symbol: symbol.to_string(),
        }),
        1 => matches.into_iter().next().ok_or(SymbolEditError::NotFound {
            symbol: symbol.to_string(),
        }),
        count => Err(SymbolEditError::Ambiguous {
            symbol: symbol.to_string(),
            count,
        }),
    }
}

fn is_identifier_in(s: &str, lang: AstLanguage) -> bool {
    let mut chars = s.chars();
    let first_ok = match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => true,
        Some('$')
            if matches!(
                lang,
                AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript
            ) =>
        {
            true
        }
        _ => false,
    };
    if !first_ok {
        return false;
    }
    chars.all(|c| {
        c.is_ascii_alphanumeric()
            || c == '_'
            || (c == '$'
                && matches!(
                    lang,
                    AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript
                ))
    })
}

fn is_keyword_in(s: &str, lang: AstLanguage) -> bool {
    match lang {
        AstLanguage::Rust => matches!(
            s,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
        ),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => matches!(
            s,
            "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "debugger"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "function"
                | "if"
                | "import"
                | "in"
                | "instanceof"
                | "interface"
                | "let"
                | "new"
                | "null"
                | "return"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "type"
                | "typeof"
                | "var"
                | "void"
                | "while"
                | "with"
                | "yield"
        ),
        AstLanguage::Python => matches!(
            s,
            "False"
                | "None"
                | "True"
                | "and"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "class"
                | "continue"
                | "def"
                | "del"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "from"
                | "global"
                | "if"
                | "import"
                | "in"
                | "is"
                | "lambda"
                | "nonlocal"
                | "not"
                | "or"
                | "pass"
                | "raise"
                | "return"
                | "try"
                | "while"
                | "with"
                | "yield"
        ),
        AstLanguage::Go => matches!(
            s,
            "break"
                | "case"
                | "chan"
                | "const"
                | "continue"
                | "default"
                | "defer"
                | "else"
                | "fallthrough"
                | "for"
                | "func"
                | "go"
                | "goto"
                | "if"
                | "import"
                | "interface"
                | "map"
                | "package"
                | "range"
                | "return"
                | "select"
                | "struct"
                | "switch"
                | "type"
                | "var"
        ),
        AstLanguage::GdScript => matches!(
            s,
            "and"
                | "as"
                | "assert"
                | "await"
                | "break"
                | "breakpoint"
                | "class"
                | "class_name"
                | "const"
                | "continue"
                | "elif"
                | "else"
                | "enum"
                | "extends"
                | "false"
                | "for"
                | "func"
                | "if"
                | "in"
                | "is"
                | "match"
                | "namespace"
                | "not"
                | "null"
                | "or"
                | "pass"
                | "preload"
                | "return"
                | "self"
                | "signal"
                | "static"
                | "super"
                | "true"
                | "var"
                | "void"
                | "while"
                | "yield"
        ),
    }
}

/// Replace the entire contents of Rust unit `symbol` with `new_content`.
pub fn plan_replace(
    trunk: &str,
    symbol: &str,
    new_content: &str,
    ticket: &str,
) -> Result<BlockEdit, SymbolEditError> {
    plan_replace_in(trunk, symbol, new_content, ticket, AstLanguage::Rust)
}

/// Replace the entire contents of unit `symbol` in `lang` with `new_content`.
pub fn plan_replace_in(
    trunk: &str,
    symbol: &str,
    new_content: &str,
    ticket: &str,
    lang: AstLanguage,
) -> Result<BlockEdit, SymbolEditError> {
    let def = resolve_unique_in(trunk, symbol, lang)?;
    Ok(BlockEdit {
        ticket_id: ticket.to_string(),
        block: unit_key(&def.name),
        start: def.range.start_byte,
        end: def.range.end_byte,
        replacement: new_content.to_string(),
    })
}

/// Insert `text` immediately before/after Rust unit `symbol`.
pub fn plan_insert(
    trunk: &str,
    symbol: &str,
    position: InsertPosition,
    text: &str,
    ticket: &str,
) -> Result<BlockEdit, SymbolEditError> {
    plan_insert_in(trunk, symbol, position, text, ticket, AstLanguage::Rust)
}

/// Insert `text` immediately before/after unit `symbol` in `lang`.
pub fn plan_insert_in(
    trunk: &str,
    symbol: &str,
    position: InsertPosition,
    text: &str,
    ticket: &str,
    lang: AstLanguage,
) -> Result<BlockEdit, SymbolEditError> {
    let def = resolve_unique_in(trunk, symbol, lang)?;
    let (offset, marker) = match position {
        InsertPosition::Before => (def.range.start_byte, "pre"),
        InsertPosition::After => (def.range.end_byte, "post"),
    };
    Ok(BlockEdit {
        ticket_id: ticket.to_string(),
        block: format!("{}#{marker}", unit_key(&def.name)),
        start: offset,
        end: offset,
        replacement: text.to_string(),
    })
}

/// Delete Rust unit `symbol`; rejected if still referenced unless `force` is set.
pub fn plan_delete(
    trunk: &str,
    symbol: &str,
    force: bool,
    ticket: &str,
) -> Result<BlockEdit, SymbolEditError> {
    plan_delete_in(trunk, symbol, force, ticket, AstLanguage::Rust)
}

/// Delete unit `symbol` in `lang`; rejected if still referenced unless `force` is set.
pub fn plan_delete_in(
    trunk: &str,
    symbol: &str,
    force: bool,
    ticket: &str,
    lang: AstLanguage,
) -> Result<BlockEdit, SymbolEditError> {
    let def = resolve_unique_in(trunk, symbol, lang)?;
    let refs = find_references_in(trunk, search_name(&def.name), lang).map_err(ast)?;
    if !refs.is_empty() && !force {
        return Err(SymbolEditError::ReferencesExist {
            symbol: symbol.to_string(),
            count: refs.len(),
        });
    }
    Ok(BlockEdit {
        ticket_id: ticket.to_string(),
        block: format!("{}#delete", unit_key(&def.name)),
        start: def.range.start_byte,
        end: def.range.end_byte,
        replacement: String::new(),
    })
}

/// Rename Rust definition `old` → `new` and update all of its references. Rejects
/// an invalid/keyword name or an ambiguous symbol.
pub fn plan_rename(
    trunk: &str,
    old: &str,
    new: &str,
    ticket: &str,
) -> Result<Vec<BlockEdit>, SymbolEditError> {
    plan_rename_in(trunk, old, new, ticket, AstLanguage::Rust)
}

/// Rename definition `old` → `new` in `lang` and update all of its references in the file.
pub fn plan_rename_in(
    trunk: &str,
    old: &str,
    new: &str,
    ticket: &str,
    lang: AstLanguage,
) -> Result<Vec<BlockEdit>, SymbolEditError> {
    if old == new || !is_identifier_in(new, lang) || is_keyword_in(new, lang) {
        return Err(SymbolEditError::InvalidName {
            name: new.to_string(),
        });
    }
    let def = resolve_unique_in(trunk, old, lang)?;
    let name_range = definition_name_range_in(trunk, old, lang)
        .map_err(ast)?
        .ok_or_else(|| SymbolEditError::NotFound {
            symbol: old.to_string(),
        })?;
    let refs = find_references_in(trunk, search_name(&def.name), lang).map_err(ast)?;

    let mut edits = Vec::with_capacity(1 + refs.len());
    edits.push(BlockEdit {
        ticket_id: ticket.to_string(),
        block: format!("{}#name", unit_key(&def.name)),
        start: name_range.start_byte,
        end: name_range.end_byte,
        replacement: new.to_string(),
    });
    for r in refs {
        edits.push(BlockEdit {
            ticket_id: ticket.to_string(),
            block: format!("ref::{}@{}", def.name, r.range.start_byte),
            start: r.range.start_byte,
            end: r.range.end_byte,
            replacement: new.to_string(),
        });
    }
    Ok(edits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::editor::stitcher::apply_edits;

    const TRUNK: &str =
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\nfn helper() {\n    let _ = add(1, 2);\n}\n";

    fn apply(trunk: &str, edits: &[BlockEdit]) -> String {
        String::from_utf8(apply_edits(trunk.as_bytes(), edits).unwrap()).unwrap()
    }

    #[test]
    fn replace_content_unit() {
        let new = "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }";
        let e = plan_replace(TRUNK, "add", new, "t1").unwrap();
        let out = apply(TRUNK, &[e]);
        assert!(out.contains(new));
        assert!(out.contains("fn helper()"), "other units are untouched");
    }

    #[test]
    fn insert_before_and_after() {
        let before =
            plan_insert(TRUNK, "add", InsertPosition::Before, "// header\n", "t1").unwrap();
        assert!(apply(TRUNK, &[before]).starts_with("// header\n"));

        let after = plan_insert(
            TRUNK,
            "helper",
            InsertPosition::After,
            "\nfn extra() {}\n",
            "t1",
        )
        .unwrap();
        let out = apply(TRUNK, &[after]);
        assert!(out.contains("fn extra() {}"));
        assert!(
            out.find("fn extra").unwrap() > out.find("fn helper").unwrap(),
            "extra inserted after helper"
        );
    }

    #[test]
    fn delete_rejected_while_still_in_use() {
        let err = plan_delete(TRUNK, "add", false, "t1").unwrap_err();
        assert!(matches!(
            err,
            SymbolEditError::ReferencesExist { count: 1, .. }
        ));

        // force → allowed.
        let e = plan_delete(TRUNK, "add", true, "t1").unwrap();
        let out = apply(TRUNK, &[e]);
        assert!(!out.contains("fn add"));

        // no references → allowed without force.
        let e = plan_delete(TRUNK, "helper", false, "t1").unwrap();
        assert!(!apply(TRUNK, &[e]).contains("fn helper"));
    }

    #[test]
    fn rename_updates_definition_and_references() {
        let edits = plan_rename(TRUNK, "add", "plus", "t1").unwrap();
        assert_eq!(edits.len(), 2, "name + 1 reference");
        let out = apply(TRUNK, &edits);
        assert!(out.contains("fn plus(a: i32, b: i32)"));
        assert!(out.contains("plus(1, 2)"));
        assert!(!out.contains("add"));
    }

    #[test]
    fn rename_rejects_ambiguous_and_invalid_name() {
        let dup = "fn dup() {}\nfn dup() {}\n";
        let err = plan_rename(dup, "dup", "x", "t1").unwrap_err();
        assert!(matches!(err, SymbolEditError::Ambiguous { count: 2, .. }));

        assert!(matches!(
            plan_rename(TRUNK, "add", "1bad", "t1").unwrap_err(),
            SymbolEditError::InvalidName { .. }
        ));
        assert!(matches!(
            plan_rename(TRUNK, "add", "fn", "t1").unwrap_err(),
            SymbolEditError::InvalidName { .. }
        ));
        assert!(matches!(
            plan_rename(TRUNK, "add", "add", "t1").unwrap_err(),
            SymbolEditError::InvalidName { .. }
        ));
    }

    #[test]
    fn symbol_not_found() {
        assert!(matches!(
            plan_replace(TRUNK, "missing", "x", "t1").unwrap_err(),
            SymbolEditError::NotFound { .. }
        ));
    }
}
