//! Commit-time public-contract and dangling-module verification for active parallel
//! tickets (`AUD-D40-09`, `FR-18.10`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use mcp_studio_ast_engine::{
    AstLanguage, ContractHash, ImportDeclKind, list_imports_in, public_contract_hash_detail_in,
};
use mcp_studio_core::editor::stitcher::BlockEdit;

use super::types::{RequiredPublicSymbol, TicketBufferSession};

type Prevalidated<'a> = &'a [(String, TicketBufferSession, Vec<BlockEdit>, Vec<u8>)];

fn normalize_rel_path(raw: &str) -> Option<String> {
    let normalized = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn normalize_joined(base_dir: &str, rel: &str) -> Option<String> {
    let combined = if base_dir.is_empty() {
        rel.to_string()
    } else if rel.is_empty() {
        base_dir.to_string()
    } else {
        format!("{base_dir}/{rel}")
    };
    normalize_rel_path(&combined)
}

fn parent_dir(rel_path: &str) -> String {
    rel_path
        .rsplit_once('/')
        .map(|(parent, _)| parent.to_string())
        .unwrap_or_default()
}

fn file_stem(rel_path: &str) -> &str {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(name)
}

fn is_rust_module_root(stem: &str) -> bool {
    matches!(stem, "lib" | "main" | "mod" | "build")
}

fn is_ident(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

struct StagedView<'a> {
    project_dir: &'a Path,
    staged: BTreeMap<String, &'a [u8]>,
    deleted: BTreeSet<String>,
}

impl<'a> StagedView<'a> {
    fn new(
        project_dir: &'a Path,
        prevalidated: Prevalidated<'a>,
        whole_file_deletes: &[String],
    ) -> Self {
        let mut staged = BTreeMap::new();
        for (path, _, _, bytes) in prevalidated {
            if let Some(norm) = normalize_rel_path(path) {
                staged.insert(norm, bytes.as_slice());
            }
        }
        let mut deleted = BTreeSet::new();
        for path in whole_file_deletes {
            if let Some(norm) = normalize_rel_path(path) {
                deleted.insert(norm);
            }
        }
        Self {
            project_dir,
            staged,
            deleted,
        }
    }

    fn exists(&self, rel_path: &str) -> bool {
        let Some(norm) = normalize_rel_path(rel_path) else {
            return false;
        };
        if self.deleted.contains(&norm) {
            return false;
        }
        if self.staged.contains_key(&norm) {
            return true;
        }
        self.project_dir.join(&norm).is_file()
    }

    fn read_text(&self, rel_path: &str) -> Result<Option<String>, String> {
        let Some(norm) = normalize_rel_path(rel_path) else {
            return Ok(None);
        };
        if self.deleted.contains(&norm) {
            return Ok(None);
        }
        if let Some(bytes) = self.staged.get(&norm) {
            return std::str::from_utf8(bytes)
                .map(|s| Some(s.to_string()))
                .map_err(|_| format!("file '{norm}' is not valid UTF-8"));
        }
        let abs = self.project_dir.join(&norm);
        match fs::read_to_string(&abs) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("failed reading '{norm}': {e}")),
        }
    }

    fn all_rust_files(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![self.project_dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if ft.is_dir() {
                    if name_str.starts_with('.')
                        || matches!(name_str.as_ref(), "target" | "node_modules")
                    {
                        continue;
                    }
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                if let Ok(rel) = path.strip_prefix(self.project_dir)
                    && let Some(norm) = normalize_rel_path(&rel.to_string_lossy())
                {
                    out.push(norm);
                }
            }
        }
        for path in self.staged.keys() {
            if path.ends_with(".rs")
                && !self.deleted.contains(path)
                && !out.iter().any(|p| p == path)
            {
                out.push(path.clone());
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

fn dangling_delete_reference(content: &str, stem: &str) -> Option<(usize, String)> {
    let mod_decl = format!("mod {stem};");
    let pub_mod_decl = format!("pub mod {stem};");
    let crate_use = format!("crate::{stem}");
    let nested_use = format!("::{stem}::");
    let nested_use_end = format!("::{stem};");
    for (idx, line) in content.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.contains(&mod_decl)
            || code.contains(&pub_mod_decl)
            || code.contains(&crate_use)
            || code.contains(&nested_use)
            || code.contains(&nested_use_end)
        {
            return Some((idx + 1, code.to_string()));
        }
    }
    None
}

fn parse_mod_decl_line(line: &str) -> Option<String> {
    let code = line.split("//").next().unwrap_or("").trim();
    if code.is_empty() || code.contains('{') || !code.ends_with(';') {
        return None;
    }
    let mut rest = code;
    if let Some(stripped) = rest.strip_prefix("pub(") {
        let close = stripped.find(')')?;
        rest = stripped[close + 1..].trim_start();
    } else if let Some(stripped) = rest.strip_prefix("pub ") {
        rest = stripped.trim_start();
    }
    let rest = rest.strip_prefix("mod ")?;
    let name = rest.trim_end_matches(';').trim();
    if is_ident(name) {
        Some(name.to_string())
    } else {
        None
    }
}

fn rust_module_file_exists(view: &StagedView<'_>, origin_rel: &str, name: &str) -> bool {
    let parent = parent_dir(origin_rel);
    let stem = file_stem(origin_rel);
    let mut candidates = Vec::new();
    let direct = normalize_joined(&parent, name);
    if let Some(p) = direct {
        candidates.push(format!("{p}.rs"));
        candidates.push(format!("{p}/mod.rs"));
    }
    if !is_rust_module_root(stem) {
        let nested_base = normalize_joined(&parent, stem).unwrap_or_default();
        if let Some(p) = normalize_joined(&nested_base, name) {
            candidates.push(format!("{p}.rs"));
            candidates.push(format!("{p}/mod.rs"));
        }
    }
    candidates.iter().any(|p| view.exists(p))
}

fn crate_src_root(origin_rel: &str) -> String {
    if origin_rel.starts_with("src/") {
        return "src".to_string();
    }
    if let Some(idx) = origin_rel.find("/src/") {
        return origin_rel[..idx + "/src".len()].to_string();
    }
    String::new()
}

fn crate_module_file_exists(view: &StagedView<'_>, origin_rel: &str, first: &str) -> bool {
    let root = crate_src_root(origin_rel);
    if let Some(p) = normalize_joined(&root, first)
        && (view.exists(&format!("{p}.rs")) || view.exists(&format!("{p}/mod.rs")))
    {
        return true;
    }
    let parent = parent_dir(origin_rel);
    let stem = file_stem(origin_rel);
    if !is_rust_module_root(stem)
        && let Some(p) = normalize_joined(&parent, first)
        && (view.exists(&format!("{p}.rs")) || view.exists(&format!("{p}/mod.rs")))
    {
        return true;
    }
    false
}

fn crate_root_declares_inline(view: &StagedView<'_>, origin_rel: &str, first: &str) -> bool {
    let needles = [
        format!("mod {first} {{"),
        format!("mod {first}{{"),
        format!("mod {first} "),
    ];
    let root = crate_src_root(origin_rel);
    let mut candidates = Vec::new();
    for root_file in ["lib.rs", "main.rs", "mod.rs"] {
        candidates.push(normalize_joined(&root, root_file).unwrap_or_default());
    }
    if root.is_empty() {
        candidates.push(normalize_joined("src", "lib.rs").unwrap_or_default());
        candidates.push(normalize_joined("src", "main.rs").unwrap_or_default());
    }
    candidates.push(origin_rel.to_string());
    for root in candidates {
        let Ok(Some(text)) = view.read_text(&root) else {
            continue;
        };
        for line in text.lines() {
            let code = line.split("//").next().unwrap_or("").trim();
            if code.contains('{') && needles.iter().any(|n| code.contains(n)) {
                return true;
            }
            if code.contains("pub use ")
                && (code.contains(&format!("::{first}")) || code.contains(&format!(" {first}")))
            {
                return true;
            }
        }
    }
    false
}

/// Verify that committed/created Rust files do not leave dangling module declarations or
/// `crate::` imports, and that deleted Rust modules have no remaining references (`AUD-D40-09`).
pub(super) fn verify_dangling_module_refs(
    project_dir: &Path,
    prevalidated: Prevalidated<'_>,
    whole_file_deletes: &[String],
) -> Result<(), String> {
    let view = StagedView::new(project_dir, prevalidated, whole_file_deletes);
    let deleted_norm: BTreeSet<String> = whole_file_deletes
        .iter()
        .filter_map(|p| normalize_rel_path(p))
        .collect();

    // 1. Deleted Rust modules must not still be referenced anywhere (including staged edits).
    let all_rs = view.all_rust_files();
    for del in whole_file_deletes {
        let Some(del_norm) = normalize_rel_path(del) else {
            continue;
        };
        if !del_norm.ends_with(".rs") {
            continue;
        }
        let stem = file_stem(&del_norm);
        if is_rust_module_root(stem) {
            continue;
        }
        let mut hits = Vec::new();
        for rel in &all_rs {
            if deleted_norm.contains(rel) || rel == &del_norm {
                continue;
            }
            let Ok(Some(content)) = view.read_text(rel) else {
                continue;
            };
            if let Some((line, _)) = dangling_delete_reference(&content, stem) {
                hits.push(format!("{rel}:{line}"));
                if hits.len() >= 10 {
                    break;
                }
            }
        }
        if !hits.is_empty() {
            return Err(format!(
                "cannot delete '{del_norm}': active Rust module/import references remain at {}",
                hits.join(", ")
            ));
        }
    }

    // 2. Staged Rust files must resolve every `mod name;` and `use crate::name::...`.
    for (path, _, _, bytes) in prevalidated {
        let Some(rel) = normalize_rel_path(path) else {
            continue;
        };
        if !rel.ends_with(".rs") {
            continue;
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| format!("file '{rel}' is not valid UTF-8"))?;
        for (idx, line) in text.lines().enumerate() {
            if let Some(name) = parse_mod_decl_line(line)
                && !rust_module_file_exists(&view, &rel, &name)
            {
                return Err(format!(
                    "dangling module declaration at {rel}:{}: module '{name}' has no source file",
                    idx + 1
                ));
            }
        }
        let imports = list_imports_in(text, AstLanguage::Rust)
            .map_err(|e| format!("failed to parse imports in '{rel}': {e}"))?;
        for decl in imports {
            if decl.kind != ImportDeclKind::Import {
                continue;
            }
            for item in decl.items {
                let trimmed = item.trim();
                if let Some(rest) = trimmed.strip_prefix("crate::") {
                    let first = rest.split("::").next().unwrap_or("").trim();
                    if is_ident(first)
                        && !crate_module_file_exists(&view, &rel, first)
                        && !crate_root_declares_inline(&view, &rel, first)
                    {
                        return Err(format!(
                            "dangling crate import in '{rel}': '{trimmed}' references missing module '{first}'"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_reexport_item(item: &str, lang: AstLanguage) -> Option<(String, String, String)> {
    let trimmed = item.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (path_part, exported_override) = match trimmed.rsplit_once(" as ") {
        Some((path, alias)) => (path.trim(), Some(alias.trim().to_string())),
        None => (trimmed, None),
    };
    match lang {
        AstLanguage::Rust => {
            let segs: Vec<&str> = path_part
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if segs.len() < 2 {
                return None;
            }
            let source_symbol = (*segs.last()?).to_string();
            if matches!(source_symbol.as_str(), "self" | "*") {
                return None;
            }
            let exported = exported_override.unwrap_or_else(|| source_symbol.clone());
            let module_path = segs[..segs.len() - 1].join("::");
            Some((module_path, source_symbol, exported))
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            let (module, sym_part) = path_part.split_once("::")?;
            let source_symbol = sym_part.trim().to_string();
            if source_symbol.is_empty() || source_symbol == "*" {
                return None;
            }
            let exported = exported_override.unwrap_or_else(|| source_symbol.clone());
            Some((module.trim().to_string(), source_symbol, exported))
        }
        _ => None,
    }
}

fn rust_module_candidates(origin_rel: &str, module_path: &str) -> Vec<String> {
    let trimmed = module_path.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parent = parent_dir(origin_rel);
    let stem = file_stem(origin_rel);
    let mut bases: Vec<String> = Vec::new();
    let rest = if let Some(rest) = trimmed.strip_prefix("crate::") {
        bases.push(crate_src_root(origin_rel));
        rest.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("self::") {
        bases.push(parent.clone());
        if !is_rust_module_root(stem) {
            bases.push(normalize_joined(&parent, stem).unwrap_or_default());
        }
        rest.to_string()
    } else if trimmed.starts_with("super::") {
        let mut dir = parent.clone();
        let mut rest = trimmed;
        while let Some(next) = rest.strip_prefix("super::") {
            rest = next;
            dir = parent_dir(&dir);
        }
        bases.push(dir);
        rest.to_string()
    } else {
        bases.push(parent.clone());
        if !is_rust_module_root(stem) {
            bases.push(normalize_joined(&parent, stem).unwrap_or_default());
        }
        if parent.is_empty() {
            bases.push("src".to_string());
        }
        trimmed.to_string()
    };
    let rel_mod = rest.replace("::", "/");
    let mut out = Vec::new();
    for base in bases {
        if let Some(joined) = normalize_joined(&base, rel_mod.trim_matches('/')) {
            out.push(format!("{joined}.rs"));
            out.push(format!("{joined}/mod.rs"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn ts_module_candidates(origin_rel: &str, module_path: &str) -> Vec<String> {
    let trimmed = module_path.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let base = if trimmed.starts_with('.') {
        parent_dir(origin_rel)
    } else {
        String::new()
    };
    let Some(joined) = normalize_joined(&base, trimmed) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let exts = ["ts", "tsx", "js", "jsx", "mts", "cts", "mjs", "cjs"];
    if exts.iter().any(|e| joined.ends_with(&format!(".{e}"))) {
        out.push(joined.clone());
    }
    for ext in exts {
        out.push(format!("{joined}.{ext}"));
    }
    for ext in exts {
        out.push(format!("{joined}/index.{ext}"));
    }
    out.sort();
    out.dedup();
    out
}

fn module_candidates(origin_rel: &str, lang: AstLanguage, module_path: &str) -> Vec<String> {
    match lang {
        AstLanguage::Rust => rust_module_candidates(origin_rel, module_path),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            ts_module_candidates(origin_rel, module_path)
        }
        _ => Vec::new(),
    }
}

fn js_wildcard_reexport_module(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(';').trim();
    if !trimmed.starts_with("export *") {
        return None;
    }
    let (_, module_part) = trimmed.rsplit_once("from")?;
    let module = module_part.trim().trim_matches(|c| c == '\'' || c == '"');
    if module.is_empty() {
        None
    } else {
        Some(module.to_string())
    }
}

fn check_public_symbol_in_file(
    view: &StagedView<'_>,
    rel_path: &str,
    symbol: &str,
    expected_hash: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Result<bool, String> {
    if depth > 6 {
        return Ok(false);
    }
    let Some(norm) = normalize_rel_path(rel_path) else {
        return Ok(false);
    };
    if !visited.insert(norm.clone()) {
        return Ok(false);
    }
    let result = (|| -> Result<bool, String> {
        let Some(content) = view.read_text(&norm)? else {
            return Ok(false);
        };
        let Some(lang) = AstLanguage::from_path(&norm) else {
            return Ok(false);
        };
        match public_contract_hash_detail_in(&content, symbol, lang)
            .map_err(|e| format!("failed to parse '{norm}': {e}"))?
        {
            ContractHash::Public(actual_hash) => {
                if !expected_hash.is_empty() && actual_hash != expected_hash {
                    return Err(format!(
                        "public contract hash changed for symbol '{symbol}' in '{norm}' (expected {expected_hash}, actual {actual_hash})"
                    ));
                }
                return Ok(true);
            }
            ContractHash::NonPublic => {
                return Err(format!("symbol '{symbol}' in '{norm}' is not public"));
            }
            ContractHash::NotFound => {}
        }

        let imports = list_imports_in(&content, lang)
            .map_err(|e| format!("failed to parse imports in '{norm}': {e}"))?;
        for decl in &imports {
            if decl.kind != ImportDeclKind::ReExport {
                continue;
            }
            if let Some(module) = js_wildcard_reexport_module(&decl.raw) {
                for target in module_candidates(&norm, lang, &module) {
                    if check_public_symbol_in_file(
                        view,
                        &target,
                        symbol,
                        expected_hash,
                        depth + 1,
                        visited,
                    )? {
                        return Ok(true);
                    }
                }
            }
            for item in &decl.items {
                let trimmed = item.trim();
                if let Some(module) = trimmed.strip_suffix("::*") {
                    for target in module_candidates(&norm, lang, module) {
                        if check_public_symbol_in_file(
                            view,
                            &target,
                            symbol,
                            expected_hash,
                            depth + 1,
                            visited,
                        )? {
                            return Ok(true);
                        }
                    }
                    continue;
                }
                let Some((module, source_symbol, exported)) = parse_reexport_item(trimmed, lang)
                else {
                    continue;
                };
                if exported != symbol {
                    continue;
                }
                for target in module_candidates(&norm, lang, &module) {
                    if check_public_symbol_in_file(
                        view,
                        &target,
                        &source_symbol,
                        expected_hash,
                        depth + 1,
                        visited,
                    )? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    })();
    visited.remove(&norm);
    result
}

/// Verify every public symbol referenced by an active parallel ticket remains publicly
/// available in its origin file or through a valid `pub use` / `export { ... } from`
/// re-export, with an unchanged public contract hash (`AUD-D40-09` / `T-D40.9`).
pub(super) fn verify_required_public_symbols(
    project_dir: &Path,
    prevalidated: Prevalidated<'_>,
    whole_file_deletes: &[String],
    required: &[RequiredPublicSymbol],
) -> Result<(), String> {
    if required.is_empty() {
        return Ok(());
    }
    let view = StagedView::new(project_dir, prevalidated, whole_file_deletes);
    for req in required {
        let mut found = false;
        let mut first_error: Option<String> = None;
        for origin in &req.origin_paths {
            let mut visited = BTreeSet::new();
            match check_public_symbol_in_file(
                &view,
                origin,
                &req.symbol,
                &req.public_hash,
                0,
                &mut visited,
            ) {
                Ok(true) => {
                    found = true;
                    break;
                }
                Ok(false) => {}
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        if found {
            continue;
        }
        let detail = first_error.unwrap_or_else(|| {
            if req.origin_paths.is_empty() {
                "no origin file found in owner ticket manifest".to_string()
            } else {
                format!(
                    "symbol not publicly defined in origin files [{}] and no valid re-export found",
                    req.origin_paths.join(", ")
                )
            }
        });
        return Err(format!(
            "public contract symbol '{}' referenced by active parallel ticket '{}' must remain available in its origin file or via a valid `pub use` / `export {{ ... }} from` re-export: {detail}",
            req.symbol, req.owner_ticket_id
        ));
    }
    Ok(())
}
