//! Project language, framework, and package manager detection.

use super::PathPolicyError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

// ---------------------------------------------------------------------------
// Project Stack Auto-Detector (F19: T-19.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedStack {
    pub primary_language: Option<String>,
    pub languages: Vec<String>,
    pub package_manager: Option<String>,
    pub recommended_template: Option<String>,
    pub recommended_ignored_paths: Vec<String>,
    pub recommended_checks: Vec<String>,
    pub recommended_symbol_source: String,
    pub recommended_lsp: Option<String>,
    pub markers: Vec<String>,
}

const MAX_STACK_SCAN_ENTRIES: usize = 256;

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|x| x == item) {
        list.push(item.to_string());
    }
}

/// Lightweight, non-recursive (root + 1 shallow level, symlink-safe) project stack detector.
pub fn detect_project_stack(project_dir: &Path) -> Result<DetectedStack, PathPolicyError> {
    if project_dir.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    let canon =
        std::fs::canonicalize(project_dir).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canon.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }

    let mut present: HashSet<String> = HashSet::new();
    let entries = std::fs::read_dir(&canon).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    for (idx, entry) in entries.flatten().enumerate() {
        if idx >= MAX_STACK_SCAN_ENTRIES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_file() {
            present.insert(name);
        }
    }

    let mut languages = Vec::new();
    let mut markers = Vec::new();
    let mut ignored = vec![".git".to_string(), ".env".to_string()];
    let mut checks = Vec::new();
    let mut package_manager: Option<String> = None;
    let mut recommended_template: Option<String> = None;
    let mut recommended_lsp: Option<String> = None;

    // 1. Rust / Cargo
    if present.contains("Cargo.toml") {
        push_unique(&mut languages, "rust");
        push_unique(&mut markers, "Cargo.toml");
        for p in ["target", "*.lock"] {
            push_unique(&mut ignored, p);
        }
        for c in ["cargo check", "cargo test", "cargo clippy -- -D warnings"] {
            push_unique(&mut checks, c);
        }
        if package_manager.is_none() {
            package_manager = Some("cargo".to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("rust-service".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("rust-analyzer".to_string());
        }
    }

    // 2. Node / TypeScript / JavaScript
    if present.contains("package.json") || present.contains("tsconfig.json") {
        let is_ts = present.contains("tsconfig.json");
        push_unique(
            &mut languages,
            if is_ts { "typescript" } else { "javascript" },
        );
        if present.contains("package.json") {
            push_unique(&mut markers, "package.json");
        }
        if is_ts {
            push_unique(&mut markers, "tsconfig.json");
        }
        let node_pm = if present.contains("pnpm-lock.yaml") {
            push_unique(&mut markers, "pnpm-lock.yaml");
            "pnpm"
        } else if present.contains("yarn.lock") {
            push_unique(&mut markers, "yarn.lock");
            "yarn"
        } else if present.contains("bun.lockb") || present.contains("bun.lock") {
            push_unique(&mut markers, "bun.lock");
            "bun"
        } else {
            if present.contains("package-lock.json") {
                push_unique(&mut markers, "package-lock.json");
            }
            "npm"
        };
        for p in ["node_modules", "dist", "build", ".next"] {
            push_unique(&mut ignored, p);
        }
        if is_ts {
            push_unique(&mut checks, "npx tsc --noEmit");
        }
        push_unique(&mut checks, &format!("{node_pm} test"));
        if package_manager.is_none() {
            package_manager = Some(node_pm.to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("web-ts".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("typescript-language-server".to_string());
        }
    }

    // 3. Python / uv / ruff
    if present.contains("pyproject.toml")
        || present.contains("requirements.txt")
        || present.contains("uv.lock")
        || present.contains("ruff.toml")
        || present.contains(".ruff.toml")
    {
        push_unique(&mut languages, "python");
        for m in [
            "pyproject.toml",
            "uv.lock",
            "ruff.toml",
            ".ruff.toml",
            "requirements.txt",
        ] {
            if present.contains(m) {
                push_unique(&mut markers, m);
            }
        }
        let py_pm = if present.contains("uv.lock") {
            "uv"
        } else {
            "pip"
        };
        for p in [
            ".venv",
            "venv",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
        ] {
            push_unique(&mut ignored, p);
        }
        if py_pm == "uv" {
            push_unique(&mut checks, "uv run pytest");
        } else {
            push_unique(&mut checks, "pytest");
        }
        if present.contains("ruff.toml")
            || present.contains(".ruff.toml")
            || present.contains("pyproject.toml")
        {
            push_unique(&mut checks, "ruff check .");
        }
        if package_manager.is_none() {
            package_manager = Some(py_pm.to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("python-uv".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("pyright".to_string());
        }
    }

    // 4. Go
    if present.contains("go.mod") {
        push_unique(&mut languages, "go");
        push_unique(&mut markers, "go.mod");
        push_unique(&mut ignored, "vendor");
        for c in ["go test ./...", "go vet ./..."] {
            push_unique(&mut checks, c);
        }
        if package_manager.is_none() {
            package_manager = Some("go".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("gopls".to_string());
        }
    }

    // 5. Godot / GDScript
    if present.contains("project.godot") {
        push_unique(&mut languages, "gdscript");
        push_unique(&mut markers, "project.godot");
        for p in [".godot", ".import", "export"] {
            push_unique(&mut ignored, p);
        }
        push_unique(&mut checks, "godot --headless --check-only");
        if package_manager.is_none() {
            package_manager = Some("godot".to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("godot-game".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("godot-lsp".to_string());
        }
    }

    let primary_language = languages.first().cloned();
    let recommended_symbol_source = if primary_language.is_some() {
        "auto".to_string()
    } else {
        "treesitter".to_string()
    };

    Ok(DetectedStack {
        primary_language,
        languages,
        package_manager,
        recommended_template,
        recommended_ignored_paths: ignored,
        recommended_checks: checks,
        recommended_symbol_source,
        recommended_lsp,
        markers,
    })
}
