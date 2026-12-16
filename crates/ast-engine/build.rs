use std::fs;
use std::path::PathBuf;

fn extract_lock_version(lock_content: &str, crate_name: &str) -> Option<String> {
    let target = format!("name = \"{crate_name}\"");
    let mut in_pkg = false;
    for line in lock_content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            in_pkg = false;
            continue;
        }
        if trimmed == target {
            in_pkg = true;
            continue;
        }
        if in_pkg
            && let Some(rest) = trimmed.strip_prefix("version = \"")
            && let Some(ver) = rest.strip_suffix('"')
        {
            return Some(ver.to_string());
        }
    }
    None
}

fn extract_manifest_version(manifest_content: &str, crate_name: &str) -> Option<String> {
    let prefix = format!("{crate_name} = \"");
    for line in manifest_content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix)
            && let Some(ver) = rest.strip_suffix('"')
        {
            return Some(ver.to_string());
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let lock_path = manifest_dir.join("../../Cargo.lock");
    if lock_path.is_file() {
        println!("cargo:rerun-if-changed={}", lock_path.display());
    }

    let version = fs::read_to_string(&lock_path)
        .ok()
        .and_then(|s| extract_lock_version(&s, "tree-sitter-go"))
        .or_else(|| {
            fs::read_to_string(manifest_dir.join("Cargo.toml"))
                .ok()
                .and_then(|s| extract_manifest_version(&s, "tree-sitter-go"))
        })
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=MCP_STUDIO_TREE_SITTER_GO_VERSION={version}");
}
