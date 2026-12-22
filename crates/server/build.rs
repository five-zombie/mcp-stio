//! Compile-time assembler for dashboard HTML partials.
//!
//! Expands `<!-- @include partials/<name>.html -->` markers in
//! `src/assets/index.html` into `$OUT_DIR/index.html` so the embedded
//! `INDEX_HTML` constant remains a single static string with zero runtime cost.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

const INCLUDE_PREFIX: &str = "<!-- @include ";
const INCLUDE_SUFFIX: &str = " -->";

fn fail(msg: &str) -> ! {
    eprintln!("build.rs error: {msg}");
    process::exit(1);
}

fn validate_partial_rel(rel: &str) -> &str {
    if !rel.starts_with("partials/") || !rel.ends_with(".html") {
        fail(&format!("disallowed include path: {rel}"));
    }
    if rel.contains("..") || rel.contains('\\') {
        fail(&format!("unsafe include path: {rel}"));
    }
    rel
}

fn expand_index_html(assets_dir: &Path) -> String {
    let index_path = assets_dir.join("index.html");
    println!("cargo:rerun-if-changed={}", index_path.display());

    let source = match fs::read_to_string(&index_path) {
        Ok(s) => s,
        Err(e) => fail(&format!("failed to read {}: {e}", index_path.display())),
    };

    let mut out = String::with_capacity(source.len().saturating_mul(4));
    for chunk in source.split_inclusive('\n') {
        let trimmed = chunk.trim();
        if let Some(rest) = trimmed.strip_prefix(INCLUDE_PREFIX)
            && let Some(raw_rel) = rest.strip_suffix(INCLUDE_SUFFIX)
        {
            let rel = validate_partial_rel(raw_rel.trim());
            let partial_path = assets_dir.join(rel);
            println!("cargo:rerun-if-changed={}", partial_path.display());
            let partial = match fs::read_to_string(&partial_path) {
                Ok(s) => s,
                Err(e) => fail(&format!("failed to read {}: {e}", partial_path.display())),
            };
            out.push_str(&partial);
            continue;
        }
        out.push_str(chunk);
    }
    out
}

fn main() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(e) => fail(&format!("CARGO_MANIFEST_DIR unavailable: {e}")),
    };
    let out_dir = match env::var("OUT_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(e) => fail(&format!("OUT_DIR unavailable: {e}")),
    };

    let assets_dir = manifest_dir.join("src").join("assets");
    let assembled = expand_index_html(&assets_dir);

    let dest_path = out_dir.join("index.html");
    if let Err(e) = fs::write(&dest_path, assembled) {
        fail(&format!("failed to write {}: {e}", dest_path.display()));
    }
}
