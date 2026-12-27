//! Compile-time assembler for dashboard HTML and CSS partials.
//!
//! Expands `<!-- @include partials/<name>.html -->` markers in
//! `src/assets/index.html` into `$OUT_DIR/index.html` and
//! `/* @include styles/<name>.css */` markers in `src/assets/app.css` into
//! `$OUT_DIR/app.css` so the embedded `INDEX_HTML` and `APP_CSS` constants
//! remain single static strings with zero runtime cost.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

struct IncludeSpec {
    entry: &'static str,
    prefix: &'static str,
    suffix: &'static str,
    allowed_dir: &'static str,
    ext: &'static str,
}

const HTML_SPEC: IncludeSpec = IncludeSpec {
    entry: "index.html",
    prefix: "<!-- @include ",
    suffix: " -->",
    allowed_dir: "partials/",
    ext: ".html",
};

const CSS_SPEC: IncludeSpec = IncludeSpec {
    entry: "app.css",
    prefix: "/* @include ",
    suffix: " */",
    allowed_dir: "styles/",
    ext: ".css",
};

fn fail(msg: &str) -> ! {
    eprintln!("build.rs error: {msg}");
    process::exit(1);
}

fn validate_partial_rel<'a>(rel: &'a str, spec: &IncludeSpec) -> &'a str {
    if !rel.starts_with(spec.allowed_dir) || !rel.ends_with(spec.ext) {
        fail(&format!("disallowed include path: {rel}"));
    }
    if rel.contains("..") || rel.contains('\\') {
        fail(&format!("unsafe include path: {rel}"));
    }
    rel
}

fn expand_asset(assets_dir: &Path, spec: &IncludeSpec) -> String {
    let entry_path = assets_dir.join(spec.entry);
    println!("cargo:rerun-if-changed={}", entry_path.display());

    let source = match fs::read_to_string(&entry_path) {
        Ok(s) => s,
        Err(e) => fail(&format!("failed to read {}: {e}", entry_path.display())),
    };

    let mut out = String::with_capacity(source.len().saturating_mul(4));
    for chunk in source.split_inclusive('\n') {
        let trimmed = chunk.trim();
        if let Some(rest) = trimmed.strip_prefix(spec.prefix)
            && let Some(raw_rel) = rest.strip_suffix(spec.suffix)
        {
            let rel = validate_partial_rel(raw_rel.trim(), spec);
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

fn write_assembled_asset(assets_dir: &Path, out_dir: &Path, spec: &IncludeSpec) {
    let assembled = expand_asset(assets_dir, spec);
    let dest_path = out_dir.join(spec.entry);
    if let Err(e) = fs::write(&dest_path, assembled) {
        fail(&format!("failed to write {}: {e}", dest_path.display()));
    }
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

    println!("cargo:rerun-if-env-changed=MCP_STUDIO_RELEASE_VERSION");
    if let Ok(raw_ver) = env::var("MCP_STUDIO_RELEASE_VERSION") {
        let trimmed = raw_ver.trim();
        if !trimmed.is_empty() {
            if trimmed.len() > 128
                || trimmed
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                fail(
                    "MCP_STUDIO_RELEASE_VERSION must be a single non-whitespace token (<= 128 bytes)",
                );
            }
            println!("cargo:rustc-env=MCP_STUDIO_BUILD_VERSION={trimmed}");
        }
    }

    let assets_dir = manifest_dir.join("src").join("assets");
    write_assembled_asset(&assets_dir, &out_dir, &HTML_SPEC);
    write_assembled_asset(&assets_dir, &out_dir, &CSS_SPEC);
}
