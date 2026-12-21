//! Real LSP sidecar integration tests for `rust-analyzer` and `gopls` (`T-SH.10`).
//!
//! Gracefully skips when the corresponding language server binary is absent (e.g. minimal CI),
//! and verifies `didOpen`/`didChange`, 2-file diagnostic isolation, `documentSymbol`,
//! `definition`, `references`, and clean `shutdown`/`exit` with zero zombie processes when present.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use std::net::TcpListener;
use std::process::{Command, Stdio};

use mcp_studio_ast_engine::{
    AstLanguage, CrossFileReference, LspDiagnostic, LspFormattingOptions, LspHoverInfo,
    LspPrepareRename, LspSidecarSource, SymbolKind, SymbolSource, WorkspaceSymbolHit,
    detect_lsp_in_path, detect_lsp_in_path_for_project, file_uri_to_rel_path, lsp_session_count,
    reap_lsp_sessions,
};

fn integration_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn temp_project_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_tsh10_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_for_diagnostics<F>(
    source: &LspSidecarSource,
    text: &str,
    timeout: Duration,
    predicate: F,
) -> Vec<LspDiagnostic>
where
    F: Fn(&[LspDiagnostic]) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let diags = source
            .check_overlay_diagnostics(text, Duration::from_secs(5))
            .unwrap();
        if predicate(&diags) || Instant::now() >= deadline {
            return diags;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn wait_for_hover(
    source: &LspSidecarSource,
    text: &str,
    name: &str,
    timeout: Duration,
) -> Option<LspHoverInfo> {
    let deadline = Instant::now() + timeout;
    loop {
        let hover = source.hover_symbol(text, name).unwrap();
        if hover.is_some() || Instant::now() >= deadline {
            return hover;
        }
        thread::sleep(Duration::from_millis(300));
    }
}

fn wait_for_workspace_symbols(
    source: &LspSidecarSource,
    query: &str,
    predicate: impl Fn(&[WorkspaceSymbolHit]) -> bool,
    timeout: Duration,
) -> Vec<WorkspaceSymbolHit> {
    let deadline = Instant::now() + timeout;
    loop {
        let hits = source.workspace_symbols(query).unwrap();
        if predicate(&hits) || Instant::now() >= deadline {
            return hits;
        }
        thread::sleep(Duration::from_millis(300));
    }
}

fn wait_for_prepare_rename(
    source: &LspSidecarSource,
    text: &str,
    name: &str,
    timeout: Duration,
) -> Option<LspPrepareRename> {
    let deadline = Instant::now() + timeout;
    loop {
        let prep = source.prepare_rename_symbol(text, name).unwrap();
        if prep.is_some() || Instant::now() >= deadline {
            return prep;
        }
        thread::sleep(Duration::from_millis(300));
    }
}

fn wait_for_cross_file_references(
    source: &LspSidecarSource,
    text: &str,
    name: &str,
    predicate: impl Fn(&[CrossFileReference]) -> bool,
    timeout: Duration,
) -> Vec<CrossFileReference> {
    let deadline = Instant::now() + timeout;
    loop {
        let refs = source.find_references_cross_file(text, name).unwrap();
        if predicate(&refs) || Instant::now() >= deadline {
            return refs;
        }
        thread::sleep(Duration::from_millis(300));
    }
}

fn wait_for_references(
    source: &LspSidecarSource,
    text: &str,
    name: &str,
    min_count: usize,
    timeout: Duration,
) -> Vec<mcp_studio_ast_engine::Reference> {
    let deadline = Instant::now() + timeout;
    loop {
        let refs = source.find_references(text, name).unwrap();
        if refs.len() >= min_count || Instant::now() >= deadline {
            return refs;
        }
        thread::sleep(Duration::from_millis(300));
    }
}

fn list_child_lsp_processes(name_fragment: &str) -> Vec<(u32, char, String)> {
    #[cfg(target_os = "linux")]
    {
        let my_pid = std::process::id();
        let mut found = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return found;
        };
        for entry in entries.flatten() {
            let pid_str = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            // Format: `<pid> (<comm>) <state> <ppid> ...`
            let Some(open) = stat.find('(') else {
                continue;
            };
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let comm = stat[open + 1..close].to_string();
            let rest: Vec<&str> = stat[close + 2..].split_whitespace().collect();
            if rest.len() < 2 {
                continue;
            }
            let state = rest[0].chars().next().unwrap_or('?');
            let ppid = rest[1].parse::<u32>().unwrap_or(0);
            if ppid != my_pid {
                continue;
            }
            let cmdline = fs::read_to_string(entry.path().join("cmdline"))
                .unwrap_or_default()
                .replace('\0', " ");
            if comm.contains(name_fragment) || cmdline.contains(name_fragment) {
                found.push((pid, state, comm));
            }
        }
        found
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name_fragment;
        Vec::new()
    }
}

fn assert_no_zombie_or_lingering_lsp(name_fragment: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let procs = list_child_lsp_processes(name_fragment);
        if procs.is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("lingering or zombie LSP child processes for '{name_fragment}': {procs:?}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn t_sh_10_rust_analyzer_real_integration() {
    let Some(ra_bin) = detect_lsp_in_path(AstLanguage::Rust) else {
        eprintln!("SKIP t_sh_10_rust_analyzer_real_integration: rust-analyzer not found in PATH");
        return;
    };
    eprintln!("Using rust-analyzer at {}", ra_bin.display());

    let _guard = integration_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = temp_project_dir("rust");
    write_file(
        &dir.join("Cargo.toml"),
        "[package]\nname = \"lsp_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let alpha_clean = "\
pub fn compute(x: i32) -> i32 {
    x + 1
}

pub fn caller() -> i32 {
    compute(1) + compute(2)
}
";
    let alpha_broken = "\
pub fn compute(x: i32) -> i32 {
    let bad: i32 = \"not_an_int\";
    x + bad
}

pub fn caller() -> i32 {
    compute(1) + compute(2)
}
";
    let beta_clean = "\
pub fn other() -> i32 {
    crate::alpha::compute(40) + 2
}
";
    write_file(&dir.join("src/lib.rs"), "pub mod alpha;\npub mod beta;\n");
    write_file(&dir.join("src/alpha.rs"), alpha_clean);
    write_file(&dir.join("src/beta.rs"), beta_clean);

    let lsp_alpha = LspSidecarSource::new(&dir)
        .with_binary(&ra_bin)
        .with_file_path("src/alpha.rs")
        .with_init_timeout(Duration::from_secs(30))
        .with_timeout(Duration::from_secs(15));
    let lsp_beta = LspSidecarSource::new(&dir)
        .with_binary(&ra_bin)
        .with_file_path("src/beta.rs")
        .with_init_timeout(Duration::from_secs(30))
        .with_timeout(Duration::from_secs(15));

    // 0. Project-level capabilities via `with_warm_project_session` (no `didOpen`)
    let caps = lsp_alpha.server_capabilities().unwrap();
    assert!(caps.document_symbol_provider, "ra caps: {caps:?}");
    assert!(caps.definition_provider, "ra caps: {caps:?}");
    assert!(caps.references_provider, "ra caps: {caps:?}");
    assert!(caps.hover_provider, "ra caps: {caps:?}");
    assert!(caps.rename_provider, "ra caps: {caps:?}");
    assert!(caps.workspace_symbol_provider, "ra caps: {caps:?}");
    assert!(caps.document_formatting_provider, "ra caps: {caps:?}");
    assert_eq!(lsp_session_count(), 1);
    let alpha_uri = format!(
        "file://{}",
        fs::canonicalize(dir.join("src/alpha.rs"))
            .unwrap()
            .display()
    );
    assert_eq!(
        file_uri_to_rel_path(&dir, &alpha_uri).as_deref(),
        Some("src/alpha.rs")
    );
    assert!(file_uri_to_rel_path(&dir, "file:///etc/passwd").is_none());

    // 0b. workspace/symbol via `with_warm_project_session` (before any `didOpen`)
    let ws_hits = wait_for_workspace_symbols(
        &lsp_alpha,
        "compute",
        |hits| {
            hits.iter()
                .any(|h| h.name == "compute" && h.location.path == "src/alpha.rs")
        },
        Duration::from_secs(20),
    );
    let ws_compute = ws_hits
        .iter()
        .find(|h| h.name == "compute" && h.location.path == "src/alpha.rs")
        .unwrap_or_else(|| {
            panic!("expected workspace/symbol hit for compute in src/alpha.rs, got: {ws_hits:?}")
        });
    assert_eq!(ws_compute.kind, SymbolKind::Function);
    if let Some(range) = ws_compute.location.range() {
        let slice = &alpha_clean[range.start_byte..range.end_byte];
        assert!(
            slice.contains("compute"),
            "unexpected workspace/symbol slice: {slice:?}"
        );
    }
    assert_eq!(lsp_session_count(), 1);

    // 1. didOpen + documentSymbol
    let (syms, _) = lsp_alpha
        .document_symbols_with_diagnostics(alpha_clean)
        .unwrap();
    let compute_sym = syms
        .iter()
        .find(|s| s.name == "compute")
        .unwrap_or_else(|| panic!("expected 'compute' symbol from rust-analyzer, got: {syms:?}"));
    assert_eq!(compute_sym.kind, SymbolKind::Function);
    assert!(
        compute_sym.is_public,
        "compute should be public: {compute_sym:?}"
    );
    assert!(
        syms.iter().any(|s| s.name == "caller"),
        "expected 'caller' symbol from rust-analyzer, got: {syms:?}"
    );

    // 2. definition
    let def = lsp_alpha
        .find_definition(alpha_clean, "compute")
        .unwrap()
        .expect("expected definition for compute");
    assert_eq!(def.name, "compute");
    assert!(def.is_public);
    assert_eq!(def.range.start.row, 0);

    // 2b. hover (`hover_symbol` + `hover_at`; poll briefly because rust-analyzer returns `null` during cold workspace loading)
    let hover = wait_for_hover(&lsp_alpha, alpha_clean, "compute", Duration::from_secs(20))
        .expect("expected hover info for compute from rust-analyzer");
    assert!(
        hover.contents.contains("compute") && hover.contents.contains("i32"),
        "unexpected rust-analyzer hover: {hover:?}"
    );
    let hover_pos = lsp_alpha
        .hover_at(alpha_clean, 0, 7)
        .unwrap()
        .expect("expected hover_at info for compute");
    assert!(
        hover_pos.contents.contains("compute"),
        "unexpected rust-analyzer hover_at: {hover_pos:?}"
    );

    // 3. references (wait briefly for initial rust-analyzer workspace indexing)
    let refs = wait_for_references(
        &lsp_alpha,
        alpha_clean,
        "compute",
        2,
        Duration::from_secs(20),
    );
    assert!(
        refs.len() >= 2,
        "expected at least 2 references to compute, got: {refs:?}"
    );

    // 3b. cross-file references spanning src/alpha.rs and src/beta.rs
    let xf_refs = wait_for_cross_file_references(
        &lsp_alpha,
        alpha_clean,
        "compute",
        |rs| {
            rs.iter().any(|r| r.path == "src/alpha.rs")
                && rs.iter().any(|r| r.path == "src/beta.rs")
        },
        Duration::from_secs(20),
    );
    assert!(
        xf_refs.iter().any(|r| r.path == "src/alpha.rs")
            && xf_refs.iter().any(|r| r.path == "src/beta.rs"),
        "expected cross-file references in both src/alpha.rs and src/beta.rs, got: {xf_refs:?}"
    );
    for r in &xf_refs {
        let (s, e) = r
            .span
            .byte_range
            .unwrap_or_else(|| panic!("expected byte_range for {r:?}"));
        let text = if r.path == "src/alpha.rs" {
            alpha_clean
        } else {
            beta_clean
        };
        assert_eq!(
            &text[s..e],
            "compute",
            "unexpected cross-file ref slice for {r:?}"
        );
    }

    // 3c. prepareRename + cross-file rename (must NOT mutate disk files)
    let prep = wait_for_prepare_rename(&lsp_alpha, alpha_clean, "compute", Duration::from_secs(20))
        .expect("expected prepareRename result for compute from rust-analyzer");
    match prep {
        LspPrepareRename::Range { span, .. } => {
            let (s, e) = span
                .byte_range
                .expect("expected byte_range for prepareRename");
            assert_eq!(&alpha_clean[s..e], "compute");
        }
        LspPrepareRename::DefaultBehavior => {}
    }
    let ren = lsp_alpha
        .rename_symbol(alpha_clean, "compute", "recompute")
        .unwrap()
        .expect("expected WorkspaceEdit for compute from rust-analyzer");
    assert!(ren.from_document_changes, "ra rename: {ren:?}");
    let alpha_doc = ren
        .documents
        .iter()
        .find(|d| d.path == "src/alpha.rs")
        .unwrap_or_else(|| panic!("expected src/alpha.rs in ra WorkspaceEdit: {ren:?}"));
    let beta_doc = ren
        .documents
        .iter()
        .find(|d| d.path == "src/beta.rs")
        .unwrap_or_else(|| panic!("expected src/beta.rs in ra WorkspaceEdit: {ren:?}"));
    assert!(alpha_doc.edits.len() >= 3, "ra alpha edits: {alpha_doc:?}");
    assert_eq!(beta_doc.edits.len(), 1, "ra beta edits: {beta_doc:?}");
    for edit in &alpha_doc.edits {
        let (s, e) = edit.span.byte_range.expect("expected byte_range");
        assert_eq!(&alpha_clean[s..e], "compute");
        assert_eq!(edit.new_text, "recompute");
    }
    for edit in &beta_doc.edits {
        let (s, e) = edit.span.byte_range.expect("expected byte_range");
        assert_eq!(&beta_clean[s..e], "compute");
        assert_eq!(edit.new_text, "recompute");
    }
    assert!(
        !fs::read_to_string(dir.join("src/alpha.rs"))
            .unwrap()
            .contains("recompute")
    );
    assert!(
        !fs::read_to_string(dir.join("src/beta.rs"))
            .unwrap()
            .contains("recompute")
    );

    // 3d. textDocument/formatting via rust-analyzer (separate probe file, disk untouched)
    let fmt_probe_rs = "pub fn   bad( x:i32 )->i32{x+1}\n";
    let fmt_probe_rs_path = dir.join("src/fmt_probe.rs");
    write_file(&fmt_probe_rs_path, fmt_probe_rs);
    let lsp_fmt = LspSidecarSource::new(&dir)
        .with_binary(&ra_bin)
        .with_file_path("src/fmt_probe.rs")
        .with_init_timeout(Duration::from_secs(30))
        .with_timeout(Duration::from_secs(15));
    let formatted_rs = lsp_fmt
        .format_document(
            fmt_probe_rs,
            &LspFormattingOptions::for_language(AstLanguage::Rust),
        )
        .unwrap()
        .expect("expected formatting output from rust-analyzer");
    assert!(
        formatted_rs.contains("pub fn bad(x: i32) -> i32"),
        "unexpected rust-analyzer formatting: {formatted_rs:?}"
    );
    assert_eq!(
        fs::read_to_string(&fmt_probe_rs_path).unwrap(),
        fmt_probe_rs
    );

    // 4. didChange with type error -> error diagnostic appears on alpha.rs
    let alpha_err_diags =
        wait_for_diagnostics(&lsp_alpha, alpha_broken, Duration::from_secs(20), |ds| {
            ds.iter().any(|d| d.severity == "error")
        });
    assert!(
        alpha_err_diags.iter().any(|d| d.severity == "error"),
        "expected error diagnostic in broken alpha.rs, got: {alpha_err_diags:?}"
    );

    // 5. 2-file diagnostic isolation: clean beta.rs must NOT receive alpha.rs errors
    let beta_diags = lsp_beta
        .check_overlay_diagnostics(beta_clean, Duration::from_secs(5))
        .unwrap();
    assert!(
        beta_diags.iter().all(|d| d.severity != "error"),
        "alpha.rs error leaked into clean beta.rs: {beta_diags:?}"
    );

    // 6. didChange fixing alpha.rs clears error diagnostic
    let alpha_fixed_diags =
        wait_for_diagnostics(&lsp_alpha, alpha_clean, Duration::from_secs(20), |ds| {
            ds.iter().all(|d| d.severity != "error")
        });
    assert!(
        alpha_fixed_diags.iter().all(|d| d.severity != "error"),
        "expected error diagnostic to clear after fix in alpha.rs, got: {alpha_fixed_diags:?}"
    );

    // 7. Single warm session reused across both files, then clean shutdown/exit with zero zombies
    assert_eq!(lsp_session_count(), 1);
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    assert_eq!(lsp_session_count(), 0);
    assert_no_zombie_or_lingering_lsp("rust-analyzer");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_10_gopls_real_integration() {
    let Some(gopls_bin) = detect_lsp_in_path(AstLanguage::Go) else {
        eprintln!("SKIP t_sh_10_gopls_real_integration: gopls not found in PATH");
        return;
    };
    eprintln!("Using gopls at {}", gopls_bin.display());

    let _guard = integration_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = temp_project_dir("go");
    write_file(&dir.join("go.mod"), "module lspprobe\n\ngo 1.21\n");
    let alpha_clean = "\
package lspprobe

func Compute(x int) int {
\treturn x + 1
}

func helper() int {
\treturn Compute(1) + Compute(2)
}
";
    let alpha_broken = "\
package lspprobe

func Compute(x int) int {
\tvar bad int = \"not_an_int\"
\treturn x + bad
}

func helper() int {
\treturn Compute(1) + Compute(2)
}
";
    let beta_clean = "\
package lspprobe

func Other() int {
\treturn Compute(40) + 2
}
";
    write_file(&dir.join("alpha.go"), alpha_clean);
    write_file(&dir.join("beta.go"), beta_clean);

    let lsp_alpha = LspSidecarSource::new(&dir)
        .with_binary(&gopls_bin)
        .with_file_path("alpha.go")
        .with_init_timeout(Duration::from_secs(30))
        .with_timeout(Duration::from_secs(15));
    let lsp_beta = LspSidecarSource::new(&dir)
        .with_binary(&gopls_bin)
        .with_file_path("beta.go")
        .with_init_timeout(Duration::from_secs(30))
        .with_timeout(Duration::from_secs(15));

    // 0. Project-level capabilities via `with_warm_project_session` (no `didOpen`)
    let caps = lsp_alpha.server_capabilities().unwrap();
    assert!(caps.document_symbol_provider, "gopls caps: {caps:?}");
    assert!(caps.definition_provider, "gopls caps: {caps:?}");
    assert!(caps.references_provider, "gopls caps: {caps:?}");
    assert!(caps.hover_provider, "gopls caps: {caps:?}");
    assert!(caps.rename_provider, "gopls caps: {caps:?}");
    assert!(caps.workspace_symbol_provider, "gopls caps: {caps:?}");
    assert!(caps.document_formatting_provider, "gopls caps: {caps:?}");
    assert_eq!(lsp_session_count(), 1);
    let alpha_uri = format!(
        "file://{}",
        fs::canonicalize(dir.join("alpha.go")).unwrap().display()
    );
    assert_eq!(
        file_uri_to_rel_path(&dir, &alpha_uri).as_deref(),
        Some("alpha.go")
    );
    assert!(file_uri_to_rel_path(&dir, "file:///etc/passwd").is_none());

    // 0b. workspace/symbol via `with_warm_project_session` (before any `didOpen`)
    let ws_hits = wait_for_workspace_symbols(
        &lsp_alpha,
        "Compute",
        |hits| {
            hits.iter()
                .any(|h| h.name == "Compute" && h.location.path == "alpha.go")
        },
        Duration::from_secs(20),
    );
    let ws_compute = ws_hits
        .iter()
        .find(|h| h.name == "Compute" && h.location.path == "alpha.go")
        .unwrap_or_else(|| {
            panic!("expected workspace/symbol hit for Compute in alpha.go, got: {ws_hits:?}")
        });
    assert_eq!(ws_compute.kind, SymbolKind::Function);
    if let Some(range) = ws_compute.location.range() {
        let slice = &alpha_clean[range.start_byte..range.end_byte];
        assert!(
            slice.contains("Compute"),
            "unexpected workspace/symbol slice: {slice:?}"
        );
    }
    assert_eq!(lsp_session_count(), 1);

    // 1. didOpen + documentSymbol + Go uppercase visibility
    let (syms, _) = lsp_alpha
        .document_symbols_with_diagnostics(alpha_clean)
        .unwrap();
    let compute_sym = syms
        .iter()
        .find(|s| s.name == "Compute")
        .unwrap_or_else(|| panic!("expected 'Compute' symbol from gopls, got: {syms:?}"));
    assert_eq!(compute_sym.kind, SymbolKind::Function);
    assert!(
        compute_sym.is_public,
        "Compute should be public: {compute_sym:?}"
    );
    let helper_sym = syms
        .iter()
        .find(|s| s.name == "helper")
        .unwrap_or_else(|| panic!("expected 'helper' symbol from gopls, got: {syms:?}"));
    assert_eq!(helper_sym.kind, SymbolKind::Function);
    assert!(
        !helper_sym.is_public,
        "helper should be unexported: {helper_sym:?}"
    );

    // 2. definition
    let def = lsp_alpha
        .find_definition(alpha_clean, "Compute")
        .unwrap()
        .expect("expected definition for Compute");
    assert_eq!(def.name, "Compute");
    assert!(def.is_public);
    assert_eq!(def.range.start.row, 2);

    // 2b. hover (`hover_symbol` + `hover_at`)
    let hover = wait_for_hover(&lsp_alpha, alpha_clean, "Compute", Duration::from_secs(20))
        .expect("expected hover info for Compute from gopls");
    assert!(
        hover.contents.contains("Compute") && hover.contents.contains("int"),
        "unexpected gopls hover: {hover:?}"
    );
    let hover_pos = lsp_alpha
        .hover_at(alpha_clean, 2, 5)
        .unwrap()
        .expect("expected hover_at info for Compute");
    assert!(
        hover_pos.contents.contains("Compute"),
        "unexpected gopls hover_at: {hover_pos:?}"
    );

    // 3. references
    let refs = wait_for_references(
        &lsp_alpha,
        alpha_clean,
        "Compute",
        2,
        Duration::from_secs(20),
    );
    assert!(
        refs.len() >= 2,
        "expected at least 2 references to Compute, got: {refs:?}"
    );

    // 3b. cross-file references spanning alpha.go and beta.go
    let xf_refs = wait_for_cross_file_references(
        &lsp_alpha,
        alpha_clean,
        "Compute",
        |rs| rs.iter().any(|r| r.path == "alpha.go") && rs.iter().any(|r| r.path == "beta.go"),
        Duration::from_secs(20),
    );
    assert!(
        xf_refs.iter().any(|r| r.path == "alpha.go") && xf_refs.iter().any(|r| r.path == "beta.go"),
        "expected cross-file references in both alpha.go and beta.go, got: {xf_refs:?}"
    );
    for r in &xf_refs {
        let (s, e) = r
            .span
            .byte_range
            .unwrap_or_else(|| panic!("expected byte_range for {r:?}"));
        let text = if r.path == "alpha.go" {
            alpha_clean
        } else {
            beta_clean
        };
        assert_eq!(
            &text[s..e],
            "Compute",
            "unexpected cross-file ref slice for {r:?}"
        );
    }

    // 3c. prepareRename + cross-file rename (must NOT mutate disk files)
    let prep = wait_for_prepare_rename(&lsp_alpha, alpha_clean, "Compute", Duration::from_secs(20))
        .expect("expected prepareRename result for Compute from gopls");
    match prep {
        LspPrepareRename::Range { span, placeholder } => {
            let (s, e) = span
                .byte_range
                .expect("expected byte_range for prepareRename");
            assert_eq!(&alpha_clean[s..e], "Compute");
            if let Some(ph) = placeholder {
                assert_eq!(ph, "Compute");
            }
        }
        LspPrepareRename::DefaultBehavior => {}
    }
    let ren = lsp_alpha
        .rename_symbol(alpha_clean, "Compute", "Recompute")
        .unwrap()
        .expect("expected WorkspaceEdit for Compute from gopls");
    assert!(ren.from_document_changes, "gopls rename: {ren:?}");
    let alpha_doc = ren
        .documents
        .iter()
        .find(|d| d.path == "alpha.go")
        .unwrap_or_else(|| panic!("expected alpha.go in gopls WorkspaceEdit: {ren:?}"));
    let beta_doc = ren
        .documents
        .iter()
        .find(|d| d.path == "beta.go")
        .unwrap_or_else(|| panic!("expected beta.go in gopls WorkspaceEdit: {ren:?}"));
    assert!(
        alpha_doc.edits.len() >= 3,
        "gopls alpha edits: {alpha_doc:?}"
    );
    assert_eq!(beta_doc.edits.len(), 1, "gopls beta edits: {beta_doc:?}");
    for edit in &alpha_doc.edits {
        let (s, e) = edit.span.byte_range.expect("expected byte_range");
        assert_eq!(&alpha_clean[s..e], "Compute");
        assert_eq!(edit.new_text, "Recompute");
    }
    for edit in &beta_doc.edits {
        let (s, e) = edit.span.byte_range.expect("expected byte_range");
        assert_eq!(&beta_clean[s..e], "Compute");
        assert_eq!(edit.new_text, "Recompute");
    }
    assert!(
        !fs::read_to_string(dir.join("alpha.go"))
            .unwrap()
            .contains("Recompute")
    );
    assert!(
        !fs::read_to_string(dir.join("beta.go"))
            .unwrap()
            .contains("Recompute")
    );

    // 3d. textDocument/formatting via gopls (separate probe file, disk untouched)
    let fmt_probe_go = "package lspprobe\n\nfunc Bad( x   int ) int {return x+1}\n";
    let fmt_probe_go_path = dir.join("fmt_probe.go");
    write_file(&fmt_probe_go_path, fmt_probe_go);
    let lsp_fmt = LspSidecarSource::new(&dir)
        .with_binary(&gopls_bin)
        .with_file_path("fmt_probe.go")
        .with_init_timeout(Duration::from_secs(30))
        .with_timeout(Duration::from_secs(15));
    let formatted_go = lsp_fmt
        .format_document(
            fmt_probe_go,
            &LspFormattingOptions::for_language(AstLanguage::Go),
        )
        .unwrap()
        .expect("expected formatting output from gopls");
    assert_eq!(
        formatted_go, "package lspprobe\n\nfunc Bad(x int) int { return x + 1 }\n",
        "unexpected gopls formatting: {formatted_go:?}"
    );
    assert_eq!(
        fs::read_to_string(&fmt_probe_go_path).unwrap(),
        fmt_probe_go
    );

    // 4. didChange with type error -> error diagnostic appears on alpha.go
    let alpha_err_diags =
        wait_for_diagnostics(&lsp_alpha, alpha_broken, Duration::from_secs(20), |ds| {
            ds.iter().any(|d| d.severity == "error")
        });
    assert!(
        alpha_err_diags.iter().any(|d| d.severity == "error"),
        "expected error diagnostic in broken alpha.go, got: {alpha_err_diags:?}"
    );

    // 5. 2-file diagnostic isolation: clean beta.go must NOT receive alpha.go errors
    let beta_diags = lsp_beta
        .check_overlay_diagnostics(beta_clean, Duration::from_secs(5))
        .unwrap();
    assert!(
        beta_diags.iter().all(|d| d.severity != "error"),
        "alpha.go error leaked into clean beta.go: {beta_diags:?}"
    );

    // 6. didChange fixing alpha.go clears error diagnostic
    let alpha_fixed_diags =
        wait_for_diagnostics(&lsp_alpha, alpha_clean, Duration::from_secs(20), |ds| {
            ds.iter().all(|d| d.severity != "error")
        });
    assert!(
        alpha_fixed_diags.iter().all(|d| d.severity != "error"),
        "expected error diagnostic to clear after fix in alpha.go, got: {alpha_fixed_diags:?}"
    );

    // 7. Single warm session reused across both files, then clean shutdown/exit with zero zombies
    assert_eq!(lsp_session_count(), 1);
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    assert_eq!(lsp_session_count(), 0);
    assert_no_zombie_or_lingering_lsp("gopls");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_15_godot_real_tcp_integration() {
    let dir = temp_project_dir("godot");
    write_file(
        &dir.join("project.godot"),
        "[application]\nconfig/name=\"LspProbe\"\nconfig_version=5\n",
    );
    let gd_src = "\
extends Node

func greet(label: String) -> String:
\treturn \"hi \" + label
";
    write_file(&dir.join("player.gd"), gd_src);

    let Some(godot_bin) = detect_lsp_in_path_for_project(AstLanguage::GdScript, &dir) else {
        eprintln!("SKIP t_sh_15_godot_real_tcp_integration: godot not found in PATH");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    let bin_name = godot_bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !bin_name.starts_with("godot") {
        eprintln!(
            "SKIP t_sh_15_godot_real_tcp_integration: non-godot GDScript LSP configured: {}",
            godot_bin.display()
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    eprintln!("Using Godot at {}", godot_bin.display());

    // Without project.godot, generic detect_lsp_in_path must not report Godot editor as active.
    assert!(
        detect_lsp_in_path(AstLanguage::GdScript).is_none(),
        "detect_lsp_in_path(GdScript) must not return Godot editor without project_dir"
    );

    let _guard = integration_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    // 1. Managed GodotTcp spawn via `--lsp-port`.
    let managed = LspSidecarSource::new(&dir)
        .with_binary(&godot_bin)
        .with_file_path("player.gd")
        .with_init_timeout(Duration::from_secs(20))
        .with_timeout(Duration::from_secs(10));
    let caps = managed.server_capabilities().unwrap();
    assert!(caps.document_symbol_provider, "godot caps: {caps:?}");
    assert!(caps.hover_provider, "godot caps: {caps:?}");
    assert!(caps.definition_provider, "godot caps: {caps:?}");
    assert!(caps.references_provider, "godot caps: {caps:?}");
    assert!(caps.prepare_rename_provider, "godot caps: {caps:?}");
    assert!(!caps.document_formatting_provider, "godot caps: {caps:?}");

    let syms = managed.list_symbols(gd_src).unwrap();
    assert!(
        syms.iter().any(|s| s.name.ends_with("greet")),
        "expected greet symbol from Godot LSP, got: {syms:?}"
    );
    let hover = wait_for_hover(&managed, gd_src, "greet", Duration::from_secs(10))
        .expect("expected hover info for greet from Godot LSP");
    assert!(hover.contents.contains("greet"), "godot hover: {hover:?}");
    assert!(
        managed
            .format_document(
                gd_src,
                &LspFormattingOptions::for_language(AstLanguage::GdScript)
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(lsp_session_count(), 1);
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    assert_eq!(lsp_session_count(), 0);
    assert_no_zombie_or_lingering_lsp("godot");

    // 2. TcpAttach against an externally running Godot editor: reap must leave editor alive.
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut external = Command::new(&godot_bin)
        .args(["--headless", "--editor", "--path"])
        .arg(&dir)
        .arg("--lsp-port")
        .arg(port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if std::net::TcpStream::connect_timeout(
            &([127, 0, 0, 1], port).into(),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            break;
        }
        if Instant::now() >= wait_deadline {
            let _ = external.kill();
            let _ = external.wait();
            panic!("external Godot did not open TCP port {port} in time");
        }
        thread::sleep(Duration::from_millis(150));
    }

    let attached = LspSidecarSource::new(&dir)
        .with_file_path("player.gd")
        .with_tcp_endpoint(&format!("tcp://127.0.0.1:{port}"))
        .unwrap()
        .with_init_timeout(Duration::from_secs(15))
        .with_timeout(Duration::from_secs(10));
    let attach_syms = attached.list_symbols(gd_src).unwrap();
    assert!(
        attach_syms.iter().any(|s| s.name.ends_with("greet")),
        "expected greet symbol from attached Godot LSP, got: {attach_syms:?}"
    );
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    assert!(
        external.try_wait().unwrap().is_none(),
        "reaping TcpAttach must not terminate the external Godot process"
    );

    let _ = external.kill();
    let _ = external.wait();
    assert_no_zombie_or_lingering_lsp("godot");
    let _ = fs::remove_dir_all(&dir);
}
