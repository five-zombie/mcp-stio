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

use mcp_studio_ast_engine::{
    AstLanguage, LspDiagnostic, LspSidecarSource, SymbolKind, SymbolSource, detect_lsp_in_path,
    lsp_session_count, reap_lsp_sessions,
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
    42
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
\treturn 42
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
