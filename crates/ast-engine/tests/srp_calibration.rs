//! Dry-run calibration suite for the SRP AST analyzer across `crates/*/src` (`T-43.3` / `FR-18`).
//!
//! Run with `--nocapture` to inspect full threshold distributions, exact/near-duplicate
//! clusters, god-function candidates, thin-orchestrator checks, and declarative/i18n files
//! across the `mcp-studio` repository itself before enabling `balanced` enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use mcp_studio_ast_engine::{
    AstLanguage, FileSrpProfile, SymbolSrpProfile, analyze_file_srp, is_test_file_path,
    shingle_similarity,
};

const GOD_MAX_CYCLOMATIC: usize = 15;
const GOD_MAX_NESTING: usize = 4;
const GOD_MAX_PARAMS: usize = 7;
const SOFT_WARN_LINES: usize = 600;
const HARD_WARN_LINES: usize = 1000;
const RATCHET_DELTA_LINES: usize = 50;
const SAME_NAME_ALLOWLIST: &[&str] = &[
    "main", "new", "default", "run", "parse", "handle", "close", "render", "validate", "init",
    "get", "list", "create", "update", "delete", "toString", "equals", "hashCode",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize workspace root")
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_god_function(sym: &SymbolSrpProfile) -> bool {
    sym.cyclomatic_complexity > GOD_MAX_CYCLOMATIC
        && (sym.max_nesting > GOD_MAX_NESTING || sym.param_count > GOD_MAX_PARAMS)
}

#[derive(Default)]
struct CalibrationStats {
    total_files_seen: usize,
    unsupported_files: usize,
    test_files_skipped: usize,
    analyzed_files: usize,
    by_lang: BTreeMap<&'static str, usize>,
    declarative_files: Vec<(String, usize, usize)>,
    total_symbols: usize,
    skipped_small_symbols: usize,
    fingerprinted_symbols: usize,
    pass_through_wrappers: Vec<(String, String)>,
    multi_bool_params: Vec<(String, String, usize, usize)>,
    god_functions: Vec<(String, String, usize, usize, usize, usize)>,
    file_sizes: Vec<(String, usize, usize, bool)>,
    exact_groups: BTreeMap<String, Vec<(String, String)>>,
    same_name_groups: BTreeMap<String, BTreeSet<String>>,
    sig_entries: Vec<(String, String, String, [u8; 16])>,
    orchestrator_samples: Vec<(String, String, usize, usize, usize)>,
}

fn analyze_workspace_src(root: &Path) -> (CalibrationStats, f64) {
    let start = Instant::now();
    let crates_dir = root.join("crates");
    let mut files = Vec::new();
    for entry in fs::read_dir(&crates_dir).expect("read crates dir") {
        let src_dir = entry.expect("crate entry").path().join("src");
        if src_dir.is_dir() {
            collect_files(&src_dir, &mut files);
        }
    }
    files.sort();

    let mut stats = CalibrationStats::default();
    for path in files {
        stats.total_files_seen += 1;
        let rel = rel_posix(root, &path);
        if AstLanguage::from_path(&rel).is_none() {
            stats.unsupported_files += 1;
            continue;
        }
        if is_test_file_path(&rel) {
            stats.test_files_skipped += 1;
            continue;
        }
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read source {}: {e}", path.display()));
        let prof = analyze_file_srp(&source, &rel)
            .unwrap_or_else(|e| panic!("analyze {rel}: {e}"))
            .expect("supported language");

        record_file_stats(&mut stats, &rel, &prof);
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    (stats, elapsed_ms)
}

fn record_file_stats(stats: &mut CalibrationStats, rel: &str, prof: &FileSrpProfile) {
    stats.analyzed_files += 1;
    *stats.by_lang.entry(prof.lang.as_str()).or_insert(0) += 1;
    stats.skipped_small_symbols += prof.skipped_small_symbols;
    stats.total_symbols += prof.symbols.len();
    stats.file_sizes.push((
        rel.to_string(),
        prof.prod_non_test_lines,
        prof.total_lines,
        prof.is_generated_or_declarative,
    ));
    if prof.is_generated_or_declarative {
        stats.declarative_files.push((
            rel.to_string(),
            prof.prod_non_test_lines,
            prof.symbols.len(),
        ));
    }

    let is_orch_sample = rel.ends_with("/dispatch.rs")
        || rel.ends_with("_api/handlers.rs")
        || rel.ends_with("docs-en.js")
        || rel.ends_with("docs-id.js")
        || rel.contains("/mcp_guides/schemas/");

    for sym in &prof.symbols {
        if let Some(hash) = &sym.exact_norm_hash {
            stats.fingerprinted_symbols += 1;
            stats
                .exact_groups
                .entry(hash.clone())
                .or_default()
                .push((rel.to_string(), sym.name.clone()));
        }
        if let Some(sig) = sym.shingle_sig {
            let hash_key = sym.exact_norm_hash.clone().unwrap_or_default();
            stats
                .sig_entries
                .push((rel.to_string(), sym.name.clone(), hash_key, sig));
        }
        if !sym.is_method && !SAME_NAME_ALLOWLIST.contains(&sym.name.as_str()) {
            stats
                .same_name_groups
                .entry(sym.name.clone())
                .or_default()
                .insert(rel.to_string());
        }
        if sym.is_pass_through_wrapper {
            stats
                .pass_through_wrappers
                .push((rel.to_string(), sym.name.clone()));
        }
        if sym.bool_param_count >= 2 {
            stats.multi_bool_params.push((
                rel.to_string(),
                sym.name.clone(),
                sym.param_count,
                sym.bool_param_count,
            ));
        }
        if is_god_function(sym) {
            stats.god_functions.push((
                rel.to_string(),
                sym.name.clone(),
                sym.cyclomatic_complexity,
                sym.max_nesting,
                sym.param_count,
                sym.bool_param_count,
            ));
        }
        if is_orch_sample && sym.cyclomatic_complexity >= 6 {
            stats.orchestrator_samples.push((
                rel.to_string(),
                sym.name.clone(),
                sym.cyclomatic_complexity,
                sym.max_nesting,
                sym.param_count,
            ));
        }
    }
}

fn print_report(stats: &CalibrationStats, elapsed_ms: f64) {
    println!("\n================ SRP CALIBRATION REPORT (crates/*/src) ================");
    println!(
        "files_seen={} analyzed={} test_skipped={} unsupported={} elapsed_ms={elapsed_ms:.1}",
        stats.total_files_seen,
        stats.analyzed_files,
        stats.test_files_skipped,
        stats.unsupported_files
    );
    println!("by_lang={:?}", stats.by_lang);
    println!(
        "symbols_total={} fingerprinted={} skipped_small={} declarative_files={}",
        stats.total_symbols,
        stats.fingerprinted_symbols,
        stats.skipped_small_symbols,
        stats.declarative_files.len()
    );

    // File size distribution (excluding declarative/generated)
    let (mut le400, mut b401_600, mut soft, mut hard, mut exempt_big) = (0, 0, 0, 0, 0);
    let mut non_decl_sizes: Vec<&(String, usize, usize, bool)> = Vec::new();
    for item in &stats.file_sizes {
        let (_, prod, _, decl) = item;
        if *decl {
            if *prod > SOFT_WARN_LINES {
                exempt_big += 1;
            }
            continue;
        }
        non_decl_sizes.push(item);
        match *prod {
            0..=400 => le400 += 1,
            401..=SOFT_WARN_LINES => b401_600 += 1,
            601..=HARD_WARN_LINES => soft += 1,
            _ => hard += 1,
        }
    }
    println!(
        "file_size_non_decl: <=400:{le400} 401-600:{b401_600} 601-1000(soft):{soft} >1000(hard):{hard} exempt_decl>600:{exempt_big}"
    );
    non_decl_sizes.sort_by_key(|a| std::cmp::Reverse(a.1));
    println!("\n--- Top 20 Largest Non-Declarative Files (prod_non_test_lines / total) ---");
    for (rel, prod, total, _) in non_decl_sizes.iter().take(20) {
        println!("  {prod:5} / {total:5}  {rel}");
    }

    println!("\n--- Declarative/Generated Files & Specific i18n/Schema Targets ---");
    for (rel, prod, sym_cnt) in &stats.declarative_files {
        println!("  [DECL] {prod:5} prod  syms={sym_cnt:3}  {rel}");
    }
    for (rel, prod, total, decl) in &stats.file_sizes {
        if !*decl
            && (rel.ends_with("docs-en.js")
                || rel.ends_with("docs-id.js")
                || rel.contains("mcp_guides/schemas/"))
        {
            println!("  [NON-DECL TARGET] {prod:5} / {total:5}  {rel}");
        }
    }

    // Exact cross-file duplicates
    let exact_cross: Vec<(&String, Vec<&(String, String)>)> = stats
        .exact_groups
        .iter()
        .filter_map(|(h, items)| {
            let distinct_files: BTreeSet<&str> = items.iter().map(|(p, _)| p.as_str()).collect();
            if distinct_files.len() > 1 {
                Some((h, items.iter().collect()))
            } else {
                None
            }
        })
        .collect();
    println!(
        "\n--- Cross-File Exact Duplicates (exact_norm_hash): {} clusters ---",
        exact_cross.len()
    );
    for (hash, items) in exact_cross.iter().take(30) {
        let joined: Vec<String> = items.iter().map(|(p, n)| format!("{p}::{n}")).collect();
        println!("  [{}] {}", &hash[..12], joined.join(" | "));
    }

    // Same-name free function duplicates
    let same_cross: Vec<(&String, &BTreeSet<String>)> = stats
        .same_name_groups
        .iter()
        .filter(|(_, files)| files.len() > 1)
        .collect();
    println!(
        "\n--- Cross-File Same-Name Free Functions (outside allowlist): {} names ---",
        same_cross.len()
    );
    for (name, files) in same_cross.iter().take(40) {
        let list: Vec<&str> = files.iter().map(String::as_str).collect();
        println!("  {name} ({}): {}", files.len(), list.join(", "));
    }

    // God functions
    let mut gods = stats.god_functions.clone();
    gods.sort_by_key(|a| std::cmp::Reverse(a.2));
    println!(
        "\n--- God-Function Hits (cyc>15 && (nest>4 || params>7)): {} ---",
        gods.len()
    );
    for (rel, name, cyc, nest, params, bools) in &gods {
        println!("  cyc={cyc:3} nest={nest:2} params={params:2} bools={bools}  {rel}::{name}");
    }

    // Orchestrator samples
    let mut orchs = stats.orchestrator_samples.clone();
    orchs.sort_by_key(|a| std::cmp::Reverse(a.2));
    println!(
        "\n--- HTTP Handler / Dispatch / Schema High-Complexity Samples (cyc>=6): {} ---",
        orchs.len()
    );
    for (rel, name, cyc, nest, params) in orchs.iter().take(25) {
        println!("  cyc={cyc:3} nest={nest:2} params={params:2}  {rel}::{name}");
    }

    // SimHash near-duplicate histogram across distinct files with different exact_norm_hash
    let mut ge85 = 0usize;
    let mut ge88 = 0usize;
    let mut ge90 = 0usize;
    let mut ge92 = 0usize;
    let mut ge95 = 0usize;
    let mut top_near: Vec<(f64, &str, &str, &str, &str)> = Vec::new();
    let entries = &stats.sig_entries;
    for i in 0..entries.len() {
        let (ref p1, ref n1, ref h1, ref s1) = entries[i];
        for (p2, n2, h2, s2) in &entries[i + 1..] {
            if p1 == p2 || h1 == h2 {
                continue;
            }
            let sim = shingle_similarity(s1, s2);
            if sim >= 0.85 {
                ge85 += 1;
                if sim >= 0.88 {
                    ge88 += 1;
                }
                if sim >= 0.90 {
                    ge90 += 1;
                }
                if sim >= 0.92 {
                    ge92 += 1;
                }
                if sim >= 0.95 {
                    ge95 += 1;
                }
                if top_near.len() < 40 || sim > top_near[top_near.len() - 1].0 {
                    top_near.push((sim, p1, n1, p2, n2));
                    top_near.sort_by(|a, b| b.0.total_cmp(&a.0));
                    top_near.truncate(40);
                }
            }
        }
    }
    println!("\n--- SimHash 128-bit Near-Duplicate Pairs (cross-file, distinct exact hash) ---");
    println!(
        "  >=0.85: {ge85} | >=0.88: {ge88} | >=0.90: {ge90} | >=0.92: {ge92} | >=0.95: {ge95}"
    );
    for (sim, p1, n1, p2, n2) in top_near.iter().take(25) {
        println!("  {sim:.4}  {p1}::{n1}  <->  {p2}::{n2}");
    }

    // Pass-through wrappers & bool params
    println!(
        "\n--- Pass-Through Wrappers: {} (showing up to 20) ---",
        stats.pass_through_wrappers.len()
    );
    for (rel, name) in stats.pass_through_wrappers.iter().take(20) {
        println!("  {rel}::{name}");
    }
    println!(
        "\n--- Functions with >=2 Bool Params: {} (showing up to 20) ---",
        stats.multi_bool_params.len()
    );
    for (rel, name, params, bools) in stats.multi_bool_params.iter().take(20) {
        println!("  bools={bools} params={params}  {rel}::{name}");
    }
    println!("=========================================================================\n");
}

#[test]
fn workspace_srp_calibration_dry_run() {
    let root = workspace_root();
    let (stats, elapsed_ms) = analyze_workspace_src(&root);
    print_report(&stats, elapsed_ms);

    assert!(
        stats.analyzed_files >= 200,
        "expected >= 200 analyzed files"
    );
    assert!(stats.total_symbols >= 1000, "expected >= 1000 symbols");
    // Trait impl methods for standard formatting/default must never appear in analyzed symbols.
    for (rel, _, _, _) in &stats.file_sizes {
        assert!(!is_test_file_path(rel), "test file leaked: {rel}");
    }
    assert!(
        !stats
            .exact_groups
            .values()
            .flatten()
            .any(|(_, name)| name.ends_with("::fmt") && name.contains("Display")),
        "Display trait impl leaked into exact fingerprints"
    );
    assert!(
        !stats
            .declarative_files
            .iter()
            .any(|(rel, _, _)| rel == "crates/ast-engine/src/srp/loc.rs"),
        "loc.rs marker literals must not trigger is_generated_or_declarative"
    );
    for (rel, name) in [
        (
            "crates/server/src/cloudflare_api/handlers.rs",
            "default_origin_host",
        ),
        (
            "crates/server/src/agent_support/handlers.rs",
            "default_provider",
        ),
        ("crates/core/src/policy/mod.rs", "ToolPolicy::allow_all"),
        (
            "crates/core/src/policy/mod.rs",
            "JobCommandPolicy::deny_all",
        ),
    ] {
        assert!(
            !stats
                .pass_through_wrappers
                .iter()
                .any(|(p, n)| p == rel && n == name),
            "0-arg default/conversion false positive leaked: {rel}::{name}"
        );
    }
}

#[test]
fn synthetic_calibration_catches_real_violations_and_skips_valid_patterns() {
    // 1. Exact duplicate with renamed locals/comments/spacing
    let orig = r#"
pub fn compute_invoice(price: i64, qty: i64, tax: i64) -> i64 {
    let base = price * qty;
    let discounted = apply_discount(base, 10);
    let taxed = discounted + tax;
    let clamped = clamp_total(taxed, 0, 10000);
    if clamped > 5000 {
        return emit_ledger("large", clamped);
    }
    emit_ledger("small", clamped)
}
"#;
    let renamed = r#"
pub fn calc_receipt(unit: i64, count: i64, fee: i64) -> i64 {
    // Variable names, comments, and literals changed
    let sub = unit * count;
    let after = apply_discount(sub, 99);
    let gross = after + fee;
    let bounded = clamp_total(gross, 5, 99999);
    if bounded > 2500 {
        return emit_ledger("high", bounded);
    }
    emit_ledger("low", bounded)
}
"#;
    let p1 = analyze_file_srp(orig, "src/invoice.rs").unwrap().unwrap();
    let p2 = analyze_file_srp(renamed, "src/receipt.rs")
        .unwrap()
        .unwrap();
    assert_eq!(p1.symbols[0].exact_norm_hash, p2.symbols[0].exact_norm_hash);

    // 2. Thin orchestrator (sequential `?` calls) must NOT trigger god-function
    let thin = r#"
pub fn handle_create(req: Req, db: &Db, fs: &Fs, bus: &Bus) -> Result<Resp, Err> {
    let parsed = parse_req(req)?;
    let auth = check_auth(db, &parsed)?;
    let policy = check_policy(db, &auth)?;
    let quota = check_quota(db, &auth)?;
    let saved = write_entity(db, &parsed, &policy, &quota)?;
    let synced = write_file(fs, &saved)?;
    let event = emit_event(bus, &synced)?;
    Ok(build_response(event))
}
"#;
    let p_thin = analyze_file_srp(thin, "src/handler.rs").unwrap().unwrap();
    assert!(!is_god_function(&p_thin.symbols[0]));
    assert_eq!(p_thin.symbols[0].cyclomatic_complexity, 1);
    assert_eq!(p_thin.symbols[0].max_nesting, 0);

    // 3. Synthetic god function MUST trigger
    let god = r#"
pub fn god_eval(a: i32, b: i32, c: i32, d: i32) -> i32 {
    let mut acc = 0;
    if a > 0 && b > 0 && c > 0 && d > 0 {
        for i in 0..a {
            if i % 2 == 0 || b > i {
                while acc < c {
                    match acc {
                        0 => acc += 1,
                        1 => acc += 2,
                        2 => acc += 3,
                        3 => acc += 4,
                        4 => acc += 5,
                        _ => {
                            if d > acc {
                                acc += d;
                            } else if a > acc {
                                acc += a;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    acc
}
"#;
    let p_god = analyze_file_srp(god, "src/god.rs").unwrap().unwrap();
    assert!(
        is_god_function(&p_god.symbols[0]),
        "expected god function trigger, got cyc={} nest={} params={}",
        p_god.symbols[0].cyclomatic_complexity,
        p_god.symbols[0].max_nesting,
        p_god.symbols[0].param_count
    );

    // 4. Long declarative lookup table (> 1000 lines, 0 functions) => exempt declarative
    let mut table = String::from("pub const ERROR_CODES: &[(&str, &str)] = &[\n");
    for i in 0..1020 {
        table.push_str(&format!("    (\"ERR_{i}\", \"message {i}\"),\n"));
    }
    table.push_str("];\n");
    let p_decl = analyze_file_srp(&table, "src/error_table.rs")
        .unwrap()
        .unwrap();
    assert!(p_decl.prod_non_test_lines > HARD_WARN_LINES);
    assert!(p_decl.is_generated_or_declarative);

    // 5. File-size ratchet check using non-test LOC (ignores comments & #[cfg(test)])
    let mut legacy = String::new();
    for i in 0..1010 {
        legacy.push_str(&format!("pub const C_{i}: usize = {i};\n"));
    }
    legacy.push_str("// comment line\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n");
    let p_legacy = analyze_file_srp(&legacy, "src/legacy.rs").unwrap().unwrap();
    assert_eq!(p_legacy.prod_non_test_lines, 1010);

    let mut grew = legacy.clone();
    for i in 1010..1061 {
        grew.push_str(&format!("pub const C_{i}: usize = {i};\n"));
    }
    let p_grew = analyze_file_srp(&grew, "src/legacy.rs").unwrap().unwrap();
    assert_eq!(
        p_grew.prod_non_test_lines - p_legacy.prod_non_test_lines,
        51
    );
    assert!(p_grew.prod_non_test_lines - p_legacy.prod_non_test_lines > RATCHET_DELTA_LINES);
}
