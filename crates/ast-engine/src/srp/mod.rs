//! Multi-language tree-sitter SRP analyzer, 2-tier AST fingerprinting, and
//! non-test production LOC counter (`T-43.1` / `FR-18`).
//!
//! Extracts pure syntactic facts without coupling to policy configuration
//! (`SrpGateMode`, `SrpGateConfig`, waiver rules, and glob exemptions belong to
//! `crates/core/src/srp.rs`).

use std::collections::HashMap;

use tree_sitter::Tree;

use crate::contract::hash_signature;
use crate::symbol::{AstError, AstLanguage, Range};
use crate::treesitter::parse_in;

/// Minimum meaningful AST tokens required to emit duplicate fingerprints (`FR-18.3`).
pub const DEFAULT_MIN_MEANINGFUL_TOKENS: usize = 25;
/// Minimum body statements required to emit duplicate fingerprints (`FR-18.3`).
pub const DEFAULT_MIN_STATEMENT_COUNT: usize = 5;
/// Token n-gram window used for SimHash 128-bit near-duplicate signatures (`FR-18.6`).
pub const DEFAULT_SHINGLE_NGRAM_SIZE: usize = 5;

/// Configurable extraction thresholds for [`analyze_tree_srp_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpAnalyzeOptions {
    pub min_meaningful_tokens: usize,
    pub min_statement_count: usize,
    pub shingle_ngram_size: usize,
}

impl Default for SrpAnalyzeOptions {
    fn default() -> Self {
        Self {
            min_meaningful_tokens: DEFAULT_MIN_MEANINGFUL_TOKENS,
            min_statement_count: DEFAULT_MIN_STATEMENT_COUNT,
            shingle_ngram_size: DEFAULT_SHINGLE_NGRAM_SIZE,
        }
    }
}

/// Extracted SRP metrics and optional 2-tier fingerprints for a single function or method.
///
/// Small functions below the token/statement thresholds keep `exact_norm_hash` and
/// `shingle_sig` as `None` while still exposing `is_pass_through_wrapper` (`FR-18.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSrpProfile {
    pub name: String,
    pub is_method: bool,
    pub is_public: bool,
    pub range: Range,
    pub meaningful_tokens: usize,
    pub statement_count: usize,
    pub cyclomatic_complexity: usize,
    pub max_nesting: usize,
    pub param_count: usize,
    pub bool_param_count: usize,
    pub is_pass_through_wrapper: bool,
    pub exact_norm_hash: Option<String>,
    pub shingle_sig: Option<[u8; 16]>,
}

/// File-level SRP metrics and analyzed function profiles (`T-43.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSrpProfile {
    pub lang: AstLanguage,
    pub is_test_file: bool,
    pub total_lines: usize,
    pub prod_non_test_lines: usize,
    pub is_generated_or_declarative: bool,
    pub skipped_small_symbols: usize,
    pub symbols: Vec<SymbolSrpProfile>,
}

/// Returns `true` when `path` matches common test directory or filename conventions across
/// the 6 supported languages.
pub fn is_test_file_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let mut parts = norm.rsplit('/');
    let file = parts.next().unwrap_or("");
    if parts.any(|dir| matches!(dir, "tests" | "__tests__")) {
        return true;
    }
    if matches!(file, "tests.rs" | "test.rs")
        || file.ends_with("_test.rs")
        || file.ends_with("_tests.rs")
        || file.ends_with("_test.go")
        || file.ends_with("_test.py")
        || file.ends_with("_test.gd")
        || (file.starts_with("test_") && (file.ends_with(".py") || file.ends_with(".gd")))
    {
        return true;
    }
    const JS_EXTS: &[&str] = &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
    JS_EXTS.iter().any(|ext| {
        file.strip_suffix(ext)
            .is_some_and(|base| base.ends_with(".test") || base.ends_with(".spec"))
    })
}

/// Normalized Hamming similarity in `[0.0, 1.0]` between two 128-bit SimHash signatures.
pub fn shingle_similarity(a: &[u8; 16], b: &[u8; 16]) -> f64 {
    let differing: u32 = a
        .iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum();
    1.0 - (f64::from(differing) / 128.0)
}

/// Analyze a source file by detecting its language from `path`.
/// Returns `Ok(None)` for unsupported file extensions.
pub fn analyze_file_srp(source: &str, path: &str) -> Result<Option<FileSrpProfile>, AstError> {
    let Some(lang) = AstLanguage::from_path(path) else {
        return Ok(None);
    };
    analyze_file_srp_in(source, lang, path).map(Some)
}

/// Parse `source` as `lang` and compute its [`FileSrpProfile`].
pub fn analyze_file_srp_in(
    source: &str,
    lang: AstLanguage,
    path_hint: &str,
) -> Result<FileSrpProfile, AstError> {
    let tree = parse_in(source, lang)?;
    Ok(analyze_tree_srp(&tree, source, lang, path_hint))
}

/// Compute a [`FileSrpProfile`] from an existing tree-sitter [`Tree`] using default thresholds.
pub fn analyze_tree_srp(
    tree: &Tree,
    source: &str,
    lang: AstLanguage,
    path_hint: &str,
) -> FileSrpProfile {
    analyze_tree_srp_with_options(tree, source, lang, path_hint, &SrpAnalyzeOptions::default())
}

/// Compute a [`FileSrpProfile`] from an existing tree-sitter [`Tree`] with custom thresholds.
pub fn analyze_tree_srp_with_options(
    tree: &Tree,
    source: &str,
    lang: AstLanguage,
    path_hint: &str,
    options: &SrpAnalyzeOptions,
) -> FileSrpProfile {
    let is_test_file = is_test_file_path(path_hint);
    let total_lines = if source.is_empty() {
        0
    } else {
        source.lines().count()
    };
    if is_test_file {
        return FileSrpProfile {
            lang,
            is_test_file: true,
            total_lines,
            prod_non_test_lines: 0,
            is_generated_or_declarative: has_generated_header(source),
            skipped_small_symbols: 0,
            symbols: Vec::new(),
        };
    }

    let root = tree.root_node();
    let mut prod_flags = vec![false; total_lines];
    mark_prod_lines(root, source, lang, &mut prod_flags);
    let prod_non_test_lines = prod_flags.into_iter().filter(|&b| b).count();

    let mut candidates = Vec::new();
    collect_fn_candidates(root, source, lang, &mut candidates);
    let mut symbols = Vec::with_capacity(candidates.len());
    let mut skipped_small_symbols = 0usize;
    for cand in candidates {
        let profile = analyze_fn_candidate(&cand, source, lang, options);
        if profile.exact_norm_hash.is_none() {
            skipped_small_symbols += 1;
        }
        symbols.push(profile);
    }

    let is_generated_or_declarative =
        has_generated_header(source) || (prod_non_test_lines > 0 && symbols.is_empty());
    FileSrpProfile {
        lang,
        is_test_file: false,
        total_lines,
        prod_non_test_lines,
        is_generated_or_declarative,
        skipped_small_symbols,
        symbols,
    }
}

mod collect;
mod fingerprint;
mod loc;
mod metrics;

use self::collect::{FnCandidate, collect_fn_candidates};
use self::fingerprint::{collect_local_bindings, compute_simhash_128, normalize_tokens};
use self::loc::{has_generated_header, mark_prod_lines};
use self::metrics::{
    collect_complexity, count_statements, detect_pass_through_wrapper, extract_params,
};

fn analyze_fn_candidate(
    cand: &FnCandidate<'_>,
    source: &str,
    lang: AstLanguage,
    options: &SrpAnalyzeOptions,
) -> SymbolSrpProfile {
    let (param_count, bool_param_count, param_names) =
        extract_params(cand.param_node, cand.single_param, source, lang);
    let Some(body) = cand.body else {
        return SymbolSrpProfile {
            name: cand.name.clone(),
            is_method: cand.is_method,
            is_public: cand.is_public,
            range: cand.outer_range,
            meaningful_tokens: 0,
            statement_count: 0,
            cyclomatic_complexity: 1,
            max_nesting: 0,
            param_count,
            bool_param_count,
            is_pass_through_wrapper: false,
            exact_norm_hash: None,
            shingle_sig: None,
        };
    };

    let statement_count = count_statements(body, lang);
    let (mut cyclomatic_complexity, mut max_nesting) = (1usize, 0usize);
    collect_complexity(
        body,
        source,
        lang,
        0,
        &mut cyclomatic_complexity,
        &mut max_nesting,
    );
    let is_pass_through_wrapper =
        detect_pass_through_wrapper(body, source, lang, &param_names, cand.is_method);

    let mut local_names = param_names;
    collect_local_bindings(body, source, lang, &mut local_names);
    let mut norm_map = HashMap::new();
    let mut tokens = Vec::new();
    normalize_tokens(body, source, lang, &local_names, &mut norm_map, &mut tokens);
    let meaningful_tokens = tokens.len();

    let (exact_norm_hash, shingle_sig) = if meaningful_tokens >= options.min_meaningful_tokens
        && statement_count >= options.min_statement_count
    {
        let joined = tokens
            .iter()
            .map(|(_, tok)| tok.as_str())
            .collect::<Vec<_>>()
            .join("\x1f");
        (
            Some(hash_signature(&joined)),
            Some(compute_simhash_128(
                &tokens,
                options.shingle_ngram_size.max(1),
            )),
        )
    } else {
        (None, None)
    };

    SymbolSrpProfile {
        name: cand.name.clone(),
        is_method: cand.is_method,
        is_public: cand.is_public,
        range: cand.outer_range,
        meaningful_tokens,
        statement_count,
        cyclomatic_complexity,
        max_nesting,
        param_count,
        bool_param_count,
        is_pass_through_wrapper,
        exact_norm_hash,
        shingle_sig,
    }
}
