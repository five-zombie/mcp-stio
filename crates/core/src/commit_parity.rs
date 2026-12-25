//! Pure commit parity engine, mandatory commit comment guard, split-aware
//! cross-file symbol mapper, deterministic bundle hashing, and Layer-2
//! explanation evaluator (`F44` / `T-44.2`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use mcp_studio_ast_engine::{
    AstLanguage, FileParitySurface, JsonParityDiff, JsonParityKind, ParitySymbol, SymbolVisibility,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::tickets::{FileOp, FileTarget};

/// Minimum trimmed character length for a valid commit comment.
pub const MIN_COMMIT_COMMENT_CHARS: usize = 15;
/// Minimum distinct non-generic technical tokens for a valid commit comment.
pub const MIN_COMMIT_COMMENT_TOKENS: usize = 3;
/// Minimum trimmed character length for a parity explanation `reason`.
pub const MIN_EXPLANATION_REASON_CHARS: usize = 15;
/// Minimum distinct non-generic technical tokens for a parity explanation `reason`.
pub const MIN_EXPLANATION_REASON_TOKENS: usize = 3;
/// Minimum trimmed character length for a parity explanation `impact`.
pub const MIN_EXPLANATION_IMPACT_CHARS: usize = 10;
/// Minimum distinct non-generic technical tokens for a parity explanation `impact`.
pub const MIN_EXPLANATION_IMPACT_TOKENS: usize = 2;
/// Maximum guided commit-parity rejections per ticket exempt from session breaker tripping.
pub const DEFAULT_MAX_PARITY_EXEMPT_RETRIES: u64 = 3;

const VAGUE_REASON_TOKENS: &[&str] = &[
    "cleanup",
    "clean",
    "optimization",
    "optimize",
    "optimise",
    "refactor",
    "refactoring",
    "misc",
    "wip",
    "unused",
    "deprecated",
    "removed",
    "remove",
    "simplify",
    "simplified",
    "todo",
    "tbd",
    "fix",
    "fixed",
    "bug",
    "bugfix",
    "done",
    "ok",
    "okay",
    "fine",
    "update",
    "updated",
    "updates",
    "change",
    "changed",
    "changes",
    "minor",
    "general",
    "better",
    "good",
    "test",
    "testing",
    "temp",
    "temporary",
    "stuff",
    "housekeeping",
    "dead",
    "none",
    "tidy",
    "quick",
    "simple",
    "easy",
    // Indonesian generic/vague tokens rejected as sole justification
    "pembersihan",
    "bersihkan",
    "bersih",
    "rapikan",
    "merapikan",
    "rapi",
    "optimasi",
    "optimalisasi",
    "refaktor",
    "perbaikan",
    "perbaiki",
    "perbarui",
    "perubahan",
    "ubah",
    "hapus",
    "dihapus",
    "menghapus",
    "sementara",
    "kecil",
    "umum",
    "lainnya",
    "biasa",
    "standar",
    "kosong",
    "dipakai",
    "terpakai",
    "coba",
    "tes",
    "nanti",
    "belakangan",
    "baik",
    "lama",
    "baru",
    "selesai",
    "oke",
    "bagus",
];

const FILLER_TOKENS: &[&str] = &[
    "a",
    "an",
    "and",
    "api",
    "as",
    "at",
    "be",
    "by",
    "code",
    "file",
    "files",
    "for",
    "from",
    "function",
    "functions",
    "in",
    "is",
    "it",
    "its",
    "just",
    "less",
    "more",
    "not",
    "now",
    "of",
    "on",
    "or",
    "some",
    "that",
    "the",
    "this",
    "to",
    "was",
    "were",
    "with",
    // Indonesian fillers
    "dan",
    "yang",
    "yg",
    "untuk",
    "utk",
    "dengan",
    "dgn",
    "pada",
    "dari",
    "ke",
    "di",
    "ini",
    "itu",
    "saja",
    "aja",
    "cuma",
    "biar",
    "agar",
    "supaya",
    "lebih",
    "tidak",
    "tak",
    "ada",
    "dampak",
    "kode",
    "fungsi",
    "sudah",
    "belum",
    "tanpa",
    "apa",
    "karena",
    "krn",
    "buat",
];

const VAGUE_IMPACT_EXACT: &[&str] = &[
    "",
    "none",
    "n/a",
    "na",
    "tbd",
    "todo",
    "unknown",
    "minimal",
    "low",
    "nothing",
    "no impact",
    "zero impact",
    "tidak ada",
    "tidak ada dampak",
    "aman",
    "sama saja",
];

const VAGUE_IMPACT_SUBSTRINGS: &[&str] = &[
    "no impact",
    "zero impact",
    "no real impact",
    "no known impact",
    "no caller impact",
    "no user impact",
    "no visible impact",
    "no breaking impact",
    "no effect",
    "no changes",
    "nothing changes",
    "nothing change",
    "does not affect",
    "doesn't affect",
    "does not impact",
    "doesn't impact",
    "does not break",
    "doesn't break",
    "won't affect",
    "won't impact",
    "won't break",
    "tidak ada dampak",
    "tidak ada pengaruh",
    "tidak ada efek",
    "tidak ada perubahan",
    "tidak berpengaruh",
    "tidak berdampak",
    "tidak memengaruhi",
    "tidak mempengaruhi",
];

// ------------------------------------------------------------------ comment validation

/// Typed validation error for [`validate_commit_comment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitCommentError {
    Missing,
    TooShort { len: usize, min: usize },
    TooVague { distinct_tokens: usize, min: usize },
}

impl std::fmt::Display for CommitCommentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "commit comment is required and must not be empty"),
            Self::TooShort { len, min } => {
                write!(f, "commit comment too short ({len} chars; min {min})")
            }
            Self::TooVague {
                distinct_tokens,
                min,
            } => write!(
                f,
                "commit comment lacks concrete technical tokens ({distinct_tokens} non-generic tokens; min {min})"
            ),
        }
    }
}

impl std::error::Error for CommitCommentError {}

fn distinct_non_vague_tokens(text: &str) -> HashSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .map(|tok| tok.trim_matches(|c| c == '_' || c == '-'))
        .filter(|tok| {
            tok.len() >= 2
                && !VAGUE_REASON_TOKENS.contains(tok)
                && !FILLER_TOKENS.contains(tok)
                && tok.chars().any(|c| c.is_ascii_alphabetic())
        })
        .map(str::to_string)
        .collect()
}

/// Validate a mandatory `buffer.commit` / `virtual.merge` comment (`>= 15` chars,
/// `>= 3` distinct non-generic technical tokens, rejecting EN+ID vague boilerplate).
pub fn validate_commit_comment(comment: &str) -> Result<String, CommitCommentError> {
    let trimmed = comment.trim();
    if trimmed.is_empty() {
        return Err(CommitCommentError::Missing);
    }
    let len = trimmed.chars().count();
    if len < MIN_COMMIT_COMMENT_CHARS {
        return Err(CommitCommentError::TooShort {
            len,
            min: MIN_COMMIT_COMMENT_CHARS,
        });
    }
    let tokens = distinct_non_vague_tokens(trimmed);
    if tokens.len() < MIN_COMMIT_COMMENT_TOKENS {
        return Err(CommitCommentError::TooVague {
            distinct_tokens: tokens.len(),
            min: MIN_COMMIT_COMMENT_TOKENS,
        });
    }
    Ok(trimmed.to_string())
}

// ------------------------------------------------------------------ bundle hash

/// Single staged or deleted file entry hashed into a deterministic commit bundle digest.
#[derive(Debug, Clone, Copy)]
pub struct BundleFileEntry<'a> {
    pub path: &'a str,
    pub deleted: bool,
    pub bytes: &'a [u8],
}

/// Extract sorted deterministic JSONPath-style keys (`$.a`, `$.a.b`) from a JSON value.
pub fn extract_json_key_paths(val: &serde_json::Value) -> Vec<String> {
    fn walk(prefix: &str, v: &serde_json::Value, out: &mut BTreeSet<String>) {
        if let serde_json::Value::Object(map) = v {
            for (k, child) in map {
                let path = format!("{prefix}.{k}");
                out.insert(path.clone());
                walk(&path, child, out);
            }
        }
    }
    let mut set = BTreeSet::new();
    walk("$", val, &mut set);
    set.into_iter().collect()
}

/// Compute a deterministic SHA-256 hex digest over all staged file paths and stitched bytes.
/// Any 1-byte change, rename, addition, or deletion alters the digest.
pub fn compute_bundle_sha256(files: &[BundleFileEntry<'_>]) -> String {
    let mut normalized: Vec<(String, bool, &[u8])> = files
        .iter()
        .map(|f| (normalize_rel_path(f.path), f.deleted, f.bytes))
        .collect();
    normalized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut hasher = Sha256::new();
    hasher.update(b"mcp-studio:commit-parity-bundle:v1\n");
    for (path, deleted, bytes) in normalized {
        hasher.update(if deleted { b"D" } else { b"P" });
        hasher.update((path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    hex::encode(hasher.finalize())
}

// ------------------------------------------------------------------ parity types

/// Explicit agent-supplied mapping describing a cross-file symbol move or rename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitMapping {
    pub from_path: String,
    pub from_symbol: String,
    pub to_path: String,
    pub to_symbol: String,
}

/// External caller reference located outside the ticket's touched files.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolCallerRef {
    pub path: String,
    pub line: usize,
}

/// Pre-extracted parity inputs for one staged or deleted file in a ticket commit.
#[derive(Debug, Clone)]
pub struct StagedParityFile {
    pub path: String,
    pub op: FileOp,
    pub before_surface: Option<FileParitySurface>,
    pub after_surface: Option<FileParitySurface>,
    pub json_diff: Option<JsonParityDiff>,
    pub before_json_keys: Vec<String>,
    pub after_json_keys: Vec<String>,
}

/// Input bundle passed into [`evaluate_ticket_commit_parity`].
pub struct TicketParityInput<'a> {
    pub manifest: &'a [FileTarget],
    pub files: &'a [StagedParityFile],
    pub split_mappings: &'a [SplitMapping],
    pub external_callers: &'a BTreeMap<String, Vec<SymbolCallerRef>>,
}

/// How a moved symbol was proven preserved across split files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitMoveKind {
    ExactMove,
    ReExportedMove,
    SamePackageMove,
    MappedMove,
    AliasedReExport,
}

/// Machine-verified cross-file split move entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitMatch {
    pub from_path: String,
    pub from_symbol: String,
    pub to_path: String,
    pub to_symbol: String,
    pub kind: SplitMoveKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_reexport: Option<String>,
}

/// Specific kind of capability or schema regression detected by Layer 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityLossKind {
    SymbolRemoved,
    VisibilityNarrowed,
    ContractChanged,
    MissingReExport,
    JsonMissingKey,
    JsonTypeNarrowed,
    JsonEnumNarrowed,
    JsonRequiredAdded,
    JsonConstraintTightened,
    FileDeleted,
}

/// Single unexplained capability/contract reduction entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityLoss {
    pub path: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<String>,
    pub kind: CapabilityLossKind,
    pub is_public: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_hash: Option<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callers: Vec<SymbolCallerRef>,
}

/// Deterministic Layer-1 commit parity report across all files in a ticket.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CommitParityReport {
    pub before_capability_count: usize,
    pub after_capability_count: usize,
    pub reduction_pct: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial_split_missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_matches: Vec<SplitMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub losses: Vec<CapabilityLoss>,
}

impl CommitParityReport {
    pub fn is_clean(&self) -> bool {
        self.partial_split_missing_paths.is_empty() && self.losses.is_empty()
    }
}

/// Agent-supplied explanation for a detected capability/schema reduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityExplanation {
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub reason: String,
    pub impact: String,
    pub replacement: String,
}

/// Structured rejection error emitted by Layer-2 explanation validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplanationError {
    pub path: String,
    pub symbol: String,
    pub code: String,
    pub message: String,
}

/// Final Layer-1 / Layer-2 Commit Parity Gate decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ParityGateDecision {
    Pass {
        report: CommitParityReport,
    },
    RejectToTicket {
        code: String,
        reason: String,
        report: CommitParityReport,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        explanation_errors: Vec<ExplanationError>,
    },
    AutoApproveVerified {
        report: CommitParityReport,
        verified_notes: Vec<String>,
    },
    EscalateHuman {
        report: CommitParityReport,
        explanations: Vec<ParityExplanation>,
        escalation_reasons: Vec<String>,
    },
}

// ------------------------------------------------------------------ path & re-export resolution

pub(crate) fn normalize_rel_path(raw: &str) -> String {
    let normalized = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn parent_dir(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("")
}

fn file_stem(rel: &str) -> &str {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(name)
}

fn join_norm(base: &str, rel: &str) -> String {
    if base.is_empty() {
        normalize_rel_path(rel)
    } else if rel.is_empty() {
        normalize_rel_path(base)
    } else {
        normalize_rel_path(&format!("{base}/{rel}"))
    }
}

fn crate_src_root(origin: &str) -> &str {
    if origin.starts_with("src/") {
        return "src";
    }
    if let Some(idx) = origin.find("/src/") {
        return &origin[..idx + "/src".len()];
    }
    ""
}

fn barrel_paths_for_source(src_path: &str, lang: AstLanguage) -> Vec<String> {
    let norm = normalize_rel_path(src_path);
    let mut out = vec![norm.clone()];
    let parent = parent_dir(&norm);
    let stem = file_stem(&norm);
    if stem.is_empty() {
        return out;
    }
    let sub_dir = join_norm(parent, stem);
    match lang {
        AstLanguage::Rust if !matches!(stem, "mod" | "lib" | "main") => {
            out.push(join_norm(&sub_dir, "mod.rs"));
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript if stem != "index" => {
            for ext in ["ts", "tsx", "js", "jsx", "mjs", "cjs"] {
                out.push(join_norm(&sub_dir, &format!("index.{ext}")));
            }
        }
        AstLanguage::Python if stem != "__init__" => {
            out.push(join_norm(&sub_dir, "__init__.py"));
        }
        _ => {}
    }
    out
}

fn resolve_reexport_targets(
    origin_path: &str,
    lang: AstLanguage,
    module_spec: &str,
) -> Vec<String> {
    let spec = module_spec.trim();
    if spec.is_empty() {
        return vec![normalize_rel_path(origin_path)];
    }
    let parent = parent_dir(origin_path);
    let stem = file_stem(origin_path);
    let mut out = Vec::new();
    match lang {
        AstLanguage::Rust => {
            let mut bases = Vec::new();
            let rest = if let Some(r) = spec.strip_prefix("crate::") {
                bases.push(crate_src_root(origin_path).to_string());
                r.to_string()
            } else if let Some(r) = spec.strip_prefix("self::") {
                bases.push(parent.to_string());
                if !matches!(stem, "mod" | "lib" | "main") {
                    bases.push(join_norm(parent, stem));
                }
                r.to_string()
            } else if spec.starts_with("super::") {
                let mut dir = parent.to_string();
                let mut rem = spec;
                while let Some(next) = rem.strip_prefix("super::") {
                    rem = next;
                    dir = parent_dir(&dir).to_string();
                }
                bases.push(dir);
                rem.to_string()
            } else {
                bases.push(parent.to_string());
                if !matches!(stem, "mod" | "lib" | "main") {
                    bases.push(join_norm(parent, stem));
                }
                if parent.is_empty() {
                    bases.push("src".to_string());
                }
                spec.to_string()
            };
            let rel_mod = rest.replace("::", "/");
            for base in bases {
                let joined = join_norm(&base, rel_mod.trim_matches('/'));
                if !joined.is_empty() {
                    out.push(format!("{joined}.rs"));
                    out.push(format!("{joined}/mod.rs"));
                }
            }
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            let base = if spec.starts_with('.') { parent } else { "" };
            let joined = join_norm(base, spec);
            if !joined.is_empty() {
                let exts = ["ts", "tsx", "js", "jsx", "mts", "cts", "mjs", "cjs"];
                if exts.iter().any(|e| joined.ends_with(&format!(".{e}"))) {
                    out.push(joined.clone());
                }
                for ext in exts {
                    out.push(format!("{joined}.{ext}"));
                    out.push(format!("{joined}/index.{ext}"));
                }
            }
        }
        AstLanguage::Python => {
            let mut dots = 0usize;
            for ch in spec.chars() {
                if ch == '.' {
                    dots += 1;
                } else {
                    break;
                }
            }
            let rem = &spec[dots..];
            let mut dir = parent.to_string();
            for _ in 1..dots {
                dir = parent_dir(&dir).to_string();
            }
            let rel_mod = rem.replace('.', "/");
            let joined = join_norm(&dir, &rel_mod);
            if !joined.is_empty() {
                out.push(format!("{joined}.py"));
                out.push(format!("{joined}/__init__.py"));
            }
        }
        AstLanguage::Go | AstLanguage::GdScript => {}
    }
    out.sort();
    out.dedup();
    out
}

fn find_reexport_covering(
    src_path: &str,
    lang: AstLanguage,
    before_vis: &SymbolVisibility,
    expected_exported: &str,
    dst_path: &str,
    dst_symbol: &str,
    after_surfaces: &BTreeMap<String, &FileParitySurface>,
) -> Option<String> {
    let dst_norm = normalize_rel_path(dst_path);
    let dst_leaf = dst_symbol.rsplit("::").next().unwrap_or(dst_symbol);

    for candidate_origin in barrel_paths_for_source(src_path, lang) {
        let Some(surf) = after_surfaces.get(&candidate_origin) else {
            continue;
        };
        for re in &surf.re_exports {
            if re.visibility.is_narrowed_from(before_vis) {
                continue;
            }
            let sym_ok = re.is_wildcard
                || (re.exported_name == expected_exported
                    && (re.source_symbol == dst_symbol || re.source_symbol == dst_leaf));
            if !sym_ok {
                continue;
            }
            let targets = resolve_reexport_targets(&candidate_origin, lang, &re.source_module);
            if targets.iter().any(|t| t == &dst_norm) {
                return Some(format!(
                    "{candidate_origin} -> {}::{}",
                    re.source_module, re.exported_name
                ));
            }
        }
    }
    None
}

fn find_aliased_reexport_target<'a>(
    src_path: &str,
    lang: AstLanguage,
    before_sym: &ParitySymbol,
    after_surfaces: &'a BTreeMap<String, &'a FileParitySurface>,
) -> Option<(String, &'a ParitySymbol, String)> {
    for candidate_origin in barrel_paths_for_source(src_path, lang) {
        let Some(surf) = after_surfaces.get(&candidate_origin) else {
            continue;
        };
        for re in &surf.re_exports {
            if re.is_wildcard
                || re.exported_name != before_sym.name
                || re.visibility.is_narrowed_from(&before_sym.visibility)
            {
                continue;
            }
            for target_path in resolve_reexport_targets(&candidate_origin, lang, &re.source_module)
            {
                let Some(dst_surf) = after_surfaces.get(&target_path) else {
                    continue;
                };
                if let Some(dst_sym) = dst_surf.symbols.iter().find(|s| {
                    s.name == re.source_symbol && s.kind == before_sym.kind && s.is_public
                }) {
                    let via = format!(
                        "{candidate_origin} -> {}::{} as {}",
                        re.source_module, re.source_symbol, re.exported_name
                    );
                    return Some((target_path, dst_sym, via));
                }
            }
        }
    }
    None
}

fn same_go_package(
    src_path: &str,
    before_surf: &FileParitySurface,
    dst_path: &str,
    dst_surf: &FileParitySurface,
) -> bool {
    before_surf.language == AstLanguage::Go
        && dst_surf.language == AstLanguage::Go
        && parent_dir(src_path) == parent_dir(dst_path)
        && before_surf.package_name.is_some()
        && before_surf.package_name == dst_surf.package_name
}

fn callers_for_symbol(
    external_callers: &BTreeMap<String, Vec<SymbolCallerRef>>,
    path: &str,
    symbol: &str,
) -> Vec<SymbolCallerRef> {
    let mut set: BTreeSet<SymbolCallerRef> = BTreeSet::new();
    let qualified_key = format!("{path}#{symbol}");
    if let Some(list) = external_callers.get(&qualified_key) {
        set.extend(list.iter().cloned());
    }
    if let Some(list) = external_callers.get(symbol) {
        set.extend(list.iter().cloned());
    }
    if let Some((_, leaf)) = symbol.rsplit_once("::")
        && let Some(list) = external_callers.get(leaf)
    {
        set.extend(list.iter().cloned());
    }
    set.into_iter().collect()
}

fn contracts_compatible(before: &ParitySymbol, after: &ParitySymbol, allow_reexport: bool) -> bool {
    if before.kind != after.kind {
        return false;
    }
    if before.is_public {
        if !allow_reexport && after.visibility.is_narrowed_from(&before.visibility) {
            return false;
        }
        if !after.is_public {
            return false;
        }
        before.public_contract_hash == after.public_contract_hash
    } else {
        before.signature_hash == after.signature_hash
    }
}

// ------------------------------------------------------------------ Layer 1 evaluation

/// Evaluate Layer-1 split-aware capability parity across all staged/deleted files in a ticket.
pub fn evaluate_ticket_commit_parity(input: &TicketParityInput<'_>) -> CommitParityReport {
    let mut staged_paths: BTreeSet<String> = BTreeSet::new();
    let mut has_staged_update = false;
    let mut after_surfaces: BTreeMap<String, &FileParitySurface> = BTreeMap::new();

    for file in input.files {
        let norm = normalize_rel_path(&file.path);
        staged_paths.insert(norm.clone());
        if file.op == FileOp::Update {
            has_staged_update = true;
        }
        if file.op != FileOp::Delete
            && let Some(ref surf) = file.after_surface
        {
            after_surfaces.insert(norm, surf);
        }
    }

    // 1. Partial split commit guard: manifest declares both update + create files,
    //    and an update is staged while one or more create targets are not staged yet.
    let mut manifest_has_update = false;
    let mut missing_creates: BTreeSet<String> = BTreeSet::new();
    for target in input.manifest {
        let norm = normalize_rel_path(&target.path);
        match target.op {
            FileOp::Update => manifest_has_update = true,
            FileOp::Create => {
                if !staged_paths.contains(&norm) {
                    missing_creates.insert(norm);
                }
            }
            FileOp::Delete => {}
        }
    }
    let partial_split_missing_paths: Vec<String> = if manifest_has_update && has_staged_update {
        missing_creates.into_iter().collect()
    } else {
        Vec::new()
    };

    let mut before_count = 0usize;
    let mut after_count = 0usize;
    let mut split_matches = Vec::new();
    let mut losses = Vec::new();

    for file in input.files {
        if file.op != FileOp::Delete {
            if let Some(ref surf) = file.after_surface {
                after_count = after_count.saturating_add(surf.symbols.len());
            } else {
                after_count = after_count.saturating_add(file.after_json_keys.len());
            }
        }
        if file.op != FileOp::Create {
            if let Some(ref surf) = file.before_surface {
                before_count = before_count.saturating_add(surf.symbols.len());
            } else {
                before_count = before_count.saturating_add(file.before_json_keys.len());
            }
        }
    }

    // 2. AST symbol parity across union of Update / Create / Delete files
    for file in input.files {
        if file.op == FileOp::Create {
            continue;
        }
        let src_path = normalize_rel_path(&file.path);
        let Some(ref before_surf) = file.before_surface else {
            continue;
        };
        let same_file_after = if file.op == FileOp::Delete {
            None
        } else {
            file.after_surface.as_ref()
        };

        for bsym in &before_surf.symbols {
            let callers = callers_for_symbol(input.external_callers, &src_path, &bsym.name);

            // 2a. Same-file match
            if let Some(after_surf) = same_file_after
                && let Some(asym) = after_surf
                    .symbols
                    .iter()
                    .find(|s| s.name == bsym.name && s.kind == bsym.kind)
            {
                if asym.visibility.is_narrowed_from(&bsym.visibility) {
                    losses.push(CapabilityLoss {
                        path: src_path.clone(),
                        symbol: bsym.name.clone(),
                        symbol_kind: Some(bsym.kind.as_str().to_string()),
                        kind: CapabilityLossKind::VisibilityNarrowed,
                        is_public: bsym.is_public,
                        before_hash: bsym.public_contract_hash.clone(),
                        after_hash: asym.public_contract_hash.clone(),
                        detail: format!(
                            "visibility narrowed from '{}' to '{}'",
                            bsym.visibility.as_str(),
                            asym.visibility.as_str()
                        ),
                        callers,
                    });
                } else if bsym.is_public && bsym.public_contract_hash != asym.public_contract_hash {
                    losses.push(CapabilityLoss {
                        path: src_path.clone(),
                        symbol: bsym.name.clone(),
                        symbol_kind: Some(bsym.kind.as_str().to_string()),
                        kind: CapabilityLossKind::ContractChanged,
                        is_public: true,
                        before_hash: bsym.public_contract_hash.clone(),
                        after_hash: asym.public_contract_hash.clone(),
                        detail: format!(
                            "public contract signature changed for '{}' in '{}'",
                            bsym.name, src_path
                        ),
                        callers,
                    });
                }
                continue;
            }

            // 2b. Exact split move to another staged file in the same ticket
            let mut exact_candidate: Option<(String, &FileParitySurface, &ParitySymbol)> = None;
            for (dst_path, dst_surf) in &after_surfaces {
                if dst_path == &src_path {
                    continue;
                }
                if let Some(asym) = dst_surf.symbols.iter().find(|s| {
                    s.name == bsym.name
                        && contracts_compatible(
                            bsym,
                            s,
                            find_reexport_covering(
                                &src_path,
                                before_surf.language,
                                &bsym.visibility,
                                &bsym.name,
                                dst_path,
                                &s.name,
                                &after_surfaces,
                            )
                            .is_some(),
                        )
                }) {
                    exact_candidate = Some((dst_path.clone(), *dst_surf, asym));
                    break;
                }
            }

            if let Some((dst_path, dst_surf, asym)) = exact_candidate {
                if !bsym.is_public {
                    split_matches.push(SplitMatch {
                        from_path: src_path.clone(),
                        from_symbol: bsym.name.clone(),
                        to_path: dst_path,
                        to_symbol: asym.name.clone(),
                        kind: SplitMoveKind::ExactMove,
                        via_reexport: None,
                    });
                    continue;
                }
                if let Some(via) = find_reexport_covering(
                    &src_path,
                    before_surf.language,
                    &bsym.visibility,
                    &bsym.name,
                    &dst_path,
                    &asym.name,
                    &after_surfaces,
                ) {
                    split_matches.push(SplitMatch {
                        from_path: src_path.clone(),
                        from_symbol: bsym.name.clone(),
                        to_path: dst_path,
                        to_symbol: asym.name.clone(),
                        kind: SplitMoveKind::ReExportedMove,
                        via_reexport: Some(via),
                    });
                    continue;
                }
                if same_go_package(&src_path, before_surf, &dst_path, dst_surf) {
                    split_matches.push(SplitMatch {
                        from_path: src_path.clone(),
                        from_symbol: bsym.name.clone(),
                        to_path: dst_path,
                        to_symbol: asym.name.clone(),
                        kind: SplitMoveKind::SamePackageMove,
                        via_reexport: None,
                    });
                    continue;
                }
                if callers.is_empty() && !asym.visibility.is_narrowed_from(&bsym.visibility) {
                    split_matches.push(SplitMatch {
                        from_path: src_path.clone(),
                        from_symbol: bsym.name.clone(),
                        to_path: dst_path,
                        to_symbol: asym.name.clone(),
                        kind: SplitMoveKind::ExactMove,
                        via_reexport: None,
                    });
                    continue;
                }
                losses.push(CapabilityLoss {
                    path: src_path.clone(),
                    symbol: bsym.name.clone(),
                    symbol_kind: Some(bsym.kind.as_str().to_string()),
                    kind: CapabilityLossKind::MissingReExport,
                    is_public: true,
                    before_hash: bsym.public_contract_hash.clone(),
                    after_hash: asym.public_contract_hash.clone(),
                    detail: format!(
                        "public symbol '{}' moved to '{}' without a compatible re-export while {} external caller(s) reference it",
                        bsym.name,
                        dst_path,
                        callers.len()
                    ),
                    callers,
                });
                continue;
            }

            // 2c. Aliased re-export (`pub use sub::new_name as old_name` / `export { b as a }`)
            if bsym.is_public
                && let Some((dst_path, dst_sym, via)) = find_aliased_reexport_target(
                    &src_path,
                    before_surf.language,
                    bsym,
                    &after_surfaces,
                )
            {
                split_matches.push(SplitMatch {
                    from_path: src_path.clone(),
                    from_symbol: bsym.name.clone(),
                    to_path: dst_path,
                    to_symbol: dst_sym.name.clone(),
                    kind: SplitMoveKind::AliasedReExport,
                    via_reexport: Some(via),
                });
                continue;
            }

            // 2d. Explicit `split_mappings` (qualified move `fn foo` -> `Sub::foo` or mapped rename)
            let mapped = input.split_mappings.iter().find(|m| {
                normalize_rel_path(&m.from_path) == src_path && m.from_symbol == bsym.name
            });
            if let Some(mapping) = mapped {
                let dst_norm = normalize_rel_path(&mapping.to_path);
                if let Some(dst_surf) = after_surfaces.get(&dst_norm)
                    && let Some(asym) = dst_surf
                        .symbols
                        .iter()
                        .find(|s| s.name == mapping.to_symbol && s.kind == bsym.kind)
                {
                    let reexport_via = if bsym.is_public {
                        find_reexport_covering(
                            &src_path,
                            before_surf.language,
                            &bsym.visibility,
                            &bsym.name,
                            &dst_norm,
                            &asym.name,
                            &after_surfaces,
                        )
                    } else {
                        None
                    };
                    let leaf_same = asym.name.rsplit("::").next() == bsym.name.rsplit("::").next();
                    let hash_ok = if !bsym.is_public {
                        !leaf_same || bsym.signature_hash == asym.signature_hash
                    } else if leaf_same {
                        bsym.public_contract_hash == asym.public_contract_hash
                    } else {
                        asym.is_public && !asym.visibility.is_narrowed_from(&bsym.visibility)
                    };
                    let callers_ok =
                        callers.is_empty() || reexport_via.is_some() || !bsym.is_public;
                    if hash_ok && callers_ok {
                        split_matches.push(SplitMatch {
                            from_path: src_path.clone(),
                            from_symbol: bsym.name.clone(),
                            to_path: dst_norm,
                            to_symbol: asym.name.clone(),
                            kind: SplitMoveKind::MappedMove,
                            via_reexport: reexport_via,
                        });
                        continue;
                    }
                }
            }

            // 2e. Unmatched -> real capability loss
            losses.push(CapabilityLoss {
                path: src_path.clone(),
                symbol: bsym.name.clone(),
                symbol_kind: Some(bsym.kind.as_str().to_string()),
                kind: if file.op == FileOp::Delete {
                    CapabilityLossKind::FileDeleted
                } else {
                    CapabilityLossKind::SymbolRemoved
                },
                is_public: bsym.is_public,
                before_hash: bsym.public_contract_hash.clone(),
                after_hash: None,
                detail: format!(
                    "{} symbol '{}' removed from '{}' with no matching split target",
                    if bsym.is_public { "public" } else { "private" },
                    bsym.name,
                    src_path
                ),
                callers,
            });
        }
    }

    // 3. JSON / JSON-Schema parity issues
    for file in input.files {
        let norm_path = normalize_rel_path(&file.path);
        if file.op == FileOp::Delete && !file.before_json_keys.is_empty() {
            losses.push(CapabilityLoss {
                path: norm_path.clone(),
                symbol: "$".to_string(),
                symbol_kind: Some("json".to_string()),
                kind: CapabilityLossKind::FileDeleted,
                is_public: true,
                before_hash: None,
                after_hash: None,
                detail: format!(
                    "JSON file '{}' deleted ({} key(s) removed)",
                    norm_path,
                    file.before_json_keys.len()
                ),
                callers: Vec::new(),
            });
            continue;
        }
        if let Some(ref jdiff) = file.json_diff {
            for issue in &jdiff.issues {
                let kind = match issue.kind {
                    JsonParityKind::MissingKey => CapabilityLossKind::JsonMissingKey,
                    JsonParityKind::TypeNarrowed => CapabilityLossKind::JsonTypeNarrowed,
                    JsonParityKind::EnumNarrowed => CapabilityLossKind::JsonEnumNarrowed,
                    JsonParityKind::RequiredAdded => CapabilityLossKind::JsonRequiredAdded,
                    JsonParityKind::ConstraintTightened => {
                        CapabilityLossKind::JsonConstraintTightened
                    }
                };
                losses.push(CapabilityLoss {
                    path: norm_path.clone(),
                    symbol: issue.path.clone(),
                    symbol_kind: Some("json".to_string()),
                    kind,
                    is_public: true,
                    before_hash: None,
                    after_hash: None,
                    detail: issue.detail.clone(),
                    callers: Vec::new(),
                });
            }
        }
    }

    let reduction_pct = if before_count == 0 {
        0.0
    } else {
        ((losses.len() as f64) / (before_count as f64) * 100.0).min(100.0)
    };

    CommitParityReport {
        before_capability_count: before_count,
        after_capability_count: after_count,
        reduction_pct,
        partial_split_missing_paths,
        split_matches,
        losses,
    }
}

// ------------------------------------------------------------------ Layer 2 explanation evaluator

fn is_vague_impact(impact: &str) -> bool {
    let lower = impact.trim().to_ascii_lowercase();
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    if VAGUE_IMPACT_EXACT.contains(&collapsed.as_str()) {
        return true;
    }
    VAGUE_IMPACT_SUBSTRINGS
        .iter()
        .any(|phrase| collapsed.contains(phrase))
}

fn find_matching_explanation<'a>(
    loss: &CapabilityLoss,
    explanations: &'a [ParityExplanation],
) -> Option<&'a ParityExplanation> {
    let qualified = format!("{}#{}", loss.path, loss.symbol);
    explanations.iter().find(|exp| {
        let sym_trimmed = exp.symbol.trim();
        let path_matches = match &exp.path {
            Some(p) if !p.trim().is_empty() => normalize_rel_path(p) == loss.path,
            _ => true,
        };
        path_matches && (sym_trimmed == loss.symbol || sym_trimmed == qualified)
    })
}

fn resolve_replacement_in_after<'a>(
    replacement: &str,
    files: &'a [StagedParityFile],
) -> Option<(String, Option<&'a ParitySymbol>)> {
    let trimmed = replacement.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    let (filter_path, sym_name) = match trimmed.split_once('#') {
        Some((p, s)) => (Some(normalize_rel_path(p)), s.trim()),
        None => (None, trimmed),
    };

    for file in files {
        if file.op == FileOp::Delete {
            continue;
        }
        let norm = normalize_rel_path(&file.path);
        if let Some(ref fp) = filter_path
            && &norm != fp
        {
            continue;
        }
        if let Some(ref surf) = file.after_surface
            && let Some(sym) = surf.symbols.iter().find(|s| s.name == sym_name)
        {
            return Some((norm, Some(sym)));
        }
        if file.after_json_keys.iter().any(|k| k == sym_name) {
            return Some((norm, None));
        }
    }
    None
}

/// Evaluate Layer-1 report together with optional AI `parity_explanations`:
/// - Partial split or unexplained losses -> `RejectToTicket`
/// - Vague reason/impact (EN+ID), fictitious replacement, or dangling callers -> `RejectToTicket`
/// - Machine-verified false positive (compatible replacement in staged buffers, 0 callers)
///   OR private internal symbol with 0 callers -> `AutoApproveVerified`
/// - Public contract reduction / visibility narrowing / JSON narrowing -> `EscalateHuman` (never auto-approved)
pub fn evaluate_parity_explanations(
    report: CommitParityReport,
    files: &[StagedParityFile],
    explanations: &[ParityExplanation],
) -> ParityGateDecision {
    if !report.partial_split_missing_paths.is_empty() {
        let missing = report.partial_split_missing_paths.join(", ");
        return ParityGateDecision::RejectToTicket {
            code: "partial_split_commit".to_string(),
            reason: format!(
                "partial split commit rejected: stage and commit manifest create target(s) [{missing}] together with the source update"
            ),
            report,
            explanation_errors: Vec::new(),
        };
    }

    if report.losses.is_empty() {
        return ParityGateDecision::Pass { report };
    }

    if explanations.is_empty() {
        let names: Vec<String> = report
            .losses
            .iter()
            .map(|l| format!("{}#{}", l.path, l.symbol))
            .collect();
        return ParityGateDecision::RejectToTicket {
            code: "commit_parity_rejected".to_string(),
            reason: format!(
                "commit parity gate detected {} unexplained capability/schema reduction(s): {}",
                report.losses.len(),
                names.join(", ")
            ),
            report,
            explanation_errors: Vec::new(),
        };
    }

    let mut errors = Vec::new();
    let mut verified_notes = Vec::new();
    let mut escalation_reasons = Vec::new();

    for loss in &report.losses {
        let Some(exp) = find_matching_explanation(loss, explanations) else {
            errors.push(ExplanationError {
                path: loss.path.clone(),
                symbol: loss.symbol.clone(),
                code: "missing_explanation".to_string(),
                message: format!(
                    "missing parity_explanations entry for '{}#{}'",
                    loss.path, loss.symbol
                ),
            });
            continue;
        };

        let reason = exp.reason.trim();
        let reason_len = reason.chars().count();
        let reason_tokens = distinct_non_vague_tokens(reason);
        if reason_len < MIN_EXPLANATION_REASON_CHARS
            || reason_tokens.len() < MIN_EXPLANATION_REASON_TOKENS
        {
            errors.push(ExplanationError {
                path: loss.path.clone(),
                symbol: loss.symbol.clone(),
                code: "vague_reason".to_string(),
                message: format!(
                    "explanation reason for '{}#{}' is too short or generic ({reason_len} chars, {} non-generic tokens; min {MIN_EXPLANATION_REASON_CHARS} chars and {MIN_EXPLANATION_REASON_TOKENS} tokens)",
                    loss.path,
                    loss.symbol,
                    reason_tokens.len()
                ),
            });
            continue;
        }

        let impact = exp.impact.trim();
        let impact_len = impact.chars().count();
        let impact_tokens = distinct_non_vague_tokens(impact);
        if is_vague_impact(impact)
            || impact_len < MIN_EXPLANATION_IMPACT_CHARS
            || impact_tokens.len() < MIN_EXPLANATION_IMPACT_TOKENS
        {
            errors.push(ExplanationError {
                path: loss.path.clone(),
                symbol: loss.symbol.clone(),
                code: "vague_impact".to_string(),
                message: format!(
                    "explanation impact for '{}#{}' is generic or too short; describe concrete caller or behavior impact",
                    loss.path, loss.symbol
                ),
            });
            continue;
        }

        let repl = exp.replacement.trim();
        if repl.is_empty() {
            errors.push(ExplanationError {
                path: loss.path.clone(),
                symbol: loss.symbol.clone(),
                code: "missing_replacement".to_string(),
                message: format!(
                    "explanation replacement for '{}#{}' must name an existing replacement symbol/path or 'none'",
                    loss.path, loss.symbol
                ),
            });
            continue;
        }

        let resolved_repl = if repl.eq_ignore_ascii_case("none") {
            None
        } else {
            match resolve_replacement_in_after(repl, files) {
                Some(found) => Some(found),
                None => {
                    errors.push(ExplanationError {
                        path: loss.path.clone(),
                        symbol: loss.symbol.clone(),
                        code: "fictitious_replacement".to_string(),
                        message: format!(
                            "replacement '{}' for '{}#{}' was not found in staged commit buffers",
                            repl, loss.path, loss.symbol
                        ),
                    });
                    continue;
                }
            }
        };

        if !loss.callers.is_empty() {
            let caller_list: Vec<String> = loss
                .callers
                .iter()
                .take(5)
                .map(|c| format!("{}:{}", c.path, c.line))
                .collect();
            errors.push(ExplanationError {
                path: loss.path.clone(),
                symbol: loss.symbol.clone(),
                code: "dangling_callers".to_string(),
                message: format!(
                    "'{}#{}' still has {} dangling caller(s) outside the ticket manifest ({})",
                    loss.path,
                    loss.symbol,
                    loss.callers.len(),
                    caller_list.join(", ")
                ),
            });
            continue;
        }

        // Valid explanation + verified replacement + zero dangling callers.
        // Decide between AutoApproveVerified vs mandatory EscalateHuman.
        let is_verified_false_positive = resolved_repl.as_ref().is_some_and(|(_, sym_opt)| {
            sym_opt.is_some_and(|after_sym| {
                let kind_ok = loss
                    .symbol_kind
                    .as_deref()
                    .is_none_or(|k| k == after_sym.kind.as_str());
                let hash_ok = match (&loss.before_hash, &after_sym.public_contract_hash) {
                    (Some(b), Some(a)) => b == a,
                    (None, _) => !loss.is_public,
                    _ => false,
                };
                kind_ok && hash_ok && (!loss.is_public || after_sym.is_public)
            })
        });

        if !loss.is_public {
            verified_notes.push(format!(
                "auto-approved private symbol removal '{}#{}' (0 external callers)",
                loss.path, loss.symbol
            ));
        } else if is_verified_false_positive {
            verified_notes.push(format!(
                "auto-approved machine-verified compatible replacement '{}' for '{}#{}'",
                repl, loss.path, loss.symbol
            ));
        } else {
            escalation_reasons.push(format!(
                "{}#{} ({:?}): {}",
                loss.path, loss.symbol, loss.kind, loss.detail
            ));
        }
    }

    if !errors.is_empty() {
        return ParityGateDecision::RejectToTicket {
            code: "commit_parity_rejected".to_string(),
            reason: format!(
                "commit parity explanations failed validation ({} error(s))",
                errors.len()
            ),
            report,
            explanation_errors: errors,
        };
    }

    if escalation_reasons.is_empty() {
        ParityGateDecision::AutoApproveVerified {
            report,
            verified_notes,
        }
    } else {
        ParityGateDecision::EscalateHuman {
            report,
            explanations: explanations.to_vec(),
            escalation_reasons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_studio_ast_engine::{compare_json_str_parity, extract_file_parity_surface};

    fn ft(path: &str, op: FileOp) -> FileTarget {
        FileTarget {
            path: path.to_string(),
            op,
            symbol: None,
        }
    }

    #[test]
    fn validates_commit_comments_against_en_and_id_vague_phrases() {
        for bad in [
            "",
            "   ",
            "done",
            "fix bug",
            "cleanup code",
            "rapikan kode",
            "perbaikan kecil saja biar rapi",
            "refactor update minor changes",
        ] {
            assert!(
                validate_commit_comment(bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }

        let ok = validate_commit_comment(
            "Split virtual editor commit pipeline into parity guard and atomic publisher",
        )
        .unwrap();
        assert!(ok.starts_with("Split virtual editor"));
    }

    #[test]
    fn bundle_sha256_is_order_independent_and_sensitive_to_single_byte() {
        let a = compute_bundle_sha256(&[
            BundleFileEntry {
                path: "src/b.rs",
                deleted: false,
                bytes: b"pub fn b() {}",
            },
            BundleFileEntry {
                path: "src/a.rs",
                deleted: false,
                bytes: b"pub fn a() {}",
            },
        ]);
        let b = compute_bundle_sha256(&[
            BundleFileEntry {
                path: "./src/a.rs",
                deleted: false,
                bytes: b"pub fn a() {}",
            },
            BundleFileEntry {
                path: "src/b.rs",
                deleted: false,
                bytes: b"pub fn b() {}",
            },
        ]);
        let c = compute_bundle_sha256(&[
            BundleFileEntry {
                path: "src/a.rs",
                deleted: false,
                bytes: b"pub fn a() { }",
            },
            BundleFileEntry {
                path: "src/b.rs",
                deleted: false,
                bytes: b"pub fn b() {}",
            },
        ]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn rust_split_with_pub_use_passes_with_zero_loss() {
        let before_editor = "pub fn commit_all(id: i32) -> i32 { id }\npub fn parse_sym(s: &str) -> usize { s.len() }\n";
        let after_editor = "pub mod commit;\npub mod symbols;\npub use commit::commit_all;\npub use symbols::parse_sym;\n";
        let after_commit = "pub fn commit_all(id: i32) -> i32 { id }\n";
        let after_symbols = "pub fn parse_sym(s: &str) -> usize { s.len() }\n";

        let manifest = vec![
            ft("src/editor.rs", FileOp::Update),
            ft("src/editor/commit.rs", FileOp::Create),
            ft("src/editor/symbols.rs", FileOp::Create),
        ];
        let files = vec![
            StagedParityFile {
                path: "src/editor.rs".to_string(),
                op: FileOp::Update,
                before_surface: Some(
                    extract_file_parity_surface(before_editor, AstLanguage::Rust).unwrap(),
                ),
                after_surface: Some(
                    extract_file_parity_surface(after_editor, AstLanguage::Rust).unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
            StagedParityFile {
                path: "src/editor/commit.rs".to_string(),
                op: FileOp::Create,
                before_surface: None,
                after_surface: Some(
                    extract_file_parity_surface(after_commit, AstLanguage::Rust).unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
            StagedParityFile {
                path: "src/editor/symbols.rs".to_string(),
                op: FileOp::Create,
                before_surface: None,
                after_surface: Some(
                    extract_file_parity_surface(after_symbols, AstLanguage::Rust).unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
        ];
        let mut callers = BTreeMap::new();
        callers.insert(
            "commit_all".to_string(),
            vec![SymbolCallerRef {
                path: "src/main.rs".to_string(),
                line: 12,
            }],
        );

        let report = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &manifest,
            files: &files,
            split_mappings: &[],
            external_callers: &callers,
        });
        assert!(report.is_clean(), "expected clean split: {report:?}");
        assert_eq!(report.split_matches.len(), 2);
        assert_eq!(report.reduction_pct, 0.0);
    }

    #[test]
    fn partial_split_commit_is_rejected_before_missing_symbol_noise() {
        let manifest = vec![
            ft("src/editor.rs", FileOp::Update),
            ft("src/editor/commit.rs", FileOp::Create),
        ];
        let files = vec![StagedParityFile {
            path: "src/editor.rs".to_string(),
            op: FileOp::Update,
            before_surface: Some(
                extract_file_parity_surface("pub fn commit_all() {}\n", AstLanguage::Rust).unwrap(),
            ),
            after_surface: Some(
                extract_file_parity_surface("pub use commit::commit_all;\n", AstLanguage::Rust)
                    .unwrap(),
            ),
            json_diff: None,
            before_json_keys: Vec::new(),
            after_json_keys: Vec::new(),
        }];
        let report = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &manifest,
            files: &files,
            split_mappings: &[],
            external_callers: &BTreeMap::new(),
        });
        assert_eq!(
            report.partial_split_missing_paths,
            vec!["src/editor/commit.rs".to_string()]
        );
        let decision = evaluate_parity_explanations(report, &files, &[]);
        assert!(matches!(
            decision,
            ParityGateDecision::RejectToTicket { ref code, .. } if code == "partial_split_commit"
        ));
    }

    #[test]
    fn go_same_package_and_ts_barrel_splits_pass() {
        let go_files = vec![
            StagedParityFile {
                path: "pkg/a.go".to_string(),
                op: FileOp::Update,
                before_surface: Some(
                    extract_file_parity_surface(
                        "package sched\nfunc Run(id string) error { return nil }\n",
                        AstLanguage::Go,
                    )
                    .unwrap(),
                ),
                after_surface: Some(
                    extract_file_parity_surface("package sched\n", AstLanguage::Go).unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
            StagedParityFile {
                path: "pkg/b.go".to_string(),
                op: FileOp::Create,
                before_surface: None,
                after_surface: Some(
                    extract_file_parity_surface(
                        "package sched\nfunc Run(id string) error { return nil }\n",
                        AstLanguage::Go,
                    )
                    .unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
        ];
        let mut callers = BTreeMap::new();
        callers.insert(
            "Run".to_string(),
            vec![SymbolCallerRef {
                path: "cmd/main.go".to_string(),
                line: 9,
            }],
        );
        let go_rep = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[
                ft("pkg/a.go", FileOp::Update),
                ft("pkg/b.go", FileOp::Create),
            ],
            files: &go_files,
            split_mappings: &[],
            external_callers: &callers,
        });
        assert!(go_rep.is_clean(), "go split failed: {go_rep:?}");
        assert_eq!(go_rep.split_matches[0].kind, SplitMoveKind::SamePackageMove);

        let ts_files = vec![
            StagedParityFile {
                path: "web/api.ts".to_string(),
                op: FileOp::Update,
                before_surface: Some(
                    extract_file_parity_surface(
                        "export function fetchUser(id: string): string { return id; }\n",
                        AstLanguage::TypeScript,
                    )
                    .unwrap(),
                ),
                after_surface: Some(
                    extract_file_parity_surface(
                        "export { fetchUser } from './users';\n",
                        AstLanguage::TypeScript,
                    )
                    .unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
            StagedParityFile {
                path: "web/users.ts".to_string(),
                op: FileOp::Create,
                before_surface: None,
                after_surface: Some(
                    extract_file_parity_surface(
                        "export function fetchUser(id: string): string { return id; }\n",
                        AstLanguage::TypeScript,
                    )
                    .unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
        ];
        let ts_rep = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[
                ft("web/api.ts", FileOp::Update),
                ft("web/users.ts", FileOp::Create),
            ],
            files: &ts_files,
            split_mappings: &[],
            external_callers: &BTreeMap::new(),
        });
        assert!(ts_rep.is_clean(), "ts split failed: {ts_rep:?}");
    }

    #[test]
    fn layer2_rejects_vague_or_fictitious_and_auto_approves_private_only() {
        let files = vec![StagedParityFile {
            path: "src/math.rs".to_string(),
            op: FileOp::Update,
            before_surface: Some(
                extract_file_parity_surface(
                    "pub fn calc(x: i32) -> i32 { helper(x) }\nfn helper(x: i32) -> i32 { x + 1 }\n",
                    AstLanguage::Rust,
                )
                .unwrap(),
            ),
            after_surface: Some(
                extract_file_parity_surface(
                    "pub fn calc(x: i32) -> i32 { x + 1 }\n",
                    AstLanguage::Rust,
                )
                .unwrap(),
            ),
            json_diff: None,
            before_json_keys: Vec::new(),
            after_json_keys: Vec::new(),
        }];
        let report = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[ft("src/math.rs", FileOp::Update)],
            files: &files,
            split_mappings: &[],
            external_callers: &BTreeMap::new(),
        });
        assert_eq!(report.losses.len(), 1);
        assert!(!report.losses[0].is_public);

        // Vague reason rejected
        let dec_vague = evaluate_parity_explanations(
            report.clone(),
            &files,
            &[ParityExplanation {
                symbol: "helper".to_string(),
                path: Some("src/math.rs".to_string()),
                reason: "refactor biar lebih rapi".to_string(),
                impact: "tidak ada dampak".to_string(),
                replacement: "none".to_string(),
            }],
        );
        assert!(matches!(
            dec_vague,
            ParityGateDecision::RejectToTicket { .. }
        ));

        // Fictitious replacement rejected
        let dec_fake = evaluate_parity_explanations(
            report.clone(),
            &files,
            &[ParityExplanation {
                symbol: "helper".to_string(),
                path: Some("src/math.rs".to_string()),
                reason: "Inlined arithmetic increment directly into calc hot loop".to_string(),
                impact: "Private arithmetic helper removed with zero external callers".to_string(),
                replacement: "nonexistent_fn".to_string(),
            }],
        );
        assert!(matches!(
            dec_fake,
            ParityGateDecision::RejectToTicket {
                ref explanation_errors,
                ..
            } if explanation_errors.iter().any(|e| e.code == "fictitious_replacement")
        ));

        // Concrete explanation for private symbol with 0 callers -> AutoApproveVerified
        let dec_auto = evaluate_parity_explanations(
            report,
            &files,
            &[ParityExplanation {
                symbol: "helper".to_string(),
                path: Some("src/math.rs".to_string()),
                reason: "Inlined arithmetic increment directly into calc hot loop".to_string(),
                impact: "Internal helper removed while calc preserves identical integer return"
                    .to_string(),
                replacement: "none".to_string(),
            }],
        );
        assert!(matches!(
            dec_auto,
            ParityGateDecision::AutoApproveVerified { .. }
        ));
    }

    #[test]
    fn public_removal_or_json_narrowing_always_escalates_to_human() {
        let files = vec![StagedParityFile {
            path: "schema.json".to_string(),
            op: FileOp::Update,
            before_surface: None,
            after_surface: None,
            json_diff: Some(
                compare_json_str_parity(
                    r#"{"type":"object","properties":{"mode":{"enum":["a","b"]}}}"#,
                    r#"{"type":"object","properties":{"mode":{"enum":["a"]}}}"#,
                )
                .unwrap(),
            ),
            before_json_keys: vec!["$.properties.mode".to_string()],
            after_json_keys: vec!["$.properties.mode".to_string()],
        }];
        let report = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[ft("schema.json", FileOp::Update)],
            files: &files,
            split_mappings: &[],
            external_callers: &BTreeMap::new(),
        });
        assert_eq!(report.losses.len(), 1);
        let decision = evaluate_parity_explanations(
            report,
            &files,
            &[ParityExplanation {
                symbol: "$.properties.mode.enum".to_string(),
                path: Some("schema.json".to_string()),
                reason: "Retiring legacy mode b after migrating workspace schema contract"
                    .to_string(),
                impact: "Clients sending mode b will receive schema validation errors".to_string(),
                replacement: "none".to_string(),
            }],
        );
        assert!(matches!(decision, ParityGateDecision::EscalateHuman { .. }));
    }

    #[test]
    fn visibility_narrowing_escalates_and_dangling_callers_reject_and_mapped_split_passes() {
        // 1. Visibility narrowing (pub -> pub(crate)) with valid explanation must escalate to human
        let vis_files = vec![StagedParityFile {
            path: "src/api.rs".to_string(),
            op: FileOp::Update,
            before_surface: Some(
                extract_file_parity_surface(
                    "pub fn handle(v: i32) -> i32 { v }\n",
                    AstLanguage::Rust,
                )
                .unwrap(),
            ),
            after_surface: Some(
                extract_file_parity_surface(
                    "pub(crate) fn handle(v: i32) -> i32 { v }\n",
                    AstLanguage::Rust,
                )
                .unwrap(),
            ),
            json_diff: None,
            before_json_keys: Vec::new(),
            after_json_keys: Vec::new(),
        }];
        let vis_report = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[ft("src/api.rs", FileOp::Update)],
            files: &vis_files,
            split_mappings: &[],
            external_callers: &BTreeMap::new(),
        });
        assert_eq!(vis_report.losses.len(), 1);
        assert_eq!(
            vis_report.losses[0].kind,
            CapabilityLossKind::VisibilityNarrowed
        );
        let vis_dec = evaluate_parity_explanations(
            vis_report,
            &vis_files,
            &[ParityExplanation {
                symbol: "handle".to_string(),
                path: Some("src/api.rs".to_string()),
                reason: "Restricting internal crate handler visibility from external crates"
                    .to_string(),
                impact: "External crate consumers can no longer call handle directly".to_string(),
                replacement: "none".to_string(),
            }],
        );
        assert!(matches!(vis_dec, ParityGateDecision::EscalateHuman { .. }));

        // 2. Dangling external callers reject even when reason/impact are valid
        let mut callers = BTreeMap::new();
        callers.insert(
            "legacy_op".to_string(),
            vec![SymbolCallerRef {
                path: "src/caller.rs".to_string(),
                line: 42,
            }],
        );
        let rm_files = vec![StagedParityFile {
            path: "src/ops.rs".to_string(),
            op: FileOp::Update,
            before_surface: Some(
                extract_file_parity_surface("pub fn legacy_op() {}\n", AstLanguage::Rust).unwrap(),
            ),
            after_surface: Some(extract_file_parity_surface("", AstLanguage::Rust).unwrap()),
            json_diff: None,
            before_json_keys: Vec::new(),
            after_json_keys: Vec::new(),
        }];
        let rm_rep = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[ft("src/ops.rs", FileOp::Update)],
            files: &rm_files,
            split_mappings: &[],
            external_callers: &callers,
        });
        let rm_dec = evaluate_parity_explanations(
            rm_rep,
            &rm_files,
            &[ParityExplanation {
                symbol: "legacy_op".to_string(),
                path: Some("src/ops.rs".to_string()),
                reason: "Retiring legacy_op after migrating callers to new scheduler".to_string(),
                impact: "Callers invoking legacy_op must switch to scheduler pipeline".to_string(),
                replacement: "none".to_string(),
            }],
        );
        assert!(matches!(
            rm_dec,
            ParityGateDecision::RejectToTicket {
                ref explanation_errors,
                ..
            } if explanation_errors.iter().any(|e| e.code == "dangling_callers")
        ));

        // 3. Qualified move via split_mappings (`fn run_job` -> `Worker::run_job`) passes
        let map_files = vec![
            StagedParityFile {
                path: "src/job.rs".to_string(),
                op: FileOp::Update,
                before_surface: Some(
                    extract_file_parity_surface(
                        "pub fn run_job(id: i32) -> i32 { id }\n",
                        AstLanguage::Rust,
                    )
                    .unwrap(),
                ),
                after_surface: Some(extract_file_parity_surface("", AstLanguage::Rust).unwrap()),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
            StagedParityFile {
                path: "src/worker.rs".to_string(),
                op: FileOp::Create,
                before_surface: None,
                after_surface: Some(
                    extract_file_parity_surface(
                        "pub struct Worker;\nimpl Worker { pub fn run_job(id: i32) -> i32 { id } }\n",
                        AstLanguage::Rust,
                    )
                    .unwrap(),
                ),
                json_diff: None,
                before_json_keys: Vec::new(),
                after_json_keys: Vec::new(),
            },
        ];
        let map_rep = evaluate_ticket_commit_parity(&TicketParityInput {
            manifest: &[
                ft("src/job.rs", FileOp::Update),
                ft("src/worker.rs", FileOp::Create),
            ],
            files: &map_files,
            split_mappings: &[SplitMapping {
                from_path: "src/job.rs".to_string(),
                from_symbol: "run_job".to_string(),
                to_path: "src/worker.rs".to_string(),
                to_symbol: "Worker::run_job".to_string(),
            }],
            external_callers: &BTreeMap::new(),
        });
        assert!(
            map_rep.is_clean(),
            "expected mapped split pass: {map_rep:?}"
        );
        assert_eq!(map_rep.split_matches[0].kind, SplitMoveKind::MappedMove);
    }
}
