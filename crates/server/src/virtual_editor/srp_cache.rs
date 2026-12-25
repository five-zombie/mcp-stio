//! Bounded workspace-isolated LRU cache for AST SRP fingerprints (`D21`, `D48`, `T-43.5`)
//! and pure commit/hint buffer SRP evaluator.
//!
//! Invariants:
//! - Keys include `workspace_id` + normalized relative path and validate `file_mtime_ms` on hit
//!   so workspaces never leak fingerprints and stale files invalidate automatically.
//! - Memory is strictly bounded (`16 MiB` / `1024` files by default) and responds cooperatively
//!   to `ResourceGovernor` pressure reclaim (`Tight` -> 50%, `Contention` -> 25%, `Critical` -> clear).
//! - Disk reads and tree-sitter parsing always run outside the cache mutex.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use mcp_studio_ast_engine::{
    AstLanguage, AstTree, FileSrpProfile, SymbolSrpProfile, analyze_file_srp, analyze_file_srp_in,
    analyze_tree_srp, is_test_file_path,
};
use mcp_studio_core::resources::PressureLevel;
use mcp_studio_core::srp::{
    SrpFinding, SrpGateConfig, SrpGateMode, SrpRule, SrpSeverity, SrpWaiver,
    evaluate_file_size_advisory, evaluate_near_duplicate, evaluate_same_name_duplicate,
    evaluate_symbol_ratchet,
};
use serde::{Deserialize, Serialize};

/// Default memory ceiling for the in-memory SRP fingerprint LRU cache (`16 MiB`).
pub const DEFAULT_SRP_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum cached non-test files across all workspaces.
pub const DEFAULT_SRP_CACHE_MAX_ENTRIES: usize = 1_024;
const MAX_PEER_FILES_SCAN: usize = 512;

fn normalize_rel(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s.trim_start_matches('/').to_string()
}

/// Compact cached SRP summary for a single function/method in a workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSrpSymbol {
    pub name: String,
    pub is_method: bool,
    pub is_public: bool,
    pub start_line: usize,
    pub exact_norm_hash: Option<String>,
    pub shingle_sig: Option<[u8; 16]>,
}

/// Compact cached SRP profile for a single non-test workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedFileSrp {
    pub path: String,
    pub prod_non_test_lines: usize,
    pub is_generated_or_declarative: bool,
    pub symbols: Vec<CachedSrpSymbol>,
}

impl CachedFileSrp {
    pub fn from_profile(path: &str, profile: &FileSrpProfile) -> Self {
        let symbols = profile
            .symbols
            .iter()
            .map(|s| CachedSrpSymbol {
                name: s.name.clone(),
                is_method: s.is_method,
                is_public: s.is_public,
                start_line: s.range.start.row.saturating_add(1),
                exact_norm_hash: s.exact_norm_hash.clone(),
                shingle_sig: s.shingle_sig,
            })
            .collect();
        Self {
            path: normalize_rel(path),
            prod_non_test_lines: profile.prod_non_test_lines,
            is_generated_or_declarative: profile.is_generated_or_declarative,
            symbols,
        }
    }

    fn approx_bytes(&self) -> usize {
        let sym_bytes: usize = self
            .symbols
            .iter()
            .map(|s| {
                80usize
                    .saturating_add(s.name.len())
                    .saturating_add(s.exact_norm_hash.as_ref().map_or(0, String::len))
            })
            .sum();
        96usize
            .saturating_add(self.path.len())
            .saturating_add(sym_bytes)
    }
}

struct CacheEntry {
    mtime_ms: i64,
    file: CachedFileSrp,
    bytes: usize,
    seq: u64,
}

/// Bounded in-memory LRU cache keyed by `(workspace_id, normalized_rel_path)` with `mtime_ms`
/// freshness validation and `ResourceGovernor` cooperative reclaim (`D48`).
pub struct SrpFingerprintCache {
    entries: HashMap<(String, String), CacheEntry>,
    used_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    seq: u64,
}

impl Default for SrpFingerprintCache {
    fn default() -> Self {
        Self::new(DEFAULT_SRP_CACHE_MAX_BYTES, DEFAULT_SRP_CACHE_MAX_ENTRIES)
    }
}

impl SrpFingerprintCache {
    pub fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            used_bytes: 0,
            max_bytes,
            max_entries,
            seq: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return a cached profile strictly when `(workspace_id, path)` matches `mtime_ms`.
    pub fn get_fresh(
        &mut self,
        workspace_id: &str,
        rel_path: &str,
        mtime_ms: i64,
    ) -> Option<CachedFileSrp> {
        let key = (workspace_id.to_string(), normalize_rel(rel_path));
        let next = self.next_seq();
        let entry = self.entries.get_mut(&key)?;
        if entry.mtime_ms != mtime_ms {
            return None;
        }
        entry.seq = next;
        Some(entry.file.clone())
    }

    /// Insert or replace an entry, evicting oldest entries to stay within memory and entry caps.
    pub fn insert(
        &mut self,
        workspace_id: &str,
        rel_path: &str,
        mtime_ms: i64,
        file: CachedFileSrp,
    ) {
        let size = file.approx_bytes();
        if size > self.max_bytes || self.max_entries == 0 {
            return;
        }
        let key = (workspace_id.to_string(), normalize_rel(rel_path));
        if let Some(old) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.bytes);
        }
        self.evict_to_limits(
            self.max_entries.saturating_sub(1),
            self.max_bytes.saturating_sub(size),
        );
        let next = self.next_seq();
        self.used_bytes = self.used_bytes.saturating_add(size);
        self.entries.insert(
            key,
            CacheEntry {
                mtime_ms,
                file,
                bytes: size,
                seq: next,
            },
        );
    }

    /// Invalidate a single workspace file after commit or deletion.
    pub fn invalidate_path(&mut self, workspace_id: &str, rel_path: &str) {
        let key = (workspace_id.to_string(), normalize_rel(rel_path));
        if let Some(old) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.bytes);
        }
    }

    /// Remove all cached entries belonging to `workspace_id`.
    pub fn clear_workspace(&mut self, workspace_id: &str) {
        let keys: Vec<(String, String)> = self
            .entries
            .keys()
            .filter(|(ws, _)| ws == workspace_id)
            .cloned()
            .collect();
        for k in keys {
            if let Some(old) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(old.bytes);
            }
        }
    }

    /// Cooperatively reclaim cached fingerprints according to `ResourceGovernor` pressure tier.
    pub fn reclaim(&mut self, level: PressureLevel, allow_shrink: bool) -> u64 {
        let before = self.used_bytes;
        match level {
            PressureLevel::Normal => return 0,
            PressureLevel::Tight => {
                let target_entries = self.entries.len() / 2;
                let target_bytes = self.used_bytes / 2;
                self.evict_to_limits(target_entries, target_bytes);
            }
            PressureLevel::Contention => {
                let target_entries = self.entries.len() / 4;
                let target_bytes = self.used_bytes / 4;
                self.evict_to_limits(target_entries, target_bytes);
            }
            PressureLevel::Critical => {
                self.entries.clear();
                self.used_bytes = 0;
            }
        }
        if allow_shrink {
            self.entries.shrink_to_fit();
        }
        before.saturating_sub(self.used_bytes) as u64
    }

    fn evict_to_limits(&mut self, max_entries: usize, max_bytes: usize) {
        while self.entries.len() > max_entries || self.used_bytes > max_bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.bytes);
            }
        }
    }
}

/// Load workspace peer fingerprints for cross-file duplicate checks without holding the cache
/// mutex across disk I/O or AST parsing (`D21`, `D48`).
pub fn load_peer_fingerprints(
    cache: &Mutex<SrpFingerprintCache>,
    workspace_id: &str,
    project_dir: &Path,
    indexed_files: &[(String, i64)],
    exclude_paths: &HashSet<String>,
) -> Vec<CachedFileSrp> {
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for (raw_path, mtime_ms) in indexed_files {
        if scanned >= MAX_PEER_FILES_SCAN {
            break;
        }
        let norm = normalize_rel(raw_path);
        if norm.is_empty()
            || exclude_paths.contains(&norm)
            || is_test_file_path(&norm)
            || !AstLanguage::is_supported_path(&norm)
        {
            continue;
        }
        scanned += 1;

        let cached = {
            let mut guard = mcp_studio_core::lock(cache);
            guard.get_fresh(workspace_id, &norm, *mtime_ms)
        };
        if let Some(hit) = cached {
            out.push(hit);
            continue;
        }

        let abs = project_dir.join(&norm);
        let Ok(src) = std::fs::read_to_string(&abs) else {
            continue;
        };
        if let Ok(Some(profile)) = analyze_file_srp(&src, &norm) {
            let compact = CachedFileSrp::from_profile(&norm, &profile);
            {
                let mut guard = mcp_studio_core::lock(cache);
                guard.insert(workspace_id, &norm, *mtime_ms, compact.clone());
            }
            out.push(compact);
        }
    }
    out
}

/// Concrete duplicate / reuse peer reference surfaced in SRP findings (`FR-18.3`, `NFR-4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrpReusePeer {
    pub path: String,
    pub name: String,
    pub line: usize,
}

/// Enriched SRP finding anchored to a file path with optional concrete reuse peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrpPathFinding {
    pub path: String,
    pub finding: SrpFinding,
    pub reuse_candidates: Vec<SrpReusePeer>,
}

/// Newly created non-public free function candidate for post-publish `srp_single_use_helper`
/// verification against `workspace_symbol_refs` (`FR-18.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpNewHelperCandidate {
    pub path: String,
    pub name: String,
}

/// Inputs passed into Phase 1 `VirtualEditorManager::commit_ticket_detailed_with_srp`.
pub struct SrpCommitGateInput<'a> {
    pub cfg: &'a SrpGateConfig,
    pub peers: &'a [CachedFileSrp],
    pub waivers: &'a [SrpWaiver],
}

/// Result of evaluating SRP rules across one or more virtual buffers.
#[derive(Debug, Clone, Default)]
pub struct SrpEvaluationReport {
    pub blocking: Vec<SrpPathFinding>,
    pub warnings: Vec<SrpPathFinding>,
    pub applied_waivers: Vec<(SrpWaiver, String)>,
    pub new_helper_candidates: Vec<SrpNewHelperCandidate>,
}

/// Input slice for a single staged buffer evaluated by [`evaluate_buffers_srp`].
pub struct StagedSrpBuffer<'a> {
    pub path: &'a str,
    pub is_new_file: bool,
    pub before_text: &'a str,
    pub after_text: &'a str,
    pub after_tree: Option<&'a AstTree>,
}

fn find_prev_symbol<'a>(
    prev: Option<&'a FileSrpProfile>,
    curr: &SymbolSrpProfile,
) -> Option<&'a SymbolSrpProfile> {
    let profile = prev?;
    profile
        .symbols
        .iter()
        .find(|s| s.name == curr.name && s.is_method == curr.is_method)
}

fn evaluate_exact_duplicate(
    sym: &SymbolSrpProfile,
    current_path: &str,
    peers: &[&CachedFileSrp],
    cfg: &SrpGateConfig,
) -> Option<(SrpFinding, Vec<SrpReusePeer>)> {
    let severity = cfg.severity_for(SrpRule::ExactDuplicate);
    if severity == SrpSeverity::Off || is_test_file_path(current_path) {
        return None;
    }
    let hash = sym.exact_norm_hash.as_deref()?;
    let norm_curr = normalize_rel(current_path);
    let mut matches: Vec<SrpReusePeer> = Vec::new();

    for peer in peers {
        if is_test_file_path(&peer.path) {
            continue;
        }
        let peer_norm = normalize_rel(&peer.path);
        for ps in &peer.symbols {
            if peer_norm == norm_curr && ps.name == sym.name {
                continue;
            }
            if ps.exact_norm_hash.as_deref() == Some(hash) {
                matches.push(SrpReusePeer {
                    path: peer_norm.clone(),
                    name: ps.name.clone(),
                    line: ps.start_line,
                });
            }
        }
    }
    if matches.is_empty() {
        return None;
    }
    matches.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    matches.dedup();
    let first = &matches[0];
    let finding = SrpFinding {
        rule: SrpRule::ExactDuplicate,
        severity,
        target: sym.name.clone(),
        message: format!(
            "function '{}' duplicates normalized AST body of '{}' at {}:{}",
            sym.name, first.name, first.path, first.line
        ),
        actionable_fix: format!(
            "reuse '{}' from {}:{} or extract a shared domain helper instead of duplicating it",
            first.name, first.path, first.line
        ),
    };
    Some((finding, matches))
}

fn extract_profile(path: &str, text: &str, tree: Option<&AstTree>) -> Option<FileSrpProfile> {
    let lang = AstLanguage::from_path(path)?;
    match tree {
        Some(t) => Some(analyze_tree_srp(t, text, lang, path)),
        None => analyze_file_srp_in(text, lang, path).ok(),
    }
}

/// Evaluate all Phase-1 SRP rules (`FR-18.3`–`FR-18.9`) across staged virtual buffers,
/// reusing preflight `AstTree` instances when present and cross-checking staged sibling
/// files against both disk peers and one another.
pub fn evaluate_buffers_srp(
    buffers: &[StagedSrpBuffer<'_>],
    peers: &[CachedFileSrp],
    waivers: &[SrpWaiver],
    cfg: &SrpGateConfig,
) -> SrpEvaluationReport {
    let mut report = SrpEvaluationReport::default();
    if cfg.mode == SrpGateMode::Off || buffers.is_empty() {
        return report;
    }

    let mut analyzed: Vec<(usize, String, bool, Option<FileSrpProfile>, FileSrpProfile)> =
        Vec::with_capacity(buffers.len());
    let mut staged_compacts: Vec<CachedFileSrp> = Vec::with_capacity(buffers.len());

    for (idx, buf) in buffers.iter().enumerate() {
        let norm = normalize_rel(buf.path);
        if is_test_file_path(&norm) {
            continue;
        }
        let Some(curr_profile) = extract_profile(&norm, buf.after_text, buf.after_tree) else {
            continue;
        };
        let prev_profile = if buf.is_new_file || buf.before_text.is_empty() {
            None
        } else {
            extract_profile(&norm, buf.before_text, None)
        };
        staged_compacts.push(CachedFileSrp::from_profile(&norm, &curr_profile));
        analyzed.push((idx, norm, buf.is_new_file, prev_profile, curr_profile));
    }

    let mut all_peers: Vec<&CachedFileSrp> =
        Vec::with_capacity(peers.len() + staged_compacts.len());
    for p in peers {
        all_peers.push(p);
    }
    for s in &staged_compacts {
        all_peers.push(s);
    }

    // Pre-index peer free-function names & shingle signatures for fast lookups.
    let mut peer_free_fn_paths: HashMap<&str, Vec<String>> = HashMap::new();
    let mut peer_shingles: Vec<(&str, &str, &[u8; 16])> = Vec::new();
    for peer in &all_peers {
        if is_test_file_path(&peer.path) {
            continue;
        }
        for sym in &peer.symbols {
            if !sym.is_method {
                peer_free_fn_paths
                    .entry(sym.name.as_str())
                    .or_default()
                    .push(peer.path.clone());
            }
            if let Some(ref sig) = sym.shingle_sig {
                peer_shingles.push((peer.path.as_str(), sym.name.as_str(), sig));
            }
        }
    }

    let mut applied_waiver_keys: HashSet<(String, String)> = HashSet::new();

    for (_, norm_path, is_new_file, prev_profile, curr_profile) in &analyzed {
        // 1. Non-blocking production non-test file-size advisory (FR-18.9).
        let prev_lines = prev_profile.as_ref().map(|p| p.prod_non_test_lines);
        if let Some(size_finding) =
            evaluate_file_size_advisory(norm_path, prev_lines, curr_profile, cfg)
        {
            report.warnings.push(SrpPathFinding {
                path: norm_path.clone(),
                finding: size_finding,
                reuse_candidates: Vec::new(),
            });
        }

        // 2. Per-symbol ratchet & cross-file duplicate checks (FR-18.3–FR-18.7).
        for sym in &curr_profile.symbols {
            let prev_sym = find_prev_symbol(prev_profile.as_ref(), sym);

            // Candidate for post-publish `srp_single_use_helper` check (`FR-18.7`).
            if *is_new_file
                && !sym.is_public
                && !sym.is_method
                && !cfg.same_name_allowlist.iter().any(|a| a == &sym.name)
            {
                report.new_helper_candidates.push(SrpNewHelperCandidate {
                    path: norm_path.clone(),
                    name: sym.name.clone(),
                });
            }

            let mut sym_findings: Vec<(SrpFinding, Vec<SrpReusePeer>)> =
                evaluate_symbol_ratchet(prev_sym, sym, cfg)
                    .into_iter()
                    .map(|f| (f, Vec::new()))
                    .collect();

            let body_changed_or_new = match prev_sym {
                None => true,
                Some(prev) => {
                    prev.exact_norm_hash != sym.exact_norm_hash
                        || prev.shingle_sig != sym.shingle_sig
                }
            };

            let mut matched_exact = false;
            if body_changed_or_new
                && let Some((f, reuse_peers)) =
                    evaluate_exact_duplicate(sym, norm_path, &all_peers, cfg)
            {
                matched_exact = true;
                sym_findings.push((f, reuse_peers));
            }

            // Diff-only brownfield ratchet: flag same-name free-function duplicates when
            // introducing a new function (`prev_sym.is_none()`).
            if prev_sym.is_none()
                && !sym.is_method
                && let Some(paths) = peer_free_fn_paths.get(sym.name.as_str())
                && let Some(f) = evaluate_same_name_duplicate(sym, norm_path, paths, cfg)
            {
                let reuse_peers: Vec<SrpReusePeer> = all_peers
                    .iter()
                    .filter(|p| normalize_rel(&p.path) != *norm_path && !is_test_file_path(&p.path))
                    .flat_map(|p| {
                        p.symbols
                            .iter()
                            .filter(|s| !s.is_method && s.name == sym.name)
                            .map(|s| SrpReusePeer {
                                path: normalize_rel(&p.path),
                                name: s.name.clone(),
                                line: s.start_line,
                            })
                    })
                    .collect();
                sym_findings.push((f, reuse_peers));
            }

            if body_changed_or_new
                && !matched_exact
                && let Some(f) = evaluate_near_duplicate(sym, norm_path, &peer_shingles, cfg)
            {
                sym_findings.push((f, Vec::new()));
            }

            for (finding, reuse_candidates) in sym_findings {
                if finding.severity.is_blocking() {
                    if let Some(matched_waiver) = waivers.iter().find(|w| {
                        w.rule.trim().eq_ignore_ascii_case(finding.rule.as_str())
                            && w.target_symbol.trim() == finding.target
                    }) {
                        let key = (
                            matched_waiver.rule.trim().to_ascii_lowercase(),
                            matched_waiver.target_symbol.trim().to_string(),
                        );
                        if applied_waiver_keys.insert(key) {
                            report
                                .applied_waivers
                                .push((matched_waiver.clone(), norm_path.clone()));
                        }
                        continue;
                    }
                    report.blocking.push(SrpPathFinding {
                        path: norm_path.clone(),
                        finding,
                        reuse_candidates,
                    });
                } else {
                    report.warnings.push(SrpPathFinding {
                        path: norm_path.clone(),
                        finding,
                        reuse_candidates,
                    });
                }
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_file(path: &str, name: &str) -> CachedFileSrp {
        CachedFileSrp {
            path: path.to_string(),
            prod_non_test_lines: 20,
            is_generated_or_declarative: false,
            symbols: vec![CachedSrpSymbol {
                name: name.to_string(),
                is_method: false,
                is_public: true,
                start_line: 1,
                exact_norm_hash: Some("a".repeat(64)),
                shingle_sig: Some([0x11; 16]),
            }],
        }
    }

    #[test]
    fn srp_cache_isolates_workspaces_validates_mtime_and_reclaims_under_pressure() {
        let mut cache = SrpFingerprintCache::new(64 * 1024, 4);
        cache.insert("ws-a", "src/a.rs", 100, sample_file("src/a.rs", "alpha"));
        cache.insert("ws-a", "src/b.rs", 100, sample_file("src/b.rs", "beta"));
        cache.insert("ws-b", "src/a.rs", 100, sample_file("src/a.rs", "foreign"));

        assert_eq!(
            cache.get_fresh("ws-a", "src/a.rs", 100).unwrap().symbols[0].name,
            "alpha"
        );
        assert_eq!(
            cache.get_fresh("ws-b", "src/a.rs", 100).unwrap().symbols[0].name,
            "foreign"
        );
        // Stale mtime misses cleanly.
        assert!(cache.get_fresh("ws-a", "src/a.rs", 101).is_none());

        // Normal pressure does not evict.
        assert_eq!(cache.reclaim(PressureLevel::Normal, false), 0);
        assert_eq!(cache.len(), 3);

        // Tight pressure evicts down to <= 50% entries.
        let freed_tight = cache.reclaim(PressureLevel::Tight, false);
        assert!(freed_tight > 0);
        assert!(cache.len() <= 1);

        // Critical pressure clears completely.
        cache.insert("ws-a", "src/c.rs", 200, sample_file("src/c.rs", "gamma"));
        let freed_crit = cache.reclaim(PressureLevel::Critical, true);
        assert!(freed_crit > 0);
        assert!(cache.is_empty());
        assert_eq!(cache.used_bytes(), 0);
    }
}
