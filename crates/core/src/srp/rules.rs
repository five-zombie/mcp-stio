//! Pure SRP policy evaluators for manifests, symbols, near-duplicates, and file-size advisories.

use mcp_studio_ast_engine::{
    FileSrpProfile, SymbolSrpProfile, is_test_file_path, shingle_similarity,
};

use crate::capability::EffortEstimate;
use crate::normalize_rel_slashes;

use super::config::{
    DEFAULT_FLAG_PARAM_MIN_BOOLS, DEFAULT_GOD_MAX_CYCLOMATIC, DEFAULT_GOD_MAX_NESTING,
    DEFAULT_GOD_MAX_PARAMS, DEFAULT_GRAB_BAG_BASENAMES, DEFAULT_LARGE_EFFORT_ADVISORY_FILES,
    SrpFinding, SrpGateConfig, SrpGateMode, SrpRule, SrpSeverity,
};

const MULTI_VERB_CONJUNCTIONS: &[&str] = &[
    "and",
    "plus",
    "also",
    "then",
    "dan",
    "serta",
    "lalu",
    "sekalian",
    "sekaligus",
];

const ACTION_VERBS: &[&str] = &[
    "add",
    "create",
    "build",
    "implement",
    "introduce",
    "write",
    "remove",
    "delete",
    "drop",
    "prune",
    "fix",
    "patch",
    "repair",
    "resolve",
    "refactor",
    "extract",
    "split",
    "decompose",
    "rename",
    "migrate",
    "move",
    "rewrite",
    "replace",
    "upgrade",
    "update",
    "modify",
    "optimize",
    "validate",
    "enforce",
    "secure",
    "encrypt",
    "sync",
    "publish",
    "deploy",
    "tambah",
    "buat",
    "bangun",
    "hapus",
    "buang",
    "perbaiki",
    "pecah",
    "pisah",
    "pindah",
    "migrasi",
    "ubah",
    "ganti",
    "sinkron",
    "optimasi",
];

/// Reject generic grab-bag filenames (`utils`, `util`, `helpers`, `helper`, `misc`, `common`,
/// `shared`) for `op: "create"` targets (`FR-18.1`).
pub fn evaluate_grab_bag_file(path: &str, cfg: &SrpGateConfig) -> Option<SrpFinding> {
    let severity = cfg.severity_for(SrpRule::GrabBagFile);
    if severity == SrpSeverity::Off || is_test_file_path(path) {
        return None;
    }
    let norm = normalize_rel_slashes(path);
    let file = norm.rsplit('/').next().unwrap_or(norm.as_str());
    let stem = file
        .rsplit_once('.')
        .map_or(file, |(base, _)| base)
        .to_ascii_lowercase();
    if DEFAULT_GRAB_BAG_BASENAMES.contains(&stem.as_str()) {
        return Some(SrpFinding {
            rule: SrpRule::GrabBagFile,
            severity,
            target: norm,
            message: format!(
                "grab-bag filename '{stem}' lacks a cohesive domain responsibility"
            ),
            actionable_fix:
                "rename the new file after its specific domain responsibility (e.g. token_parser or retry_policy)"
                    .to_string(),
        });
    }
    None
}

/// Flag non-method non-test symbols sharing an exact name across multiple files (`FR-18.4`).
pub fn evaluate_same_name_duplicate(
    symbol: &SymbolSrpProfile,
    current_path: &str,
    existing_paths: &[String],
    cfg: &SrpGateConfig,
) -> Option<SrpFinding> {
    let severity = cfg.severity_for(SrpRule::SameNameDuplicate);
    if severity == SrpSeverity::Off || symbol.is_method || is_test_file_path(current_path) {
        return None;
    }
    if cfg
        .same_name_allowlist
        .iter()
        .any(|allowed| allowed == &symbol.name)
    {
        return None;
    }
    let current_norm = normalize_rel_slashes(current_path);
    let mut conflicts: Vec<String> = existing_paths
        .iter()
        .filter(|p| !is_test_file_path(p))
        .map(|p| normalize_rel_slashes(p))
        .filter(|p| p != &current_norm)
        .collect();
    conflicts.sort();
    conflicts.dedup();
    if conflicts.is_empty() {
        return None;
    }
    Some(SrpFinding {
        rule: SrpRule::SameNameDuplicate,
        severity,
        target: symbol.name.clone(),
        message: format!(
            "free function '{}' already exists in {}",
            symbol.name,
            conflicts.join(", ")
        ),
        actionable_fix: format!(
            "reuse '{}' from {} or give this function a domain-specific name",
            symbol.name, conflicts[0]
        ),
    })
}

fn is_god_function(sym: &SymbolSrpProfile) -> bool {
    sym.cyclomatic_complexity > DEFAULT_GOD_MAX_CYCLOMATIC
        && (sym.max_nesting > DEFAULT_GOD_MAX_NESTING || sym.param_count > DEFAULT_GOD_MAX_PARAMS)
}

/// Apply diff-only ratchet checks for `srp_god_function`, `srp_flag_param_growth`, and
/// `srp_pass_through_wrapper` (`FR-18.5`–`FR-18.7`).
pub fn evaluate_symbol_ratchet(
    previous: Option<&SymbolSrpProfile>,
    current: &SymbolSrpProfile,
    cfg: &SrpGateConfig,
) -> Vec<SrpFinding> {
    let mut findings = Vec::new();
    let god_sev = cfg.severity_for(SrpRule::GodFunction);
    if god_sev != SrpSeverity::Off && is_god_function(current) {
        let regressed = match previous {
            None => true,
            Some(prev) => {
                !is_god_function(prev)
                    || current.cyclomatic_complexity > prev.cyclomatic_complexity
                    || current.max_nesting > prev.max_nesting
                    || current.param_count > prev.param_count
            }
        };
        if regressed {
            findings.push(SrpFinding {
                rule: SrpRule::GodFunction,
                severity: god_sev,
                target: current.name.clone(),
                message: format!(
                    "function '{}' exceeds god-function threshold (cyclomatic={}, nesting={}, params={})",
                    current.name,
                    current.cyclomatic_complexity,
                    current.max_nesting,
                    current.param_count
                ),
                actionable_fix:
                    "extract cohesive branches into focused helpers or group related parameters into a struct"
                        .to_string(),
            });
        }
    }

    let flag_sev = cfg.severity_for(SrpRule::FlagParamGrowth);
    if flag_sev != SrpSeverity::Off
        && let Some(prev) = previous
        && current.bool_param_count > prev.bool_param_count
        && current.bool_param_count >= DEFAULT_FLAG_PARAM_MIN_BOOLS
    {
        findings.push(SrpFinding {
            rule: SrpRule::FlagParamGrowth,
            severity: flag_sev,
            target: current.name.clone(),
            message: format!(
                "function '{}' increased bool parameters from {} to {}",
                current.name, prev.bool_param_count, current.bool_param_count
            ),
            actionable_fix:
                "replace multiple bool flags with an explicit mode enum or options struct"
                    .to_string(),
        });
    }

    let wrap_sev = cfg.severity_for(SrpRule::PassThroughWrapper);
    if wrap_sev != SrpSeverity::Off && previous.is_none() && current.is_pass_through_wrapper {
        findings.push(SrpFinding {
            rule: SrpRule::PassThroughWrapper,
            severity: wrap_sev,
            target: current.name.clone(),
            message: format!(
                "new function '{}' only forwards its arguments directly to another call",
                current.name
            ),
            actionable_fix:
                "call the underlying function directly unless this wrapper adds validation, transformation, or error mapping"
                    .to_string(),
        });
    }

    findings
}

/// Detect cross-file AST near-duplicates using 128-bit SimHash signatures (`FR-18.6`).
pub fn evaluate_near_duplicate(
    symbol: &SymbolSrpProfile,
    current_path: &str,
    candidates: &[(&str, &str, &[u8; 16])],
    cfg: &SrpGateConfig,
) -> Option<SrpFinding> {
    let severity = cfg.severity_for(SrpRule::NearDuplicate);
    if severity == SrpSeverity::Off || is_test_file_path(current_path) {
        return None;
    }
    let sig = symbol.shingle_sig.as_ref()?;
    let threshold = cfg.near_duplicate_threshold();
    let current_norm = normalize_rel_slashes(current_path);
    let mut best: Option<(String, String, f64)> = None;

    for &(cand_path, cand_name, cand_sig) in candidates {
        if is_test_file_path(cand_path) {
            continue;
        }
        let cand_norm = normalize_rel_slashes(cand_path);
        if cand_norm == current_norm && cand_name == symbol.name {
            continue;
        }
        let sim = shingle_similarity(sig, cand_sig);
        if sim >= threshold && best.as_ref().is_none_or(|(_, _, prev)| sim > *prev) {
            best = Some((cand_norm, cand_name.to_string(), sim));
        }
    }

    let (match_path, match_name, sim) = best?;
    Some(SrpFinding {
        rule: SrpRule::NearDuplicate,
        severity,
        target: symbol.name.clone(),
        message: format!(
            "function '{}' is {:.1}% structurally similar to '{}' in {}",
            symbol.name,
            sim * 100.0,
            match_name,
            match_path
        ),
        actionable_fix: format!(
            "inspect '{match_name}' in {match_path} and reuse or extract shared logic if responsibilities match"
        ),
    })
}

/// Evaluate non-blocking production non-test file-size advisories with legacy ratchet (`FR-18.9`).
/// Always returns `Warn` or `HardWarn` — never `Enforce`.
pub fn evaluate_file_size_advisory(
    path: &str,
    previous_prod_lines: Option<usize>,
    current: &FileSrpProfile,
    cfg: &SrpGateConfig,
) -> Option<SrpFinding> {
    if cfg.mode == SrpGateMode::Off
        || current.is_test_file
        || is_test_file_path(path)
        || current.is_generated_or_declarative
        || cfg.is_path_size_exempt(path)
    {
        return None;
    }
    let norm = normalize_rel_slashes(path);
    let curr = current.prod_non_test_lines;
    let soft = cfg.file_soft_warn_lines;
    let hard = cfg.file_hard_warn_lines;
    let delta_cap = cfg.file_legacy_ratchet_delta_lines;

    let (severity, msg) = match previous_prod_lines {
        None if curr > hard => (
            SrpSeverity::HardWarn,
            format!("new file '{norm}' has {curr} non-test production lines (hard_warn > {hard})"),
        ),
        None if curr > soft => (
            SrpSeverity::Warn,
            format!("new file '{norm}' has {curr} non-test production lines (soft_warn > {soft})"),
        ),
        None => return None,
        Some(prev) => {
            let delta = curr.saturating_sub(prev);
            if prev > hard {
                if delta > delta_cap {
                    (
                        SrpSeverity::HardWarn,
                        format!(
                            "legacy file '{norm}' grew by +{delta} lines ({prev} -> {curr}, ratchet cap +{delta_cap})"
                        ),
                    )
                } else {
                    return None;
                }
            } else if prev > soft {
                if curr > hard {
                    (
                        SrpSeverity::HardWarn,
                        format!(
                            "file '{norm}' crossed hard_warn {hard} ({prev} -> {curr} non-test production lines)"
                        ),
                    )
                } else if delta > delta_cap {
                    (
                        SrpSeverity::Warn,
                        format!(
                            "file '{norm}' grew by +{delta} lines in soft_warn zone ({prev} -> {curr}, ratchet cap +{delta_cap})"
                        ),
                    )
                } else {
                    return None;
                }
            } else if curr > hard {
                (
                    SrpSeverity::HardWarn,
                    format!(
                        "file '{norm}' crossed hard_warn {hard} ({prev} -> {curr} non-test production lines)"
                    ),
                )
            } else if curr > soft {
                (
                    SrpSeverity::Warn,
                    format!(
                        "file '{norm}' crossed soft_warn {soft} ({prev} -> {curr} non-test production lines)"
                    ),
                )
            } else {
                return None;
            }
        }
    };

    Some(SrpFinding {
        rule: SrpRule::FileSizeAdvisory,
        severity,
        target: norm,
        message: msg,
        actionable_fix:
            "keep this file focused and split new sub-domains into sibling modules on a dedicated refactor ticket"
                .to_string(),
    })
}

/// Evaluate ticket file blast radius against `EffortEstimate` (`FR-18.8`).
/// `EffortEstimate::L` has no numeric hard cap and only emits an advisory `Warn` above 8 files.
pub fn evaluate_ticket_blast_radius(
    effort: EffortEstimate,
    file_count: usize,
    cfg: &SrpGateConfig,
) -> Option<SrpFinding> {
    let base_sev = cfg.severity_for(SrpRule::TicketBlastRadius);
    if base_sev == SrpSeverity::Off {
        return None;
    }
    let cap = match effort {
        EffortEstimate::Xs => Some(2usize),
        EffortEstimate::S => Some(4),
        EffortEstimate::M => Some(8),
        EffortEstimate::L => None,
    };
    match cap {
        Some(max_files) if file_count > max_files => Some(SrpFinding {
            rule: SrpRule::TicketBlastRadius,
            severity: base_sev,
            target: format!("effort:{}", effort.as_str()),
            message: format!(
                "ticket targets {file_count} files, exceeding effort '{}' guideline of <= {max_files} files",
                effort.as_str()
            ),
            actionable_fix:
                "split the ticket into smaller scoped tasks or raise effort_estimate appropriately"
                    .to_string(),
        }),
        None if file_count > DEFAULT_LARGE_EFFORT_ADVISORY_FILES => Some(SrpFinding {
            rule: SrpRule::TicketBlastRadius,
            severity: SrpSeverity::Warn,
            target: "effort:l".to_string(),
            message: format!(
                "large effort ticket targets {file_count} files (no numeric hard cap for effort 'l')"
            ),
            actionable_fix:
                "consider splitting into smaller parallel XS/S/M tickets if distinct domains can land independently"
                    .to_string(),
        }),
        _ => None,
    }
}

/// Advisory-only detector for multi-verb ticket scopes joined by EN/ID conjunctions (`FR-18.8`).
/// Always returns `Warn` when triggered (never `Enforce`).
pub fn evaluate_multi_verb_scope(
    title: &str,
    description: &str,
    cfg: &SrpGateConfig,
) -> Option<SrpFinding> {
    if cfg.mode == SrpGateMode::Off {
        return None;
    }
    let combined = format!("{title} {}", description.lines().next().unwrap_or(""));
    let lower = combined.to_ascii_lowercase();
    let has_conj = lower.contains('&')
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| MULTI_VERB_CONJUNCTIONS.contains(&tok));
    if !has_conj {
        return None;
    }
    let mut verbs: Vec<&'static str> = Vec::new();
    for tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(&verb) = ACTION_VERBS.iter().find(|&&v| v == tok)
            && !verbs.contains(&verb)
        {
            verbs.push(verb);
        }
    }
    if verbs.len() < 2 {
        return None;
    }
    Some(SrpFinding {
        rule: SrpRule::MultiVerbScope,
        severity: SrpSeverity::Warn,
        target: title.trim().to_string(),
        message: format!(
            "ticket scope combines multiple action verbs ({})",
            verbs.join(", ")
        ),
        actionable_fix:
            "verify this ticket owns one cohesive outcome or split unrelated actions into separate tickets"
                .to_string(),
    })
}
