//! SRP policy configuration, constants, rule/mode enums, finding types, and path glob helpers.

use serde::{Deserialize, Serialize};

/// Default soft advisory threshold for non-test production lines per file (`FR-18.9`).
pub const DEFAULT_FILE_SOFT_WARN_LINES: usize = 600;
/// Default hard advisory threshold for non-test production lines per file (`FR-18.9`).
pub const DEFAULT_FILE_HARD_WARN_LINES: usize = 1000;
/// Default allowed growth per ticket on legacy files above soft/hard thresholds (`FR-18.9`).
pub const DEFAULT_FILE_LEGACY_RATCHET_DELTA_LINES: usize = 50;
/// Default maximum scoped SRP waivers per ticket in `balanced` / `strict` modes (`FR-18.8`).
pub const DEFAULT_MAX_WAIVERS_PER_TICKET: usize = 2;
/// Default near-duplicate similarity threshold in basis points (`8500` = `85.00%`, `FR-18.6`).
pub const DEFAULT_NEAR_DUPLICATE_THRESHOLD_BPS: u16 = 8500;
/// Cyclomatic complexity threshold for `srp_god_function` (`FR-18.5`).
pub const DEFAULT_GOD_MAX_CYCLOMATIC: usize = 15;
/// Nesting depth threshold paired with cyclomatic complexity (`FR-18.5`).
pub const DEFAULT_GOD_MAX_NESTING: usize = 4;
/// Parameter count threshold paired with cyclomatic complexity (`FR-18.5`).
pub const DEFAULT_GOD_MAX_PARAMS: usize = 7;
/// Minimum total boolean parameters before `srp_flag_param_growth` triggers (`FR-18.6`).
pub const DEFAULT_FLAG_PARAM_MIN_BOOLS: usize = 2;
/// Minimum character length for a scoped waiver technical reason (`FR-18.8`).
pub const DEFAULT_WAIVER_MIN_CHARS: usize = 20;
/// Minimum distinct non-vague technical tokens for a waiver reason (`FR-18.8`).
pub const DEFAULT_WAIVER_MIN_TOKENS: usize = 3;
/// Reference file count above which `EffortEstimate::L` emits an advisory split hint.
pub const DEFAULT_LARGE_EFFORT_ADVISORY_FILES: usize = 8;

const MAX_EXEMPT_GLOBS: usize = 64;
const MAX_EXEMPT_GLOB_LEN: usize = 160;
const MAX_ALLOWLIST_ENTRIES: usize = 128;
const MAX_WAIVERS_CAP: usize = 20;

/// Generic grab-bag filename stems disallowed for `op: "create"` (`FR-18.1`).
/// Includes singular `util` / `helper` alongside plural forms.
pub const DEFAULT_GRAB_BAG_BASENAMES: &[&str] = &[
    "utils", "util", "helpers", "helper", "misc", "common", "shared",
];

/// Default declarative/schema path globs exempt from `srp_file_size_advisory` (`T-43.3` / `T-43.7`).
pub const DEFAULT_FILE_SIZE_EXEMPT_GLOBS: &[&str] = &["**/mcp_guides/schemas/*.rs"];

/// Default non-method symbol names exempt from `srp_same_name_duplicate` (`FR-18.4`).
pub const DEFAULT_SAME_NAME_ALLOWLIST: &[&str] = &[
    "main", "new", "default", "run", "parse", "handle", "close", "render", "validate", "init",
    "get", "list", "create", "update", "delete", "toString", "equals", "hashCode",
];

/// Workspace enforcement level for the SRP gate (`FR-18` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SrpGateMode {
    Off,
    Warn,
    #[default]
    Balanced,
    Strict,
}

impl SrpGateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Balanced => "balanced",
            Self::Strict => "strict",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "warn" => Ok(Self::Warn),
            "balanced" => Ok(Self::Balanced),
            "strict" => Ok(Self::Strict),
            other => Err(format!(
                "invalid srp_gate_mode '{other}': expected off, warn, balanced, or strict"
            )),
        }
    }
}

/// Evaluation severity returned by SRP policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SrpSeverity {
    Off,
    Warn,
    HardWarn,
    Enforce,
}

impl SrpSeverity {
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::Enforce)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::HardWarn => "hard_warn",
            Self::Enforce => "enforce",
        }
    }
}

/// Stable rule identifiers matching `FR-18.1` through `FR-18.9`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SrpRule {
    #[serde(rename = "srp_grab_bag_file")]
    GrabBagFile,
    #[serde(rename = "srp_exact_duplicate")]
    ExactDuplicate,
    #[serde(rename = "srp_same_name_duplicate")]
    SameNameDuplicate,
    #[serde(rename = "srp_god_function")]
    GodFunction,
    #[serde(rename = "srp_near_duplicate")]
    NearDuplicate,
    #[serde(rename = "srp_flag_param_growth")]
    FlagParamGrowth,
    #[serde(rename = "srp_single_use_helper")]
    SingleUseHelper,
    #[serde(rename = "srp_pass_through_wrapper")]
    PassThroughWrapper,
    #[serde(rename = "srp_ticket_blast_radius")]
    TicketBlastRadius,
    #[serde(rename = "srp_multi_verb_scope")]
    MultiVerbScope,
    #[serde(rename = "srp_file_size_advisory")]
    FileSizeAdvisory,
}

impl SrpRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GrabBagFile => "srp_grab_bag_file",
            Self::ExactDuplicate => "srp_exact_duplicate",
            Self::SameNameDuplicate => "srp_same_name_duplicate",
            Self::GodFunction => "srp_god_function",
            Self::NearDuplicate => "srp_near_duplicate",
            Self::FlagParamGrowth => "srp_flag_param_growth",
            Self::SingleUseHelper => "srp_single_use_helper",
            Self::PassThroughWrapper => "srp_pass_through_wrapper",
            Self::TicketBlastRadius => "srp_ticket_blast_radius",
            Self::MultiVerbScope => "srp_multi_verb_scope",
            Self::FileSizeAdvisory => "srp_file_size_advisory",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "srp_grab_bag_file" => Ok(Self::GrabBagFile),
            "srp_exact_duplicate" => Ok(Self::ExactDuplicate),
            "srp_same_name_duplicate" => Ok(Self::SameNameDuplicate),
            "srp_god_function" => Ok(Self::GodFunction),
            "srp_near_duplicate" => Ok(Self::NearDuplicate),
            "srp_flag_param_growth" => Ok(Self::FlagParamGrowth),
            "srp_single_use_helper" => Ok(Self::SingleUseHelper),
            "srp_pass_through_wrapper" => Ok(Self::PassThroughWrapper),
            "srp_ticket_blast_radius" => Ok(Self::TicketBlastRadius),
            "srp_multi_verb_scope" => Ok(Self::MultiVerbScope),
            "srp_file_size_advisory" => Ok(Self::FileSizeAdvisory),
            other => Err(format!("unknown SRP rule '{other}'")),
        }
    }
}

/// Configurable SRP policy thresholds backed by project profile / Config-as-Code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrpGateConfig {
    pub mode: SrpGateMode,
    pub file_soft_warn_lines: usize,
    pub file_hard_warn_lines: usize,
    pub file_legacy_ratchet_delta_lines: usize,
    pub file_size_exempt_globs: Vec<String>,
    pub max_waivers_per_ticket: usize,
    pub near_duplicate_threshold_bps: u16,
    pub same_name_allowlist: Vec<String>,
}

impl Default for SrpGateConfig {
    fn default() -> Self {
        Self {
            mode: SrpGateMode::Balanced,
            file_soft_warn_lines: DEFAULT_FILE_SOFT_WARN_LINES,
            file_hard_warn_lines: DEFAULT_FILE_HARD_WARN_LINES,
            file_legacy_ratchet_delta_lines: DEFAULT_FILE_LEGACY_RATCHET_DELTA_LINES,
            file_size_exempt_globs: DEFAULT_FILE_SIZE_EXEMPT_GLOBS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_waivers_per_ticket: DEFAULT_MAX_WAIVERS_PER_TICKET,
            near_duplicate_threshold_bps: DEFAULT_NEAR_DUPLICATE_THRESHOLD_BPS,
            same_name_allowlist: DEFAULT_SAME_NAME_ALLOWLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl SrpGateConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.file_soft_warn_lines == 0 {
            return Err("srp_file_soft_warn_lines must be greater than 0".to_string());
        }
        if self.file_soft_warn_lines > self.file_hard_warn_lines {
            return Err("srp_file_soft_warn_lines must be <= srp_file_hard_warn_lines".to_string());
        }
        if self.file_legacy_ratchet_delta_lines == 0 {
            return Err("srp_file_legacy_ratchet_delta_lines must be greater than 0".to_string());
        }
        if self.file_size_exempt_globs.len() > MAX_EXEMPT_GLOBS {
            return Err(format!(
                "srp_file_size_exempt_globs may contain at most {MAX_EXEMPT_GLOBS} patterns"
            ));
        }
        for glob in &self.file_size_exempt_globs {
            let trimmed = glob.trim();
            if trimmed.is_empty() || trimmed.len() > MAX_EXEMPT_GLOB_LEN {
                return Err(format!(
                    "srp_file_size_exempt_globs entries must be 1..={MAX_EXEMPT_GLOB_LEN} chars"
                ));
            }
        }
        if self.max_waivers_per_ticket > MAX_WAIVERS_CAP {
            return Err(format!(
                "max_waivers_per_ticket must be <= {MAX_WAIVERS_CAP}"
            ));
        }
        if self.near_duplicate_threshold_bps == 0 || self.near_duplicate_threshold_bps > 10_000 {
            return Err("near_duplicate_threshold_bps must be between 1 and 10000".to_string());
        }
        if self.same_name_allowlist.len() > MAX_ALLOWLIST_ENTRIES {
            return Err(format!(
                "same_name_allowlist may contain at most {MAX_ALLOWLIST_ENTRIES} entries"
            ));
        }
        if self.same_name_allowlist.iter().any(|s| s.trim().is_empty()) {
            return Err("same_name_allowlist entries must not be empty".to_string());
        }
        Ok(())
    }

    pub fn severity_for(&self, rule: SrpRule) -> SrpSeverity {
        match self.mode {
            SrpGateMode::Off => SrpSeverity::Off,
            SrpGateMode::Warn => SrpSeverity::Warn,
            SrpGateMode::Balanced => match rule {
                SrpRule::GrabBagFile
                | SrpRule::ExactDuplicate
                | SrpRule::SameNameDuplicate
                | SrpRule::GodFunction => SrpSeverity::Enforce,
                SrpRule::NearDuplicate
                | SrpRule::FlagParamGrowth
                | SrpRule::SingleUseHelper
                | SrpRule::PassThroughWrapper
                | SrpRule::TicketBlastRadius
                | SrpRule::MultiVerbScope
                | SrpRule::FileSizeAdvisory => SrpSeverity::Warn,
            },
            SrpGateMode::Strict => match rule {
                SrpRule::GrabBagFile
                | SrpRule::ExactDuplicate
                | SrpRule::SameNameDuplicate
                | SrpRule::GodFunction
                | SrpRule::FlagParamGrowth
                | SrpRule::TicketBlastRadius => SrpSeverity::Enforce,
                SrpRule::NearDuplicate
                | SrpRule::SingleUseHelper
                | SrpRule::PassThroughWrapper
                | SrpRule::MultiVerbScope
                | SrpRule::FileSizeAdvisory => SrpSeverity::Warn,
            },
        }
    }

    pub fn near_duplicate_threshold(&self) -> f64 {
        f64::from(self.near_duplicate_threshold_bps) / 10_000.0
    }

    pub fn is_path_size_exempt(&self, path: &str) -> bool {
        let norm = normalize_posix_path(path);
        self.file_size_exempt_globs
            .iter()
            .any(|pattern| glob_matches(&normalize_posix_path(pattern), &norm))
    }
}

/// Actionable finding returned by an SRP policy evaluator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrpFinding {
    pub rule: SrpRule,
    pub severity: SrpSeverity,
    pub target: String,
    pub message: String,
    pub actionable_fix: String,
}

pub(super) fn normalize_posix_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s.trim_start_matches('/').to_string()
}

/// Minimal deterministic glob matcher supporting `*`, `**`, and `?` over POSIX paths.
fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize, bool)> = None;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            let is_double = pi + 1 < p.len() && p[pi + 1] == '*';
            let next_pi = if is_double {
                let mut skip = pi + 2;
                if skip < p.len() && p[skip] == '/' {
                    skip += 1;
                }
                skip
            } else {
                pi + 1
            };
            star = Some((next_pi, ti, is_double));
            pi = next_pi;
        } else if pi < p.len() && (p[pi] == '?' && t[ti] != '/' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((star_pi, star_ti, is_double)) = star {
            if !is_double && t[star_ti] == '/' {
                return false;
            }
            let next_ti = star_ti + 1;
            star = Some((star_pi, next_ti, is_double));
            pi = star_pi;
            ti = next_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && (p[pi] == '*' || p[pi] == '/') {
        if p[pi] == '/' && (pi == 0 || p[pi - 1] != '*') {
            break;
        }
        pi += 1;
    }
    pi == p.len()
}
