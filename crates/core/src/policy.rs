//! Scope policy, path & symlink guard, and cross-workspace isolation
//! (F3b: T-3.8, T-3.9; features/security-routing.md, D21).
//!
//! Principles:
//! - Deny by default for paths outside `project_dir`, symlinks escaping the root,
//!   mutations outside `trusted_dir_projects`, `ignored_paths`, and tools outside
//!   the allowlist / inside the denylist.
//! - One agent, one workspace for writes (D21); cross-workspace writes are
//!   always rejected; cross reads only for a limited set of read-only tools.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Limited read-only tools allowed for cross-workspace reads (D21 / AUD-17).
pub const CROSS_WORKSPACE_READ_TOOLS: &[&str] = &[
    "file.read",
    "file.list",
    "code.grep",
    "symbol.list",
    "symbol.find",
    "symbol.references",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPolicyError {
    EmptyPath,
    InvalidPath,
    PathTraversal,
    SymlinkEscape,
    OutsideProjectRoot,
    IgnoredPath,
    UntrustedProjectDir,
    Io(String),
}

impl std::fmt::Display for PathPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathPolicyError::EmptyPath => write!(f, "path must not be empty"),
            PathPolicyError::InvalidPath => write!(f, "invalid path"),
            PathPolicyError::PathTraversal => write!(f, "path traversal is rejected"),
            PathPolicyError::SymlinkEscape => {
                write!(f, "symlink escaping the directory boundary is rejected")
            }
            PathPolicyError::OutsideProjectRoot => write!(f, "path is outside the project root"),
            PathPolicyError::IgnoredPath => write!(f, "path is in ignored_paths"),
            PathPolicyError::UntrustedProjectDir => {
                write!(f, "project directory is outside trusted_dir_projects")
            }
            PathPolicyError::Io(m) => write!(f, "path I/O failed: {m}"),
        }
    }
}

/// Validate and canonicalize `project_dir` against `trusted_dir_projects`.
///
/// Rejects a directory that does not exist, is not a directory, or (after
/// symlink resolution) is not within any `trusted_dirs`. If `trusted_dirs` is
/// empty → deny by default (`UntrustedProjectDir`).
pub fn validate_project_dir(
    project_dir: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, PathPolicyError> {
    if project_dir.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    let canonical =
        std::fs::canonicalize(project_dir).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canonical.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }
    if !is_within_trusted_dirs(&canonical, trusted_dirs)? {
        return Err(PathPolicyError::UntrustedProjectDir);
    }
    Ok(canonical)
}

/// Check whether `canonical_dir` is inside one of the `trusted_dirs`
/// (each canonicalized so symlinks cannot bypass the check).
pub fn is_within_trusted_dirs(
    canonical_dir: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<bool, PathPolicyError> {
    if trusted_dirs.is_empty() {
        return Ok(false);
    }
    for root in trusted_dirs {
        if let Ok(canon_root) = std::fs::canonicalize(root)
            && canonical_dir.starts_with(&canon_root)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolve a relative path inside `project_root` with:
/// 1. Reject empty paths, NUL bytes, absolute paths, and `..` traversal.
/// 2. Symlink guard: every component (including a new target that does not yet
///    exist, checked via the nearest ancestor) must not escape `project_root`.
/// 3. `ignored_paths`: reject if the relative path matches an ignore pattern.
/// 4. For `is_mutation == true`: ensure `project_root` is in `trusted_dirs`.
pub fn resolve_safe_path(
    project_root: &Path,
    rel_path: &str,
    ignored_paths: &[String],
    is_mutation: bool,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, PathPolicyError> {
    if rel_path.is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    if rel_path.contains('\0') {
        return Err(PathPolicyError::InvalidPath);
    }

    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(PathPolicyError::PathTraversal);
    }

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => clean_rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::PathTraversal);
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }

    let canon_root =
        std::fs::canonicalize(project_root).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canon_root.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }

    if is_mutation && !is_within_trusted_dirs(&canon_root, trusted_dirs)? {
        return Err(PathPolicyError::UntrustedProjectDir);
    }

    let rel_norm = clean_rel.to_string_lossy().replace('\\', "/");
    if is_ignored(&rel_norm, ignored_paths) {
        return Err(PathPolicyError::IgnoredPath);
    }

    // Check every segment that already exists on disk: if a symlink escapes the root → reject.
    let mut cur = canon_root.clone();
    let mut remaining = Vec::new();
    let mut found_missing = false;

    for comp in clean_rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(PathPolicyError::PathTraversal);
        };
        if found_missing {
            remaining.push(seg.to_os_string());
            continue;
        }
        let next = cur.join(seg);
        match std::fs::symlink_metadata(&next) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    let resolved =
                        std::fs::canonicalize(&next).map_err(|_| PathPolicyError::SymlinkEscape)?;
                    if !resolved.starts_with(&canon_root) {
                        return Err(PathPolicyError::SymlinkEscape);
                    }
                    cur = resolved;
                } else {
                    cur = next;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                found_missing = true;
                remaining.push(seg.to_os_string());
            }
            Err(e) => return Err(PathPolicyError::Io(e.to_string())),
        }
    }

    let mut final_path = if cur.exists() {
        std::fs::canonicalize(&cur).map_err(|e| PathPolicyError::Io(e.to_string()))?
    } else {
        cur
    };
    if !final_path.starts_with(&canon_root) {
        return Err(PathPolicyError::OutsideProjectRoot);
    }
    for seg in remaining {
        final_path.push(seg);
    }

    // Ensure the final result is not ignored_paths either, in case a symlink points
    // to an ignored path inside the project root.
    if let Ok(rel_after) = final_path.strip_prefix(&canon_root) {
        let norm_after = rel_after.to_string_lossy().replace('\\', "/");
        if is_ignored(&norm_after, ignored_paths) {
            return Err(PathPolicyError::IgnoredPath);
        }
    }

    Ok(final_path)
}

/// Load non-comment, non-negated patterns from `<project_root>/.gitignore` (AUD-17).
pub fn load_gitignore_patterns(project_root: &Path) -> Vec<String> {
    let gitignore_path = project_root.join(".gitignore");
    let Ok(raw) = std::fs::read_to_string(gitignore_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let cleaned = trimmed.trim_start_matches("./").trim_matches('/');
        if !cleaned.is_empty() {
            out.push(cleaned.to_string());
        }
    }
    out
}

/// Parse workspace `ignored_paths_json` into ignore patterns.
///
/// Empty or whitespace-only input returns `Ok(Vec::new())`; invalid JSON returns an error
/// so callers fail closed instead of silently dropping path exclusions.
pub fn parse_ignored_paths_json(raw: &str) -> Result<Vec<String>, serde_json::Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<String>>(trimmed)
}

/// Merge workspace `ignored_paths` with optional `.gitignore` patterns (deduplicated).
pub fn effective_read_exclusions(
    project_root: &Path,
    ignored_paths: &[String],
    respect_gitignore: bool,
) -> Vec<String> {
    let mut out: Vec<String> = ignored_paths
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if respect_gitignore {
        for p in load_gitignore_patterns(project_root) {
            if !out.iter().any(|existing| existing == &p) {
                out.push(p);
            }
        }
    }
    out
}

/// Check whether `rel_norm` (`/` separator) matches any `ignored_paths` pattern.
pub fn is_ignored(rel_norm: &str, patterns: &[String]) -> bool {
    let rel_norm = rel_norm.trim_start_matches('/');
    let segments: Vec<&str> = rel_norm.split('/').collect();
    for raw in patterns {
        let p = raw.trim().trim_start_matches('/').trim_end_matches('/');
        if p.is_empty() {
            continue;
        }
        if let Some(ext) = p.strip_prefix('*') {
            if rel_norm.ends_with(ext) || segments.iter().any(|s| s.ends_with(ext)) {
                return true;
            }
            continue;
        }
        if let Some(pref) = p.strip_suffix('*') {
            if rel_norm.starts_with(pref) || segments.iter().any(|s| s.starts_with(pref)) {
                return true;
            }
            continue;
        }
        if rel_norm == p
            || rel_norm.starts_with(&format!("{p}/"))
            || (!p.contains('/') && segments.contains(&p))
        {
            return true;
        }
    }
    false
}

/// Per-workspace tool allowlist/denylist policy (evaluated before the queue).
#[derive(Debug, Clone, Default)]
pub struct ToolPolicy {
    /// When `Some`, only tools in this set are allowed (deny by default).
    pub allowlist: Option<HashSet<String>>,
    /// Denylist always wins over allowlist.
    pub denylist: HashSet<String>,
}

impl ToolPolicy {
    pub fn allow_all() -> Self {
        Self::default()
    }

    pub fn with_allowlist<I, S>(tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowlist: Some(tools.into_iter().map(Into::into).collect()),
            denylist: HashSet::new(),
        }
    }

    pub fn deny(mut self, tool: impl Into<String>) -> Self {
        self.denylist.insert(tool.into());
        self
    }

    pub fn is_allowed(&self, tool: &str) -> bool {
        if self.denylist.contains(tool) {
            return false;
        }
        match &self.allowlist {
            Some(allow) => allow.contains(tool),
            None => true,
        }
    }
}

/// Shells and disk-mutating binaries forbidden from `job.start` (D28 / T-9.6).
/// Code and knowledge mutations must go through `virtual:write` or `knowledges:write`.
pub const FORBIDDEN_JOB_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "rm",
    "rmdir",
    "mv",
    "cp",
    "dd",
    "tee",
    "patch",
    "sed",
    "awk",
    "gawk",
    "perl",
    "python",
    "python3",
    "node",
    "ruby",
    "git",
    "chmod",
    "chown",
    "chgrp",
    "ln",
    "mkdir",
    "touch",
    "truncate",
    "install",
    "tar",
    "unzip",
    "zip",
    "curl",
    "wget",
];

/// Returns `true` if `program` is a forbidden shell or disk-mutating binary (T-9.6).
/// Inspects the basename so path-prefixed forms (`/bin/sh`, `./rm`) are also blocked.
pub fn is_forbidden_job_program(program: &str) -> bool {
    if program.is_empty()
        || program
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
        || program.contains("..")
    {
        return true;
    }
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    FORBIDDEN_JOB_PROGRAMS.contains(&base.as_str()) || FORBIDDEN_JOB_PROGRAMS.contains(&stem)
}

/// Per-workspace command allowlist for `job.start` (default-deny).
///
/// Rules:
/// - Empty allowlist denies every program.
/// - Programs containing whitespace, NUL, CR/LF, or `..` are always rejected.
/// - Bare allowlist entries (e.g. `"cargo"`) only match a bare program name (never
///   `./cargo` or `/tmp/cargo`), preventing path-spoofing bypasses.
/// - Explicit-path allowlist entries (containing `/` or `\`) require an exact match.
#[derive(Debug, Clone, Default)]
pub struct JobCommandPolicy {
    pub allowed_programs: HashSet<String>,
}

impl JobCommandPolicy {
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn with_allowlist<I, S>(programs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let allowed_programs = programs
            .into_iter()
            .map(|p| p.into().trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        Self { allowed_programs }
    }

    pub fn is_allowed(&self, program: &str) -> bool {
        if is_forbidden_job_program(program) {
            return false;
        }
        self.allowed_programs.contains(program)
    }
}

/// Evaluate cross-workspace access (D21):
/// - Same workspace → always allowed (subject to normal scope).
/// - Cross-workspace write → ALWAYS rejected.
/// - Cross-workspace read → allowed only when `cross_workspace_read == true`
///   AND the tool is in `CROSS_WORKSPACE_READ_TOOLS`.
pub fn allow_cross_workspace(
    caller_workspace: &str,
    target_workspace: &str,
    tool: &str,
    is_write: bool,
    cross_workspace_read: bool,
) -> bool {
    if caller_workspace == target_workspace {
        return true;
    }
    if is_write {
        return false;
    }
    cross_workspace_read && CROSS_WORKSPACE_READ_TOOLS.contains(&tool)
}

// ---------------------------------------------------------------------------
// Policy DSL Routing & Scope (F17: T-17.2)
// ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

pub const MAX_POLICY_DSL_RULES: usize = 256;
pub const MAX_POLICY_PATTERN_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
}

fn default_policy_effect() -> PolicyEffect {
    PolicyEffect::Allow
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEvalMode {
    FirstMatch,
    #[default]
    DenyOverrides,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtcTimeWindow {
    /// Inclusive UTC start time in `HH:MM` (00:00..23:59).
    pub start: String,
    /// Exclusive UTC end time in `HH:MM` (00:00..23:59).
    /// When `end < start`, the window wraps across midnight UTC.
    pub end: String,
}

impl UtcTimeWindow {
    fn parse_hhmm(raw: &str) -> Result<u16, String> {
        let s = raw.trim();
        let Some((h_str, m_str)) = s.split_once(':') else {
            return Err("time must be in HH:MM format".to_string());
        };
        if h_str.len() != 2 || m_str.len() != 2 {
            return Err("time must use two-digit HH:MM format".to_string());
        }
        let h: u16 = h_str
            .parse()
            .map_err(|_| "invalid hour in HH:MM".to_string())?;
        let m: u16 = m_str
            .parse()
            .map_err(|_| "invalid minute in HH:MM".to_string())?;
        if h > 23 || m > 59 {
            return Err("hour must be 00..23 and minute must be 00..59".to_string());
        }
        Ok(h * 60 + m)
    }

    pub fn validate(&self) -> Result<(u16, u16), String> {
        let start = Self::parse_hhmm(&self.start)?;
        let end = Self::parse_hhmm(&self.end)?;
        if start == end {
            return Err("utc_window start and end must not be equal".to_string());
        }
        Ok((start, end))
    }

    pub fn contains_utc_ms(&self, now_ms: i64) -> bool {
        let Ok((start, end)) = self.validate() else {
            return false;
        };
        let secs_in_day = (now_ms.div_euclid(1_000)).rem_euclid(86_400);
        let minute_of_day = (secs_in_day / 60) as u16;
        if start < end {
            minute_of_day >= start && minute_of_day < end
        } else {
            minute_of_day >= start || minute_of_day < end
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConditions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utc_window: Option<UtcTimeWindow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub effect: PolicyEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub when: PolicyConditions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleSet {
    #[serde(default)]
    pub mode: PolicyEvalMode,
    #[serde(default = "default_policy_effect")]
    pub default_effect: PolicyEffect,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl Default for PolicyRuleSet {
    fn default() -> Self {
        Self {
            mode: PolicyEvalMode::DenyOverrides,
            default_effect: PolicyEffect::Allow,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyContext<'a> {
    pub agent_id: Option<&'a str>,
    pub session_source: Option<&'a str>,
    pub tool: &'a str,
    pub path: Option<&'a str>,
    pub branch: Option<&'a str>,
    pub now_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub effect: PolicyEffect,
    pub matched_rule_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDslError {
    InvalidJson(String),
    TooManyRules(usize),
    EmptyRuleId,
    InvalidRuleId(String),
    DuplicateRuleId(String),
    InvalidPattern {
        rule_id: String,
        field: &'static str,
        reason: String,
    },
    InvalidSessionSource {
        rule_id: String,
        value: String,
    },
    InvalidUtcWindow {
        rule_id: String,
        reason: String,
    },
}

impl std::fmt::Display for PolicyDslError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyDslError::InvalidJson(m) => write!(f, "invalid policy DSL JSON: {m}"),
            PolicyDslError::TooManyRules(n) => {
                write!(
                    f,
                    "policy DSL exceeds max {MAX_POLICY_DSL_RULES} rules (got {n})"
                )
            }
            PolicyDslError::EmptyRuleId => write!(f, "policy rule id must not be empty"),
            PolicyDslError::InvalidRuleId(id) => {
                write!(
                    f,
                    "policy rule id '{id}' contains disallowed characters or exceeds 64 chars"
                )
            }
            PolicyDslError::DuplicateRuleId(id) => {
                write!(f, "duplicate policy rule id '{id}'")
            }
            PolicyDslError::InvalidPattern {
                rule_id,
                field,
                reason,
            } => write!(
                f,
                "rule '{rule_id}' has invalid '{field}' pattern: {reason}"
            ),
            PolicyDslError::InvalidSessionSource { rule_id, value } => write!(
                f,
                "rule '{rule_id}' has invalid session_source '{value}' (expected mcp_header, body_uuid, or wildcard)"
            ),
            PolicyDslError::InvalidUtcWindow { rule_id, reason } => {
                write!(f, "rule '{rule_id}' has invalid utc_window: {reason}")
            }
        }
    }
}

/// Parse and validate a Policy DSL JSON document.
pub fn parse_policy_dsl(raw: &str) -> Result<PolicyRuleSet, PolicyDslError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(PolicyRuleSet::default());
    }
    let set: PolicyRuleSet =
        serde_json::from_str(trimmed).map_err(|e| PolicyDslError::InvalidJson(e.to_string()))?;
    set.validate()?;
    Ok(set)
}

fn validate_pattern(
    rule_id: &str,
    field: &'static str,
    val: &Option<String>,
) -> Result<(), PolicyDslError> {
    let Some(raw) = val else {
        return Ok(());
    };
    let s = raw.trim();
    if s.is_empty() {
        return Err(PolicyDslError::InvalidPattern {
            rule_id: rule_id.to_string(),
            field,
            reason: "pattern must not be empty".to_string(),
        });
    }
    if s.len() > MAX_POLICY_PATTERN_LEN {
        return Err(PolicyDslError::InvalidPattern {
            rule_id: rule_id.to_string(),
            field,
            reason: format!("pattern exceeds {MAX_POLICY_PATTERN_LEN} bytes"),
        });
    }
    if s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(PolicyDslError::InvalidPattern {
            rule_id: rule_id.to_string(),
            field,
            reason: "pattern must not contain control characters".to_string(),
        });
    }
    Ok(())
}

/// Deterministic wildcard matcher supporting `*` (0+ chars) and `?` (1 char).
/// Runs in O(n * m) worst case without recursion or regex backtracking.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_opt_field(pattern: Option<&str>, actual: Option<&str>) -> bool {
    match pattern {
        None => true,
        Some(pat) => match actual {
            Some(val) => glob_match(pat.trim(), val),
            None => false,
        },
    }
}

impl PolicyRule {
    pub fn matches(&self, ctx: &PolicyContext<'_>) -> bool {
        if !match_opt_field(self.when.agent_id.as_deref(), ctx.agent_id) {
            return false;
        }
        if !match_opt_field(self.when.session_source.as_deref(), ctx.session_source) {
            return false;
        }
        if !match_opt_field(self.when.tool.as_deref(), Some(ctx.tool)) {
            return false;
        }
        let norm_path = ctx.path.map(|p| p.replace('\\', "/"));
        if !match_opt_field(
            self.when.path.as_deref(),
            norm_path.as_deref().map(|p| p.trim_start_matches("./")),
        ) {
            return false;
        }
        if !match_opt_field(self.when.branch.as_deref(), ctx.branch) {
            return false;
        }
        if let Some(ref win) = self.when.utc_window
            && !win.contains_utc_ms(ctx.now_ms)
        {
            return false;
        }
        true
    }
}

impl PolicyRuleSet {
    pub fn validate(&self) -> Result<(), PolicyDslError> {
        if self.rules.len() > MAX_POLICY_DSL_RULES {
            return Err(PolicyDslError::TooManyRules(self.rules.len()));
        }
        let mut seen = HashSet::new();
        for rule in &self.rules {
            let id = rule.id.trim();
            if id.is_empty() {
                return Err(PolicyDslError::EmptyRuleId);
            }
            if id.len() > 64 || id.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(PolicyDslError::InvalidRuleId(rule.id.clone()));
            }
            if !seen.insert(id.to_string()) {
                return Err(PolicyDslError::DuplicateRuleId(id.to_string()));
            }
            validate_pattern(id, "agent_id", &rule.when.agent_id)?;
            validate_pattern(id, "session_source", &rule.when.session_source)?;
            if let Some(ref src) = rule.when.session_source {
                let s = src.trim();
                if !s.contains('*') && !s.contains('?') && !matches!(s, "mcp_header" | "body_uuid")
                {
                    return Err(PolicyDslError::InvalidSessionSource {
                        rule_id: id.to_string(),
                        value: s.to_string(),
                    });
                }
            }
            validate_pattern(id, "tool", &rule.when.tool)?;
            validate_pattern(id, "path", &rule.when.path)?;
            validate_pattern(id, "branch", &rule.when.branch)?;
            if let Some(ref win) = rule.when.utc_window {
                win.validate()
                    .map_err(|reason| PolicyDslError::InvalidUtcWindow {
                        rule_id: id.to_string(),
                        reason,
                    })?;
            }
        }
        Ok(())
    }

    pub fn evaluate(&self, ctx: &PolicyContext<'_>) -> PolicyDecision {
        match self.mode {
            PolicyEvalMode::FirstMatch => {
                for rule in &self.rules {
                    if rule.matches(ctx) {
                        let allowed = rule.effect == PolicyEffect::Allow;
                        return PolicyDecision {
                            allowed,
                            effect: rule.effect,
                            matched_rule_id: Some(rule.id.clone()),
                            reason: format!(
                                "matched policy rule '{}' ({})",
                                rule.id,
                                if allowed { "allow" } else { "deny" }
                            ),
                        };
                    }
                }
            }
            PolicyEvalMode::DenyOverrides => {
                let mut first_allow: Option<&PolicyRule> = None;
                for rule in &self.rules {
                    if !rule.matches(ctx) {
                        continue;
                    }
                    if rule.effect == PolicyEffect::Deny {
                        return PolicyDecision {
                            allowed: false,
                            effect: PolicyEffect::Deny,
                            matched_rule_id: Some(rule.id.clone()),
                            reason: format!("denied by policy rule '{}' (deny_overrides)", rule.id),
                        };
                    }
                    if first_allow.is_none() {
                        first_allow = Some(rule);
                    }
                }
                if let Some(rule) = first_allow {
                    return PolicyDecision {
                        allowed: true,
                        effect: PolicyEffect::Allow,
                        matched_rule_id: Some(rule.id.clone()),
                        reason: format!("allowed by policy rule '{}'", rule.id),
                    };
                }
            }
        }

        let allowed = self.default_effect == PolicyEffect::Allow;
        PolicyDecision {
            allowed,
            effect: self.default_effect,
            matched_rule_id: None,
            reason: if allowed {
                "allowed by default policy".to_string()
            } else {
                "denied by default policy".to_string()
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Workspace Quotas & Token/Cost Estimation (F18: T-18.2, T-18.3)
// ---------------------------------------------------------------------------

use std::collections::{HashMap, VecDeque};

/// Per-workspace resource and rate-budget limits (`0` = unlimited).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceQuotaConfig {
    #[serde(default)]
    pub max_tool_calls_per_minute: u64,
    #[serde(default)]
    pub max_execution_ms_per_hour: u64,
    #[serde(default)]
    pub max_buffer_bytes: u64,
    #[serde(default)]
    pub max_index_symbols: u64,
    #[serde(default)]
    pub max_daily_tokens: u64,
    /// Optional estimated input price in micro-USD per 1,000 tokens (e.g. $3/1M = 3000 micros/1K).
    #[serde(default)]
    pub cost_per_1k_input_micros: u64,
    /// Optional estimated output price in micro-USD per 1,000 tokens.
    #[serde(default)]
    pub cost_per_1k_output_micros: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaUsageSnapshot {
    pub daily_tokens: u64,
    pub buffer_bytes: u64,
    pub index_symbols: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaViolation {
    pub resource: String,
    pub limit: u64,
    pub current: u64,
    pub retry_after_secs: u64,
    pub message: String,
}

#[derive(Debug, Default)]
struct WorkspaceQuotaWindow {
    call_timestamps_ms: VecDeque<i64>,
    exec_samples: VecDeque<(i64, u64)>,
}

/// Deterministic sliding-window quota tracker isolated per workspace.
#[derive(Debug, Default)]
pub struct QuotaTracker {
    windows: HashMap<String, WorkspaceQuotaWindow>,
}

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const DAY_SECS: i64 = 86_400;

impl QuotaTracker {
    /// Evaluate all workspace quota limits deterministically at `now_ms`.
    /// Records the call timestamp only if all checks pass.
    pub fn check_and_record_call(
        &mut self,
        workspace_id: &str,
        cfg: &WorkspaceQuotaConfig,
        snapshot: QuotaUsageSnapshot,
        now_ms: i64,
    ) -> Result<(), QuotaViolation> {
        let win = self.windows.entry(workspace_id.to_string()).or_default();

        // 1. Sliding 60-second tool-call rate limit
        let min_call_ts = now_ms.saturating_sub(MINUTE_MS);
        while let Some(&front) = win.call_timestamps_ms.front() {
            if front <= min_call_ts {
                win.call_timestamps_ms.pop_front();
            } else {
                break;
            }
        }
        if cfg.max_tool_calls_per_minute > 0
            && (win.call_timestamps_ms.len() as u64) >= cfg.max_tool_calls_per_minute
        {
            let oldest = win.call_timestamps_ms.front().copied().unwrap_or(now_ms);
            let retry_ms = oldest
                .saturating_add(MINUTE_MS)
                .saturating_sub(now_ms)
                .max(1_000);
            let retry_after_secs = (retry_ms as u64).div_ceil(1_000);
            return Err(QuotaViolation {
                resource: "tool_calls_per_minute".to_string(),
                limit: cfg.max_tool_calls_per_minute,
                current: win.call_timestamps_ms.len() as u64,
                retry_after_secs,
                message: format!(
                    "workspace tool_calls_per_minute quota exceeded ({}/{})",
                    win.call_timestamps_ms.len(),
                    cfg.max_tool_calls_per_minute
                ),
            });
        }

        // 2. Sliding 1-hour execution duration budget
        let min_exec_ts = now_ms.saturating_sub(HOUR_MS);
        while let Some(&(ts, _)) = win.exec_samples.front() {
            if ts <= min_exec_ts {
                win.exec_samples.pop_front();
            } else {
                break;
            }
        }
        if cfg.max_execution_ms_per_hour > 0 {
            let total_exec_ms: u64 = win
                .exec_samples
                .iter()
                .fold(0u64, |acc, &(_, dur)| acc.saturating_add(dur));
            if total_exec_ms >= cfg.max_execution_ms_per_hour {
                let oldest = win
                    .exec_samples
                    .front()
                    .map(|&(ts, _)| ts)
                    .unwrap_or(now_ms);
                let retry_ms = oldest
                    .saturating_add(HOUR_MS)
                    .saturating_sub(now_ms)
                    .max(1_000);
                let retry_after_secs = (retry_ms as u64).div_ceil(1_000);
                return Err(QuotaViolation {
                    resource: "execution_ms_per_hour".to_string(),
                    limit: cfg.max_execution_ms_per_hour,
                    current: total_exec_ms,
                    retry_after_secs,
                    message: format!(
                        "workspace execution_ms_per_hour quota exceeded ({total_exec_ms}/{})",
                        cfg.max_execution_ms_per_hour
                    ),
                });
            }
        }

        // 3. Daily UTC token budget
        if cfg.max_daily_tokens > 0 && snapshot.daily_tokens >= cfg.max_daily_tokens {
            let secs_in_day = now_ms.div_euclid(1_000).rem_euclid(DAY_SECS);
            let retry_after_secs = (DAY_SECS - secs_in_day).max(1) as u64;
            return Err(QuotaViolation {
                resource: "daily_tokens".to_string(),
                limit: cfg.max_daily_tokens,
                current: snapshot.daily_tokens,
                retry_after_secs,
                message: format!(
                    "workspace daily_tokens quota exceeded ({}/{})",
                    snapshot.daily_tokens, cfg.max_daily_tokens
                ),
            });
        }

        // 4. Virtual buffer RAM limit
        if cfg.max_buffer_bytes > 0 && snapshot.buffer_bytes >= cfg.max_buffer_bytes {
            return Err(QuotaViolation {
                resource: "buffer_bytes".to_string(),
                limit: cfg.max_buffer_bytes,
                current: snapshot.buffer_bytes,
                retry_after_secs: 60,
                message: format!(
                    "workspace buffer_bytes quota exceeded ({}/{})",
                    snapshot.buffer_bytes, cfg.max_buffer_bytes
                ),
            });
        }

        // 5. Cross-file symbol index limit
        if cfg.max_index_symbols > 0 && snapshot.index_symbols > cfg.max_index_symbols {
            return Err(QuotaViolation {
                resource: "index_symbols".to_string(),
                limit: cfg.max_index_symbols,
                current: snapshot.index_symbols,
                retry_after_secs: 60,
                message: format!(
                    "workspace index_symbols quota exceeded ({}/{})",
                    snapshot.index_symbols, cfg.max_index_symbols
                ),
            });
        }

        win.call_timestamps_ms.push_back(now_ms);
        Ok(())
    }

    /// Record completed tool execution duration into the workspace's 1-hour sliding window.
    pub fn record_execution_ms(&mut self, workspace_id: &str, duration_ms: u64, now_ms: i64) {
        if duration_ms == 0 {
            return;
        }
        let win = self.windows.entry(workspace_id.to_string()).or_default();
        let min_exec_ts = now_ms.saturating_sub(HOUR_MS);
        while let Some(&(ts, _)) = win.exec_samples.front() {
            if ts <= min_exec_ts {
                win.exec_samples.pop_front();
            } else {
                break;
            }
        }
        win.exec_samples.push_back((now_ms, duration_ms));
    }
}

/// Format `now_ms` (Unix epoch milliseconds) as UTC `YYYY-MM-DD` without external date crates.
pub fn utc_bucket_day(now_ms: i64) -> String {
    let days = now_ms.div_euclid(1_000).div_euclid(DAY_SECS);
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Deterministic byte-to-token heuristic (~4 bytes/token, rounded up for non-empty payloads).
pub fn estimate_tokens(bytes: usize) -> u64 {
    if bytes == 0 {
        0
    } else {
        (bytes as u64).div_ceil(4)
    }
}

/// Estimate cost in micro-USD (`1_000_000` = $1.00) from configured per-1K-token rates.
pub fn estimate_cost_micros(
    input_tokens: u64,
    output_tokens: u64,
    cfg: &WorkspaceQuotaConfig,
) -> u64 {
    let in_cost = input_tokens
        .saturating_mul(cfg.cost_per_1k_input_micros)
        .div_ceil(1_000);
    let out_cost = output_tokens
        .saturating_mul(cfg.cost_per_1k_output_micros)
        .div_ceil(1_000);
    in_cost.saturating_add(out_cost)
}

// ---------------------------------------------------------------------------
// Project Stack Auto-Detector (F19: T-19.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedStack {
    pub primary_language: Option<String>,
    pub languages: Vec<String>,
    pub package_manager: Option<String>,
    pub recommended_template: Option<String>,
    pub recommended_ignored_paths: Vec<String>,
    pub recommended_checks: Vec<String>,
    pub recommended_symbol_source: String,
    pub recommended_lsp: Option<String>,
    pub markers: Vec<String>,
}

const MAX_STACK_SCAN_ENTRIES: usize = 256;

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|x| x == item) {
        list.push(item.to_string());
    }
}

/// Lightweight, non-recursive (root + 1 shallow level, symlink-safe) project stack detector.
pub fn detect_project_stack(project_dir: &Path) -> Result<DetectedStack, PathPolicyError> {
    if project_dir.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    let canon =
        std::fs::canonicalize(project_dir).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canon.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }

    let mut present: HashSet<String> = HashSet::new();
    let entries = std::fs::read_dir(&canon).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    for (idx, entry) in entries.flatten().enumerate() {
        if idx >= MAX_STACK_SCAN_ENTRIES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_file() {
            present.insert(name);
        }
    }

    let mut languages = Vec::new();
    let mut markers = Vec::new();
    let mut ignored = vec![".git".to_string(), ".env".to_string()];
    let mut checks = Vec::new();
    let mut package_manager: Option<String> = None;
    let mut recommended_template: Option<String> = None;
    let mut recommended_lsp: Option<String> = None;

    // 1. Rust / Cargo
    if present.contains("Cargo.toml") {
        push_unique(&mut languages, "rust");
        push_unique(&mut markers, "Cargo.toml");
        for p in ["target", "*.lock"] {
            push_unique(&mut ignored, p);
        }
        for c in ["cargo check", "cargo test", "cargo clippy -- -D warnings"] {
            push_unique(&mut checks, c);
        }
        if package_manager.is_none() {
            package_manager = Some("cargo".to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("rust-service".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("rust-analyzer".to_string());
        }
    }

    // 2. Node / TypeScript / JavaScript
    if present.contains("package.json") || present.contains("tsconfig.json") {
        let is_ts = present.contains("tsconfig.json");
        push_unique(
            &mut languages,
            if is_ts { "typescript" } else { "javascript" },
        );
        if present.contains("package.json") {
            push_unique(&mut markers, "package.json");
        }
        if is_ts {
            push_unique(&mut markers, "tsconfig.json");
        }
        let node_pm = if present.contains("pnpm-lock.yaml") {
            push_unique(&mut markers, "pnpm-lock.yaml");
            "pnpm"
        } else if present.contains("yarn.lock") {
            push_unique(&mut markers, "yarn.lock");
            "yarn"
        } else if present.contains("bun.lockb") || present.contains("bun.lock") {
            push_unique(&mut markers, "bun.lock");
            "bun"
        } else {
            if present.contains("package-lock.json") {
                push_unique(&mut markers, "package-lock.json");
            }
            "npm"
        };
        for p in ["node_modules", "dist", "build", ".next"] {
            push_unique(&mut ignored, p);
        }
        if is_ts {
            push_unique(&mut checks, "npx tsc --noEmit");
        }
        push_unique(&mut checks, &format!("{node_pm} test"));
        if package_manager.is_none() {
            package_manager = Some(node_pm.to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("web-ts".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("typescript-language-server".to_string());
        }
    }

    // 3. Python / uv / ruff
    if present.contains("pyproject.toml")
        || present.contains("requirements.txt")
        || present.contains("uv.lock")
        || present.contains("ruff.toml")
        || present.contains(".ruff.toml")
    {
        push_unique(&mut languages, "python");
        for m in [
            "pyproject.toml",
            "uv.lock",
            "ruff.toml",
            ".ruff.toml",
            "requirements.txt",
        ] {
            if present.contains(m) {
                push_unique(&mut markers, m);
            }
        }
        let py_pm = if present.contains("uv.lock") {
            "uv"
        } else {
            "pip"
        };
        for p in [
            ".venv",
            "venv",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
        ] {
            push_unique(&mut ignored, p);
        }
        if py_pm == "uv" {
            push_unique(&mut checks, "uv run pytest");
        } else {
            push_unique(&mut checks, "pytest");
        }
        if present.contains("ruff.toml")
            || present.contains(".ruff.toml")
            || present.contains("pyproject.toml")
        {
            push_unique(&mut checks, "ruff check .");
        }
        if package_manager.is_none() {
            package_manager = Some(py_pm.to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("python-uv".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("pyright".to_string());
        }
    }

    // 4. Go
    if present.contains("go.mod") {
        push_unique(&mut languages, "go");
        push_unique(&mut markers, "go.mod");
        push_unique(&mut ignored, "vendor");
        for c in ["go test ./...", "go vet ./..."] {
            push_unique(&mut checks, c);
        }
        if package_manager.is_none() {
            package_manager = Some("go".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("gopls".to_string());
        }
    }

    // 5. Godot / GDScript
    if present.contains("project.godot") {
        push_unique(&mut languages, "gdscript");
        push_unique(&mut markers, "project.godot");
        for p in [".godot", ".import", "export"] {
            push_unique(&mut ignored, p);
        }
        push_unique(&mut checks, "godot --headless --check-only");
        if package_manager.is_none() {
            package_manager = Some("godot".to_string());
        }
        if recommended_template.is_none() {
            recommended_template = Some("godot-game".to_string());
        }
        if recommended_lsp.is_none() {
            recommended_lsp = Some("godot-lsp".to_string());
        }
    }

    let primary_language = languages.first().cloned();
    let recommended_symbol_source = if primary_language.is_some() {
        "auto".to_string()
    } else {
        "treesitter".to_string()
    };

    Ok(DetectedStack {
        primary_language,
        languages,
        package_manager,
        recommended_template,
        recommended_ignored_paths: ignored,
        recommended_checks: checks,
        recommended_symbol_source,
        recommended_lsp,
        markers,
    })
}

// ---------------------------------------------------------------------------
// Agent Runaway Loop Circuit Breaker & Per-Session Quotas (F34: T-34.1)
// ---------------------------------------------------------------------------

pub const DEFAULT_MAX_IDENTICAL_CALLS: usize = 4;
pub const DEFAULT_MAX_CONSECUTIVE_ERRORS: usize = 5;
pub const DEFAULT_SESSION_MAX_CALLS_PER_MINUTE: usize = 120;
pub const DEFAULT_SESSION_GUARD_WINDOW_MS: i64 = 60_000;
pub const DEFAULT_SESSION_GUARD_COOLDOWN_MS: i64 = 30_000;
pub const DEFAULT_MAX_TRACKED_SESSIONS: usize = 1_024;
const DEFAULT_RECENT_RING_CAPACITY: usize = 64;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[inline]
fn fnv1a_str(s: &str) -> u64 {
    fnv1a_update(FNV1A_OFFSET_BASIS, s.as_bytes())
}

fn is_session_meta_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("session_id")
        || key.eq_ignore_ascii_case("session-id")
        || key.eq_ignore_ascii_case("mcp_session_id")
        || key.eq_ignore_ascii_case("mcp-session-id")
        || key == "_meta"
}

fn hash_json_canonical(mut hash: u64, value: &serde_json::Value) -> u64 {
    match value {
        serde_json::Value::Null => fnv1a_update(hash, &[0x00]),
        serde_json::Value::Bool(b) => fnv1a_update(hash, &[0x01, u8::from(*b)]),
        serde_json::Value::Number(n) => {
            hash = fnv1a_update(hash, &[0x02]);
            let s = n.to_string();
            hash = fnv1a_update(hash, &(s.len() as u64).to_le_bytes());
            fnv1a_update(hash, s.as_bytes())
        }
        serde_json::Value::String(s) => {
            hash = fnv1a_update(hash, &[0x03]);
            hash = fnv1a_update(hash, &(s.len() as u64).to_le_bytes());
            fnv1a_update(hash, s.as_bytes())
        }
        serde_json::Value::Array(arr) => {
            hash = fnv1a_update(hash, &[0x04]);
            hash = fnv1a_update(hash, &(arr.len() as u64).to_le_bytes());
            for item in arr {
                hash = hash_json_canonical(hash, item);
            }
            hash
        }
        serde_json::Value::Object(map) => {
            hash = fnv1a_update(hash, &[0x05]);
            let mut keys: Vec<&String> = map
                .keys()
                .filter(|k| !is_session_meta_key(k.as_str()))
                .collect();
            keys.sort_unstable();
            hash = fnv1a_update(hash, &(keys.len() as u64).to_le_bytes());
            for k in keys {
                hash = fnv1a_update(hash, &(k.len() as u64).to_le_bytes());
                hash = fnv1a_update(hash, k.as_bytes());
                if let Some(v) = map.get(k) {
                    hash = hash_json_canonical(hash, v);
                }
            }
            hash
        }
    }
}

/// Deterministic 64-bit FNV-1a fingerprint for tool arguments.
///
/// Ignores session metadata keys (`session_id`, `session-id`, `mcp_session_id`,
/// `mcp-session-id`, `_meta`) and sorts object keys so equivalent payloads
/// hash identically while distinct arguments (e.g. different file paths) hash
/// differently.
pub fn fingerprint_tool_args(args: &serde_json::Value) -> u64 {
    hash_json_canonical(FNV1A_OFFSET_BASIS, args)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGuardConfig {
    #[serde(default = "default_session_guard_enabled")]
    pub enabled: bool,
    /// Maximum identical `(tool_name, args_hash)` calls allowed within `window_ms` (`0` = disabled).
    #[serde(default = "default_max_identical_calls")]
    pub max_identical_calls: usize,
    /// Maximum consecutive error outcomes within `window_ms` before tripping (`0` = disabled).
    #[serde(default = "default_max_consecutive_errors")]
    pub max_consecutive_errors: usize,
    /// Maximum total tool calls per 60-second sliding window per session (`0` = disabled).
    #[serde(default = "default_session_max_calls_per_minute")]
    pub max_calls_per_minute: usize,
    /// Sliding window duration in milliseconds for loop & consecutive-error detection.
    #[serde(default = "default_session_guard_window_ms")]
    pub window_ms: i64,
    /// Cooldown duration in milliseconds while the circuit breaker stays tripped.
    #[serde(default = "default_session_guard_cooldown_ms")]
    pub cooldown_ms: i64,
    /// Maximum number of `(workspace_id, session_id)` entries retained in memory.
    #[serde(default = "default_max_tracked_sessions")]
    pub max_tracked_sessions: usize,
}

fn default_session_guard_enabled() -> bool {
    true
}
fn default_max_identical_calls() -> usize {
    DEFAULT_MAX_IDENTICAL_CALLS
}
fn default_max_consecutive_errors() -> usize {
    DEFAULT_MAX_CONSECUTIVE_ERRORS
}
fn default_session_max_calls_per_minute() -> usize {
    DEFAULT_SESSION_MAX_CALLS_PER_MINUTE
}
fn default_session_guard_window_ms() -> i64 {
    DEFAULT_SESSION_GUARD_WINDOW_MS
}
fn default_session_guard_cooldown_ms() -> i64 {
    DEFAULT_SESSION_GUARD_COOLDOWN_MS
}
fn default_max_tracked_sessions() -> usize {
    DEFAULT_MAX_TRACKED_SESSIONS
}

impl Default for SessionGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_identical_calls: DEFAULT_MAX_IDENTICAL_CALLS,
            max_consecutive_errors: DEFAULT_MAX_CONSECUTIVE_ERRORS,
            max_calls_per_minute: DEFAULT_SESSION_MAX_CALLS_PER_MINUTE,
            window_ms: DEFAULT_SESSION_GUARD_WINDOW_MS,
            cooldown_ms: DEFAULT_SESSION_GUARD_COOLDOWN_MS,
            max_tracked_sessions: DEFAULT_MAX_TRACKED_SESSIONS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionGuardReason {
    IdenticalLoop,
    ConsecutiveErrors,
    SessionQuotaExceeded,
}

impl SessionGuardReason {
    pub fn error_code(self) -> &'static str {
        match self {
            SessionGuardReason::IdenticalLoop | SessionGuardReason::ConsecutiveErrors => {
                "agent_loop_detected"
            }
            SessionGuardReason::SessionQuotaExceeded => "session_tool_quota_exceeded",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SessionGuardReason::IdenticalLoop => "identical_loop",
            SessionGuardReason::ConsecutiveErrors => "consecutive_errors",
            SessionGuardReason::SessionQuotaExceeded => "session_quota_exceeded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGuardViolation {
    pub code: String,
    pub reason: SessionGuardReason,
    pub tool: String,
    pub replan_hint: String,
    pub cooldown_remaining_ms: u64,
    pub retry_after_ms: u64,
    pub newly_tripped: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBreakerStatus {
    pub status: String,
    pub tripped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trip_reason: Option<SessionGuardReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tripped_tool: Option<String>,
    pub cooldown_remaining_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replan_hint: Option<String>,
    pub calls_in_last_minute: usize,
    pub consecutive_errors: usize,
    pub trip_count: u64,
}

impl SessionBreakerStatus {
    pub fn healthy() -> Self {
        Self {
            status: "healthy".to_string(),
            tripped: false,
            trip_reason: None,
            tripped_tool: None,
            cooldown_remaining_ms: 0,
            replan_hint: None,
            calls_in_last_minute: 0,
            consecutive_errors: 0,
            trip_count: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RecentCallEntry {
    ts_ms: i64,
    sig: (u64, u64),
}

#[derive(Debug, Clone)]
struct TrippedState {
    reason: SessionGuardReason,
    tool: String,
    tripped_until_ms: i64,
    replan_hint: String,
}

#[derive(Debug, Default)]
struct SessionGuardState {
    last_seen_ms: i64,
    call_timestamps_ms: VecDeque<i64>,
    recent_calls: VecDeque<RecentCallEntry>,
    recent_sig_counts: HashMap<(u64, u64), usize>,
    consecutive_errors: usize,
    last_error_ts_ms: Option<i64>,
    tripped: Option<TrippedState>,
    trip_count: u64,
}

impl SessionGuardState {
    fn pop_oldest_recent(&mut self) {
        if let Some(old) = self.recent_calls.pop_front()
            && let Some(cnt) = self.recent_sig_counts.get_mut(&old.sig)
        {
            if *cnt <= 1 {
                self.recent_sig_counts.remove(&old.sig);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn prune(&mut self, now_ms: i64, window_ms: i64) {
        let min_call_ts = now_ms.saturating_sub(MINUTE_MS);
        while let Some(&front) = self.call_timestamps_ms.front() {
            if front <= min_call_ts {
                self.call_timestamps_ms.pop_front();
            } else {
                break;
            }
        }

        let effective_win = window_ms.max(1);
        let min_recent_ts = now_ms.saturating_sub(effective_win);
        while let Some(front) = self.recent_calls.front() {
            if front.ts_ms <= min_recent_ts {
                self.pop_oldest_recent();
            } else {
                break;
            }
        }

        if let Some(last_err) = self.last_error_ts_ms
            && last_err <= min_recent_ts
        {
            self.consecutive_errors = 0;
            self.last_error_ts_ms = None;
        }

        // Auto-recover once cooldown expires and clear loop history so the
        // session resumes with a clean slate.
        if let Some(ref tripped) = self.tripped
            && now_ms >= tripped.tripped_until_ms
        {
            self.tripped = None;
            self.consecutive_errors = 0;
            self.last_error_ts_ms = None;
            self.recent_calls.clear();
            self.recent_sig_counts.clear();
        }
    }

    fn push_recent(&mut self, ts_ms: i64, sig: (u64, u64)) {
        while self.recent_calls.len() >= DEFAULT_RECENT_RING_CAPACITY {
            self.pop_oldest_recent();
        }
        self.recent_calls.push_back(RecentCallEntry { ts_ms, sig });
        *self.recent_sig_counts.entry(sig).or_insert(0) += 1;
    }

    fn reset_breaker(&mut self) {
        self.tripped = None;
        self.consecutive_errors = 0;
        self.last_error_ts_ms = None;
        self.recent_calls.clear();
        self.recent_sig_counts.clear();
        self.call_timestamps_ms.clear();
    }

    fn to_status(&self, now_ms: i64) -> SessionBreakerStatus {
        if let Some(ref t) = self.tripped {
            let remaining = t.tripped_until_ms.saturating_sub(now_ms).max(0) as u64;
            SessionBreakerStatus {
                status: "tripped".to_string(),
                tripped: true,
                trip_reason: Some(t.reason),
                tripped_tool: Some(t.tool.clone()),
                cooldown_remaining_ms: remaining,
                replan_hint: Some(t.replan_hint.clone()),
                calls_in_last_minute: self.call_timestamps_ms.len(),
                consecutive_errors: self.consecutive_errors,
                trip_count: self.trip_count,
            }
        } else {
            SessionBreakerStatus {
                status: "healthy".to_string(),
                tripped: false,
                trip_reason: None,
                tripped_tool: None,
                cooldown_remaining_ms: 0,
                replan_hint: None,
                calls_in_last_minute: self.call_timestamps_ms.len(),
                consecutive_errors: self.consecutive_errors,
                trip_count: self.trip_count,
            }
        }
    }
}

/// Bounded, O(1) in-memory runaway loop circuit breaker & per-session quota tracker,
/// isolated by `(workspace_id, session_id)`.
#[derive(Debug, Default)]
pub struct SessionGuardTracker {
    config: SessionGuardConfig,
    sessions: HashMap<(String, String), SessionGuardState>,
}

impl SessionGuardTracker {
    pub fn new(config: SessionGuardConfig) -> Self {
        Self {
            config,
            sessions: HashMap::new(),
        }
    }

    pub fn config(&self) -> &SessionGuardConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: SessionGuardConfig) {
        self.config = config;
    }

    fn evict_if_needed(&mut self, now_ms: i64) {
        let cap = self.config.max_tracked_sessions.max(1);
        if self.sessions.len() < cap {
            return;
        }
        let stale_ttl = self
            .config
            .window_ms
            .max(self.config.cooldown_ms)
            .max(MINUTE_MS)
            .saturating_mul(2);
        let stale_cutoff = now_ms.saturating_sub(stale_ttl);
        self.sessions.retain(|_, st| {
            let active_trip = st
                .tripped
                .as_ref()
                .is_some_and(|t| now_ms < t.tripped_until_ms);
            active_trip || st.last_seen_ms > stale_cutoff
        });

        while self.sessions.len() >= cap {
            let lru_key = self
                .sessions
                .iter()
                .min_by_key(|(_, st)| st.last_seen_ms)
                .map(|(k, _)| k.clone());
            if let Some(k) = lru_key {
                self.sessions.remove(&k);
            } else {
                break;
            }
        }
    }

    fn get_or_insert_state(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        now_ms: i64,
    ) -> &mut SessionGuardState {
        let key = (workspace_id.to_string(), session_id.to_string());
        if !self.sessions.contains_key(&key) {
            self.evict_if_needed(now_ms);
            self.sessions
                .insert(key.clone(), SessionGuardState::default());
        }
        let st = self.sessions.entry(key).or_default();
        st.last_seen_ms = now_ms;
        st
    }

    /// Evaluate admission for `(workspace_id, session_id)` before tool execution.
    ///
    /// Order of checks:
    /// 1. Active circuit breaker cooldown -> `agent_loop_detected` (`newly_tripped = false`).
    /// 2. Per-session calls-per-minute quota -> `session_tool_quota_exceeded`.
    /// 3. Identical-call loop threshold -> trips breaker and returns `agent_loop_detected` (`newly_tripped = true`).
    ///
    /// On success, records the call timestamp and fingerprint in O(1).
    pub fn check_admission(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        now_ms: i64,
    ) -> Result<(), SessionGuardViolation> {
        if !self.config.enabled || session_id.trim().is_empty() {
            return Ok(());
        }
        let window_ms = self.config.window_ms;
        let cooldown_ms = self.config.cooldown_ms.max(1_000);
        let max_calls_per_minute = self.config.max_calls_per_minute;
        let max_identical_calls = self.config.max_identical_calls;

        let st = self.get_or_insert_state(workspace_id, session_id, now_ms);
        st.prune(now_ms, window_ms);

        // 1. Existing tripped breaker
        if let Some(ref t) = st.tripped {
            let remaining = t.tripped_until_ms.saturating_sub(now_ms).max(1) as u64;
            return Err(SessionGuardViolation {
                code: t.reason.error_code().to_string(),
                reason: t.reason,
                tool: t.tool.clone(),
                replan_hint: t.replan_hint.clone(),
                cooldown_remaining_ms: remaining,
                retry_after_ms: remaining,
                newly_tripped: false,
                message: format!(
                    "circuit breaker is open for session '{session_id}' ({}, retry in {}ms)",
                    t.reason.as_str(),
                    remaining
                ),
            });
        }

        // 2. Per-session tool calls per minute quota
        if max_calls_per_minute > 0 && st.call_timestamps_ms.len() >= max_calls_per_minute {
            let oldest = st.call_timestamps_ms.front().copied().unwrap_or(now_ms);
            let retry_after_ms = oldest
                .saturating_add(MINUTE_MS)
                .saturating_sub(now_ms)
                .max(1_000) as u64;
            let retry_secs = retry_after_ms.div_ceil(1_000);
            let current = st.call_timestamps_ms.len();
            return Err(SessionGuardViolation {
                code: SessionGuardReason::SessionQuotaExceeded
                    .error_code()
                    .to_string(),
                reason: SessionGuardReason::SessionQuotaExceeded,
                tool: tool_name.to_string(),
                replan_hint: format!(
                    "Per-session rate limit reached ({current}/{max_calls_per_minute} calls/min). Batch operations (e.g. batch.exec) or wait {retry_secs}s before issuing more tool calls."
                ),
                cooldown_remaining_ms: 0,
                retry_after_ms,
                newly_tripped: false,
                message: format!(
                    "session tool_calls_per_minute quota exceeded ({current}/{max_calls_per_minute})"
                ),
            });
        }

        // 3. Repeated identical call detection
        let sig = (fnv1a_str(tool_name), args_hash);
        if max_identical_calls > 0 {
            let identical_count = st.recent_sig_counts.get(&sig).copied().unwrap_or(0);
            if identical_count >= max_identical_calls {
                let replan_hint = format!(
                    "Stop repeating identical calls to '{tool_name}'. Inspect the previous tool output, change your arguments or strategy, or escalate to the user before retrying."
                );
                let tripped_until_ms = now_ms.saturating_add(cooldown_ms);
                st.tripped = Some(TrippedState {
                    reason: SessionGuardReason::IdenticalLoop,
                    tool: tool_name.to_string(),
                    tripped_until_ms,
                    replan_hint: replan_hint.clone(),
                });
                st.trip_count = st.trip_count.saturating_add(1);
                let cooldown_u64 = cooldown_ms as u64;
                return Err(SessionGuardViolation {
                    code: SessionGuardReason::IdenticalLoop.error_code().to_string(),
                    reason: SessionGuardReason::IdenticalLoop,
                    tool: tool_name.to_string(),
                    replan_hint,
                    cooldown_remaining_ms: cooldown_u64,
                    retry_after_ms: cooldown_u64,
                    newly_tripped: true,
                    message: format!(
                        "runaway loop detected: '{tool_name}' called identically {identical_count} times within {}ms",
                        window_ms
                    ),
                });
            }
        }

        // Admitted -> record call in sliding windows
        st.call_timestamps_ms.push_back(now_ms);
        st.push_recent(now_ms, sig);
        Ok(())
    }

    /// Record tool execution outcome (`is_error`).
    ///
    /// Resets the consecutive error counter on success. On consecutive errors
    /// reaching `max_consecutive_errors`, transitions the session breaker to
    /// tripped and returns `Some(SessionGuardViolation)` with `newly_tripped = true`.
    pub fn record_outcome(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        tool_name: &str,
        _args_hash: u64,
        is_error: bool,
        now_ms: i64,
    ) -> Option<SessionGuardViolation> {
        if !self.config.enabled || session_id.trim().is_empty() {
            return None;
        }
        let window_ms = self.config.window_ms;
        let cooldown_ms = self.config.cooldown_ms.max(1_000);
        let max_consecutive_errors = self.config.max_consecutive_errors;

        let st = self.get_or_insert_state(workspace_id, session_id, now_ms);
        st.prune(now_ms, window_ms);

        if !is_error {
            st.consecutive_errors = 0;
            st.last_error_ts_ms = None;
            return None;
        }

        st.consecutive_errors = st.consecutive_errors.saturating_add(1);
        st.last_error_ts_ms = Some(now_ms);

        if max_consecutive_errors > 0
            && st.consecutive_errors >= max_consecutive_errors
            && st.tripped.is_none()
        {
            let count = st.consecutive_errors;
            let replan_hint = format!(
                "Tool '{tool_name}' failed {count} times consecutively. Stop retrying the same approach, diagnose the root cause from the error output, and re-plan with different arguments or tools."
            );
            let tripped_until_ms = now_ms.saturating_add(cooldown_ms);
            st.tripped = Some(TrippedState {
                reason: SessionGuardReason::ConsecutiveErrors,
                tool: tool_name.to_string(),
                tripped_until_ms,
                replan_hint: replan_hint.clone(),
            });
            st.trip_count = st.trip_count.saturating_add(1);
            let cooldown_u64 = cooldown_ms as u64;
            return Some(SessionGuardViolation {
                code: SessionGuardReason::ConsecutiveErrors
                    .error_code()
                    .to_string(),
                reason: SessionGuardReason::ConsecutiveErrors,
                tool: tool_name.to_string(),
                replan_hint,
                cooldown_remaining_ms: cooldown_u64,
                retry_after_ms: cooldown_u64,
                newly_tripped: true,
                message: format!(
                    "runaway error loop detected: {count} consecutive tool errors (last tool: '{tool_name}')"
                ),
            });
        }

        None
    }

    /// Inspect current circuit-breaker and quota status for `(workspace_id, session_id)`.
    pub fn inspect_session(
        &mut self,
        workspace_id: &str,
        session_id: &str,
        now_ms: i64,
    ) -> SessionBreakerStatus {
        let key = (workspace_id.to_string(), session_id.to_string());
        let window_ms = self.config.window_ms;
        if let Some(st) = self.sessions.get_mut(&key) {
            st.prune(now_ms, window_ms);
            st.to_status(now_ms)
        } else {
            SessionBreakerStatus::healthy()
        }
    }

    /// Manually reset a session's circuit breaker and sliding windows (operator action).
    /// Returns `true` if the session was tracked and reset.
    pub fn reset_session(&mut self, workspace_id: &str, session_id: &str) -> bool {
        let key = (workspace_id.to_string(), session_id.to_string());
        if let Some(st) = self.sessions.get_mut(&key) {
            st.reset_breaker();
            true
        } else {
            false
        }
    }

    /// Number of currently tracked `(workspace_id, session_id)` entries.
    pub fn tracked_session_count(&self) -> usize {
        self.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-policy-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn trusted_dir_and_symlink_project_root() {
        let base = temp_dir("trusted");
        let trusted = base.join("trusted");
        let project = trusted.join("app");
        let outside = base.join("outside");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // empty trusted_dirs → deny by default
        assert_eq!(
            validate_project_dir(&project, &[]).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // inside trusted → allowed
        let canon = validate_project_dir(&project, std::slice::from_ref(&trusted)).unwrap();
        assert_eq!(canon, std::fs::canonicalize(&project).unwrap());

        // outside trusted → rejected
        assert_eq!(
            validate_project_dir(&outside, std::slice::from_ref(&trusted)).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // symlink inside trusted pointing outside → rejected
        #[cfg(unix)]
        {
            let link = trusted.join("sneaky");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert_eq!(
                validate_project_dir(&link, std::slice::from_ref(&trusted)).unwrap_err(),
                PathPolicyError::UntrustedProjectDir
            );
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn resolve_safe_path_rejects_traversal_symlink_ignored_and_untrusted() {
        let base = temp_dir("safe-path");
        let trusted = base.join("trusted");
        let project = trusted.join("proj");
        let outside = base.join("outside");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            project.join("src/main.rs"),
            "fn main() {}
",
        )
        .unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

        let ignored = vec![
            ".git".into(),
            ".env".into(),
            "*.key".into(),
            "secrets/".into(),
        ];

        // legitimate read
        let ok = resolve_safe_path(
            &project,
            "src/main.rs",
            &ignored,
            false,
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert!(ok.ends_with("src/main.rs"));

        // new file inside src/ for mutation in trusted dir → allowed
        let new_file = resolve_safe_path(
            &project,
            "src/new_mod.rs",
            &ignored,
            true,
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert!(new_file.ends_with("src/new_mod.rs"));

        // mutation when trusted_dirs is empty → rejected
        assert_eq!(
            resolve_safe_path(&project, "src/main.rs", &ignored, true, &[]).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // path traversal & absolute path → rejected
        assert_eq!(
            resolve_safe_path(&project, "../outside/secret.txt", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::PathTraversal
        );
        assert_eq!(
            resolve_safe_path(&project, "/etc/passwd", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::PathTraversal
        );

        // ignored paths → rejected
        assert_eq!(
            resolve_safe_path(&project, ".env", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "sub/.env", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "certs/tls.key", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "secrets/api.txt", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );

        // symlink escape outside project root → rejected
        #[cfg(unix)]
        {
            let escape_link = project.join("src/escape.txt");
            std::os::unix::fs::symlink(outside.join("secret.txt"), &escape_link).unwrap();
            assert_eq!(
                resolve_safe_path(
                    &project,
                    "src/escape.txt",
                    &ignored,
                    false,
                    std::slice::from_ref(&trusted),
                )
                .unwrap_err(),
                PathPolicyError::SymlinkEscape
            );

            // directory symlink outside root + access to a new file inside it → rejected
            let dir_link = project.join("ext");
            std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
            assert_eq!(
                resolve_safe_path(
                    &project,
                    "ext/new.txt",
                    &ignored,
                    true,
                    std::slice::from_ref(&trusted),
                )
                .unwrap_err(),
                PathPolicyError::SymlinkEscape
            );
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn tool_policy_and_cross_workspace_d21() {
        let p = ToolPolicy::with_allowlist(["ticket.list", "ticket.create"]).deny("ticket.create");
        assert!(p.is_allowed("ticket.list"));
        assert!(!p.is_allowed("ticket.create")); // denylist wins
        assert!(!p.is_allowed("ticket.freeze")); // outside the allowlist

        // same workspace always allowed
        assert!(allow_cross_workspace(
            "ws-a",
            "ws-a",
            "ticket.create",
            true,
            false
        ));
        // cross-workspace write always rejected even if flag is true
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            true,
            true
        ));
        // cross-workspace read without flag rejected
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            false,
            false
        ));
        // cross-workspace read with flag & limited tools allowed
        assert!(allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            false,
            true
        ));
        // cross-workspace read with non-read-only tool rejected
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "ticket.list",
            false,
            true
        ));
    }

    #[test]
    fn job_command_policy_default_deny_and_no_path_spoofing() {
        let default_pol = JobCommandPolicy::default();
        assert!(!default_pol.is_allowed("cargo"));
        assert!(!default_pol.is_allowed("sh"));

        let allow = JobCommandPolicy::with_allowlist(["cargo", "/usr/bin/rustc", "sh", "git"]);
        assert!(allow.is_allowed("cargo"));
        assert!(allow.is_allowed("/usr/bin/rustc"));
        // Shells and disk-mutating binaries remain forbidden even if listed
        assert!(!allow.is_allowed("sh"));
        assert!(!allow.is_allowed("/bin/sh"));
        assert!(!allow.is_allowed("git"));
        assert!(is_forbidden_job_program("rm"));
        assert!(is_forbidden_job_program("/usr/bin/sed"));
        assert!(is_forbidden_job_program("powershell.exe"));
        assert!(!is_forbidden_job_program("cargo"));
        // Bare allowlist entry must not allow path-spoofed binaries
        assert!(!allow.is_allowed("./cargo"));
        assert!(!allow.is_allowed("/tmp/cargo"));
        // Malformed input rejected
        assert!(!allow.is_allowed("cargo test"));
        assert!(!allow.is_allowed("cargo\n"));
        assert!(!allow.is_allowed("../cargo"));
    }

    #[test]
    fn policy_dsl_deny_overrides_and_first_match() {
        let raw_deny_overrides = r#"{
            "mode": "deny_overrides",
            "default_effect": "allow",
            "rules": [
                {
                    "id": "allow-virtual",
                    "effect": "allow",
                    "when": { "tool": "virtual.*" }
                },
                {
                    "id": "deny-env-main",
                    "effect": "deny",
                    "when": {
                        "tool": "virtual.*",
                        "path": "*.env*",
                        "branch": "main"
                    }
                }
            ]
        }"#;
        let set = parse_policy_dsl(raw_deny_overrides).unwrap();
        let dec_denied = set.evaluate(&PolicyContext {
            agent_id: Some("agent-1"),
            session_source: Some("body_uuid"),
            tool: "virtual.edit",
            path: Some("config/.env.prod"),
            branch: Some("main"),
            now_ms: 0,
        });
        assert!(!dec_denied.allowed);
        assert_eq!(dec_denied.matched_rule_id.as_deref(), Some("deny-env-main"));

        let dec_allowed = set.evaluate(&PolicyContext {
            agent_id: Some("agent-1"),
            session_source: Some("body_uuid"),
            tool: "virtual.edit",
            path: Some("src/main.rs"),
            branch: Some("main"),
            now_ms: 0,
        });
        assert!(dec_allowed.allowed);
        assert_eq!(
            dec_allowed.matched_rule_id.as_deref(),
            Some("allow-virtual")
        );

        // Same rules under first_match: allow-virtual matches first and wins.
        let mut first_match = set.clone();
        first_match.mode = PolicyEvalMode::FirstMatch;
        let dec_first = first_match.evaluate(&PolicyContext {
            agent_id: Some("agent-1"),
            session_source: Some("body_uuid"),
            tool: "virtual.edit",
            path: Some("config/.env.prod"),
            branch: Some("main"),
            now_ms: 0,
        });
        assert!(dec_first.allowed);
        assert_eq!(dec_first.matched_rule_id.as_deref(), Some("allow-virtual"));
    }

    #[test]
    fn policy_dsl_utc_window_and_session_source_conditions() {
        let raw = r#"{
            "mode": "deny_overrides",
            "default_effect": "allow",
            "rules": [
                {
                    "id": "deny-night-deploys",
                    "effect": "deny",
                    "when": {
                        "session_source": "body_uuid",
                        "tool": "job.start",
                        "utc_window": { "start": "22:00", "end": "06:00" }
                    }
                }
            ]
        }"#;
        let set = parse_policy_dsl(raw).unwrap();
        // 23:30 UTC -> inside wrap-around window -> denied
        let at_2330 = (23 * 3600 + 30 * 60) * 1000;
        let d1 = set.evaluate(&PolicyContext {
            agent_id: Some("a1"),
            session_source: Some("body_uuid"),
            tool: "job.start",
            path: None,
            branch: None,
            now_ms: at_2330,
        });
        assert!(!d1.allowed);
        // 12:00 UTC -> outside window -> allowed
        let at_1200 = (12 * 3600) * 1000;
        let d2 = set.evaluate(&PolicyContext {
            agent_id: Some("a1"),
            session_source: Some("body_uuid"),
            tool: "job.start",
            path: None,
            branch: None,
            now_ms: at_1200,
        });
        assert!(d2.allowed);
    }

    #[test]
    fn policy_dsl_rejects_invalid_rules() {
        // Duplicate rule IDs
        let dup = r#"{"rules":[{"id":"r1","effect":"deny"},{"id":"r1","effect":"allow"}]}"#;
        assert!(matches!(
            parse_policy_dsl(dup),
            Err(PolicyDslError::DuplicateRuleId(_))
        ));

        // Invalid session_source
        let bad_src =
            r#"{"rules":[{"id":"r1","effect":"deny","when":{"session_source":"cookie"}}]}"#;
        assert!(matches!(
            parse_policy_dsl(bad_src),
            Err(PolicyDslError::InvalidSessionSource { .. })
        ));

        // Invalid UTC window
        let bad_win = r#"{"rules":[{"id":"r1","effect":"deny","when":{"utc_window":{"start":"25:00","end":"06:00"}}}]}"#;
        assert!(matches!(
            parse_policy_dsl(bad_win),
            Err(PolicyDslError::InvalidUtcWindow { .. })
        ));

        // Equal start and end UTC window
        let eq_win = r#"{"rules":[{"id":"r1","effect":"deny","when":{"utc_window":{"start":"10:00","end":"10:00"}}}]}"#;
        assert!(matches!(
            parse_policy_dsl(eq_win),
            Err(PolicyDslError::InvalidUtcWindow { .. })
        ));
    }

    #[test]
    fn quota_tracker_rate_window_daily_tokens_buffer_and_reset() {
        let mut tracker = QuotaTracker::default();
        let cfg = WorkspaceQuotaConfig {
            max_tool_calls_per_minute: 2,
            max_execution_ms_per_hour: 5_000,
            max_buffer_bytes: 1_024,
            max_index_symbols: 100,
            max_daily_tokens: 500,
            cost_per_1k_input_micros: 3_000,
            cost_per_1k_output_micros: 15_000,
        };
        let ok_snap = QuotaUsageSnapshot {
            daily_tokens: 100,
            buffer_bytes: 256,
            index_symbols: 10,
        };

        // 2 calls within 1 minute pass; 3rd is rejected with retry_after_secs
        assert!(
            tracker
                .check_and_record_call("ws-1", &cfg, ok_snap, 10_000)
                .is_ok()
        );
        assert!(
            tracker
                .check_and_record_call("ws-1", &cfg, ok_snap, 20_000)
                .is_ok()
        );
        let err = tracker
            .check_and_record_call("ws-1", &cfg, ok_snap, 30_000)
            .unwrap_err();
        assert_eq!(err.resource, "tool_calls_per_minute");
        assert_eq!(err.retry_after_secs, 40);

        // After 60s window expires, call is allowed again
        assert!(
            tracker
                .check_and_record_call("ws-1", &cfg, ok_snap, 71_000)
                .is_ok()
        );

        // Daily token budget exceeded
        let tok_err = tracker
            .check_and_record_call(
                "ws-2",
                &cfg,
                QuotaUsageSnapshot {
                    daily_tokens: 500,
                    buffer_bytes: 0,
                    index_symbols: 0,
                },
                71_000,
            )
            .unwrap_err();
        assert_eq!(tok_err.resource, "daily_tokens");

        // Buffer bytes exceeded
        let buf_err = tracker
            .check_and_record_call(
                "ws-2",
                &cfg,
                QuotaUsageSnapshot {
                    daily_tokens: 0,
                    buffer_bytes: 1_024,
                    index_symbols: 0,
                },
                71_000,
            )
            .unwrap_err();
        assert_eq!(buf_err.resource, "buffer_bytes");

        // Execution duration per hour exceeded
        tracker.record_execution_ms("ws-3", 5_000, 10_000);
        let exec_err = tracker
            .check_and_record_call("ws-3", &cfg, ok_snap, 20_000)
            .unwrap_err();
        assert_eq!(exec_err.resource, "execution_ms_per_hour");

        // UTC bucket day & cost estimation
        assert_eq!(utc_bucket_day(0), "1970-01-01");
        assert_eq!(utc_bucket_day(1_796_515_200_000), "2026-12-06");
        assert_eq!(estimate_tokens(0), 0);
        assert_eq!(estimate_tokens(1), 1);
        assert_eq!(estimate_tokens(400), 100);
        assert_eq!(estimate_cost_micros(1_000, 1_000, &cfg), 18_000);
    }

    #[test]
    fn detect_project_stack_covers_all_five_stacks_mixed_and_empty() {
        let base = temp_dir("stack-detect");

        // 1. Empty directory
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let d_empty = detect_project_stack(&empty).unwrap();
        assert_eq!(d_empty.primary_language, None);
        assert!(d_empty.languages.is_empty());
        assert!(
            d_empty
                .recommended_ignored_paths
                .contains(&".git".to_string())
        );

        // 2. Rust / Cargo
        let rust_dir = base.join("rust");
        std::fs::create_dir_all(&rust_dir).unwrap();
        std::fs::write(rust_dir.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        let d_rust = detect_project_stack(&rust_dir).unwrap();
        assert_eq!(d_rust.primary_language.as_deref(), Some("rust"));
        assert_eq!(d_rust.package_manager.as_deref(), Some("cargo"));
        assert_eq!(d_rust.recommended_template.as_deref(), Some("rust-service"));
        assert!(
            d_rust
                .recommended_ignored_paths
                .contains(&"target".to_string())
        );

        // 3. Node / TypeScript + pnpm
        let ts_dir = base.join("ts");
        std::fs::create_dir_all(&ts_dir).unwrap();
        std::fs::write(ts_dir.join("package.json"), "{}").unwrap();
        std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
        std::fs::write(ts_dir.join("pnpm-lock.yaml"), "").unwrap();
        let d_ts = detect_project_stack(&ts_dir).unwrap();
        assert_eq!(d_ts.primary_language.as_deref(), Some("typescript"));
        assert_eq!(d_ts.package_manager.as_deref(), Some("pnpm"));
        assert_eq!(d_ts.recommended_template.as_deref(), Some("web-ts"));
        assert!(
            d_ts.recommended_ignored_paths
                .contains(&"node_modules".to_string())
        );

        // 4. Python + uv + ruff
        let py_dir = base.join("py");
        std::fs::create_dir_all(&py_dir).unwrap();
        std::fs::write(py_dir.join("pyproject.toml"), "[project]\nname='a'\n").unwrap();
        std::fs::write(py_dir.join("uv.lock"), "").unwrap();
        std::fs::write(py_dir.join("ruff.toml"), "").unwrap();
        let d_py = detect_project_stack(&py_dir).unwrap();
        assert_eq!(d_py.primary_language.as_deref(), Some("python"));
        assert_eq!(d_py.package_manager.as_deref(), Some("uv"));
        assert_eq!(d_py.recommended_template.as_deref(), Some("python-uv"));
        assert!(d_py.recommended_checks.iter().any(|c| c.contains("ruff")));

        // 5. Go
        let go_dir = base.join("go");
        std::fs::create_dir_all(&go_dir).unwrap();
        std::fs::write(go_dir.join("go.mod"), "module example.com/m\n").unwrap();
        let d_go = detect_project_stack(&go_dir).unwrap();
        assert_eq!(d_go.primary_language.as_deref(), Some("go"));
        assert_eq!(d_go.package_manager.as_deref(), Some("go"));

        // 6. Godot
        let gd_dir = base.join("godot");
        std::fs::create_dir_all(&gd_dir).unwrap();
        std::fs::write(gd_dir.join("project.godot"), "config_version=5\n").unwrap();
        let d_gd = detect_project_stack(&gd_dir).unwrap();
        assert_eq!(d_gd.primary_language.as_deref(), Some("gdscript"));
        assert_eq!(d_gd.recommended_template.as_deref(), Some("godot-game"));
        assert!(
            d_gd.recommended_ignored_paths
                .contains(&".godot".to_string())
        );

        // 7. Mixed Rust + TypeScript
        let mix_dir = base.join("mixed");
        std::fs::create_dir_all(&mix_dir).unwrap();
        std::fs::write(mix_dir.join("Cargo.toml"), "").unwrap();
        std::fs::write(mix_dir.join("package.json"), "{}").unwrap();
        std::fs::write(mix_dir.join("tsconfig.json"), "{}").unwrap();
        let d_mix = detect_project_stack(&mix_dir).unwrap();
        assert_eq!(d_mix.primary_language.as_deref(), Some("rust"));
        assert_eq!(
            d_mix.languages,
            vec!["rust".to_string(), "typescript".to_string()]
        );
        assert!(
            d_mix
                .recommended_ignored_paths
                .contains(&"target".to_string())
        );
        assert!(
            d_mix
                .recommended_ignored_paths
                .contains(&"node_modules".to_string())
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn fingerprint_tool_args_ignores_session_meta_and_distinguishes_paths() {
        let a = serde_json::json!({
            "path": "src/main.rs",
            "limit": 100,
            "session_id": "sess-1"
        });
        let b = serde_json::json!({
            "limit": 100,
            "session-id": "sess-999",
            "mcp_session_id": "different",
            "path": "src/main.rs"
        });
        let c = serde_json::json!({
            "path": "src/lib.rs",
            "limit": 100,
            "session_id": "sess-1"
        });

        assert_eq!(fingerprint_tool_args(&a), fingerprint_tool_args(&b));
        assert_ne!(fingerprint_tool_args(&a), fingerprint_tool_args(&c));
    }

    #[test]
    fn session_guard_identical_loop_trips_and_allows_distinct_reads() {
        let cfg = SessionGuardConfig {
            max_identical_calls: 4,
            max_consecutive_errors: 5,
            max_calls_per_minute: 120,
            window_ms: 60_000,
            cooldown_ms: 30_000,
            ..SessionGuardConfig::default()
        };
        let mut guard = SessionGuardTracker::new(cfg);

        // 1. Sequential multi-file reads with distinct paths -> zero false positives
        for i in 0..10 {
            let h =
                fingerprint_tool_args(&serde_json::json!({ "path": format!("src/file_{i}.rs") }));
            assert!(
                guard
                    .check_admission("ws-1", "sess-reader", "file.read", h, 1_000 + i * 100)
                    .is_ok()
            );
        }
        let reader_status = guard.inspect_session("ws-1", "sess-reader", 2_000);
        assert!(!reader_status.tripped);
        assert_eq!(reader_status.status, "healthy");
        assert_eq!(reader_status.calls_in_last_minute, 10);

        // 2. Repeated identical calls -> 4 allowed, 5th trips with replan_hint
        let same_hash = fingerprint_tool_args(&serde_json::json!({ "path": "src/stuck.rs" }));
        for i in 0..4 {
            assert!(
                guard
                    .check_admission(
                        "ws-1",
                        "sess-loop",
                        "file.read",
                        same_hash,
                        10_000 + i * 500
                    )
                    .is_ok()
            );
        }
        let trip = guard
            .check_admission("ws-1", "sess-loop", "file.read", same_hash, 12_500)
            .unwrap_err();
        assert_eq!(trip.code, "agent_loop_detected");
        assert_eq!(trip.reason, SessionGuardReason::IdenticalLoop);
        assert!(trip.newly_tripped);
        assert_eq!(trip.cooldown_remaining_ms, 30_000);
        assert!(trip.replan_hint.contains("file.read"));

        // Follow-up call during cooldown stays blocked with newly_tripped = false
        let again = guard
            .check_admission("ws-1", "sess-loop", "file.list", 42, 15_000)
            .unwrap_err();
        assert_eq!(again.code, "agent_loop_detected");
        assert!(!again.newly_tripped);
        assert_eq!(again.cooldown_remaining_ms, 27_500);

        let st = guard.inspect_session("ws-1", "sess-loop", 15_000);
        assert!(st.tripped);
        assert_eq!(st.status, "tripped");
        assert_eq!(st.trip_reason, Some(SessionGuardReason::IdenticalLoop));
        assert_eq!(st.trip_count, 1);
    }

    #[test]
    fn session_guard_consecutive_errors_cooldown_recovery_and_manual_reset() {
        let cfg = SessionGuardConfig {
            max_identical_calls: 10,
            max_consecutive_errors: 3,
            max_calls_per_minute: 120,
            window_ms: 60_000,
            cooldown_ms: 20_000,
            ..SessionGuardConfig::default()
        };
        let mut guard = SessionGuardTracker::new(cfg);

        // Two errors then a success resets the consecutive counter
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "virtual.edit", 1, true, 1_000)
                .is_none()
        );
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "virtual.edit", 2, true, 2_000)
                .is_none()
        );
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "virtual.edit", 3, false, 3_000)
                .is_none()
        );
        assert_eq!(
            guard
                .inspect_session("ws-1", "sess-err", 3_000)
                .consecutive_errors,
            0
        );

        // Three consecutive errors trip the breaker
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "virtual.edit", 4, true, 4_000)
                .is_none()
        );
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "virtual.edit", 5, true, 5_000)
                .is_none()
        );
        let tripped = guard
            .record_outcome("ws-1", "sess-err", "virtual.edit", 6, true, 6_000)
            .expect("3rd consecutive error must trip breaker");
        assert_eq!(tripped.code, "agent_loop_detected");
        assert_eq!(tripped.reason, SessionGuardReason::ConsecutiveErrors);
        assert!(tripped.newly_tripped);
        assert_eq!(tripped.cooldown_remaining_ms, 20_000);

        // Blocked during cooldown
        assert!(
            guard
                .check_admission("ws-1", "sess-err", "file.read", 99, 10_000)
                .is_err()
        );

        // Auto-recovers after cooldown_ms (6_000 + 20_000 = 26_000)
        assert!(
            guard
                .check_admission("ws-1", "sess-err", "file.read", 99, 26_000)
                .is_ok()
        );
        let recovered = guard.inspect_session("ws-1", "sess-err", 26_000);
        assert!(!recovered.tripped);
        assert_eq!(recovered.status, "healthy");

        // Trip again, then operator manually resets immediately
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "job.start", 10, true, 27_000)
                .is_none()
        );
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "job.start", 11, true, 28_000)
                .is_none()
        );
        assert!(
            guard
                .record_outcome("ws-1", "sess-err", "job.start", 12, true, 29_000)
                .is_some()
        );
        assert!(guard.inspect_session("ws-1", "sess-err", 29_500).tripped);

        assert!(guard.reset_session("ws-1", "sess-err"));
        assert!(!guard.inspect_session("ws-1", "sess-err", 29_500).tripped);
        assert!(
            guard
                .check_admission("ws-1", "sess-err", "file.read", 100, 29_600)
                .is_ok()
        );
    }

    #[test]
    fn session_guard_isolation_quota_and_bounded_eviction() {
        let cfg = SessionGuardConfig {
            max_identical_calls: 2,
            max_consecutive_errors: 5,
            max_calls_per_minute: 3,
            window_ms: 60_000,
            cooldown_ms: 30_000,
            max_tracked_sessions: 3,
            ..SessionGuardConfig::default()
        };
        let mut guard = SessionGuardTracker::new(cfg);

        // Trip (ws-1, sess-a) via identical loop
        assert!(
            guard
                .check_admission("ws-1", "sess-a", "code.grep", 7, 1_000)
                .is_ok()
        );
        assert!(
            guard
                .check_admission("ws-1", "sess-a", "code.grep", 7, 2_000)
                .is_ok()
        );
        assert!(
            guard
                .check_admission("ws-1", "sess-a", "code.grep", 7, 3_000)
                .is_err()
        );

        // Different session in same workspace and same session in different workspace stay isolated
        assert!(
            guard
                .check_admission("ws-1", "sess-b", "code.grep", 7, 3_100)
                .is_ok()
        );
        assert!(
            guard
                .check_admission("ws-2", "sess-a", "code.grep", 7, 3_200)
                .is_ok()
        );

        // Per-session calls-per-minute quota enforced on (ws-1, sess-b)
        assert!(
            guard
                .check_admission("ws-1", "sess-b", "file.read", 11, 3_300)
                .is_ok()
        );
        assert!(
            guard
                .check_admission("ws-1", "sess-b", "file.read", 12, 3_400)
                .is_ok()
        );
        let quota_err = guard
            .check_admission("ws-1", "sess-b", "file.read", 13, 3_500)
            .unwrap_err();
        assert_eq!(quota_err.code, "session_tool_quota_exceeded");
        assert_eq!(quota_err.reason, SessionGuardReason::SessionQuotaExceeded);
        assert!(!quota_err.newly_tripped);
        assert!(quota_err.retry_after_ms >= 59_000);

        // Bounded eviction keeps tracked sessions <= max_tracked_sessions (3)
        assert!(
            guard
                .check_admission("ws-3", "sess-c", "file.list", 1, 4_000)
                .is_ok()
        );
        assert!(guard.tracked_session_count() <= 3);
    }

    #[test]
    fn t_debt_1_parse_ignored_paths_json_handles_empty_valid_and_corrupt() {
        assert_eq!(parse_ignored_paths_json("").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_ignored_paths_json("   \n\t").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_ignored_paths_json(r#"[".env","secrets/"]"#).unwrap(),
            vec![".env".to_string(), "secrets/".to_string()]
        );
        assert!(parse_ignored_paths_json("{not-valid-json").is_err());
        assert!(parse_ignored_paths_json(r#"{"pattern":".env"}"#).is_err());
    }
}
