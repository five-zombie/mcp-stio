//! Global User Profile & Project Profile / Constitution domain model (F23 / D41).
//!
//! Pure types, validation, deterministic Markdown frontmatter parser/serializer for
//! `.knowledges/project-profile.md` (Tier 0), compact constitution digest builder,
//! audit cadence evaluation, and offline-safe audit skill catalog.

use serde::{Deserialize, Serialize};

use crate::srp::{SrpGateConfig, SrpGateMode};

/// Default audit skills repository URL used when a project profile does not specify a custom
/// `audit_skills_source` in `<knowledge_dir>/project-profile.md` (or when `skills-lock.json`
/// sync receives an empty source).
pub const DEFAULT_AUDIT_SKILLS_REPO: &str = "https://github.com/rachmanzz/skills";
pub const PROJECT_PROFILE_REL_PATH: &str = "project-profile.md";
pub const WORKSPACE_GATES_REL_PATH: &str = "workspace-gates.json";
pub const RAW_ASSETS_CONFIG_REL_PATH: &str = "raw-assets-config.json";

/// Security and integrity invariants that are permanently hard-locked and can never be disabled
/// via `workspace.gates` or any MCP tool (`T-44.8`).
pub const HARD_LOCKED_WORKSPACE_INVARIANTS: &[&str] = &[
    "auth_and_scope",
    "session_delegation",
    "workspace_isolation",
    "path_and_symlink_guard",
    "quiesce_gate",
    "publish_atomic",
    "syntax_preflight",
    "secret_redaction",
];

fn default_gate_enabled() -> bool {
    true
}

/// Unified per-workspace quality gate toggles (`T-44.8`).
///
/// Stored via Config-as-Code (`mcp-studio.workspace.json`) and `<knowledge_dir>/project-profile.md`
/// with zero SQLite migrations. Uses `deny_unknown_fields` so attempting to disable hard-locked
/// security invariants fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGates {
    /// SRP enforcement gate mode (`balanced` default, `strict`, `warn`, `off`).
    #[serde(default)]
    pub srp_gate: SrpGateMode,
    /// Native AST + JSON Commit Parity Gate on `buffer.commit` / `virtual.merge` (default `true`).
    #[serde(default = "default_gate_enabled")]
    pub commit_parity_gate: bool,
    /// Mandatory concrete technical `comment` on `buffer.commit` / `virtual.merge` (default `true`).
    #[serde(default = "default_gate_enabled")]
    pub commit_comment_required: bool,
    /// LSP overlay diagnostic gate on `buffer.commit` when diagnostics are enabled (default `true`).
    #[serde(default = "default_gate_enabled")]
    pub lsp_diagnostic_gate: bool,
    /// Required verification command gate on `ticket.update(state="done")` (default `true`).
    #[serde(default = "default_gate_enabled")]
    pub verification_gate: bool,
    /// Opt-in path-scoped `git commit` after `buffer.commit` succeeds (default `false`).
    #[serde(default)]
    pub auto_git_commit: bool,
}

impl Default for WorkspaceGates {
    fn default() -> Self {
        Self {
            srp_gate: SrpGateMode::Balanced,
            commit_parity_gate: true,
            commit_comment_required: true,
            lsp_diagnostic_gate: true,
            verification_gate: true,
            auto_git_commit: false,
        }
    }
}

impl WorkspaceGates {
    /// Return the names of any default-ON primary quality gates that are currently disabled.
    pub fn disabled_primary_gates(&self) -> Vec<&'static str> {
        let mut off = Vec::new();
        if self.srp_gate == SrpGateMode::Off {
            off.push("srp_gate");
        }
        if !self.commit_parity_gate {
            off.push("commit_parity_gate");
        }
        if !self.commit_comment_required {
            off.push("commit_comment_required");
        }
        if !self.lsp_diagnostic_gate {
            off.push("lsp_diagnostic_gate");
        }
        if !self.verification_gate {
            off.push("verification_gate");
        }
        off
    }

    /// Return deterministic `(field, before, after)` entries for every gate that changed.
    pub fn diff_entries(
        &self,
        next: &Self,
    ) -> Vec<(&'static str, serde_json::Value, serde_json::Value)> {
        let mut out = Vec::new();
        if self.srp_gate != next.srp_gate {
            out.push((
                "srp_gate",
                serde_json::json!(self.srp_gate.as_str()),
                serde_json::json!(next.srp_gate.as_str()),
            ));
        }
        if self.commit_parity_gate != next.commit_parity_gate {
            out.push((
                "commit_parity_gate",
                serde_json::json!(self.commit_parity_gate),
                serde_json::json!(next.commit_parity_gate),
            ));
        }
        if self.commit_comment_required != next.commit_comment_required {
            out.push((
                "commit_comment_required",
                serde_json::json!(self.commit_comment_required),
                serde_json::json!(next.commit_comment_required),
            ));
        }
        if self.lsp_diagnostic_gate != next.lsp_diagnostic_gate {
            out.push((
                "lsp_diagnostic_gate",
                serde_json::json!(self.lsp_diagnostic_gate),
                serde_json::json!(next.lsp_diagnostic_gate),
            ));
        }
        if self.verification_gate != next.verification_gate {
            out.push((
                "verification_gate",
                serde_json::json!(self.verification_gate),
                serde_json::json!(next.verification_gate),
            ));
        }
        if self.auto_git_commit != next.auto_git_commit {
            out.push((
                "auto_git_commit",
                serde_json::json!(self.auto_git_commit),
                serde_json::json!(next.auto_git_commit),
            ));
        }
        out
    }

    /// Build a compact single-line summary for `initialize.instructions` and `workflow.status`.
    pub fn compact_summary(&self) -> String {
        let on_off = |b: bool| if b { "on" } else { "off" };
        let base = format!(
            "srp_gate={}, commit_parity_gate={}, commit_comment_required={}, lsp_diagnostic_gate={}, verification_gate={}, auto_git_commit={}",
            self.srp_gate.as_str(),
            on_off(self.commit_parity_gate),
            on_off(self.commit_comment_required),
            on_off(self.lsp_diagnostic_gate),
            on_off(self.verification_gate),
            on_off(self.auto_git_commit),
        );
        let disabled = self.disabled_primary_gates();
        if disabled.is_empty() {
            base
        } else {
            format!(
                "{base} [WARNING: disabled quality gates: {}]",
                disabled.join(", ")
            )
        }
    }
}

/// Build the instruction snippet appended to MCP `initialize.instructions` (`T-44.8`).
pub fn build_workspace_gates_instruction_block(gates: &WorkspaceGates) -> String {
    format!(
        "Workspace Quality Gates (operator-controlled via Dashboard / mcp-studio.workspace.json; agents cannot disable): {}. Hard-locked invariants always active: {}.",
        gates.compact_summary(),
        HARD_LOCKED_WORKSPACE_INVARIANTS.join(", ")
    )
}

/// Autonomy boundary for AI agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutonomyLevel {
    ExecuteFirst,
    #[default]
    AskOnArchitecture,
    StrictGate,
}

impl AutonomyLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ExecuteFirst => "execute_first",
            Self::AskOnArchitecture => "ask_on_architecture",
            Self::StrictGate => "strict_gate",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "execute_first" => Ok(Self::ExecuteFirst),
            "ask_on_architecture" => Ok(Self::AskOnArchitecture),
            "strict_gate" => Ok(Self::StrictGate),
            other => Err(format!(
                "invalid autonomy_level '{other}': expected execute_first, ask_on_architecture, or strict_gate"
            )),
        }
    }
}

/// Project lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProjectPhase {
    Prototype,
    #[default]
    Dev,
    Production,
}

impl ProjectPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prototype => "prototype",
            Self::Dev => "dev",
            Self::Production => "production",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "prototype" => Ok(Self::Prototype),
            "dev" | "development" => Ok(Self::Dev),
            "production" | "prod" => Ok(Self::Production),
            other => Err(format!(
                "invalid phase '{other}': expected prototype, dev, or production"
            )),
        }
    }
}

/// Frequency at which server-side `audit_due` triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuditCadence {
    EveryChange,
    EveryNTurns,
    #[default]
    PerFeature,
    PerRelease,
}

impl AuditCadence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EveryChange => "every_change",
            Self::EveryNTurns => "every_n_turns",
            Self::PerFeature => "per_feature",
            Self::PerRelease => "per_release",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "every_change" => Ok(Self::EveryChange),
            "every_n_turns" => Ok(Self::EveryNTurns),
            "per_feature" => Ok(Self::PerFeature),
            "per_release" => Ok(Self::PerRelease),
            other => Err(format!(
                "invalid audit_cadence '{other}': expected every_change, every_n_turns, per_feature, or per_release"
            )),
        }
    }

    /// Evaluate whether an audit is due given the number of recorded changes/completions.
    pub fn is_due(&self, changes_since_audit: u32, every_n: u32) -> bool {
        match self {
            Self::EveryChange => changes_since_audit >= 1,
            Self::EveryNTurns => {
                let threshold = every_n.max(1);
                changes_since_audit >= threshold
            }
            Self::PerFeature => changes_since_audit >= 3,
            Self::PerRelease => false,
        }
    }
}

/// Evaluate `audit_due` while honoring any active bounded deferral window.
pub fn is_audit_due(
    project_profile: Option<&ProjectProfile>,
    changes_since_audit: u32,
    deferred_until_changes: Option<u32>,
) -> bool {
    if deferred_until_changes.is_some_and(|until| changes_since_audit < until) {
        return false;
    }
    project_profile.is_some_and(|p| p.audit_cadence.is_due(changes_since_audit, p.audit_every_n))
}

/// Definition of Done preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DodPreset {
    Prototype,
    #[default]
    StrictDev,
    Custom,
}

impl DodPreset {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prototype => "prototype",
            Self::StrictDev => "strict_dev",
            Self::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "prototype" => Ok(Self::Prototype),
            "strict_dev" => Ok(Self::StrictDev),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "invalid dod_preset '{other}': expected prototype, strict_dev, or custom"
            )),
        }
    }

    pub fn default_items(&self) -> Vec<String> {
        match self {
            Self::Prototype => vec![
                "Runs end-to-end and proves the core idea".to_string(),
                "No blocking crashes on the primary happy path".to_string(),
            ],
            Self::StrictDev => vec![
                "Formatted cleanly (formatter check passes)".to_string(),
                "Lint-clean with zero warnings".to_string(),
                "Automated unit and integration tests pass".to_string(),
                "Documentation and knowledge graph synced".to_string(),
            ],
            Self::Custom => Vec::new(),
        }
    }
}

/// Layer 1: Global User Profile stored in SQLite (`user_profile` singleton).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalUserProfile {
    pub role: String,
    pub engineering_maturity: String,
    pub autonomy_level: AutonomyLevel,
    pub tradeoff_bias: String,
    pub communication_style: String,
    pub pushback_level: String,
    pub negative_constraints: Vec<String>,
    pub updated_at: i64,
}

impl Default for GlobalUserProfile {
    fn default() -> Self {
        Self {
            role: "solo_dev".to_string(),
            engineering_maturity: String::new(),
            autonomy_level: AutonomyLevel::AskOnArchitecture,
            tradeoff_bias: "pragmatic_value_first".to_string(),
            communication_style: "concise_direct".to_string(),
            pushback_level: "sparring_partner".to_string(),
            negative_constraints: Vec::new(),
            updated_at: 0,
        }
    }
}

impl GlobalUserProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.role.trim().is_empty() || self.role.len() > 80 {
            return Err("role must be between 1 and 80 characters".to_string());
        }
        if self.engineering_maturity.len() > 160 {
            return Err("engineering_maturity must be at most 160 characters".to_string());
        }
        if self.tradeoff_bias.len() > 120 {
            return Err("tradeoff_bias must be at most 120 characters".to_string());
        }
        if self.communication_style.len() > 120 {
            return Err("communication_style must be at most 120 characters".to_string());
        }
        if self.pushback_level.len() > 120 {
            return Err("pushback_level must be at most 120 characters".to_string());
        }
        if self.negative_constraints.len() > 24 {
            return Err("negative_constraints may contain at most 24 items".to_string());
        }
        for c in &self.negative_constraints {
            if c.len() > 240 {
                return Err("each negative_constraint must be at most 240 characters".to_string());
            }
        }
        Ok(())
    }
}

/// Layer 2: Project Profile & Constitution stored in `.knowledges/project-profile.md` (Tier 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectProfile {
    pub project_type: String,
    pub phase: ProjectPhase,
    pub stack_familiarity: String,
    pub principles: Vec<String>,
    pub audit_cadence: AuditCadence,
    pub audit_every_n: u32,
    pub audit_skills_source: String,
    pub audit_skills: Vec<String>,
    pub dod_preset: DodPreset,
    pub dod_items: Vec<String>,
    pub vision: String,
    pub v1_target: String,
    pub future_potential: String,
    pub hard_constraints: Vec<String>,
    pub non_goals: Vec<String>,
    pub project_constraints: Vec<String>,
    #[serde(default)]
    pub srp_gate_mode: SrpGateMode,
    #[serde(default)]
    pub srp_file_soft_warn_lines: Option<usize>,
    #[serde(default)]
    pub srp_file_hard_warn_lines: Option<usize>,
    #[serde(default)]
    pub srp_file_legacy_ratchet_delta_lines: Option<usize>,
    #[serde(default)]
    pub srp_file_size_exempt_globs: Vec<String>,
    #[serde(default = "default_gate_enabled")]
    pub commit_parity_gate: bool,
    #[serde(default = "default_gate_enabled")]
    pub commit_comment_required: bool,
    #[serde(default = "default_gate_enabled")]
    pub lsp_diagnostic_gate: bool,
    #[serde(default = "default_gate_enabled")]
    pub verification_gate: bool,
    #[serde(default)]
    pub auto_git_commit: bool,
    pub updated_at: i64,
}

impl Default for ProjectProfile {
    fn default() -> Self {
        Self {
            project_type: "service".to_string(),
            phase: ProjectPhase::Dev,
            stack_familiarity: "intermediate".to_string(),
            principles: vec!["KISS".to_string(), "YAGNI".to_string(), "SRP".to_string()],
            audit_cadence: AuditCadence::PerFeature,
            audit_every_n: 5,
            audit_skills_source: DEFAULT_AUDIT_SKILLS_REPO.to_string(),
            audit_skills: Vec::new(),
            dod_preset: DodPreset::StrictDev,
            dod_items: DodPreset::StrictDev.default_items(),
            vision: String::new(),
            v1_target: String::new(),
            future_potential: String::new(),
            hard_constraints: Vec::new(),
            non_goals: Vec::new(),
            project_constraints: Vec::new(),
            srp_gate_mode: SrpGateMode::default(),
            srp_file_soft_warn_lines: None,
            srp_file_hard_warn_lines: None,
            srp_file_legacy_ratchet_delta_lines: None,
            srp_file_size_exempt_globs: Vec::new(),
            commit_parity_gate: true,
            commit_comment_required: true,
            lsp_diagnostic_gate: true,
            verification_gate: true,
            auto_git_commit: false,
            updated_at: 0,
        }
    }
}

impl ProjectProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.project_type.trim().is_empty() || self.project_type.len() > 80 {
            return Err("project_type must be between 1 and 80 characters".to_string());
        }
        if self.stack_familiarity.trim().is_empty() || self.stack_familiarity.len() > 120 {
            return Err("stack_familiarity must be between 1 and 120 characters".to_string());
        }
        if self.principles.len() > 24 {
            return Err("principles may contain at most 24 items".to_string());
        }
        if self.audit_skills.len() > 24 {
            return Err("audit_skills may contain at most 24 items".to_string());
        }
        if self.audit_every_n == 0 || self.audit_every_n > 100 {
            return Err("audit_every_n must be between 1 and 100".to_string());
        }
        if self.dod_items.len() > 24 {
            return Err("dod_items may contain at most 24 items".to_string());
        }
        self.effective_srp_config().validate()?;
        Ok(())
    }

    /// Resolve effective workspace quality gates from this project profile (`T-44.8`).
    pub fn effective_gates(&self) -> WorkspaceGates {
        WorkspaceGates {
            srp_gate: self.srp_gate_mode,
            commit_parity_gate: self.commit_parity_gate,
            commit_comment_required: self.commit_comment_required,
            lsp_diagnostic_gate: self.lsp_diagnostic_gate,
            verification_gate: self.verification_gate,
            auto_git_commit: self.auto_git_commit,
        }
    }

    /// Apply a validated [`WorkspaceGates`] configuration onto this project profile (`T-44.8`).
    pub fn apply_gates(&mut self, gates: WorkspaceGates) {
        self.srp_gate_mode = gates.srp_gate;
        self.commit_parity_gate = gates.commit_parity_gate;
        self.commit_comment_required = gates.commit_comment_required;
        self.lsp_diagnostic_gate = gates.lsp_diagnostic_gate;
        self.verification_gate = gates.verification_gate;
        self.auto_git_commit = gates.auto_git_commit;
    }

    /// Resolve effective SRP gate configuration by overlaying optional profile overrides
    /// onto [`SrpGateConfig::default()`].
    pub fn effective_srp_config(&self) -> SrpGateConfig {
        let defaults = SrpGateConfig::default();
        SrpGateConfig {
            mode: self.srp_gate_mode,
            file_soft_warn_lines: self
                .srp_file_soft_warn_lines
                .unwrap_or(defaults.file_soft_warn_lines),
            file_hard_warn_lines: self
                .srp_file_hard_warn_lines
                .unwrap_or(defaults.file_hard_warn_lines),
            file_legacy_ratchet_delta_lines: self
                .srp_file_legacy_ratchet_delta_lines
                .unwrap_or(defaults.file_legacy_ratchet_delta_lines),
            file_size_exempt_globs: {
                let mut merged = defaults.file_size_exempt_globs;
                for g in &self.srp_file_size_exempt_globs {
                    if !merged.contains(g) {
                        merged.push(g.clone());
                    }
                }
                merged
            },
            ..defaults
        }
    }
}

/// Built-in audit skill recommendation entry (offline-safe catalog).
#[derive(Debug, Clone, Serialize)]
pub struct AuditSkillRecommendation {
    pub name: &'static str,
    pub reason: &'static str,
    pub source: &'static str,
}

/// Return relevant audit skill recommendations for a given stack / project type.
/// Works 100% offline without network calls.
pub fn recommended_audit_skills(stack: &str, project_type: &str) -> Vec<AuditSkillRecommendation> {
    let lower_stack = stack.to_ascii_lowercase();
    let lower_type = project_type.to_ascii_lowercase();
    let mut out = vec![
        AuditSkillRecommendation {
            name: "architecture-and-config-hygiene",
            reason: "Checks module boundaries, SRP/KISS/YAGNI, and zero hardcoded config or secrets.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        },
        AuditSkillRecommendation {
            name: "resilience-and-error-handling",
            reason: "Catches swallowed errors, missing timeouts, and unsafe unwrap/panic paths.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        },
    ];

    if lower_type.contains("backend")
        || lower_type.contains("service")
        || lower_type.contains("api")
        || lower_type.contains("web")
        || lower_stack.contains("rust")
        || lower_stack.contains("go")
        || lower_stack.contains("node")
    {
        out.push(AuditSkillRecommendation {
            name: "application-security-and-isolation",
            reason: "Audits auth boundaries, SSRF/CSRF/XSS guards, and secret redaction.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        });
        out.push(AuditSkillRecommendation {
            name: "api-contracts-and-integrations",
            reason: "Verifies request/response schemas, status codes, and integration contracts.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        });
    }

    if lower_type.contains("backend")
        || lower_type.contains("service")
        || lower_type.contains("data")
    {
        out.push(AuditSkillRecommendation {
            name: "data-integrity-and-lifecycle",
            reason: "Validates migrations, foreign keys, atomic transactions, and cleanup paths.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        });
        out.push(AuditSkillRecommendation {
            name: "evidence-led-concurrency-and-delivery",
            reason: "Checks lock ordering, async blocking I/O, backpressure, and graceful shutdown.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        });
    }

    if lower_type.contains("game") || lower_stack.contains("godot") || lower_stack.contains("rust")
    {
        out.push(AuditSkillRecommendation {
            name: "performance-and-resource-efficiency",
            reason: "Audits hot-path allocations, memory bounds, and frame/latency budgets.",
            source: DEFAULT_AUDIT_SKILLS_REPO,
        });
    }

    out
}

/// Suggest DoD / Audit Cadence recalibration when a project shifts lifecycle phase.
pub fn phase_recalibration_hint(
    old_phase: ProjectPhase,
    new_phase: ProjectPhase,
) -> Option<String> {
    if old_phase == new_phase {
        return None;
    }
    match new_phase {
        ProjectPhase::Prototype => Some(
            "Project phase shifted to 'prototype'. Consider relaxing DoD to 'prototype' and audit_cadence to 'per_release' to move faster.".to_string(),
        ),
        ProjectPhase::Dev => Some(
            "Project phase shifted to 'dev'. Consider upgrading DoD to 'strict_dev' (fmt, lint, tests, docs sync) and audit_cadence to 'per_feature' or 'every_n_turns'.".to_string(),
        ),
        ProjectPhase::Production => Some(
            "Project phase shifted to 'production'. Strongly consider enforcing 'strict_dev' or a hardened custom DoD and tightening audit_cadence to 'every_change' or 'per_feature' with security/data-integrity audit skills.".to_string(),
        ),
    }
}

/// Render a `ProjectProfile` into `.knowledges/project-profile.md` with structured YAML frontmatter.
pub fn render_project_profile_markdown(p: &ProjectProfile) -> String {
    let json_vec =
        |v: &[String]| -> String { serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()) };
    let json_str =
        |s: &str| -> String { serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()) };

    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("project_type: {}\n", json_str(&p.project_type)));
    out.push_str(&format!("phase: {}\n", json_str(p.phase.as_str())));
    out.push_str(&format!(
        "stack_familiarity: {}\n",
        json_str(&p.stack_familiarity)
    ));
    out.push_str(&format!("principles: {}\n", json_vec(&p.principles)));
    out.push_str(&format!(
        "audit_cadence: {}\n",
        json_str(p.audit_cadence.as_str())
    ));
    out.push_str(&format!("audit_every_n: {}\n", p.audit_every_n));
    out.push_str(&format!(
        "audit_skills_source: {}\n",
        json_str(&p.audit_skills_source)
    ));
    out.push_str(&format!("audit_skills: {}\n", json_vec(&p.audit_skills)));
    out.push_str(&format!(
        "dod_preset: {}\n",
        json_str(p.dod_preset.as_str())
    ));
    out.push_str(&format!("dod_items: {}\n", json_vec(&p.dod_items)));
    out.push_str(&format!("vision: {}\n", json_str(&p.vision)));
    out.push_str(&format!("v1_target: {}\n", json_str(&p.v1_target)));
    out.push_str(&format!(
        "future_potential: {}\n",
        json_str(&p.future_potential)
    ));
    out.push_str(&format!(
        "hard_constraints: {}\n",
        json_vec(&p.hard_constraints)
    ));
    out.push_str(&format!("non_goals: {}\n", json_vec(&p.non_goals)));
    out.push_str(&format!(
        "project_constraints: {}\n",
        json_vec(&p.project_constraints)
    ));
    out.push_str(&format!(
        "srp_gate_mode: {}\n",
        json_str(p.srp_gate_mode.as_str())
    ));
    if let Some(soft) = p.srp_file_soft_warn_lines {
        out.push_str(&format!("srp_file_soft_warn_lines: {soft}\n"));
    }
    if let Some(hard) = p.srp_file_hard_warn_lines {
        out.push_str(&format!("srp_file_hard_warn_lines: {hard}\n"));
    }
    if let Some(delta) = p.srp_file_legacy_ratchet_delta_lines {
        out.push_str(&format!("srp_file_legacy_ratchet_delta_lines: {delta}\n"));
    }
    if !p.srp_file_size_exempt_globs.is_empty() {
        out.push_str(&format!(
            "srp_file_size_exempt_globs: {}\n",
            json_vec(&p.srp_file_size_exempt_globs)
        ));
    }
    if !p.commit_parity_gate {
        out.push_str("commit_parity_gate: false\n");
    }
    if !p.commit_comment_required {
        out.push_str("commit_comment_required: false\n");
    }
    if !p.lsp_diagnostic_gate {
        out.push_str("lsp_diagnostic_gate: false\n");
    }
    if !p.verification_gate {
        out.push_str("verification_gate: false\n");
    }
    if p.auto_git_commit {
        out.push_str("auto_git_commit: true\n");
    }
    out.push_str(&format!("updated_at: {}\n", p.updated_at));
    out.push_str("---\n\n");

    out.push_str("# Project Profile & Constitution\n\n");
    out.push_str(&format!(
        "- **Project Type:** `{}`\n- **Phase:** `{}`\n- **Stack Familiarity:** {}\n",
        p.project_type,
        p.phase.as_str(),
        p.stack_familiarity
    ));

    out.push_str("\n## Vision & Core Flow\n\n");
    if p.vision.trim().is_empty() {
        out.push_str("_Not specified yet._\n");
    } else {
        out.push_str(p.vision.trim());
        out.push('\n');
    }

    out.push_str("\n## v1 Target vs. Future Potential\n\n");
    out.push_str(&format!(
        "- **v1 Target:** {}\n- **Future Potential (Keep Door Open):** {}\n",
        if p.v1_target.trim().is_empty() {
            "Not specified"
        } else {
            p.v1_target.trim()
        },
        if p.future_potential.trim().is_empty() {
            "Not specified"
        } else {
            p.future_potential.trim()
        }
    ));

    out.push_str("\n## Hard Constraints & Non-Goals\n\n");
    if p.hard_constraints.is_empty() && p.non_goals.is_empty() && p.project_constraints.is_empty() {
        out.push_str("- None specified.\n");
    } else {
        for c in &p.hard_constraints {
            out.push_str(&format!("- **Hard Constraint:** {c}\n"));
        }
        for ng in &p.non_goals {
            out.push_str(&format!("- **Non-Goal:** {ng}\n"));
        }
        for pc in &p.project_constraints {
            out.push_str(&format!("- **Project Rule:** {pc}\n"));
        }
    }

    out.push_str("\n## Principles Constitution (Priority Order)\n\n");
    if p.principles.is_empty() {
        out.push_str("- None selected.\n");
    } else {
        for (idx, pr) in p.principles.iter().enumerate() {
            out.push_str(&format!("{}. **{}**\n", idx + 1, pr));
        }
    }

    out.push_str("\n## Audit Policy & Definition of Done\n\n");
    out.push_str(&format!(
        "- **Audit Cadence:** `{}` (every {} changes when `every_n_turns`)\n",
        p.audit_cadence.as_str(),
        p.audit_every_n
    ));
    out.push_str(&format!(
        "- **Audit Skills Source:** `{}`\n",
        if p.audit_skills_source.trim().is_empty() {
            "none"
        } else {
            p.audit_skills_source.trim()
        }
    ));
    if p.audit_skills.is_empty() {
        out.push_str("- **Audit Skills:** none\n");
    } else {
        out.push_str(&format!(
            "- **Audit Skills:** {}\n",
            p.audit_skills.join(", ")
        ));
    }
    out.push_str(&format!(
        "- **Workspace Gates:** `{}`\n",
        p.effective_gates().compact_summary()
    ));
    out.push_str(&format!("- **DoD Preset:** `{}`\n", p.dod_preset.as_str()));
    for item in &p.dod_items {
        out.push_str(&format!("  - [ ] {item}\n"));
    }

    out
}

/// Parse `.knowledges/project-profile.md` YAML frontmatter deterministically.
pub fn parse_project_profile_markdown(raw: &str) -> Result<ProjectProfile, String> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let mut lines = trimmed.lines();
    let Some(first) = lines.next() else {
        return Err("project-profile.md is empty".to_string());
    };
    if first.trim() != "---" {
        return Err("project-profile.md must start with '---' frontmatter delimiter".to_string());
    }

    let mut profile = ProjectProfile::default();
    let mut found_end = false;
    for line in lines {
        if line.trim() == "---" {
            found_end = true;
            break;
        }
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() || trimmed_line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed_line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "project_type" => profile.project_type = parse_yaml_string(val),
            "phase" => profile.phase = ProjectPhase::parse(&parse_yaml_string(val))?,
            "stack_familiarity" => profile.stack_familiarity = parse_yaml_string(val),
            "principles" => profile.principles = parse_yaml_string_list(val)?,
            "audit_cadence" => {
                profile.audit_cadence = AuditCadence::parse(&parse_yaml_string(val))?;
            }
            "audit_every_n" => {
                profile.audit_every_n = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid audit_every_n: {val}"))?;
            }
            "audit_skills_source" => profile.audit_skills_source = parse_yaml_string(val),
            "audit_skills" => profile.audit_skills = parse_yaml_string_list(val)?,
            "dod_preset" => profile.dod_preset = DodPreset::parse(&parse_yaml_string(val))?,
            "dod_items" => profile.dod_items = parse_yaml_string_list(val)?,
            "vision" => profile.vision = parse_yaml_string(val),
            "v1_target" => profile.v1_target = parse_yaml_string(val),
            "future_potential" => profile.future_potential = parse_yaml_string(val),
            "hard_constraints" => profile.hard_constraints = parse_yaml_string_list(val)?,
            "non_goals" => profile.non_goals = parse_yaml_string_list(val)?,
            "project_constraints" => profile.project_constraints = parse_yaml_string_list(val)?,
            "srp_gate_mode" => {
                profile.srp_gate_mode = SrpGateMode::parse(&parse_yaml_string(val))?;
            }
            "srp_file_soft_warn_lines" => {
                profile.srp_file_soft_warn_lines = Some(
                    val.parse::<usize>()
                        .map_err(|_| format!("invalid srp_file_soft_warn_lines: {val}"))?,
                );
            }
            "srp_file_hard_warn_lines" => {
                profile.srp_file_hard_warn_lines = Some(
                    val.parse::<usize>()
                        .map_err(|_| format!("invalid srp_file_hard_warn_lines: {val}"))?,
                );
            }
            "srp_file_legacy_ratchet_delta_lines" => {
                profile.srp_file_legacy_ratchet_delta_lines =
                    Some(val.parse::<usize>().map_err(|_| {
                        format!("invalid srp_file_legacy_ratchet_delta_lines: {val}")
                    })?);
            }
            "srp_file_size_exempt_globs" => {
                profile.srp_file_size_exempt_globs = parse_yaml_string_list(val)?;
            }
            "commit_parity_gate" => {
                profile.commit_parity_gate = parse_yaml_bool(val, "commit_parity_gate")?;
            }
            "commit_comment_required" => {
                profile.commit_comment_required = parse_yaml_bool(val, "commit_comment_required")?;
            }
            "lsp_diagnostic_gate" => {
                profile.lsp_diagnostic_gate = parse_yaml_bool(val, "lsp_diagnostic_gate")?;
            }
            "verification_gate" => {
                profile.verification_gate = parse_yaml_bool(val, "verification_gate")?;
            }
            "auto_git_commit" => {
                profile.auto_git_commit = parse_yaml_bool(val, "auto_git_commit")?;
            }
            "gates" => {
                let parsed: WorkspaceGates = serde_json::from_str(val)
                    .map_err(|e| format!("invalid gates frontmatter object: {e}"))?;
                profile.apply_gates(parsed);
            }
            "updated_at" => {
                profile.updated_at = val
                    .parse::<i64>()
                    .map_err(|_| format!("invalid updated_at: {val}"))?;
            }
            _ => {}
        }
    }

    if !found_end {
        return Err("project-profile.md frontmatter is missing closing '---'".to_string());
    }
    profile.validate()?;
    Ok(profile)
}

fn parse_yaml_string(val: &str) -> String {
    if let Ok(s) = serde_json::from_str::<String>(val) {
        return s;
    }
    val.trim_matches('\'').trim_matches('"').to_string()
}

fn parse_yaml_bool(val: &str, field: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "invalid {field}: expected true or false, got '{other}'"
        )),
    }
}

fn parse_yaml_string_list(val: &str) -> Result<Vec<String>, String> {
    if val.is_empty() || val == "[]" {
        return Ok(Vec::new());
    }
    if let Ok(list) = serde_json::from_str::<Vec<String>>(val) {
        return Ok(list);
    }
    if val.starts_with('[') && val.ends_with(']') {
        let inner = &val[1..val.len() - 1];
        let items = inner
            .split(',')
            .map(|s| parse_yaml_string(s.trim()))
            .filter(|s| !s.is_empty())
            .collect();
        return Ok(items);
    }
    Err(format!("invalid list value in frontmatter: {val}"))
}

/// Build a compact, token-efficient constitution digest for `initialize.instructions`
/// and `mcp-studio://profile/active`.
pub fn build_compact_constitution_digest(
    user: Option<&GlobalUserProfile>,
    project: Option<&ProjectProfile>,
    audit_due: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(u) = user {
        let mut line = format!(
            "User: role={}, autonomy={}, bias={}, style={}, pushback={}",
            u.role,
            u.autonomy_level.as_str(),
            u.tradeoff_bias,
            u.communication_style,
            u.pushback_level
        );
        if !u.engineering_maturity.trim().is_empty() {
            line.push_str(&format!(", maturity={}", u.engineering_maturity.trim()));
        }
        parts.push(line);
        if !u.negative_constraints.is_empty() {
            let joined = u
                .negative_constraints
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            parts.push(format!("Avoid: {joined}"));
        }
    }
    if let Some(p) = project {
        let mut line = format!(
            "Project: type={}, phase={}, stack_familiarity={}, dod={}, srp={}",
            p.project_type,
            p.phase.as_str(),
            p.stack_familiarity,
            p.dod_preset.as_str(),
            p.srp_gate_mode.as_str()
        );
        if !p.principles.is_empty() {
            line.push_str(&format!(", principles=[{}]", p.principles.join(">")));
        }
        parts.push(line);
        if !p.hard_constraints.is_empty() {
            let hc = p
                .hard_constraints
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            parts.push(format!("Hard constraints: {hc}"));
        }
        let audit_flag = if audit_due { "DUE NOW" } else { "ok" };
        let skills = if p.audit_skills.is_empty() {
            "none".to_string()
        } else {
            p.audit_skills.join(",")
        };
        parts.push(format!(
            "Audit: cadence={}, status={}, skills=[{}]",
            p.audit_cadence.as_str(),
            audit_flag,
            skills
        ));
    }
    parts.join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_profile_markdown_roundtrip_is_deterministic() {
        let profile = ProjectProfile {
            project_type: "backend_service".to_string(),
            phase: ProjectPhase::Dev,
            stack_familiarity: "intermediate".to_string(),
            principles: vec![
                "KISS".into(),
                "YAGNI".into(),
                "SRP".into(),
                "Zero-Unwrap".into(),
            ],
            audit_cadence: AuditCadence::EveryNTurns,
            audit_every_n: 3,
            audit_skills_source: DEFAULT_AUDIT_SKILLS_REPO.to_string(),
            audit_skills: vec![
                "architecture-and-config-hygiene".into(),
                "resilience-and-error-handling".into(),
            ],
            dod_preset: DodPreset::StrictDev,
            dod_items: DodPreset::StrictDev.default_items(),
            vision: "Single-binary Rust MCP orchestrator".to_string(),
            v1_target: "Reliable multi-agent workflow".to_string(),
            future_potential: "Plugin ecosystem".to_string(),
            hard_constraints: vec!["Single binary".into(), "Zero CDN".into()],
            non_goals: vec!["Cloud SaaS billing".into()],
            project_constraints: vec!["No unwrap in production".into()],
            srp_gate_mode: SrpGateMode::Strict,
            srp_file_soft_warn_lines: Some(550),
            srp_file_hard_warn_lines: Some(900),
            srp_file_legacy_ratchet_delta_lines: Some(40),
            srp_file_size_exempt_globs: vec!["**/schemas/*.rs".into()],
            commit_parity_gate: false,
            commit_comment_required: false,
            lsp_diagnostic_gate: true,
            verification_gate: false,
            auto_git_commit: true,
            updated_at: 1_700_000_000_000,
        };
        let md = render_project_profile_markdown(&profile);
        let parsed = parse_project_profile_markdown(&md).expect("parse roundtrip");
        assert_eq!(parsed, profile);
    }

    #[test]
    fn audit_cadence_and_phase_recalibration_work() {
        assert!(!AuditCadence::EveryChange.is_due(0, 5));
        assert!(AuditCadence::EveryChange.is_due(1, 5));
        assert!(!AuditCadence::EveryNTurns.is_due(2, 3));
        assert!(AuditCadence::EveryNTurns.is_due(3, 3));
        assert!(!AuditCadence::PerRelease.is_due(99, 1));
        assert!(phase_recalibration_hint(ProjectPhase::Dev, ProjectPhase::Dev).is_none());
        assert!(
            phase_recalibration_hint(ProjectPhase::Prototype, ProjectPhase::Production).is_some()
        );
    }

    #[test]
    fn compact_constitution_digest_stays_concise() {
        let user = GlobalUserProfile {
            role: "solo_dev".into(),
            engineering_maturity: "senior_systems".into(),
            autonomy_level: AutonomyLevel::ExecuteFirst,
            negative_constraints: vec!["No premature abstractions".into()],
            ..GlobalUserProfile::default()
        };
        let proj = ProjectProfile::default();
        let digest = build_compact_constitution_digest(Some(&user), Some(&proj), true);
        assert!(digest.contains("role=solo_dev"));
        assert!(digest.contains("autonomy=execute_first"));
        assert!(digest.contains("principles=[KISS>YAGNI>SRP]"));
        assert!(digest.contains("srp=balanced"));
        assert!(digest.contains("status=DUE NOW"));
        assert!(digest.len() < 800);
    }

    #[test]
    fn is_audit_due_honors_deferral() {
        let proj = ProjectProfile {
            audit_cadence: AuditCadence::EveryChange,
            ..ProjectProfile::default()
        };
        assert!(is_audit_due(Some(&proj), 2, None));
        assert!(!is_audit_due(Some(&proj), 2, Some(5)));
        assert!(is_audit_due(Some(&proj), 5, Some(5)));
    }

    #[test]
    fn workspace_gates_defaults_strict_unknown_field_rejection_and_summary() {
        let def = WorkspaceGates::default();
        assert_eq!(def.srp_gate, SrpGateMode::Balanced);
        assert!(def.commit_parity_gate);
        assert!(def.commit_comment_required);
        assert!(def.lsp_diagnostic_gate);
        assert!(def.verification_gate);
        assert!(!def.auto_git_commit);
        assert!(def.disabled_primary_gates().is_empty());
        assert!(!def.compact_summary().contains("WARNING"));

        // Hard-locked invariants cannot be deserialized into WorkspaceGates.
        assert!(serde_json::from_str::<WorkspaceGates>(r#"{"syntax_preflight": false}"#).is_err());
        assert!(serde_json::from_str::<WorkspaceGates>(r#"{"auth_and_scope": false}"#).is_err());
        assert!(serde_json::from_str::<WorkspaceGates>(r#"{"publish_atomic": false}"#).is_err());

        let modified = WorkspaceGates {
            srp_gate: SrpGateMode::Off,
            commit_parity_gate: false,
            commit_comment_required: false,
            lsp_diagnostic_gate: true,
            verification_gate: false,
            auto_git_commit: true,
        };
        assert_eq!(
            modified.disabled_primary_gates(),
            vec![
                "srp_gate",
                "commit_parity_gate",
                "commit_comment_required",
                "verification_gate",
            ]
        );
        let diffs = def.diff_entries(&modified);
        assert_eq!(diffs.len(), 5);
        let block = build_workspace_gates_instruction_block(&modified);
        assert!(block.contains("WARNING: disabled quality gates:"));
        assert!(block.contains("syntax_preflight"));
        assert!(block.contains("auto_git_commit=on"));
    }
}
