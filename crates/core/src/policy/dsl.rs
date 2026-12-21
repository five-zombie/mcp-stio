//! Policy DSL types, parser, matcher, and evaluation engine.

use std::collections::HashSet;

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
