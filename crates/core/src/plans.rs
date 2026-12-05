//! Plan & Guided Workflow domain (Phase 12 / D32 / T-12.1).
//!
//! Pure domain models and structural/DAG validators for Plans (sprints, milestones,
//! epics, hotfixes) so agents can design multi-ticket work and pass a strict readiness
//! gate before atomically promoting draft tickets to the Task Board.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::tickets::{FileTarget, TicketCategory, validate_file_targets};

/// Maximum number of draft tickets allowed inside a single Plan (D32).
pub const MAX_PLAN_TICKETS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlanKind {
    Sprint,
    Milestone,
    Epic,
    Hotfix,
}

impl PlanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PlanKind::Sprint => "sprint",
            PlanKind::Milestone => "milestone",
            PlanKind::Epic => "epic",
            PlanKind::Hotfix => "hotfix",
        }
    }

    pub fn parse(raw: &str) -> Option<PlanKind> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sprint" => Some(PlanKind::Sprint),
            "milestone" => Some(PlanKind::Milestone),
            "epic" => Some(PlanKind::Epic),
            "hotfix" => Some(PlanKind::Hotfix),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlanStatus {
    Draft,
    Ready,
    Promoted,
    Completed,
    Cancelled,
}

impl PlanStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PlanStatus::Draft => "draft",
            PlanStatus::Ready => "ready",
            PlanStatus::Promoted => "promoted",
            PlanStatus::Completed => "completed",
            PlanStatus::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<PlanStatus> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "draft" => Some(PlanStatus::Draft),
            "ready" => Some(PlanStatus::Ready),
            "promoted" => Some(PlanStatus::Promoted),
            "completed" => Some(PlanStatus::Completed),
            "cancelled" => Some(PlanStatus::Cancelled),
            _ => None,
        }
    }

    pub fn is_editable(self) -> bool {
        matches!(self, PlanStatus::Draft | PlanStatus::Ready)
    }

    pub fn can_promote(self) -> bool {
        matches!(self, PlanStatus::Draft | PlanStatus::Ready)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MilestoneSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub exit_criteria: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftTicketSpec {
    pub ref_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_type: Option<TicketCategory>,
    pub files: Vec<FileTarget>,
    #[serde(default)]
    pub depends_on_keys: Vec<String>,
    #[serde(default)]
    pub depends_on_tickets: Vec<String>,
    #[serde(default)]
    pub knowledge_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanValidationIssue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_key: Option<String>,
    pub code: String,
    pub message: String,
}

impl PlanValidationIssue {
    pub fn plan(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ref_key: None,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn ticket(
        ref_key: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            ref_key: Some(ref_key.into()),
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Pure structural + DAG validation for a Plan before disk/DB readiness checks (D32).
///
/// Returns the deterministic topological order (indices into `draft_tickets`) so callers
/// can simulate file creation order and materialize tickets in dependency order.
pub fn validate_plan_structure(
    title: &str,
    goal: &str,
    milestones: &[MilestoneSpec],
    draft_tickets: &[DraftTicketSpec],
) -> Result<(Vec<DraftTicketSpec>, Vec<usize>), Vec<PlanValidationIssue>> {
    let mut issues = Vec::new();

    if title.trim().is_empty() {
        issues.push(PlanValidationIssue::plan(
            "empty_title",
            "plan title must not be empty",
        ));
    }
    if goal.trim().is_empty() {
        issues.push(PlanValidationIssue::plan(
            "empty_goal",
            "plan goal must not be empty",
        ));
    }

    let mut milestone_ids = HashSet::new();
    for (idx, ms) in milestones.iter().enumerate() {
        let mid = ms.id.trim();
        if mid.is_empty() {
            issues.push(PlanValidationIssue::plan(
                "invalid_milestone",
                format!("milestone[{idx}] id must not be empty"),
            ));
            continue;
        }
        if !milestone_ids.insert(mid.to_string()) {
            issues.push(PlanValidationIssue::plan(
                "duplicate_milestone",
                format!("duplicate milestone id '{mid}'"),
            ));
        }
        if ms.title.trim().is_empty() {
            issues.push(PlanValidationIssue::plan(
                "invalid_milestone",
                format!("milestone '{mid}' title must not be empty"),
            ));
        }
        let has_criteria = ms.exit_criteria.iter().any(|c| !c.trim().is_empty());
        if !has_criteria {
            issues.push(PlanValidationIssue::plan(
                "missing_exit_criteria",
                format!("milestone '{mid}' must declare at least one exit_criteria item"),
            ));
        }
    }

    if draft_tickets.is_empty() {
        issues.push(PlanValidationIssue::plan(
            "empty_draft_tickets",
            "plan must contain at least one draft ticket",
        ));
    } else if draft_tickets.len() > MAX_PLAN_TICKETS {
        issues.push(PlanValidationIssue::plan(
            "too_many_draft_tickets",
            format!("plan supports at most {MAX_PLAN_TICKETS} draft tickets"),
        ));
    }

    let mut key_to_idx: HashMap<String, usize> = HashMap::new();
    let mut normalized_tickets: Vec<DraftTicketSpec> = Vec::with_capacity(draft_tickets.len());

    for (idx, dt) in draft_tickets.iter().enumerate() {
        let rk = dt.ref_key.trim().to_string();
        if rk.is_empty() {
            issues.push(PlanValidationIssue::plan(
                "invalid_ref_key",
                format!("draft_tickets[{idx}] ref_key must not be empty"),
            ));
            continue;
        }
        if key_to_idx.insert(rk.clone(), idx).is_some() {
            issues.push(PlanValidationIssue::ticket(
                rk.clone(),
                "duplicate_ref_key",
                format!("duplicate ref_key '{rk}' in draft_tickets"),
            ));
        }
        if dt.title.trim().is_empty() {
            issues.push(PlanValidationIssue::ticket(
                rk.clone(),
                "empty_ticket_title",
                "draft ticket title must not be empty",
            ));
        }
        let norm_ms = dt
            .milestone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref mid) = norm_ms
            && !milestone_ids.is_empty()
            && !milestone_ids.contains(mid)
        {
            issues.push(PlanValidationIssue::ticket(
                rk.clone(),
                "unknown_milestone",
                format!("milestone '{mid}' is not declared in plan.milestones"),
            ));
        }

        let norm_files = match validate_file_targets(dt.files.clone()) {
            Ok(f) => f,
            Err(e) => {
                issues.push(PlanValidationIssue::ticket(
                    rk.clone(),
                    "invalid_files_manifest",
                    e.to_string(),
                ));
                Vec::new()
            }
        };

        let norm_deps: Vec<String> = dt
            .depends_on_keys
            .iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let norm_ext_deps: Vec<String> = dt
            .depends_on_tickets
            .iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let norm_krefs: Vec<String> = dt
            .knowledge_refs
            .iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();

        normalized_tickets.push(DraftTicketSpec {
            ref_key: rk,
            milestone: norm_ms,
            title: dt.title.trim().to_string(),
            description: dt.description.trim().to_string(),
            ticket_type: dt.ticket_type,
            files: norm_files,
            depends_on_keys: norm_deps,
            depends_on_tickets: norm_ext_deps,
            knowledge_refs: norm_krefs,
        });
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    // Build adjacency list & indegree for Kahn's topological sort (`dep -> dependent`).
    let n = normalized_tickets.len();
    let mut indegree = vec![0usize; n];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (idx, dt) in normalized_tickets.iter().enumerate() {
        let mut seen_dep = HashSet::new();
        for dep_key in &dt.depends_on_keys {
            if dep_key == &dt.ref_key {
                issues.push(PlanValidationIssue::ticket(
                    dt.ref_key.clone(),
                    "self_dependency",
                    format!("draft ticket '{}' cannot depend on itself", dt.ref_key),
                ));
                continue;
            }
            if !seen_dep.insert(dep_key.clone()) {
                continue;
            }
            match key_to_idx.get(dep_key) {
                Some(&dep_idx) => {
                    adj[dep_idx].push(idx);
                    indegree[idx] += 1;
                }
                None => {
                    issues.push(PlanValidationIssue::ticket(
                        dt.ref_key.clone(),
                        "unknown_dependency_key",
                        format!("depends_on_keys references unknown ref_key '{dep_key}'"),
                    ));
                }
            }
        }
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    let mut queue = VecDeque::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(idx);
        }
    }

    let mut topo = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        topo.push(u);
        for &v in &adj[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push_back(v);
            }
        }
    }

    if topo.len() != n {
        let cyclic: Vec<String> = indegree
            .iter()
            .enumerate()
            .filter(|(_, d)| **d > 0)
            .map(|(i, _)| normalized_tickets[i].ref_key.clone())
            .collect();
        issues.push(PlanValidationIssue::plan(
            "dependency_cycle",
            format!(
                "dependency cycle detected among draft tickets: {}",
                cyclic.join(", ")
            ),
        ));
        return Err(issues);
    }

    Ok((normalized_tickets, topo))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tickets::FileOp;

    fn sample_ticket(ref_key: &str, path: &str, deps: &[&str]) -> DraftTicketSpec {
        DraftTicketSpec {
            ref_key: ref_key.into(),
            milestone: Some("M1".into()),
            title: format!("Task {ref_key}"),
            description: String::new(),
            ticket_type: Some(TicketCategory::Feature),
            files: vec![FileTarget {
                op: FileOp::Create,
                path: path.into(),
                symbol: None,
            }],
            depends_on_keys: deps.iter().map(|s| (*s).to_string()).collect(),
            depends_on_tickets: Vec::new(),
            knowledge_refs: Vec::new(),
        }
    }

    #[test]
    fn validates_dag_order_and_rejects_cycles_and_missing_criteria() {
        let ms = vec![MilestoneSpec {
            id: "M1".into(),
            title: "Core auth".into(),
            exit_criteria: vec!["All auth tests pass".into()],
        }];
        let tickets = vec![
            sample_ticket("T2", "src/router.rs", &["T1"]),
            sample_ticket("T1", "src/jwt.rs", &[]),
        ];
        let (norm, order) =
            validate_plan_structure("Sprint 1", "Ship JWT auth", &ms, &tickets).unwrap();
        assert_eq!(order, vec![1, 0]);
        assert_eq!(norm[order[0]].ref_key, "T1");
        assert_eq!(norm[order[1]].ref_key, "T2");

        // Cycle T1 <-> T2 rejected
        let cyclic = vec![
            sample_ticket("T1", "src/a.rs", &["T2"]),
            sample_ticket("T2", "src/b.rs", &["T1"]),
        ];
        let errs = validate_plan_structure("Sprint 1", "Cycle", &ms, &cyclic).unwrap_err();
        assert!(errs.iter().any(|e| e.code == "dependency_cycle"));

        // Missing milestone exit_criteria rejected
        let bad_ms = vec![MilestoneSpec {
            id: "M1".into(),
            title: "Core".into(),
            exit_criteria: vec![],
        }];
        let errs2 = validate_plan_structure("Sprint 1", "Goal", &bad_ms, &tickets).unwrap_err();
        assert!(errs2.iter().any(|e| e.code == "missing_exit_criteria"));
    }
}
