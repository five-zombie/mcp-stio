//! Plan repository (Phase 12 / D32 / T-12.1 & T-12.5):
//! - CRUD for sprint/milestone/epic/hotfix plans (`plans` table)
//! - Approval / rejection workflow for operator Control Plane (`require_plan_approval`)
//! - Atomic batch promotion (`promote_plan_atomic`) creating N tickets + `ticket_dependencies`
//!   in a single `BEGIN IMMEDIATE` transaction
//! - Auto-completion (`maybe_complete_plan`) when all tickets of a promoted plan reach `done`.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{DbError, map_sql_err};
use crate::tickets::{Ticket, TicketError, add_dependency, audit, create_ticket_for_plan, new_id};
use mcp_studio_core::plans::{DraftTicketSpec, MilestoneSpec, PlanKind, PlanStatus};

#[derive(Debug, Clone)]
pub struct Plan {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub goal: String,
    pub kind: String,
    pub status: String,
    pub knowledge_refs_json: String,
    pub milestones_json: String,
    pub draft_tickets_json: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<i64>,
    pub created_by_agent: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct PlanProgress {
    pub total_tickets: u32,
    pub done_tickets: u32,
    pub active_tickets: u32,
    pub open_tickets: u32,
}

#[derive(Debug, Clone)]
pub struct NewPlan<'a> {
    pub title: &'a str,
    pub goal: &'a str,
    pub kind: PlanKind,
    pub knowledge_refs_json: &'a str,
    pub milestones_json: &'a str,
    pub draft_tickets_json: &'a str,
    pub created_by_agent: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct UpdatePlan<'a> {
    pub title: Option<&'a str>,
    pub goal: Option<&'a str>,
    pub kind: Option<PlanKind>,
    pub knowledge_refs_json: Option<&'a str>,
    pub milestones_json: Option<&'a str>,
    pub draft_tickets_json: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct PromotedTicketResult {
    pub ref_key: String,
    pub ticket_id: String,
    pub milestone: String,
    pub title: String,
}

#[derive(Debug)]
pub enum PlanError {
    Db(DbError),
    NotFound,
    NotEditable(String),
    AlreadyPromoted,
    ApprovalRequired,
    Ticket(TicketError),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::Db(e) => write!(f, "{e}"),
            PlanError::NotFound => write!(f, "plan not found"),
            PlanError::NotEditable(st) => {
                write!(f, "plan in state '{st}' cannot be edited")
            }
            PlanError::AlreadyPromoted => write!(f, "plan has already been promoted"),
            PlanError::ApprovalRequired => write!(
                f,
                "operator approval is required before promoting this plan (approve it in the Dashboard)"
            ),
            PlanError::Ticket(e) => write!(f, "{e}"),
        }
    }
}

impl From<DbError> for PlanError {
    fn from(e: DbError) -> Self {
        PlanError::Db(e)
    }
}

impl From<TicketError> for PlanError {
    fn from(e: TicketError) -> Self {
        PlanError::Ticket(e)
    }
}

fn db_err(e: rusqlite::Error) -> DbError {
    map_sql_err(e, "plans")
}

fn row_to_plan(r: &rusqlite::Row<'_>) -> rusqlite::Result<Plan> {
    Ok(Plan {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        title: r.get(2)?,
        goal: r.get(3)?,
        kind: r.get(4)?,
        status: r.get(5)?,
        knowledge_refs_json: r.get(6)?,
        milestones_json: r.get(7)?,
        draft_tickets_json: r.get(8)?,
        approved_by: r.get(9)?,
        approved_at: r.get(10)?,
        created_by_agent: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

const SELECT_PLAN_COLS: &str = "id, workspace_id, title, goal, kind, status, knowledge_refs_json,
    milestones_json, draft_tickets_json, approved_by, approved_at, created_by_agent,
    created_at, updated_at";

fn parse_plan_status(raw: &str) -> Result<PlanStatus, PlanError> {
    PlanStatus::parse(raw)
        .ok_or_else(|| PlanError::Db(DbError::Sql(format!("corrupt plan status: '{raw}'"))))
}

pub fn parse_milestones(raw: &str) -> Result<Vec<MilestoneSpec>, DbError> {
    serde_json::from_str::<Vec<MilestoneSpec>>(raw)
        .map_err(|e| DbError::Sql(format!("corrupt milestones_json: {e}")))
}

pub fn parse_draft_tickets(raw: &str) -> Result<Vec<DraftTicketSpec>, DbError> {
    serde_json::from_str::<Vec<DraftTicketSpec>>(raw)
        .map_err(|e| DbError::Sql(format!("corrupt draft_tickets_json: {e}")))
}

pub fn create_plan(
    conn: &Connection,
    ws: &str,
    spec: &NewPlan<'_>,
    now: i64,
) -> Result<Plan, PlanError> {
    let id = new_id("pl");
    conn.execute(
        "INSERT INTO plans (
            id, workspace_id, title, goal, kind, status, knowledge_refs_json,
            milestones_json, draft_tickets_json, created_by_agent, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'draft', ?6, ?7, ?8, ?9, ?10, ?10)",
        params![
            id,
            ws,
            spec.title.trim(),
            spec.goal.trim(),
            spec.kind.as_str(),
            spec.knowledge_refs_json,
            spec.milestones_json,
            spec.draft_tickets_json,
            spec.created_by_agent,
            now,
        ],
    )
    .map_err(db_err)?;
    audit(
        conn,
        "oauth",
        spec.created_by_agent,
        "plan.create",
        Some(ws),
        Some("plan"),
        Some(&id),
        &serde_json::json!({
            "title": spec.title.trim(),
            "kind": spec.kind.as_str(),
        })
        .to_string(),
        now,
    )?;
    get_plan(conn, ws, &id)?.ok_or(PlanError::NotFound)
}

pub fn get_plan(conn: &Connection, ws: &str, id: &str) -> Result<Option<Plan>, PlanError> {
    let sql = format!("SELECT {SELECT_PLAN_COLS} FROM plans WHERE workspace_id = ?1 AND id = ?2");
    conn.query_row(&sql, params![ws, id], row_to_plan)
        .optional()
        .map_err(|e| PlanError::Db(db_err(e)))
}

pub fn list_plans(
    conn: &Connection,
    ws: &str,
    status: Option<&str>,
    kind: Option<&str>,
) -> Result<Vec<Plan>, PlanError> {
    let sql = format!(
        "SELECT {SELECT_PLAN_COLS} FROM plans
         WHERE workspace_id = ?1
           AND (?2 IS NULL OR status = ?2)
           AND (?3 IS NULL OR kind = ?3)
         ORDER BY created_at DESC LIMIT 200"
    );
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let rows = stmt
        .query_map(params![ws, status, kind], row_to_plan)
        .map_err(db_err)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| PlanError::Db(db_err(e)))
}

pub fn update_plan(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
    patch: &UpdatePlan<'_>,
    actor_id: Option<&str>,
    now: i64,
) -> Result<Plan, PlanError> {
    let existing = get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)?;
    let st = parse_plan_status(&existing.status)?;
    if !st.is_editable() {
        return Err(PlanError::NotEditable(existing.status));
    }

    let title = patch.title.map(str::trim).unwrap_or(&existing.title);
    let goal = patch.goal.map(str::trim).unwrap_or(&existing.goal);
    let kind = patch.kind.map(|k| k.as_str()).unwrap_or(&existing.kind);
    let krefs = patch
        .knowledge_refs_json
        .unwrap_or(&existing.knowledge_refs_json);
    let milestones = patch.milestones_json.unwrap_or(&existing.milestones_json);
    let drafts = patch
        .draft_tickets_json
        .unwrap_or(&existing.draft_tickets_json);

    // Modifying a plan resets any prior approval and returns status to `draft`.
    conn.execute(
        "UPDATE plans
            SET title = ?1, goal = ?2, kind = ?3, status = 'draft',
                knowledge_refs_json = ?4, milestones_json = ?5, draft_tickets_json = ?6,
                approved_by = NULL, approved_at = NULL, updated_at = ?7
          WHERE workspace_id = ?8 AND id = ?9",
        params![
            title, goal, kind, krefs, milestones, drafts, now, ws, plan_id,
        ],
    )
    .map_err(db_err)?;
    audit(
        conn,
        "oauth",
        actor_id,
        "plan.update",
        Some(ws),
        Some("plan"),
        Some(plan_id),
        &serde_json::json!({ "title": title, "kind": kind }).to_string(),
        now,
    )?;
    get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)
}

pub fn mark_plan_ready(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
    now: i64,
) -> Result<Plan, PlanError> {
    let existing = get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)?;
    if existing.status == "draft" {
        conn.execute(
            "UPDATE plans SET status = 'ready', updated_at = ?1
              WHERE workspace_id = ?2 AND id = ?3",
            params![now, ws, plan_id],
        )
        .map_err(db_err)?;
    }
    get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)
}

pub fn approve_plan(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
    approver: &str,
    now: i64,
) -> Result<Plan, PlanError> {
    let existing = get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)?;
    let st = parse_plan_status(&existing.status)?;
    if !st.can_promote() {
        return Err(PlanError::AlreadyPromoted);
    }
    conn.execute(
        "UPDATE plans SET status = 'ready', approved_by = ?1, approved_at = ?2, updated_at = ?2
          WHERE workspace_id = ?3 AND id = ?4",
        params![approver, now, ws, plan_id],
    )
    .map_err(db_err)?;
    audit(
        conn,
        "user",
        Some(approver),
        "plan.approve",
        Some(ws),
        Some("plan"),
        Some(plan_id),
        &serde_json::json!({ "approved_by": approver }).to_string(),
        now,
    )?;
    get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)
}

pub fn reject_plan(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
    actor: &str,
    reason: &str,
    now: i64,
) -> Result<Plan, PlanError> {
    let existing = get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)?;
    let st = parse_plan_status(&existing.status)?;
    if !st.can_promote() {
        return Err(PlanError::AlreadyPromoted);
    }
    conn.execute(
        "UPDATE plans SET status = 'draft', approved_by = NULL, approved_at = NULL, updated_at = ?1
          WHERE workspace_id = ?2 AND id = ?3",
        params![now, ws, plan_id],
    )
    .map_err(db_err)?;
    audit(
        conn,
        "user",
        Some(actor),
        "plan.reject",
        Some(ws),
        Some("plan"),
        Some(plan_id),
        &serde_json::json!({ "reason": reason }).to_string(),
        now,
    )?;
    get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)
}

pub fn plan_progress(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
) -> Result<PlanProgress, PlanError> {
    let p = conn
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN state = 'done' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state IN ('claimed','in_progress','review','unfinished') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state = 'open' THEN 1 ELSE 0 END), 0)
               FROM tickets
              WHERE workspace_id = ?1 AND plan_id = ?2",
            params![ws, plan_id],
            |r| {
                Ok(PlanProgress {
                    total_tickets: r.get::<_, i64>(0)?.max(0) as u32,
                    done_tickets: r.get::<_, i64>(1)?.max(0) as u32,
                    active_tickets: r.get::<_, i64>(2)?.max(0) as u32,
                    open_tickets: r.get::<_, i64>(3)?.max(0) as u32,
                })
            },
        )
        .map_err(db_err)?;
    Ok(p)
}

/// Single-query aggregated progress map keyed by `plan_id` for a workspace
/// (avoids N+1 `plan_progress` calls in `plan.list`).
pub fn plan_progress_by_workspace(
    conn: &Connection,
    ws: &str,
) -> Result<std::collections::HashMap<String, PlanProgress>, PlanError> {
    let mut stmt = conn
        .prepare(
            "SELECT plan_id,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN state = 'done' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state IN ('claimed','in_progress','review','unfinished') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state = 'open' THEN 1 ELSE 0 END), 0)
               FROM tickets
              WHERE workspace_id = ?1 AND plan_id IS NOT NULL
              GROUP BY plan_id",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![ws], |r| {
            Ok((
                r.get::<_, String>(0)?,
                PlanProgress {
                    total_tickets: r.get::<_, i64>(1)?.max(0) as u32,
                    done_tickets: r.get::<_, i64>(2)?.max(0) as u32,
                    active_tickets: r.get::<_, i64>(3)?.max(0) as u32,
                    open_tickets: r.get::<_, i64>(4)?.max(0) as u32,
                },
            ))
        })
        .map_err(db_err)?;
    let mut out = std::collections::HashMap::new();
    for row in rows {
        let (plan_id, prog) = row.map_err(db_err)?;
        out.insert(plan_id, prog);
    }
    Ok(out)
}

pub fn list_plan_tickets(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
) -> Result<Vec<Ticket>, TicketError> {
    crate::tickets::list_tickets_by_plan(conn, ws, plan_id)
}

/// Atomically promote a validated Plan into N real tickets + `ticket_dependencies`
/// in a single `BEGIN IMMEDIATE` transaction (D32 / T-12.5).
#[allow(clippy::too_many_arguments)]
pub fn promote_plan_atomic(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
    ordered_drafts: &[DraftTicketSpec],
    plan_knowledge_refs: &[String],
    require_approval: bool,
    actor_id: Option<&str>,
    now: i64,
) -> Result<(Plan, Vec<PromotedTicketResult>), PlanError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(db_err)?;
    let res = (|| -> Result<(Plan, Vec<PromotedTicketResult>), PlanError> {
        let plan = get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)?;
        let st = parse_plan_status(&plan.status)?;
        if !st.can_promote() {
            return Err(PlanError::AlreadyPromoted);
        }
        if require_approval && plan.approved_at.is_none() {
            return Err(PlanError::ApprovalRequired);
        }

        let mut key_to_ticket_id: HashMap<String, String> = HashMap::new();
        let mut promoted = Vec::with_capacity(ordered_drafts.len());

        for draft in ordered_drafts {
            let files_json = serde_json::to_string(&draft.files).map_err(|e| {
                PlanError::Db(DbError::Sql(format!(
                    "failed to serialize draft files: {e}"
                )))
            })?;
            let eff_krefs = if draft.knowledge_refs.is_empty() {
                plan_knowledge_refs
            } else {
                &draft.knowledge_refs
            };
            let krefs_json = serde_json::to_string(eff_krefs).map_err(|e| {
                PlanError::Db(DbError::Sql(format!(
                    "failed to serialize draft knowledge_refs: {e}"
                )))
            })?;
            let ms = draft.milestone.as_deref().unwrap_or("");

            let created = create_ticket_for_plan(
                conn,
                ws,
                Some(plan_id),
                ms,
                &draft.title,
                &draft.description,
                draft.ticket_type,
                &files_json,
                &krefs_json,
                None,
                now,
            )?;

            for dep_key in &draft.depends_on_keys {
                if let Some(dep_tid) = key_to_ticket_id.get(dep_key) {
                    add_dependency(conn, ws, &created.id, dep_tid)?;
                }
            }
            for ext_tid in &draft.depends_on_tickets {
                add_dependency(conn, ws, &created.id, ext_tid)?;
            }

            key_to_ticket_id.insert(draft.ref_key.clone(), created.id.clone());
            promoted.push(PromotedTicketResult {
                ref_key: draft.ref_key.clone(),
                ticket_id: created.id,
                milestone: ms.to_string(),
                title: draft.title.clone(),
            });
        }

        conn.execute(
            "UPDATE plans SET status = 'promoted', updated_at = ?1
              WHERE workspace_id = ?2 AND id = ?3",
            params![now, ws, plan_id],
        )
        .map_err(db_err)?;

        audit(
            conn,
            "oauth",
            actor_id,
            "plan.promote",
            Some(ws),
            Some("plan"),
            Some(plan_id),
            &serde_json::json!({
                "tickets_created": promoted.len(),
            })
            .to_string(),
            now,
        )?;

        let updated = get_plan(conn, ws, plan_id)?.ok_or(PlanError::NotFound)?;
        Ok((updated, promoted))
    })();

    match res {
        Ok(v) => {
            conn.execute_batch("COMMIT;").map_err(db_err)?;
            Ok(v)
        }
        Err(e) => {
            // Best-effort rollback on a failed transaction; original error propagates.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Automatically transition a `promoted` plan to `completed` when all of its tickets are `done`.
pub(crate) fn maybe_complete_plan(
    conn: &Connection,
    ws: &str,
    plan_id: &str,
    now: i64,
) -> Result<(), TicketError> {
    let remaining: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tickets
              WHERE workspace_id = ?1 AND plan_id = ?2 AND state != 'done'",
            params![ws, plan_id],
            |r| r.get(0),
        )
        .map_err(|e| TicketError::Db(db_err(e)))?;
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tickets WHERE workspace_id = ?1 AND plan_id = ?2",
            params![ws, plan_id],
            |r| r.get(0),
        )
        .map_err(|e| TicketError::Db(db_err(e)))?;
    if total > 0 && remaining == 0 {
        let updated = conn
            .execute(
                "UPDATE plans SET status = 'completed', updated_at = ?1
                  WHERE workspace_id = ?2 AND id = ?3 AND status = 'promoted'",
                params![now, ws, plan_id],
            )
            .map_err(|e| TicketError::Db(db_err(e)))?;
        if updated > 0 {
            audit(
                conn,
                "system",
                None,
                "plan.completed",
                Some(ws),
                Some("plan"),
                Some(plan_id),
                &serde_json::json!({ "total_tickets": total }).to_string(),
                now,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate, seed_dev_workspace};
    use crate::tickets::{DEFAULT_WORKSPACE, get_ticket, transition, try_claim};
    use mcp_studio_core::tickets::{Actor, FileOp, FileTarget, TicketCategory, TicketState};

    fn test_db() -> (std::path::PathBuf, Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-plans-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db = Db::open(&path).unwrap();
        migrate(&db, &path, &dir.join("b"), 1).unwrap();
        seed_dev_workspace(db.conn()).unwrap();
        (dir, db)
    }

    #[test]
    fn f12_plan_promote_atomic_approval_and_auto_complete() {
        let (dir, db) = test_db();
        let c = db.conn();
        let now = 10_000;

        let drafts = vec![
            DraftTicketSpec {
                ref_key: "T1".into(),
                milestone: Some("M1".into()),
                title: "Create jwt module".into(),
                description: "JWT helper".into(),
                ticket_type: Some(TicketCategory::Feature),
                files: vec![FileTarget {
                    op: FileOp::Create,
                    path: "src/jwt.rs".into(),
                    symbol: None,
                }],
                depends_on_keys: vec![],
                depends_on_tickets: vec![],
                knowledge_refs: vec![],
            },
            DraftTicketSpec {
                ref_key: "T2".into(),
                milestone: Some("M1".into()),
                title: "Wire router".into(),
                description: "Mount route".into(),
                ticket_type: Some(TicketCategory::Feature),
                files: vec![FileTarget {
                    op: FileOp::Update,
                    path: "src/router.rs".into(),
                    symbol: None,
                }],
                depends_on_keys: vec!["T1".into()],
                depends_on_tickets: vec![],
                knowledge_refs: vec![],
            },
        ];

        let plan = create_plan(
            c,
            DEFAULT_WORKSPACE,
            &NewPlan {
                title: "Sprint 1",
                goal: "Ship JWT auth",
                kind: PlanKind::Sprint,
                knowledge_refs_json: r#"[".knowledges/docs/prd.md"]"#,
                milestones_json: r#"[{"id":"M1","title":"Auth","exit_criteria":["tests green"]}]"#,
                draft_tickets_json: &serde_json::to_string(&drafts).unwrap(),
                created_by_agent: Some("agent-1"),
            },
            now,
        )
        .unwrap();
        assert_eq!(plan.status, "draft");

        // Approval required blocks promote until approved
        let err = promote_plan_atomic(
            c,
            DEFAULT_WORKSPACE,
            &plan.id,
            &drafts,
            &[".knowledges/docs/prd.md".into()],
            true,
            Some("agent-1"),
            now + 1,
        )
        .unwrap_err();
        assert!(matches!(err, PlanError::ApprovalRequired));

        let approved = approve_plan(c, DEFAULT_WORKSPACE, &plan.id, "operator", now + 2).unwrap();
        assert_eq!(approved.status, "ready");
        assert_eq!(approved.approved_by.as_deref(), Some("operator"));

        let (promoted_plan, promoted_tickets) = promote_plan_atomic(
            c,
            DEFAULT_WORKSPACE,
            &plan.id,
            &drafts,
            &[".knowledges/docs/prd.md".into()],
            true,
            Some("agent-1"),
            now + 3,
        )
        .unwrap();
        assert_eq!(promoted_plan.status, "promoted");
        assert_eq!(promoted_tickets.len(), 2);

        let t1_id = &promoted_tickets[0].ticket_id;
        let t2_id = &promoted_tickets[1].ticket_id;
        let t1 = get_ticket(c, DEFAULT_WORKSPACE, t1_id).unwrap().unwrap();
        assert_eq!(t1.plan_id.as_deref(), Some(plan.id.as_str()));
        assert_eq!(t1.milestone, "M1");

        // T2 is blocked by T1 dependency until T1 is done
        assert!(try_claim(c, DEFAULT_WORKSPACE, t2_id, "agent-2", now + 4, 30_000).is_err());

        // Complete T1 then T2 -> plan automatically transitions to `completed`
        for tid in [t1_id, t2_id] {
            try_claim(c, DEFAULT_WORKSPACE, tid, "agent-1", now + 5, 30_000).unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                tid,
                TicketState::InProgress,
                Actor::Agent,
                Some("agent-1"),
                "",
                now + 6,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                tid,
                TicketState::Review,
                Actor::Agent,
                Some("agent-1"),
                "",
                now + 7,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                tid,
                TicketState::Done,
                Actor::Agent,
                Some("agent-1"),
                "",
                now + 8,
            )
            .unwrap();
        }

        let done_plan = get_plan(c, DEFAULT_WORKSPACE, &plan.id).unwrap().unwrap();
        assert_eq!(done_plan.status, "completed");
        let prog = plan_progress(c, DEFAULT_WORKSPACE, &plan.id).unwrap();
        assert_eq!(prog.total_tickets, 2);
        assert_eq!(prog.done_tickets, 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn aud_perf_01_plan_progress_aggregates_and_list_plan_tickets_filters_sql() {
        let (dir, db) = test_db();
        let c = db.conn();
        let now = 20_000;

        let p1 = create_plan(
            c,
            DEFAULT_WORKSPACE,
            &NewPlan {
                title: "Plan A",
                goal: "Cover all buckets",
                kind: PlanKind::Sprint,
                knowledge_refs_json: "[]",
                milestones_json: "[]",
                draft_tickets_json: "[]",
                created_by_agent: Some("agent-1"),
            },
            now,
        )
        .unwrap();
        let p2 = create_plan(
            c,
            DEFAULT_WORKSPACE,
            &NewPlan {
                title: "Plan Empty",
                goal: "Zero tickets",
                kind: PlanKind::Sprint,
                knowledge_refs_json: "[]",
                milestones_json: "[]",
                draft_tickets_json: "[]",
                created_by_agent: Some("agent-1"),
            },
            now + 1,
        )
        .unwrap();
        let p3 = create_plan(
            c,
            DEFAULT_WORKSPACE,
            &NewPlan {
                title: "Plan Other",
                goal: "Separate tickets",
                kind: PlanKind::Sprint,
                knowledge_refs_json: "[]",
                milestones_json: "[]",
                draft_tickets_json: "[]",
                created_by_agent: Some("agent-1"),
            },
            now + 2,
        )
        .unwrap();

        let states = [
            "done",
            "open",
            "claimed",
            "in_progress",
            "review",
            "unfinished",
            "blocked",
            "cancelled",
            "pending",
        ];
        for (i, st) in states.iter().enumerate() {
            c.execute(
                "INSERT INTO tickets (id, workspace_id, plan_id, title, state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    format!("t-a-{i}"),
                    DEFAULT_WORKSPACE,
                    p1.id,
                    format!("Ticket {st}"),
                    st,
                    now + i as i64
                ],
            )
            .unwrap();
        }
        c.execute(
            "INSERT INTO tickets (id, workspace_id, plan_id, title, state, created_at, updated_at)
             VALUES ('t-other', ?1, ?2, 'Other plan ticket', 'open', ?3, ?3)",
            params![DEFAULT_WORKSPACE, p3.id, now + 100],
        )
        .unwrap();

        let prog1 = plan_progress(c, DEFAULT_WORKSPACE, &p1.id).unwrap();
        assert_eq!(prog1.total_tickets, 9);
        assert_eq!(prog1.done_tickets, 1);
        assert_eq!(prog1.open_tickets, 1);
        assert_eq!(prog1.active_tickets, 4);

        let prog2 = plan_progress(c, DEFAULT_WORKSPACE, &p2.id).unwrap();
        assert_eq!(prog2.total_tickets, 0);
        assert_eq!(prog2.done_tickets, 0);
        assert_eq!(prog2.open_tickets, 0);
        assert_eq!(prog2.active_tickets, 0);

        let map = plan_progress_by_workspace(c, DEFAULT_WORKSPACE).unwrap();
        assert_eq!(map.get(&p1.id).unwrap().total_tickets, 9);
        assert_eq!(map.get(&p1.id).unwrap().active_tickets, 4);
        assert_eq!(map.get(&p3.id).unwrap().total_tickets, 1);
        assert!(!map.contains_key(&p2.id));

        let p1_tickets = list_plan_tickets(c, DEFAULT_WORKSPACE, &p1.id).unwrap();
        assert_eq!(p1_tickets.len(), 9);
        assert!(
            p1_tickets
                .iter()
                .all(|t| t.plan_id.as_deref() == Some(&p1.id))
        );

        let p2_tickets = list_plan_tickets(c, DEFAULT_WORKSPACE, &p2.id).unwrap();
        assert!(p2_tickets.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn p1_corrupt_plan_json_and_status_fail_closed() {
        assert!(matches!(parse_milestones("{bad"), Err(DbError::Sql(_))));
        assert!(matches!(parse_draft_tickets("{bad"), Err(DbError::Sql(_))));
        assert_eq!(parse_milestones("[]").unwrap().len(), 0);
        assert_eq!(parse_draft_tickets("[]").unwrap().len(), 0);

        let (dir, db) = test_db();
        let c = db.conn();
        let now = 30_000;
        let plan = create_plan(
            c,
            DEFAULT_WORKSPACE,
            &NewPlan {
                title: "Corrupt Status Plan",
                goal: "Verify fail-closed status checks",
                kind: PlanKind::Sprint,
                knowledge_refs_json: "[]",
                milestones_json: "[]",
                draft_tickets_json: "[]",
                created_by_agent: Some("agent-1"),
            },
            now,
        )
        .unwrap();

        c.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        c.execute(
            "UPDATE plans SET status = 'corrupt' WHERE workspace_id = ?1 AND id = ?2",
            params![DEFAULT_WORKSPACE, plan.id],
        )
        .unwrap();
        c.execute_batch("PRAGMA ignore_check_constraints = OFF;")
            .unwrap();

        assert!(matches!(
            update_plan(
                c,
                DEFAULT_WORKSPACE,
                &plan.id,
                &UpdatePlan {
                    title: Some("New Title"),
                    goal: None,
                    kind: None,
                    knowledge_refs_json: None,
                    milestones_json: None,
                    draft_tickets_json: None,
                },
                Some("agent-1"),
                now + 1,
            ),
            Err(PlanError::Db(DbError::Sql(_)))
        ));
        assert!(matches!(
            approve_plan(c, DEFAULT_WORKSPACE, &plan.id, "operator", now + 2),
            Err(PlanError::Db(DbError::Sql(_)))
        ));
        assert!(matches!(
            reject_plan(
                c,
                DEFAULT_WORKSPACE,
                &plan.id,
                "operator",
                "bad status",
                now + 3,
            ),
            Err(PlanError::Db(DbError::Sql(_)))
        ));
        assert!(matches!(
            promote_plan_atomic(
                c,
                DEFAULT_WORKSPACE,
                &plan.id,
                &[],
                &[],
                false,
                Some("agent-1"),
                now + 4,
            ),
            Err(PlanError::Db(DbError::Sql(_)))
        ));

        std::fs::remove_dir_all(&dir).ok();
    }
}
