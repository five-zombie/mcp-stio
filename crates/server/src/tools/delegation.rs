//! Per-session capability delegation checks and LSP execution gating.

use std::sync::atomic::Ordering;

use mcp_studio_core::queue::ToolFailure;

use super::ToolRuntime;

/// True when the tool or workspace mode triggers external LSP sidecar execution.
pub fn requires_lsp_exec_delegation(tool: &str, symbol_source_mode: Option<&str>) -> bool {
    if matches!(tool, "symbol.hover" | "symbol.workspace_symbols") {
        return true;
    }
    symbol_source_mode.is_some_and(|m| m.eq_ignore_ascii_case("lsp"))
        && matches!(
            tool,
            "ticket.create"
                | "ticket.request"
                | "ticket.approve_request"
                | "plan.validate"
                | "plan.promote"
                | "buffer.commit"
                | "symbol.list"
                | "symbol.find"
                | "symbol.references"
                | "symbol.replace"
                | "symbol.insert_before"
                | "symbol.insert_after"
                | "symbol.rename"
                | "symbol.delete"
        )
}

/// Outcome error for [`ToolRuntime::check_workspace_quota`], distinguishing quota exhaustion from DB failure (`T-SH.4`).
#[derive(Debug)]
pub enum QuotaCheckError {
    Exceeded(mcp_studio_core::policy::QuotaViolation),
    Db(ToolFailure),
}

pub(crate) fn can_knowledge_write_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> Result<bool, ToolFailure> {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_knowledge_write_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .map_err(|e| {
                ToolFailure::new(
                    "db_error",
                    format!("failed to check knowledge.write delegation: {e}"),
                )
            })
        }
        _ => Ok(false),
    }
}

pub(crate) fn can_ticket_create_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> Result<bool, ToolFailure> {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_ticket_create_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .map_err(|e| {
                ToolFailure::new(
                    "db_error",
                    format!("failed to check ticket.create delegation: {e}"),
                )
            })
        }
        _ => Ok(false),
    }
}

pub(crate) fn can_exec_lsp_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    now: i64,
) -> Result<bool, ToolFailure> {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => {
            mcp_studio_storage::mcp_sessions::has_lsp_exec_delegate(
                conn,
                workspace_id,
                sid.trim(),
                now,
            )
            .map_err(|e| {
                ToolFailure::new(
                    "db_error",
                    format!("failed to check lsp_exec delegation: {e}"),
                )
            })
        }
        _ => Ok(false),
    }
}

/// Gate optional `symbol_source = "auto"` LSP sidecars under memory pressure (`D48`) while
/// preserving explicit `symbol_source = "lsp"` for sessions with `lsp_exec` delegation (`D44`, `K-LSP-05`).
/// Build a symbol resolver for manifest target validation that avoids cold-starting an LSP
/// sidecar in `Auto` mode (reusing an already-warm session when permitted), while keeping
/// explicit `Lsp` mode enabled for delegated sessions (`D44`, `T-SH.9`).
pub(super) fn manifest_symbol_resolver(
    mode: mcp_studio_ast_engine::SymbolSourceMode,
    dir: &std::path::Path,
    rel_path: &str,
    lsp_allowed: bool,
) -> mcp_studio_ast_engine::CompositeSymbolSource {
    let resolver = mcp_studio_ast_engine::CompositeSymbolSource::new(mode, dir)
        .with_lsp_allowed(lsp_allowed)
        .with_file_path(rel_path);
    let use_lsp = lsp_allowed
        && (matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Lsp) || resolver.is_lsp_warm());
    resolver.with_lsp_allowed(use_lsp)
}

pub(crate) fn effective_lsp_allowed_conn(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    session_id: Option<&str>,
    mode: mcp_studio_ast_engine::SymbolSourceMode,
    pressure: mcp_studio_core::resources::PressureLevel,
    now: i64,
) -> Result<bool, ToolFailure> {
    if matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Auto)
        && !pressure.allow_auto_lsp_sidecar()
    {
        return Ok(false);
    }
    can_exec_lsp_conn(conn, workspace_id, session_id, now)
}

impl ToolRuntime {
    pub fn can_exec_lsp(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<bool, ToolFailure> {
        match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_exec_lsp_conn(conn.conn(), workspace_id, Some(sid), now).inspect_err(|_| {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                })
            }
            _ => Ok(false),
        }
    }

    /// Pressure-aware LSP sidecar gate: restricts only `SymbolSourceMode::Auto` via
    /// [`PressureLevel::allow_auto_lsp_sidecar`] and leaves explicit `SymbolSourceMode::Lsp`
    /// active for delegated sessions (`K-LSP-05`).
    pub(crate) fn effective_lsp_allowed(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        mode: mcp_studio_ast_engine::SymbolSourceMode,
        now: i64,
    ) -> Result<bool, ToolFailure> {
        if matches!(mode, mcp_studio_ast_engine::SymbolSourceMode::Auto)
            && !self.governor.level().allow_auto_lsp_sidecar()
        {
            return Ok(false);
        }
        self.can_exec_lsp(workspace_id, session_id, now)
    }

    pub fn require_lsp_exec_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        if !self.can_exec_lsp(workspace_id, session_id, now)? {
            return Err(ToolFailure::new(
                "lsp_not_delegated",
                "session does not have lsp_exec delegation (required for LSP execution); grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
        Ok(())
    }

    pub(super) fn require_knowledge_write_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let delegated = match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_knowledge_write_conn(conn.conn(), workspace_id, Some(sid), now).inspect_err(
                    |_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    },
                )?
            }
            _ => false,
        };
        if !delegated {
            return Err(ToolFailure::new(
                "knowledge_write_not_delegated",
                "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
        Ok(())
    }

    pub(super) fn require_ticket_create_delegation(
        &self,
        workspace_id: &str,
        session_id: Option<&str>,
        now: i64,
    ) -> Result<(), ToolFailure> {
        let delegated = match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                let conn = mcp_studio_core::lock(&self.db);
                can_ticket_create_conn(conn.conn(), workspace_id, Some(sid), now).inspect_err(
                    |_| {
                        self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                    },
                )?
            }
            _ => false,
        };
        if !delegated {
            return Err(ToolFailure::new(
                "ticket_create_not_delegated",
                "session does not have ticket.create delegation (required for ticket.create/delete/freeze and plan.create/update/promote); grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
        Ok(())
    }
}
