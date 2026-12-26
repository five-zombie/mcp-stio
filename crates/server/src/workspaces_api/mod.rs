//! Control Plane API for workspace CRUD, lifecycle, port fallback, clone,
//! and async operations (F4b: T-4.3–T-4.5, T-4.14; docs/control-plane-api.md §5.3).

use axum::http::StatusCode;
#[cfg(test)]
use axum::response::Response;
use serde_json::{Value, json};

#[cfg(test)]
use crate::control::now_ms;
use crate::control::{ApiError, audit_conn_target};
use crate::http::SharedState;
use mcp_studio_storage::operations::{self, Operation, OperationError};
#[cfg(test)]
use mcp_studio_storage::workspaces::NewWorkspace;
use mcp_studio_storage::workspaces::{self, Workspace, WorkspaceError, WorkspaceRuntime};

#[cfg(test)]
mod tests;

mod config_sync;
mod crud;
mod fs_browse;
mod lifecycle_ops;
mod orphan_dirs;

pub use config_sync::{
    ConfigSyncDiffEntry, WORKSPACE_CONFIG_FILENAME, WORKSPACE_CONFIG_FORMAT_VERSION,
    WorkspaceConfigFile, WorkspaceGatesConfig, apply_workspace_config_from_disk,
    build_workspace_config_file, compute_config_sync_diff, export_workspace_config_to_disk,
    read_workspace_config_from_disk, resolve_workspace_config_file_path,
    workspaces_config_sync_apply, workspaces_config_sync_diff, workspaces_config_sync_export,
};
pub use crud::{
    CloneWorkspaceBody, CreateWorkspaceBody, DeleteWorkspaceBody, DetectStackBody,
    ImportBundleBody, PatchWorkspaceBody, WorkspaceGatesPatch, contains_forbidden_secret_key,
    fs_detect_stack, workspace_templates_list, workspaces_clone, workspaces_create,
    workspaces_delete, workspaces_export, workspaces_get, workspaces_import_bundle,
    workspaces_patch, workspaces_portable_bundle,
};
pub use fs_browse::{
    FsBootstrapBody, FsBrowseQuery, FsMkdirBody, fs_bootstrap, fs_browse, fs_mkdir,
};
#[cfg(test)]
use fs_browse::{browse_dirs, create_project_dir_in_trusted_root};
pub use lifecycle_ops::{
    ListOpsQuery, PortCheckBody, RestartActionBody, StartActionBody, action_reload, action_restart,
    action_start, action_stop, operations_get, operations_list, workspace_port_check,
    workspace_status,
};
pub use orphan_dirs::{
    DeleteOrphanDirBody, OrphanDirEntry, workspaces_orphan_dirs_delete, workspaces_orphan_dirs_list,
};

pub(super) fn map_ws_err(e: WorkspaceError) -> ApiError {
    match e {
        WorkspaceError::InvalidSlug => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid workspace slug (lowercase letters, digits, hyphens)",
        ),
        WorkspaceError::InvalidTitle => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "workspace name must be at least 5 characters",
        ),
        WorkspaceError::ReservedTitle => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reserved_name",
            "workspace name is reserved and not allowed (mcp, mpc, pcm, mpc-studio, mcp-studio, mcp studio, studio mcp, stio mcp, mcp stio)",
        ),
        WorkspaceError::InvalidPort => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "workspace port must be in range 1024..65535",
        ),
        WorkspaceError::InvalidAuthMode => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth_mode must be bearer, oauth, or none",
        ),
        WorkspaceError::InsecureAuthNone => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "insecure_config",
            "auth_mode 'none' is only allowed on loopback host",
        ),
        WorkspaceError::InvalidSymbolSource => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "symbol_source must be auto, knl-view, lsp, or treesitter",
        ),
        WorkspaceError::InvalidKnowledgeDir => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "knowledge_dir must be a safe relative subfolder (default '.knowledges', dot-prefixed recommended) and cannot be root, absolute, or reserved (.git, .github, .vscode, .idea, .venv, node_modules, target, .knl-data)",
        ),
        WorkspaceError::InvalidToolListMode => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "tool_list_mode must be grouped or flat",
        ),
        WorkspaceError::InvalidJson => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid JSON config format",
        ),
        WorkspaceError::DuplicateSlug => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_slug",
            "workspace slug already in use",
        ),
        WorkspaceError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
        }
        WorkspaceError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "workspace database error",
        ),
    }
}

pub(super) fn map_op_err(e: OperationError) -> ApiError {
    match e {
        OperationError::Busy(_) => ApiError::new(
            StatusCode::CONFLICT,
            "workspace_busy",
            "workspace is running another operation",
        ),
        OperationError::InvalidState => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "operation not in a valid state",
        ),
        OperationError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "operation not found")
        }
        OperationError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "operation database error",
        ),
    }
}

pub(super) fn runtime_json(rt: Option<&WorkspaceRuntime>) -> Value {
    match rt {
        Some(r) => json!({
            "status": r.status,
            "actual_port": r.actual_port,
            "pid": r.pid,
            "started_at": r.started_at,
            "last_error": r.last_error,
            "updated_at": r.updated_at,
        }),
        None => json!({
            "status": "stopped",
            "actual_port": null,
            "pid": null,
            "started_at": null,
            "last_error": null,
            "updated_at": 0,
        }),
    }
}

/// Read the unified workspace quality gates from `<knowledge_dir>/workspace-gates.json`
/// (with read-only fallback to `<knowledge_dir>/project-profile.md` for legacy workspaces).
/// Returns defaults with `Some(warning)` on corrupt files so Settings remain inspectable.
pub fn read_workspace_gates(
    project_dir: &str,
    knowledge_dir: &str,
) -> (mcp_studio_core::profile::WorkspaceGates, Option<String>) {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return (mcp_studio_core::profile::WorkspaceGates::default(), None);
    }
    match crate::knowledges::read_effective_workspace_gates_in(
        std::path::Path::new(trimmed),
        knowledge_dir,
    ) {
        Ok(gates) => (gates, None),
        Err(e) => (mcp_studio_core::profile::WorkspaceGates::default(), Some(e)),
    }
}

/// Read the effective workspace `srp_gate_mode` (`T-43.7`, zero DB migration).
/// Returns `(Balanced, Some(warning))` on corrupt gate/profile files so Settings remain inspectable.
pub fn read_workspace_srp_gate_mode(
    project_dir: &str,
    knowledge_dir: &str,
) -> (mcp_studio_core::srp::SrpGateMode, Option<String>) {
    let (gates, warn) = read_workspace_gates(project_dir, knowledge_dir);
    (gates.srp_gate, warn)
}

/// Persist validated [`mcp_studio_core::profile::WorkspaceGates`] updates atomically to
/// `<knowledge_dir>/workspace-gates.json` without creating or modifying `project-profile.md`,
/// returning `(prev_gates, next_gates)` for `workspace.gates_updated` auditing.
pub(super) fn persist_workspace_gates(
    project_dir: &str,
    knowledge_dir: &str,
    apply_fn: impl FnOnce(&mut mcp_studio_core::profile::WorkspaceGates),
    _now: i64,
) -> Result<
    (
        mcp_studio_core::profile::WorkspaceGates,
        mcp_studio_core::profile::WorkspaceGates,
    ),
    ApiError,
> {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_project_dir",
            "workspace project_dir must be configured before changing workspace gates",
        ));
    }
    let dir = std::path::Path::new(trimmed);
    let prev = crate::knowledges::read_effective_workspace_gates_in(dir, knowledge_dir)
        .map_err(|e| ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_profile", e))?;
    let mut next = prev;
    apply_fn(&mut next);
    crate::knowledges::write_workspace_gates_in(dir, knowledge_dir, &next)
        .map_err(|e| ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_profile", e))?;
    Ok((prev, next))
}

pub(super) fn workspace_detail_json(
    state: &SharedState,
    ws: &Workspace,
    rt: Option<&WorkspaceRuntime>,
) -> Value {
    // Render workspace details even when `ignored_paths_json` is corrupt so the operator
    // can still open Settings and repair it; surface the corruption explicitly and count it.
    let (ignored, ignored_paths_corrupt, ignored_paths_warning) = match state
        .runtime
        .parse_workspace_ignored_paths(&ws.ignored_paths_json)
    {
        Ok(v) => (v, false, Value::Null),
        Err(e) => {
            state.control.logger.warn(
                "corrupt workspace ignored_paths_json",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &e.message),
                ],
            );
            (Vec::new(), true, Value::String(e.message))
        }
    };
    let (project_dir_configured, project_dir_trusted, project_dir_trust_error) =
        match crate::raw_assets_api::resolve_raw_assets_project_dir(
            &ws.project_dir,
            &state.runtime.trusted_dir_projects,
        ) {
            Ok(_) => (true, true, Value::Null),
            Err(crate::raw_assets_api::RawAssetsDirError::Unconfigured) => {
                (false, false, Value::Null)
            }
            Err(
                crate::raw_assets_api::RawAssetsDirError::Untrusted(msg)
                | crate::raw_assets_api::RawAssetsDirError::Invalid(msg),
            ) => (true, false, Value::String(msg)),
        };
    let (ws_gates, srp_gate_warning) = read_workspace_gates(&ws.project_dir, &ws.knowledge_dir);
    let (extra_raw_extensions, raw_assets_config_warning) = if ws.project_dir.trim().is_empty() {
        (Vec::new(), None)
    } else {
        match crate::raw_assets::load_extra_raw_extensions(
            std::path::Path::new(ws.project_dir.trim()),
            &ws.knowledge_dir,
        ) {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        }
    };
    let git_identity = crate::git_ops::read_workspace_git_identity(
        &ws.project_dir,
        project_dir_trusted,
        project_dir_trust_error.as_str(),
    );
    let disabled_primary_gates = ws_gates.disabled_primary_gates();
    let status = rt.map(|r| r.status.as_str()).unwrap_or("stopped");
    let actual_port = rt.and_then(|r| r.actual_port);
    json!({
        "id": ws.id,
        "slug": ws.slug,
        "title": ws.title,
        "description": ws.description,
        "project_dir": ws.project_dir,
        "project_dir_configured": project_dir_configured,
        "project_dir_trusted": project_dir_trusted,
        "project_dir_trust_error": project_dir_trust_error,
        "host": ws.host,
        "preferred_port": ws.preferred_port,
        "actual_port": actual_port,
        "status": status,
        "mcp_name": ws.mcp_name,
        "mcp_version": ws.mcp_version,
        "mcp_instructions": ws.mcp_instructions,
        "auth_mode": ws.auth_mode,
        "enabled": ws.enabled,
        "auto_start": ws.auto_start,
        "maintenance": ws.maintenance,
        "symbol_source": ws.symbol_source,
        "require_plan_approval": ws.require_plan_approval,
        "knowledge_dir": ws.knowledge_dir,
        "knowledge_dir_warning": workspaces::knowledge_dir_warning(&ws.knowledge_dir),
        "tool_list_mode": ws.tool_list_mode,
        "srp_gate_mode": ws_gates.srp_gate.as_str(),
        "gates": ws_gates,
        "disabled_primary_gates": disabled_primary_gates,
        "hard_locked_invariants": mcp_studio_core::profile::HARD_LOCKED_WORKSPACE_INVARIANTS,
        "srp_gate_warning": srp_gate_warning,
        "tool_list_counts": {
            "groups": crate::tools::groups::TOOL_GROUPS.len(),
            "grouped": crate::tools::groups::TOOL_GROUPS.len()
                + crate::tools::groups::UNGROUPED_TOOLS.len(),
            "flat": crate::tools::TOOLS.len(),
        },
        "ignored_paths": ignored,
        "ignored_paths_corrupt": ignored_paths_corrupt,
        "ignored_paths_warning": ignored_paths_warning,
        "extra_raw_extensions": extra_raw_extensions,
        "raw_assets_config_warning": raw_assets_config_warning,
        "git_identity": git_identity,
        "runtime": runtime_json(rt),
        "created_at": ws.created_at,
        "updated_at": ws.updated_at,
    })
}

pub(super) fn op_json(op: &Operation) -> Value {
    json!({
        "id": op.id,
        "operation_id": op.id,
        "workspace_id": op.workspace_id,
        "kind": op.kind,
        "state": op.state,
        "error_code": op.error_code,
        "error_message": op.error_message,
        "created_at": op.created_at,
        "updated_at": op.updated_at,
        "finished_at": op.finished_at,
    })
}

// ---------------------------------------------------------------- CRUD

// ---------------------------------------------------------------- helpers

pub(super) fn ensure_workspace_exists(
    state: &SharedState,
    id: &str,
) -> Result<Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    workspaces::get(conn.conn(), id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))
}

pub(super) fn enqueue_op(
    state: &SharedState,
    ws_id: &str,
    kind: &str,
    now: i64,
) -> Result<Operation, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    operations::enqueue(conn.conn(), Some(ws_id), kind, now).map_err(map_op_err)
}

pub(super) fn mark_op_running(state: &SharedState, op_id: &str, now: i64) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = operations::mark_running(conn.conn(), op_id, now) {
        state.control.logger.warn(
            "failed to mark operation running",
            &[crate::logging::field("error", &e.to_string())],
        );
    }
}

pub(super) fn finish_op(
    state: &SharedState,
    op_id: &str,
    op_state: &str,
    code: Option<&str>,
    msg: Option<&str>,
    now: i64,
) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = operations::mark_finished(conn.conn(), op_id, op_state, code, msg, now) {
        state.control.logger.warn(
            "failed to mark operation finished",
            &[crate::logging::field("error", &e.to_string())],
        );
    }
}

pub(super) fn write_ws_audit(
    state: &SharedState,
    user_id: i64,
    workspace_id: &str,
    action: &str,
    now: i64,
) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let uid = user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        conn.conn(),
        "user",
        Some(&uid),
        action,
        Some("workspace"),
        Some(workspace_id),
        now,
    );
}

// ---------------------------------------------------------------- fs browse
