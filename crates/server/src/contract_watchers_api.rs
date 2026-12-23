//! Control Plane API for Cross-Workspace Contract Change Watchers (Phase 35: T-35.1).
//!
//! Security boundary (D21):
//! - Only an authenticated Control Plane operator (session cookie + CSRF token) can
//!   create, modify, or delete contract watcher subscriptions.
//! - Baseline hash computation resolves `target_path` strictly inside the provider's
//!   `project_dir` via `resolve_safe_path` (anti-traversal, anti-symlink escape, respects
//!   `ignored_paths`) and performs disk I/O outside the SQLite lock.
//! - Never grants cross-workspace write access.

use std::path::Path;

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_storage::contract_watchers::{
    self as cw_repo, ContractChangeEvent, ContractSubscription, ContractSubscriptionPatch,
    ContractWatcherError, NewContractSubscription, WATCH_KIND_FILE, WATCH_KIND_SYMBOL,
};
use mcp_studio_storage::workspaces as ws_repo;

fn map_cw_err(e: ContractWatcherError) -> ApiError {
    match e {
        ContractWatcherError::SameWorkspace => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "same_workspace",
            "consumer and provider workspaces must be different",
        ),
        ContractWatcherError::InvalidWatchKind(k) => ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_watch_kind",
            format!("invalid watch_kind '{k}' (expected 'symbol' or 'file')"),
        ),
        ContractWatcherError::InvalidTargetPath(m) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_target_path", m)
        }
        ContractWatcherError::InvalidTargetSymbol(m) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_target_symbol", m)
        }
        ContractWatcherError::Duplicate => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_subscription",
            "an identical contract watcher subscription already exists",
        ),
        ContractWatcherError::NotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "contract watcher subscription not found",
        ),
        ContractWatcherError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            "database error",
        ),
    }
}

/// Deterministic contract hash computation from file bytes (shared by T-35.1 baseline & T-35.2 commit hook).
///
/// - `watch_kind == "file"`: SHA-256 hex digest of raw UTF-8 file bytes.
/// - `watch_kind == "symbol"`: `public_contract_hash_detail_in` via `tree-sitter` for supported
///   languages (`public:<hash>`, `non_public`, `not_found`, or `unsupported_language`).
pub fn compute_contract_hash_from_content(
    watch_kind: &str,
    target_path: &str,
    target_symbol: &str,
    content: &str,
) -> String {
    if watch_kind == WATCH_KIND_FILE {
        return format!(
            "file:{}",
            mcp_studio_core::editor::diff::sha256_bytes(content.as_bytes())
        );
    }
    let Some(lang) = mcp_studio_ast_engine::AstLanguage::from_path(target_path) else {
        return "unsupported_language".to_string();
    };
    match mcp_studio_ast_engine::public_contract_hash_detail_in(content, target_symbol, lang) {
        Ok(mcp_studio_ast_engine::ContractHash::Public(h)) => format!("public:{h}"),
        Ok(mcp_studio_ast_engine::ContractHash::NonPublic) => "non_public".to_string(),
        Ok(mcp_studio_ast_engine::ContractHash::NotFound) => "not_found".to_string(),
        Err(_) => "parse_error".to_string(),
    }
}

/// Read-only baseline hash calculation inside `provider_project_dir` (never holds SQLite lock).
fn compute_baseline_hash(
    provider_project_dir: Option<&str>,
    provider_ignored_paths: &[String],
    watch_kind: &str,
    target_path: &str,
    target_symbol: &str,
) -> Result<String, ApiError> {
    let Some(dir_str) = provider_project_dir.filter(|s| !s.trim().is_empty()) else {
        return Ok("missing_file".to_string());
    };
    let root = Path::new(dir_str);
    if !root.is_dir() {
        return Ok("missing_file".to_string());
    }
    let resolved = mcp_studio_core::policy::resolve_safe_path(
        root,
        target_path,
        provider_ignored_paths,
        false,
        &[],
    )
    .map_err(|e| {
        ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_target_path",
            format!("provider path rejected by policy: {e}"),
        )
    })?;
    match std::fs::read_to_string(&resolved) {
        Ok(content) => Ok(compute_contract_hash_from_content(
            watch_kind,
            target_path,
            target_symbol,
            &content,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok("missing_file".to_string()),
        Err(e) => Err(ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unreadable_target_path",
            format!("failed to read provider target file: {e}"),
        )),
    }
}

fn subscription_json(
    sub: &ContractSubscription,
    provider_slug: Option<&str>,
    provider_title: Option<&str>,
) -> Value {
    json!({
        "id": sub.id,
        "consumer_workspace_id": sub.consumer_workspace_id,
        "provider_workspace_id": sub.provider_workspace_id,
        "provider_slug": provider_slug,
        "provider_title": provider_title,
        "watch_kind": sub.watch_kind,
        "target_path": sub.target_path,
        "target_symbol": sub.target_symbol,
        "last_known_hash": sub.last_known_hash,
        "auto_request_ticket": sub.auto_request_ticket,
        "enabled": sub.enabled,
        "created_at": sub.created_at,
        "updated_at": sub.updated_at,
        "last_changed_at": sub.last_changed_at,
    })
}

fn event_json(ev: &ContractChangeEvent) -> Value {
    json!({
        "id": ev.id,
        "subscription_id": ev.subscription_id,
        "consumer_workspace_id": ev.consumer_workspace_id,
        "provider_workspace_id": ev.provider_workspace_id,
        "watch_kind": ev.watch_kind,
        "target_path": ev.target_path,
        "target_symbol": ev.target_symbol,
        "previous_hash": ev.previous_hash,
        "new_hash": ev.new_hash,
        "created_ticket_id": ev.created_ticket_id,
        "state": ev.state,
        "created_at": ev.created_at,
    })
}

#[derive(Deserialize)]
pub struct CreateContractWatcherBody {
    pub provider_workspace_id: String,
    pub watch_kind: String,
    pub target_path: String,
    #[serde(default)]
    pub target_symbol: String,
    #[serde(default)]
    pub auto_request_ticket: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct PatchContractWatcherBody {
    #[serde(default)]
    pub auto_request_ticket: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `GET /api/v1/workspaces/{id}/contract-watchers` — list consumer workspace's contract
/// watcher subscriptions and recent change events.
pub async fn contract_watchers_list(
    State(state): State<SharedState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;

    let (subs_json, events_json) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let Some(_consumer) = ws_repo::get(conn.conn(), &id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "workspace_not_found",
                "workspace not found",
            ));
        };
        let all_ws = ws_repo::list(conn.conn()).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?;
        let subs = cw_repo::list_for_consumer(conn.conn(), &id).map_err(map_cw_err)?;
        let events =
            cw_repo::list_recent_events_for_consumer(conn.conn(), &id, 50).map_err(map_cw_err)?;
        let subs_json: Vec<Value> = subs
            .iter()
            .map(|s| {
                let p = all_ws.iter().find(|w| w.id == s.provider_workspace_id);
                subscription_json(s, p.map(|w| w.slug.as_str()), p.map(|w| w.title.as_str()))
            })
            .collect();
        let events_json: Vec<Value> = events.iter().map(event_json).collect();
        (subs_json, events_json)
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": id,
                "subscriptions": subs_json,
                "events": events_json,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/contract-watchers` — create a cross-workspace contract watcher.
pub async fn contract_watchers_create(
    State(state): State<SharedState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateContractWatcherBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let provider_id = body.provider_workspace_id.trim().to_string();
    if provider_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_provider",
            "provider_workspace_id is required",
        ));
    }
    if provider_id == id {
        return Err(map_cw_err(ContractWatcherError::SameWorkspace));
    }
    let (watch_kind, target_path, target_symbol) =
        cw_repo::normalize_watch_target(&body.watch_kind, &body.target_path, &body.target_symbol)
            .map_err(map_cw_err)?;

    // Fetch workspace records under short DB lock, then release before disk I/O.
    let (provider_slug, provider_title, provider_dir, provider_ignored) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let Some(_consumer) = ws_repo::get(conn.conn(), &id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "workspace_not_found",
                "consumer workspace not found",
            ));
        };
        let Some(provider) = ws_repo::get(conn.conn(), &provider_id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "database error",
            )
        })?
        else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "provider_workspace_not_found",
                "provider workspace not found",
            ));
        };
        let ignored = state
            .runtime
            .parse_workspace_ignored_paths(&provider.ignored_paths_json)
            .map_err(|f| {
                ApiError::owned(StatusCode::INTERNAL_SERVER_ERROR, "db_error", f.message)
            })?;
        (provider.slug, provider.title, provider.project_dir, ignored)
    };

    if watch_kind == WATCH_KIND_SYMBOL
        && mcp_studio_ast_engine::AstLanguage::from_path(&target_path).is_none()
    {
        return Err(ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_symbol_language",
            format!(
                "target_path '{target_path}' is not a supported AST language for symbol watching; use watch_kind='file' instead"
            ),
        ));
    }

    let baseline_hash = compute_baseline_hash(
        Some(provider_dir.as_str()),
        &provider_ignored,
        &watch_kind,
        &target_path,
        &target_symbol,
    )?;

    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let sub = cw_repo::create_subscription(
            conn.conn(),
            &NewContractSubscription {
                consumer_workspace_id: &id,
                provider_workspace_id: &provider_id,
                watch_kind: &watch_kind,
                target_path: &target_path,
                target_symbol: &target_symbol,
                last_known_hash: &baseline_hash,
                auto_request_ticket: body.auto_request_ticket,
                enabled: body.enabled,
            },
            now,
        )
        .map_err(map_cw_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.contract_watcher.create",
            Some("workspace"),
            Some(&id),
            now,
        );
        sub
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": subscription_json(
                &created,
                Some(&provider_slug),
                Some(&provider_title),
            )
        })),
    )
        .into_response())
}

/// `PATCH /api/v1/workspaces/{id}/contract-watchers/{sub_id}` — toggle `enabled` / `auto_request_ticket`.
pub async fn contract_watchers_patch(
    State(state): State<SharedState>,
    AxumPath((id, sub_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PatchContractWatcherBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (updated, provider_slug, provider_title) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let sub = cw_repo::update_subscription(
            conn.conn(),
            &id,
            &sub_id,
            &ContractSubscriptionPatch {
                auto_request_ticket: body.auto_request_ticket,
                enabled: body.enabled,
            },
            now,
        )
        .map_err(map_cw_err)?;
        let provider = ws_repo::get(conn.conn(), &sub.provider_workspace_id).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to query provider workspace for contract watcher update",
                &[
                    crate::logging::field("provider_workspace_id", &sub.provider_workspace_id),
                    crate::logging::field("error", &e.to_string()),
                ],
            );
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to query provider workspace",
            )
        })?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.contract_watcher.update",
            Some("workspace"),
            Some(&id),
            now,
        );
        (
            sub,
            provider.as_ref().map(|w| w.slug.clone()),
            provider.as_ref().map(|w| w.title.clone()),
        )
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": subscription_json(
                &updated,
                provider_slug.as_deref(),
                provider_title.as_deref(),
            )
        })),
    )
        .into_response())
}

/// `DELETE /api/v1/workspaces/{id}/contract-watchers/{sub_id}` — remove a contract watcher subscription.
pub async fn contract_watchers_delete(
    State(state): State<SharedState>,
    AxumPath((id, sub_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let deleted =
            cw_repo::delete_subscription(conn.conn(), &id, &sub_id).map_err(map_cw_err)?;
        if !deleted {
            return Err(map_cw_err(ContractWatcherError::NotFound));
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.contract_watcher.delete",
            Some("workspace"),
            Some(&id),
            now,
        );
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": id,
                "subscription_id": sub_id,
                "deleted": true,
            }
        })),
    )
        .into_response())
}

/// Post-`buffer.commit` non-blocking contract change evaluator (Phase 35: T-35.2).
///
/// Lock & isolation discipline:
/// 1. Short DB lock to load enabled subscriptions matching `(provider_workspace_id, path)`.
/// 2. Release DB lock before reading committed files on disk and running `tree-sitter`
///    `public_contract_hash_detail_in` / SHA-256 comparison.
/// 3. Deduplicates internal refactors (`new_hash == last_known_hash` -> no event, no ticket).
/// 4. On hash change, persists `workspace_contract_events`, writes `audit_log`, optionally
///    creates a `requested` ticket in the **consumer** workspace with read-only references
///    (D21 zero cross-workspace write preserved), and emits SSE + webhook via `ToolRuntime`.
pub fn evaluate_provider_commit(
    runtime: &crate::tools::ToolRuntime,
    provider_workspace_id: &str,
    provider_project_dir: &Path,
    committed_paths: &[(String, bool)],
    now: i64,
) -> Vec<Value> {
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    if committed_paths.is_empty() {
        return Vec::new();
    }

    // 1. Short DB lock: look up provider metadata and matching enabled subscriptions.
    let (provider_slug, provider_ignored, matched_subs) = {
        let conn = mcp_studio_core::lock(&runtime.db);
        let provider_opt = match ws_repo::get(conn.conn(), provider_workspace_id) {
            Ok(opt) => opt,
            Err(e) => {
                runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "skipping contract watcher evaluation: failed to query provider workspace",
                        "provider_workspace_id": provider_workspace_id,
                        "error": e.to_string(),
                    })
                );
                return Vec::new();
            }
        };
        let Some(provider) = provider_opt else {
            return Vec::new();
        };
        let ignored = match runtime.parse_workspace_ignored_paths(&provider.ignored_paths_json) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "skipping contract watcher evaluation: corrupt provider ignored_paths_json",
                        "provider_workspace_id": provider_workspace_id,
                        "error": e.message,
                    })
                );
                return Vec::new();
            }
        };
        let mut matched: Vec<(ContractSubscription, bool)> = Vec::new();
        for (path, is_deleted) in committed_paths {
            if let Ok(subs) =
                cw_repo::list_enabled_for_provider_path(conn.conn(), provider_workspace_id, path)
            {
                for sub in subs {
                    matched.push((sub, *is_deleted));
                }
            }
        }
        (provider.slug, ignored, matched)
    };

    if matched_subs.is_empty() {
        return Vec::new();
    }

    // 2. Outside DB lock: read each affected file at most once and compute new hashes.
    let mut file_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut changed: Vec<(ContractSubscription, String)> = Vec::new();

    for (sub, is_deleted) in matched_subs {
        let new_hash = if is_deleted {
            "deleted".to_string()
        } else {
            let content_opt = file_cache
                .entry(sub.target_path.clone())
                .or_insert_with(|| {
                    let resolved = mcp_studio_core::policy::resolve_safe_path(
                        provider_project_dir,
                        &sub.target_path,
                        &provider_ignored,
                        false,
                        &[],
                    )
                    .ok()?;
                    std::fs::read_to_string(resolved).ok()
                });
            match content_opt {
                Some(content) => compute_contract_hash_from_content(
                    &sub.watch_kind,
                    &sub.target_path,
                    &sub.target_symbol,
                    content,
                ),
                None => "missing_file".to_string(),
            }
        };

        // Deduplication: internal refactor leaving public contract hash unchanged emits nothing.
        if new_hash == sub.last_known_hash {
            continue;
        }
        changed.push((sub, new_hash));
    }

    if changed.is_empty() {
        return Vec::new();
    }

    // 3. Persist hash updates, optional consumer `requested` tickets, events & audit_log.
    let mut emitted: Vec<(String, Value)> = Vec::with_capacity(changed.len());
    {
        let conn = mcp_studio_core::lock(&runtime.db);
        for (sub, new_hash) in &changed {
            if let Err(e) = cw_repo::update_last_known_hash(conn.conn(), &sub.id, new_hash, now) {
                runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to update contract_watcher last_known_hash",
                        "subscription_id": sub.id,
                        "error": e.to_string(),
                    })
                );
                continue;
            }

            let target_label = if sub.target_symbol.is_empty() {
                sub.target_path.clone()
            } else {
                format!("{}::{}", sub.target_path, sub.target_symbol)
            };

            let created_ticket_id = if sub.auto_request_ticket {
                let title = format!("Upstream contract changed: {provider_slug} ({target_label})");
                let description = format!(
                    "Watched {kind} contract in provider workspace '{provider_slug}' ({provider_id}) changed at '{target_label}'.\n\
                     Previous hash: {prev}\n\
                     New hash: {next}\n\n\
                     Read-only cross-workspace reference (D21): inspect provider via read-only tools if permitted; never write to provider workspace.",
                    kind = sub.watch_kind,
                    provider_id = sub.provider_workspace_id,
                    prev = sub.last_known_hash,
                    next = new_hash,
                );
                let evidence = format!(
                    "provider={provider_slug}({}) path={} symbol={} prev={} new={}",
                    sub.provider_workspace_id,
                    sub.target_path,
                    sub.target_symbol,
                    sub.last_known_hash,
                    new_hash
                );
                match mcp_studio_storage::tickets::create_ticket_request(
                    conn.conn(),
                    &sub.consumer_workspace_id,
                    &mcp_studio_storage::tickets::TicketRequestInput {
                        title: &title,
                        description: &description,
                        ticket_type: mcp_studio_core::tickets::TicketCategory::Bugfix,
                        reason: "cross_workspace_contract_changed",
                        evidence: &evidence,
                        urgency: mcp_studio_core::tickets::RequestUrgency::Normal,
                        creator_session_id: "system:contract-watcher",
                        blocked_ticket_id: None,
                        files_json: "[]",
                        knowledge_refs_json: "[]",
                    },
                    now,
                ) {
                    Ok(t) => Some(t.id),
                    Err(e) => {
                        runtime
                            .metrics
                            .persist_errors
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "{}",
                            json!({
                                "level": "warn",
                                "msg": "failed to create auto-requested ticket for contract watcher",
                                "subscription_id": sub.id,
                                "consumer_workspace_id": sub.consumer_workspace_id,
                                "error": e.to_string(),
                            })
                        );
                        None
                    }
                }
            } else {
                None
            };

            let ev_row = match cw_repo::record_change_event(
                conn.conn(),
                &cw_repo::NewContractChangeEvent {
                    subscription_id: &sub.id,
                    consumer_workspace_id: &sub.consumer_workspace_id,
                    provider_workspace_id: &sub.provider_workspace_id,
                    watch_kind: &sub.watch_kind,
                    target_path: &sub.target_path,
                    target_symbol: &sub.target_symbol,
                    previous_hash: &sub.last_known_hash,
                    new_hash,
                    created_ticket_id: created_ticket_id.as_deref(),
                },
                now,
            ) {
                Ok(ev) => ev,
                Err(e) => {
                    runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "{}",
                        json!({
                            "level": "warn",
                            "msg": "failed to record workspace_contract_events row",
                            "subscription_id": sub.id,
                            "error": e.to_string(),
                        })
                    );
                    continue;
                }
            };

            let audit_meta = json!({
                "subscription_id": sub.id,
                "consumer_workspace_id": sub.consumer_workspace_id,
                "provider_workspace_id": sub.provider_workspace_id,
                "provider_slug": provider_slug,
                "watch_kind": sub.watch_kind,
                "target_path": sub.target_path,
                "target_symbol": sub.target_symbol,
                "previous_hash": sub.last_known_hash,
                "new_hash": new_hash,
                "created_ticket_id": created_ticket_id,
            })
            .to_string();
            if let Err(e) = mcp_studio_storage::accounts::insert_audit(
                conn.conn(),
                "system",
                Some("contract-watcher"),
                "contract.upstream_changed",
                Some("workspace"),
                Some(&sub.consumer_workspace_id),
                None,
                &audit_meta,
                now,
            ) {
                runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({
                        "level": "warn",
                        "msg": "failed to write audit_log for contract.upstream_changed",
                        "subscription_id": sub.id,
                        "error": e.to_string(),
                    })
                );
            }

            let payload = json!({
                "event": "contract.upstream_changed",
                "event_id": ev_row.id,
                "subscription_id": sub.id,
                "workspace_id": sub.consumer_workspace_id,
                "consumer_workspace_id": sub.consumer_workspace_id,
                "provider_workspace_id": sub.provider_workspace_id,
                "provider_slug": provider_slug,
                "watch_kind": sub.watch_kind,
                "target_path": sub.target_path,
                "target_symbol": sub.target_symbol,
                "previous_hash": sub.last_known_hash,
                "new_hash": new_hash,
                "created_ticket_id": created_ticket_id,
                "created_at": now,
            });
            emitted.push((sub.consumer_workspace_id.clone(), payload));
        }
    }

    // 4. Outside DB lock: emit SSE + webhooks for each changed subscription.
    let mut out = Vec::with_capacity(emitted.len());
    for (consumer_ws_id, payload) in emitted {
        runtime.emit_contract_change_event(&consumer_ws_id, payload.clone());
        out.push(payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::config::{Config, Level};
    use crate::control::{self, SESSION_COOKIE};
    use crate::http::build_state;
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;

    #[tokio::test]
    async fn t_debt_2_contract_watchers_create_and_evaluate_guard_corrupt_ignored_paths() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cw-tdebt2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let prov_dir = dir.join("provider");
        let cons_dir = dir.join("consumer");
        std::fs::create_dir_all(prov_dir.join("src")).unwrap();
        std::fs::create_dir_all(&cons_dir).unwrap();
        std::fs::write(prov_dir.join("src/api.rs"), "pub fn ping() -> i32 { 1 }\n").unwrap();

        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let (provider_id, consumer_id, cookie, csrf) = {
            let conn = db.conn();
            let mk_ws = |slug: &str, pdir: &Path| ws_repo::NewWorkspace {
                slug: slug.into(),
                title: slug.into(),
                description: String::new(),
                project_dir: pdir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: format!("mcp-{slug}"),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            };
            let provider = ws_repo::create(conn, &mk_ws("cw-prov-td2", &prov_dir), 10).unwrap();
            let consumer = ws_repo::create(conn, &mk_ws("cw-cons-td2", &cons_dir), 11).unwrap();
            conn.execute(
                "UPDATE workspace_http_policy SET ignored_paths_json = '{not-valid-json' WHERE workspace_id = ?1",
                rusqlite::params![provider.id],
            )
            .unwrap();
            let h = mcp_studio_storage::accounts::hash_password("pw-strong-cw-2026").unwrap();
            mcp_studio_storage::accounts::create_user(conn, "admin", "Admin", &h, 12).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                conn,
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (provider.id, consumer.id, format!("{SESSION_COOKIE}={t}"), c)
        };

        let rt = ToolRuntime::new(db, 60_000);
        let state = build_state(
            &Config::default(),
            &dir.to_string_lossy(),
            rt,
            Some("tok-cw"),
            Arc::new(Logger::new(Level::Error)),
        );
        let app = control::router(state.clone());

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{consumer_id}/contract-watchers"
                    ))
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "provider_workspace_id": provider_id,
                            "watch_kind": "symbol",
                            "target_path": "src/api.rs",
                            "target_symbol": "ping",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "db_error");
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|s| s.contains("ignored_paths_json")),
            "{body}"
        );
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            1
        );

        let emitted = evaluate_provider_commit(
            &state.runtime,
            &provider_id,
            &prov_dir,
            &[("src/api.rs".to_string(), false)],
            200,
        );
        assert!(emitted.is_empty());
        assert_eq!(
            state.runtime.metrics.persist_errors.load(Ordering::Relaxed),
            2
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn t_debt_3_contract_watchers_list_propagates_workspace_list_db_error() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cw-tdebt3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let (consumer_id, cookie) = {
            let conn = db.conn();
            let mk_ws = |slug: &str| ws_repo::NewWorkspace {
                slug: slug.into(),
                title: slug.into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: format!("mcp-{slug}"),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            };
            let consumer = ws_repo::create(conn, &mk_ws("cw-cons-td3"), 10).unwrap();
            let other = ws_repo::create(conn, &mk_ws("cw-other-td3"), 11).unwrap();
            // Corrupt a different workspace row so ws_repo::get(consumer) succeeds
            // while ws_repo::list() fails decoding `created_at` as i64.
            conn.execute(
                "UPDATE workspaces SET created_at = 'not-an-int' WHERE id = ?1",
                rusqlite::params![other.id],
            )
            .unwrap();
            let h = mcp_studio_storage::accounts::hash_password("pw-strong-cw3-2026").unwrap();
            mcp_studio_storage::accounts::create_user(conn, "admin", "Admin", &h, 12).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                conn,
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (consumer.id, format!("{SESSION_COOKIE}={t}"))
        };

        let rt = ToolRuntime::new(db, 60_000);
        let state = build_state(
            &Config::default(),
            &dir.to_string_lossy(),
            rt,
            Some("tok-cw3"),
            Arc::new(Logger::new(Level::Error)),
        );
        let app = control::router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{consumer_id}/contract-watchers"
                    ))
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "db_error");

        std::fs::remove_dir_all(&dir).ok();
    }
}
