//! Tool registry (T-1.1), admission + queue (T-1.2–T-1.4), ticket dispatcher
//! (T-1.5), live plan (T-1.9/D23), anti-livelock (T-1.10/D24), metrics (T-1.7).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::policy::ToolPolicy;
use mcp_studio_core::queue::{Queue, ToolFailure};
#[cfg(test)]
use mcp_studio_core::tickets as domain;
#[cfg(test)]
#[cfg(test)]
use mcp_studio_storage::tickets as repo;
#[cfg(test)]
use mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
use mcp_studio_storage::tickets::TicketError;

mod agent_support;
mod assets;
pub(crate) use assets::encode_base64_rfc4648;
mod batch;
mod catalog;
mod commands;
mod delegation;
mod dispatch;
mod disputes;
mod editor;
mod git;
pub mod groups;
mod janitor;
mod jobs;
mod knowledge_memory;
mod manifest;
mod metrics;
mod notices;
mod plans;
mod profile;
pub(crate) mod quota_counters;
mod readonly;
mod runtime_config;
pub(crate) mod sessions;
#[cfg(test)]
mod tests;
mod ticket_check;
mod ticket_lifecycle;
mod ticket_requests;
mod web;
mod workflow;
pub(crate) mod workspace_meta_cache;

pub type EscalatedEmergency = mcp_studio_storage::tickets::EscalatedEmergency;
pub type ControlReclaimHook =
    Arc<dyn Fn(mcp_studio_core::resources::PressureLevel, i64, bool) -> u64 + Send + Sync>;
pub type ContractEventHook = Arc<dyn Fn(&str, Value) + Send + Sync>;
pub type ControlEventHook = Arc<dyn Fn(&str, Value) + Send + Sync>;
pub type JanitorTickEvents = (u32, u32, Vec<EscalatedEmergency>);
pub type JanitorFullTick = (
    u32,
    u32,
    Vec<EscalatedEmergency>,
    Vec<mcp_studio_storage::disputes::DisputeTallyResult>,
);

#[cfg(test)]
pub use catalog::call_agent;
pub(crate) use catalog::session_id_property_schema;
use catalog::tool_json;
pub use catalog::{
    TOOLS, ToolDef, call_agent_in_workspace_with_session, requires_ticket_create_delegation,
    tools_list_json_filtered,
};

#[cfg(test)]
use delegation::can_exec_lsp_conn;
use delegation::manifest_symbol_resolver;
pub use delegation::{QuotaCheckError, requires_lsp_exec_delegation};
pub(crate) use delegation::{
    can_knowledge_write_conn, can_ticket_create_conn, effective_lsp_allowed_conn,
};

use jobs::{job_snapshot_json, map_job_err};
pub use manifest::truncate_utf8_chars;
use manifest::{
    build_reuse_candidates_json, check_ticket_create_srp_grab_bag, check_ticket_create_srp_scope,
    ensure_ticket_lock, load_effective_srp_config, load_effective_workspace_gates, path_in_scope,
    resolve_effective_file_targets, verify_ticket_holds_lock, workspace_knowledge_dir,
    workspace_project_dir,
};
pub(crate) use manifest::{normalize_ticket_knowledge_refs, validate_bugfix_manifest_targets};
#[cfg(test)]
pub use notices::pending_notices_for_workspace;
use notices::{notice_json, operator_note_json, ticket_owned_by};
pub use notices::{
    pending_notices_for_workspace_with_session, pending_operator_notes_for_workspace,
};
use ticket_check::ClaimPauseGuard;

pub use dispatch::BootReplaySummary;
pub(crate) use dispatch::ToolDispatchCtx;
pub use metrics::{Metrics, SrpModelMetrics, ToolStat, WorkspaceMetrics};
pub use workspace_meta_cache::WorkspaceMetaError;

/// Tool execution context (shared with queue workers).
pub struct ToolRuntime {
    pub db: Mutex<mcp_studio_storage::db::Db>,
    /// Optional read-only SQLite WAL connection pool for parallel read paths (`T-PERF.3.1`).
    pub read_pool: Option<Arc<mcp_studio_storage::read_pool::DbReadPool>>,
    pub metrics: Metrics,
    /// Per-workspace metrics so that workspaces A and B stay isolated (T-3.9).
    pub ws_metrics: Mutex<HashMap<String, WorkspaceMetrics>>,
    /// Per-workspace tool allowlist/denylist checked before the queue (T-3.8).
    pub tool_policies: Mutex<HashMap<String, ToolPolicy>>,
    /// Per-workspace command allowlist for `job.start` (default-deny).
    pub job_command_policies: Mutex<HashMap<String, mcp_studio_core::policy::JobCommandPolicy>>,
    /// Per-workspace sliding-window quota tracker (F18: T-18.2).
    pub quotas: Mutex<mcp_studio_core::policy::QuotaTracker>,
    /// Per-session runaway loop circuit breaker & rate quota tracker (F34: T-34.1/T-34.2).
    pub session_guard: Mutex<mcp_studio_core::policy::SessionGuardTracker>,
    /// Bounded throttle cache avoiding redundant `mcp_sessions` writes (`T-PERF.1.3`).
    pub session_touch_cache: Mutex<sessions::SessionTouchCache>,
    /// Bounded LRU cache for read-mostly workspace config metadata (`T-PERF.2.2`).
    pub workspace_meta_cache: Mutex<workspace_meta_cache::WorkspaceMetaCache>,
    /// Bounded LRU cache for per-workspace `daily_tokens` and `symbol_count` quota counters (`T-PERF.2.3`).
    pub quota_counters: Mutex<quota_counters::WorkspaceCounterCache>,
    /// Project directories allowed for mutation (T-3.8; deny by default).
    pub trusted_dir_projects: Vec<PathBuf>,
    pub max_contract_mutations: u32,
    pub lease_ms: i64,
    pub timeout_ms: i64,
    pub ping_pong_window_ms: i64,
    pub ping_pong_threshold: u32,
    /// Pepper for hashing workspace tokens (F3c). Dev default; in production
    /// derived from the master key.
    pub token_pepper: Vec<u8>,
    /// AEAD master key for the `secrets` table (F3a/F3d/F5/F6).
    pub master_key: mcp_studio_storage::secrets::MasterKey,
    /// Background job manager with heartbeat & completion notices (A9).
    pub jobs: Arc<mcp_studio_core::jobs::BackgroundJobs>,
    /// Supervised Dashboard-registered workspace command runner.
    pub commands: Arc<mcp_studio_core::commands::CommandSupervisor>,
    /// Active `(workspace_id, alias) -> ticket_ids` bindings for recording command verification evidence (`T-32.1`).
    pub active_command_tickets: Mutex<HashMap<(String, String), Vec<String>>>,
    /// Virtual editor runtime (BufferStore + CommitPipeline + AST symbols, D28 / T-9.5).
    pub virtual_editor: Mutex<crate::virtual_editor::VirtualEditorManager>,
    /// Bounded workspace-isolated LRU cache for AST SRP fingerprints (`D21`, `D48`, `T-43.5`).
    pub srp_cache: Mutex<crate::virtual_editor::SrpFingerprintCache>,
    /// Per-(workspace_id, ticket_id) SRP commit rejection counts for anti-livelock escalation (`NFR-4`).
    pub srp_reject_counts: Mutex<HashMap<(String, String), HashMap<String, u32>>>,
    /// Per-(workspace_id, ticket_id) Commit Parity rejection counts for bounded SessionGuard exemption (`T-44.3`).
    pub parity_reject_counts: Mutex<HashMap<(String, String), u64>>,
    /// Adaptive resource governor enforcing 75%-80% RAM ceilings & cooperative reclaim (F29 / D48).
    pub governor: Arc<mcp_studio_core::resources::ResourceGovernor>,
    /// Optional callback registered by `http::build_state` to reclaim ControlState non-critical caches (`L1`).
    control_reclaim_hook: Mutex<Option<ControlReclaimHook>>,
    /// Optional callback registered by `http::build_state` to publish cross-workspace contract change events (F35).
    contract_event_hook: Mutex<Option<ContractEventHook>>,
    /// Optional callback registered by `http::build_state` to publish control-plane SSE events (F44 / T-44.4).
    control_event_hook: Mutex<Option<ControlEventHook>>,
    /// Maximum byte budget for symbol query payloads (`T-10.4`).
    pub symbol_info_budget: AtomicUsize,
    /// Maximum character budget for MCP tool text responses (`T-10.4`).
    pub default_max_tool_answer_chars: AtomicUsize,
    /// Outbound SSRF policy for JWKS/OAuth fetches (default blocks loopback/private/metadata).
    ssrf_policy: Mutex<mcp_studio_core::proxy::SsrfPolicy>,
    /// In-memory cache for GitHub App Installation Access Token (`AS-A.2`).
    pub agent_support_cache: Mutex<crate::agent_support::InstallationTokenCache>,
    /// Per-workspace sliding-window rate limiter for `agent_support.create_issue` (`AS-B.2`).
    pub agent_support_limiter: Mutex<crate::agent_support::AgentSupportRateLimiter>,
    #[cfg(test)]
    pub(crate) github_api_test_endpoint:
        Mutex<Option<(String, mcp_studio_core::proxy::SsrfPolicy)>>,
    #[cfg(test)]
    pub(crate) bypass_commit_parity_for_test: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) web_test_env_override:
        Mutex<Option<(mcp_studio_core::proxy::SsrfPolicy, Option<u64>)>>,
    /// Boot-time durable queue recovery policy & summary (F20: T-20.1).
    replay_policy: Mutex<mcp_studio_core::queue::ReplayPolicy>,
    boot_replay: Mutex<Option<BootReplaySummary>>,
    /// Active `POST /mcp` phase timers awaiting worker pickup by `call_id` (`T-PERF.0.1`).
    pub(super) phase_timers:
        Mutex<HashMap<String, (Arc<crate::timing::McpPhaseTimer>, std::time::Instant)>>,
    pub queue: OnceLock<Arc<Queue>>,
}

pub const DEV_PEPPER: &[u8] = b"mcp-studio-dev-pepper";

fn fail(e: TicketError) -> ToolFailure {
    match e {
        TicketError::Frozen(msg) => ToolFailure::new("ERR_CONTRACT_FROZEN", msg),
        TicketError::Duplicate(msg) => ToolFailure::new("duplicate", msg),
        TicketError::EmergencyQuotaExceeded { active, max } => ToolFailure::new(
            "emergency_quota_exceeded",
            format!(
                "emergency quota exceeded: session already has {active}/{max} active emergency tickets"
            ),
        ),
        TicketError::EmergencyRefactorQuotaExceeded { active, max } => ToolFailure::new(
            "emergency_refactor_quota_exceeded",
            format!(
                "emergency refactor quota exceeded: session already has {active}/{max} active emergency refactor tickets"
            ),
        ),
        TicketError::RequestReviewPending { emergency_at } => ToolFailure::new(
            "request_review_pending",
            match emergency_at {
                Some(ts) => format!("ticket is awaiting lead review until {ts}"),
                None => "ticket is awaiting lead review".to_string(),
            },
        ),
        TicketError::CreatorOwnershipLocked(msg) => {
            ToolFailure::new("creator_ownership_locked", msg)
        }
        TicketError::DuplicateActiveBugfix {
            existing_ticket_id,
            state,
        } => ToolFailure::new(
            "duplicate_active_bugfix",
            format!(
                "duplicate active bugfix/refactor ticket '{existing_ticket_id}' (state='{state}') already covers the same target"
            ),
        ),
        TicketError::ClaimHoldActive { ticket_id } => ToolFailure::new(
            "claim_on_hold",
            format!(
                "ticket '{ticket_id}' is on hold after claim window expired; call ticket.extend_claim (allowed once, max 10 minutes) to continue"
            ),
        ),
        TicketError::ClaimExtendExhausted => ToolFailure::new(
            "claim_extend_exhausted",
            "claim time extension limit reached: a ticket claim can only be extended once",
        ),
        TicketError::InvalidRequest(msg) => ToolFailure::new("invalid_params", msg),
        TicketError::DuplicateNotApplied { reason } => ToolFailure::new(
            "duplicate_not_applied",
            format!("cannot close request as duplicate_resolved: {reason}"),
        ),
        TicketError::CapabilityRejected {
            message,
            rejections,
            window_behavior,
        } => ToolFailure::new("capability_rejected", message).with_data(json!({
            "rejections": rejections,
            "window_behavior": window_behavior,
        })),
        other => ToolFailure::new("ticket_error", other.to_string()),
    }
}

fn short_id() -> String {
    let mut b = [0u8; 8];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
