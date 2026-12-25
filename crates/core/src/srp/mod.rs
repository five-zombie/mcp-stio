//! Pure domain policy for the SRP-by-Default Enforcement Gate (`T-43.2` / `FR-18`).
//!
//! Translates syntactic facts extracted by `mcp_studio_ast_engine::srp` into
//! mode-aware findings, legacy ratchet decisions, non-blocking file-size
//! advisories, ticket blast-radius/multi-verb checks, and scoped audited waivers.
//! Database access and MCP transport wiring stay in `storage` and `server`.

mod config;
mod rules;
mod waiver;

pub use config::{
    DEFAULT_FILE_HARD_WARN_LINES, DEFAULT_FILE_LEGACY_RATCHET_DELTA_LINES,
    DEFAULT_FILE_SIZE_EXEMPT_GLOBS, DEFAULT_FILE_SOFT_WARN_LINES, DEFAULT_FLAG_PARAM_MIN_BOOLS,
    DEFAULT_GOD_MAX_CYCLOMATIC, DEFAULT_GOD_MAX_NESTING, DEFAULT_GOD_MAX_PARAMS,
    DEFAULT_GRAB_BAG_BASENAMES, DEFAULT_LARGE_EFFORT_ADVISORY_FILES,
    DEFAULT_MAX_WAIVERS_PER_TICKET, DEFAULT_NEAR_DUPLICATE_THRESHOLD_BPS,
    DEFAULT_SAME_NAME_ALLOWLIST, DEFAULT_WAIVER_MIN_CHARS, DEFAULT_WAIVER_MIN_TOKENS, SrpFinding,
    SrpGateConfig, SrpGateMode, SrpRule, SrpSeverity,
};
pub use rules::{
    evaluate_file_size_advisory, evaluate_grab_bag_file, evaluate_multi_verb_scope,
    evaluate_near_duplicate, evaluate_same_name_duplicate, evaluate_symbol_ratchet,
    evaluate_ticket_blast_radius,
};
pub use waiver::{
    SrpWaiver, SrpWaiverError, SrpWaiverValidation, validate_srp_waiver, validate_srp_waivers,
};
