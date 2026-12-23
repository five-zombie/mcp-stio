//! Ticket, dispute, and escalation tool schemas.

use serde_json::{Value, json};

use super::helpers::{b, file_target_item_schema, i, s, schema_with, str_arr};

pub(super) fn schema_for(tool: &str, session_prop: Value) -> Option<Value> {
    Some(match tool {
        "ticket.create" => schema_with(
            session_prop,
            vec![
                ("title", s("Concise, action-oriented ticket title.")),
                (
                    "description",
                    s("Detailed technical requirements and acceptance criteria."),
                ),
                (
                    "ticket_type",
                    json!({ "type": "string", "enum": ["feature", "refactor", "bugfix", "cleanup"], "default": "feature", "description": "Ticket category badge in the Task Board." }),
                ),
                (
                    "files",
                    json!({ "type": "array", "minItems": 1, "items": file_target_item_schema(), "description": "REQUIRED declarative manifest of file/symbol operations [{op, path, symbol}]. Must not include <knowledge_dir>/." }),
                ),
                (
                    "knowledge_refs",
                    str_arr(
                        "REQUIRED (>= 1) existing relative paths under <knowledge_dir>/ (e.g. ['<knowledge_dir>/docs/prd.md']).",
                    ),
                ),
                (
                    "depends_on",
                    str_arr(
                        "Optional list of existing ticket_id values that must reach 'done' before this ticket can be claimed.",
                    ),
                ),
                (
                    "idempotency_key",
                    s("Optional idempotency key to prevent duplicate ticket creation on retry."),
                ),
                (
                    "effort_estimate",
                    json!({ "type": "string", "enum": ["xs", "s", "m", "l"], "default": "xs", "description": "Claim-window effort estimate: xs (3m), s (30m), m (30m segments with budgeted hold/extend), l (planner-assigned only)." }),
                ),
                (
                    "min_context",
                    i("Minimum model context window (tokens) required to claim (default 0 = any)."),
                ),
                (
                    "min_reasoning",
                    json!({ "type": "string", "enum": ["low", "medium", "high", "xhigh"], "default": "low", "description": "Minimum normalized reasoning effort required to claim." }),
                ),
                (
                    "provider_policy",
                    json!({ "type": "string", "enum": ["any", "on_prem_only"], "default": "any", "description": "Data-residency routing constraint; on_prem_only requires server-verified allowlist match." }),
                ),
                (
                    "expertise_refs",
                    str_arr(
                        "Optional <knowledge_dir>/ paths the claiming session must have read beforehand via knowledge.read or file.read.",
                    ),
                ),
                (
                    "env_requirements",
                    str_arr(
                        "Optional environment capability keys required to claim (e.g. ['mlock', 'credentials:vault']).",
                    ),
                ),
                (
                    "completion_proof",
                    s("Optional description or command defining completion proof for this ticket."),
                ),
                (
                    "min_track_record",
                    json!({ "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.0, "description": "Optional minimum empirical acceptance rate (0.0..=1.0) required on the claiming model manifest entry (F38)." }),
                ),
                (
                    "require_probe",
                    b(
                        "Optional high-stakes flag requiring a valid passing session capability probe or qualifying reputation bypass before ticket.claim (F40).",
                    ),
                ),
                (
                    "probe_id",
                    s(
                        "Optional capability probe ID bound to a Dashboard workspace command required when require_probe=true (F40).",
                    ),
                ),
                (
                    "expires_at_ms",
                    i("Optional Unix timestamp (ms) when an unclaimed open ticket expires."),
                ),
            ],
            &["title", "files", "knowledge_refs"],
        ),
        "ticket.request" => schema_with(
            session_prop,
            vec![
                ("title", s("Concise bugfix ticket title.")),
                (
                    "reason",
                    s(
                        "REQUIRED clear explanation of the bug root cause, symptoms, and why it cannot be fixed inside the active ticket.",
                    ),
                ),
                (
                    "description",
                    s("Optional additional technical context or reproduction steps."),
                ),
                (
                    "evidence",
                    s(
                        "Optional structured bug evidence (compiler diagnostics, failing test output, or error snippet) for fast Lead review.",
                    ),
                ),
                (
                    "ticket_type",
                    json!({ "type": "string", "enum": ["bugfix", "refactor"], "default": "bugfix", "description": "Request type: 'bugfix' (default) or 'refactor' (SRP split; emergency auto-escalation requires sibling/submodule create targets, no delete, and strict behavior-preserving commit)." }),
                ),
                (
                    "urgency",
                    json!({ "type": "string", "enum": ["normal", "emergency"], "default": "normal", "description": "'normal' (unlimited, waits for Lead review) or 'emergency' (max 5 active per session, auto-escalates after 3 minutes if unreviewed)." }),
                ),
                (
                    "files",
                    json!({ "type": "array", "minItems": 1, "items": file_target_item_schema(), "description": "REQUIRED declarative manifest [{op, path, symbol}] of files/symbols to fix." }),
                ),
                (
                    "knowledge_refs",
                    str_arr(
                        "REQUIRED (>= 1) existing relative paths under <knowledge_dir>/ relevant to this bug.",
                    ),
                ),
                (
                    "blocked_ticket_id",
                    s(
                        "Optional active ticket_id owned by this session that is blocked by this bug (auto-paused when claiming the bugfix to avoid self-locking).",
                    ),
                ),
            ],
            &["title", "reason", "files", "knowledge_refs"],
        ),
        "ticket.review_request" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s(
                        "ID of the 'requested' ticket to mark 'under_review' (or 'under_review' ticket when resume=true).",
                    ),
                ),
                (
                    "resume",
                    b(
                        "If true, return 'under_review' back to 'requested' and resume the remaining escalation timer (default false).",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.approve_request" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the 'requested', 'under_review', or 'emergency' ticket to approve."),
                ),
                (
                    "open_to_others",
                    json!({ "type": "boolean", "default": false, "description": "If true, clears created_by_session_id so any worker can claim; if false, keeps ownership bound to the creator session." }),
                ),
                (
                    "files",
                    json!({ "type": "array", "items": file_target_item_schema(), "description": "Optional revised files manifest." }),
                ),
                (
                    "knowledge_refs",
                    str_arr("Optional revised <knowledge_dir>/ references."),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.reject_request" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the 'requested' or 'under_review' ticket to reject."),
                ),
                (
                    "reason",
                    s("REQUIRED explanation for rejecting the request."),
                ),
                (
                    "duplicate_of_ticket_id",
                    s(
                        "Optional completed ticket ID when rejecting as duplicate_resolved (verified against applied provenance on disk).",
                    ),
                ),
            ],
            &["ticket_id", "reason"],
        ),
        "ticket.release_ownership" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s(
                        "ID of the requested/under_review/emergency/creator-locked ticket to open to all workers.",
                    ),
                ),
                (
                    "reason",
                    s("Optional reason for releasing creator ownership."),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.extend_claim" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the held or active claimed/in_progress ticket to extend."),
                ),
                (
                    "extend_ms",
                    i(
                        "Additional time in milliseconds (1..=600000, default 600000 = 10 minutes). Workers may extend once per claim.",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.set_priority" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("ID of the open/unclaimed ticket to steer.")),
                (
                    "priority_session_id",
                    s(
                        "Target worker session UUID to prioritize (omit or pass empty string to clear).",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.claim" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of an open, unblocked ticket to claim for this session."),
                ),
                (
                    "model_override",
                    s(
                        "Optional model_entry_key from this session's manifest to select instead of auto-picking the cheapest eligible model.",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.release" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of your claimed ticket to release back to 'open'."),
                ),
                ("reason", s("Reason for releasing the claim.")),
            ],
            &["ticket_id"],
        ),
        "ticket.update" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("ID of the ticket to transition.")),
                (
                    "state",
                    json!({ "type": "string", "enum": ["in_progress", "review", "done", "blocked", "cancelled", "open"], "description": "Target lifecycle state (claimed -> in_progress -> review -> done)." }),
                ),
                ("reason", s("Optional transition reason or summary.")),
                (
                    "base_versions",
                    json!({ "type": "object", "additionalProperties": { "type": "integer" }, "description": "Map of {ticket_id: contract_version} verified before moving to 'review'." }),
                ),
            ],
            &["ticket_id", "state"],
        ),
        "ticket.list" => schema_with(
            session_prop,
            vec![(
                "state",
                json!({ "type": "string", "enum": ["open", "requested", "emergency", "claimed", "in_progress", "review", "done", "blocked", "pending", "unfinished", "cancelled"], "description": "Optional state filter." }),
            )],
            &[],
        ),
        "ticket.history" | "ticket.read" => schema_with(
            session_prop,
            vec![("ticket_id", s("Target ticket ID."))],
            &["ticket_id"],
        ),
        "dispute.open" => schema_with(
            session_prop,
            vec![
                (
                    "subject_ticket_id",
                    s(
                        "ID of the ticket being disputed (freezes only this ticket via claim_hold_at).",
                    ),
                ),
                (
                    "scope_kind",
                    json!({
                        "type": "string",
                        "enum": ["test_result", "spec_compliance", "api_consistency", "verification_gate", "review_decision", "claim_decision"],
                        "description": "Verifiable claim category eligible for dispute voting (strategic/architectural taste is excluded).",
                    }),
                ),
                (
                    "wave_key",
                    s("Optional wave/plan grouping key used to enforce disputes_per_wave_cap."),
                ),
                (
                    "issue_fingerprint",
                    s("Optional issue identifier used for finality deduplication."),
                ),
                (
                    "position_a",
                    json!({
                        "type": "object",
                        "required": ["summary", "evidence_refs"],
                        "properties": {
                            "summary": { "type": "string" },
                            "rationale": { "type": "string" },
                            "evidence_refs": { "type": "array", "items": { "type": "string" }, "minItems": 1 }
                        },
                        "description": "Opening position with at least one server-verifiable evidence ref (knowledge:<path>, spec:<path>:<line>, verification:<alias>, provenance:<id>).",
                    }),
                ),
                (
                    "position_b",
                    json!({
                        "type": "object",
                        "properties": {
                            "summary": { "type": "string" },
                            "rationale": { "type": "string" },
                            "evidence_refs": { "type": "array", "items": { "type": "string" } }
                        },
                        "description": "Optional opposing position.",
                    }),
                ),
            ],
            &["subject_ticket_id", "scope_kind", "position_a"],
        ),
        "dispute.vote" => schema_with(
            session_prop,
            vec![
                ("dispute_id", s("ID of an open or voting dispute.")),
                (
                    "vote",
                    json!({ "type": "string", "enum": ["up", "down"], "description": "'up' supports position A, 'down' supports position B." }),
                ),
                ("rationale", s("Required reasoning explaining the ballot.")),
                (
                    "evidence_refs",
                    str_arr(
                        "Server-verifiable evidence refs (votes without verified evidence are recorded with weight 0).",
                    ),
                ),
            ],
            &["dispute_id", "vote", "rationale"],
        ),
        "dispute.list" => schema_with(
            session_prop,
            vec![
                (
                    "state",
                    json!({ "type": "string", "enum": ["open", "voting", "resolved", "escalated"], "description": "Optional dispute state filter." }),
                ),
                (
                    "subject_ticket_id",
                    s("Optional filter by disputed ticket ID."),
                ),
                (
                    "since_ts",
                    i("Optional Unix timestamp (ms) catch-up cursor lower bound (R5)."),
                ),
                (
                    "last_seen_id",
                    s("Optional last seen governance event ID catch-up cursor (R5)."),
                ),
                (
                    "limit",
                    i("Maximum disputes/events to return (default 50, max 200)."),
                ),
            ],
            &[],
        ),
        "dispute.resolve" => schema_with(
            session_prop,
            vec![
                (
                    "dispute_id",
                    s("ID of the dispute to evaluate or finalize (lead-delegated only)."),
                ),
                (
                    "resolution",
                    json!({ "type": "string", "enum": ["approve", "reject", "split", "escalated_to_human", "disagree_and_commit"], "description": "Optional explicit resolution (omitted triggers server-side tally evaluation after voting window closes)." }),
                ),
                ("reason", s("Justification recorded in audit_log.")),
            ],
            &["dispute_id"],
        ),
        "dispute.disagree_and_commit" => schema_with(
            session_prop,
            vec![
                (
                    "dispute_id",
                    s(
                        "ID of the dispute to unblock immediately (lead-delegated only, final=false).",
                    ),
                ),
                (
                    "rationale",
                    s(
                        "Required rationale recorded in audit_log; reopenable if new contradicting evidence emerges.",
                    ),
                ),
            ],
            &["dispute_id", "rationale"],
        ),
        "ticket.notices" => schema_with(session_prop, vec![], &[]),
        "ticket.check" => schema_with(
            session_prop,
            vec![
                (
                    "run_check",
                    b(
                        "Run workspace compiler/linter check (cargo, tsc, ruff, or go) and return structured diagnostics mapped to (file, line, symbol).",
                    ),
                ),
                (
                    "checker",
                    json!({ "type": "string", "enum": ["auto", "cargo", "tsc", "ruff", "go"], "description": "Optional checker tool override ('auto' detects Cargo.toml, tsconfig.json, pyproject.toml/ruff.toml, or go.mod)." }),
                ),
                (
                    "raw_output",
                    s(
                        "Optional raw compiler/linter output (cargo JSON, tsc text, ruff JSON, or go build/vet text) to parse into structured diagnostics without spawning a subprocess.",
                    ),
                ),
                (
                    "paths",
                    json!({ "type": "array", "items": { "type": "string" }, "description": "Optional workspace-relative file paths to filter diagnostics." }),
                ),
                (
                    "scope_to_ticket",
                    b(
                        "Filter structured diagnostics to files listed in the caller's owned tickets.",
                    ),
                ),
                (
                    "max_diagnostics",
                    json!({ "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum structured diagnostics returned (default 50)." }),
                ),
                (
                    "run_tests",
                    b(
                        "When true with the Go checker (and zero build errors), runs `go test ./...` as a background job (job.start/job.wait) subject to workspace job command policy.",
                    ),
                ),
                (
                    "wait_for_tests",
                    b(
                        "When true (default when run_tests=true), waits up to max_wait_ms for the background `go test ./...` job and returns its snapshot; set false to return job_id immediately.",
                    ),
                ),
                (
                    "max_wait_ms",
                    json!({ "type": "integer", "minimum": 100, "maximum": 120000, "description": "Maximum milliseconds to wait when run_tests=true and wait_for_tests=true (default 15000)." }),
                ),
            ],
            &[],
        ),
        "ticket.delete" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("ID of the ticket to delete/archive.")),
                (
                    "reason",
                    s(
                        "REQUIRED non-empty completion or deletion reason (automatically appended to referenced <knowledge_dir>/ docs and ticket-history.md).",
                    ),
                ),
            ],
            &["ticket_id", "reason"],
        ),
        "ticket.freeze" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the ticket whose plan/contract should be frozen."),
                ),
                ("reason", s("Reason for freezing.")),
            ],
            &["ticket_id"],
        ),
        "ticket.contract" | "ticket.propose_contract_change" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the ticket owning the symbol contract."),
                ),
                (
                    "symbol",
                    s("Public symbol name (e.g. 'add' or 'Service::greet')."),
                ),
                ("kind", s("Symbol kind (default 'function').")),
                (
                    "signature",
                    json!({ "type": "object", "description": "Structured signature/behavior contract JSON." }),
                ),
                (
                    "path",
                    s(
                        "Optional relative file path used to detect language grammar (Rust, TS/TSX, JS, Python, Go, GDScript; defaults to Rust).",
                    ),
                ),
                (
                    "source",
                    s(
                        "Optional source snippet containing the symbol so AST public_contract_hash is computed automatically.",
                    ),
                ),
            ],
            &["ticket_id", "symbol"],
        ),
        "ticket.ref" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Consumer ticket ID (your ticket).")),
                (
                    "ref_ticket_id",
                    s("Producer ticket ID that owns the referenced symbol."),
                ),
                ("symbol", s("Referenced symbol name.")),
                ("note", s("Optional usage note.")),
            ],
            &["ticket_id", "ref_ticket_id", "symbol"],
        ),
        "escalate_to_architect" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("Ticket ID encountering a contract conflict."),
                ),
                ("summary", s("Conflict summary for the architect/planner.")),
            ],
            &["ticket_id", "summary"],
        ),
        _ => return None,
    })
}
