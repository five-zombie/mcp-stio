//! File, code, buffer, virtual, symbol, batch, and tools.schema schemas.

use serde_json::{Value, json};

use super::helpers::{b, i, s, schema_with, str_arr};

pub(super) fn schema_for(tool: &str, session_prop: Value) -> Option<Value> {
    Some(match tool {
        "file.read" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s(
                        "Relative file path inside the workspace project_dir (respects read exclusions & .gitignore).",
                    ),
                ),
                (
                    "mode",
                    json!({ "type": "string", "enum": ["full", "range", "chunk"], "default": "full", "description": "'full' reads the whole file (up to max_bytes), 'range' reads 1-based inclusive start_line..end_line, 'chunk' streams by byte cursor/chunk_bytes." }),
                ),
                (
                    "start_line",
                    i("1-based inclusive start line (for mode='range')."),
                ),
                (
                    "end_line",
                    i("1-based inclusive end line (for mode='range')."),
                ),
                (
                    "cursor",
                    i("0-based UTF-8 byte offset cursor (for mode='chunk')."),
                ),
                (
                    "chunk_bytes",
                    i("Chunk size in bytes for mode='chunk' (default 16384, max 131072)."),
                ),
                (
                    "max_bytes",
                    i("Max bytes to return in mode='full' (default 65536, max 262144)."),
                ),
                (
                    "respect_gitignore",
                    b(
                        "When true (default), enforce .gitignore in addition to workspace read exclusions.",
                    ),
                ),
            ],
            &["path"],
        ),
        "file.list" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Optional relative subdirectory to list (defaults to workspace root)."),
                ),
                (
                    "recursive",
                    b("When true (default), recurse into subdirectories."),
                ),
                (
                    "max_depth",
                    i("Optional maximum recursion depth (default 6, max 20)."),
                ),
                (
                    "limit",
                    i("Maximum entries to return (default 200, max 2000)."),
                ),
                ("offset", i("Pagination offset for entries (default 0).")),
                (
                    "include_dirs",
                    b("Include directory entries alongside files (default false)."),
                ),
                (
                    "glob",
                    s("Optional substring or suffix filter (e.g. '.ts', 'src/api')."),
                ),
                (
                    "respect_gitignore",
                    b(
                        "When true (default), enforce .gitignore in addition to workspace read exclusions.",
                    ),
                ),
            ],
            &[],
        ),
        "code.grep" => schema_with(
            session_prop,
            vec![
                ("pattern", s("Search string or regular expression pattern.")),
                ("path", s("Optional relative file or subdirectory scope.")),
                (
                    "regex",
                    b("Treat pattern as a regular expression (default false = literal match)."),
                ),
                ("case_sensitive", b("Case-sensitive match (default true).")),
                (
                    "limit",
                    i("Maximum matching lines to return (default 100, max 500)."),
                ),
                (
                    "context_lines",
                    i("Optional lines of before/after context per match (0..=5, default 0)."),
                ),
                (
                    "respect_gitignore",
                    b(
                        "When true (default), enforce .gitignore in addition to workspace read exclusions.",
                    ),
                ),
            ],
            &["pattern"],
        ),
        "buffer.open" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID authorizing this edit.")),
                (
                    "path",
                    s(
                        "Relative file path declared in the ticket's files manifest (never <knowledge_dir>/).",
                    ),
                ),
                (
                    "expires_in_ms",
                    json!({ "type": "integer", "minimum": 1000, "maximum": 1800000, "default": 600000, "description": "Optional virtual session TTL in milliseconds (default 600000 = 10 min, max 1800000 = 30 min; auto-renews on active tool calls)." }),
                ),
                (
                    "symbol",
                    s("Optional AST symbol name when the ticket locks a specific symbol."),
                ),
            ],
            &["ticket_id", "path"],
        ),
        "buffer.patch" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                ("path", s("Open virtual buffer file path.")),
                (
                    "mode",
                    json!({
                        "type": "string",
                        "enum": ["range", "snippet", "replace"],
                        "description": "Patch mode: 'range' (byte offsets start..end), 'snippet' (exact target anchor), or 'replace' (explicit whole-file replacement). Omitting mode, target, start, and end defaults to whole-file replacement."
                    }),
                ),
                (
                    "start",
                    i(
                        "0-based UTF-8 byte start offset in the current buffer (required for mode='range').",
                    ),
                ),
                (
                    "end",
                    i(
                        "0-based UTF-8 byte end offset in the current buffer (required for mode='range'). On non-empty update buffers, start=0 and end=0 is rejected unless allow_prepend=true.",
                    ),
                ),
                (
                    "allow_prepend",
                    b(
                        "Explicit confirmation flag required to insert at start=0, end=0 on a non-empty update buffer (default false; use mode='replace' to replace the entire file).",
                    ),
                ),
                (
                    "target",
                    s(
                        "Optional exact snippet anchor to replace instead of byte offsets; emits nearest_match line hints on miss.",
                    ),
                ),
                (
                    "expected_hash",
                    s(
                        "Optional SHA-256 hex digest of the current buffer for optimistic hash verification.",
                    ),
                ),
                ("replacement", s("Replacement text.")),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "replacement"],
        ),
        "buffer.preview" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                ("path", s("Open virtual buffer file path.")),
                (
                    "mode",
                    json!({ "type": "string", "enum": ["full", "skeleton"], "default": "full", "description": "'skeleton' prunes function bodies to '{ /* ... */ }' via tree-sitter to save ~75% tokens." }),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path"],
        ),
        "buffer.discard" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s(
                        "Optional open virtual buffer file path to discard individually (omit to discard all open buffers for the ticket).",
                    ),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id"],
        ),
        "buffer.commit" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s(
                        "Claimed ticket ID whose open buffers/deletes will be atomically committed to disk.",
                    ),
                ),
                (
                    "comment",
                    s(
                        "Mandatory concrete technical commit message describing what changed and why (>= 15 chars, >= 3 distinct non-generic tokens). Audited in audit_log.",
                    ),
                ),
                (
                    "parity_explanations",
                    json!({
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "symbol": s("Missing/changed symbol name (or JSON path like '$.properties.mode.enum')."),
                                "path": s("Optional relative file path disambiguating the symbol."),
                                "reason": s("Concrete technical cause (>= 15 chars, >= 3 non-generic tokens)."),
                                "impact": s("Concrete caller or user-visible impact (>= 10 chars, >= 2 non-generic tokens; generic 'no impact' rejected)."),
                                "replacement": s("Existing replacement symbol/path in staged buffers, or 'none' if intentionally retired.")
                            },
                            "required": ["symbol", "reason", "impact", "replacement"]
                        },
                        "description": "Optional per-symbol explanations for intentional capability/schema reductions evaluated by the Commit Parity Gate."
                    }),
                ),
                (
                    "split_mappings",
                    json!({
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "from_path": s("Original relative file path."),
                                "from_symbol": s("Original symbol name in from_path."),
                                "to_path": s("Destination split file path in the same ticket."),
                                "to_symbol": s("Destination symbol name (e.g. 'Worker::run_job') in to_path.")
                            },
                            "required": ["from_path", "from_symbol", "to_path", "to_symbol"]
                        },
                        "description": "Optional explicit cross-file symbol split/rename mappings verified against staged buffers."
                    }),
                ),
                (
                    "base_versions",
                    json!({ "type": "object", "additionalProperties": { "type": "integer" }, "description": "Optional {ticket_id: version} map for optimistic contract locking." }),
                ),
                (
                    "format",
                    b(
                        "When true, formats via LSP textDocument/formatting when delegated/available and falls back to in-memory CLI formatters (rustfmt, gofmt, prettier, ruff) before atomic publish.",
                    ),
                ),
                (
                    "check_diagnostics",
                    b(
                        "When true, runs warm LSP overlay diagnostics before publish and rejects new compiler errors. Controls LSP/checker diagnostics only; does not bypass syntax preflight.",
                    ),
                ),
                (
                    "skip_syntax_preflight",
                    b(
                        "When true, explicitly bypasses the tree-sitter syntax preflight gate before publish (independent of check_diagnostics; default false).",
                    ),
                ),
                (
                    "srp_waivers",
                    json!({
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "rule": s("Exact SRP rule identifier (e.g. 'srp_exact_duplicate', 'srp_god_function'). Wildcards are forbidden."),
                                "target_symbol": s("Exact symbol name waived by this entry."),
                                "reason": s("Concrete technical justification (>= 20 chars and >= 3 non-vague technical tokens). Audited in audit_log.")
                            },
                            "required": ["rule", "target_symbol", "reason"]
                        },
                        "description": "Optional scoped, audited SRP waivers (max 2 per ticket in balanced mode; requires lead approval in strict mode)."
                    }),
                ),
            ],
            &["ticket_id", "comment"],
        ),
        "buffer.provenance" => schema_with(
            session_prop,
            vec![
                (
                    "action",
                    json!({ "type": "string", "enum": ["list", "revert"], "default": "list" }),
                ),
                ("path", s("Optional file path filter for action='list'.")),
                (
                    "ticket_id",
                    s("Optional ticket ID filter for action='list'."),
                ),
                (
                    "edit_id",
                    i("Provenance entry ID to revert when action='revert'."),
                ),
                (
                    "force",
                    b("Force revert even if the file changed after commit."),
                ),
                (
                    "limit",
                    i("Maximum provenance records to return (1..=200)."),
                ),
            ],
            &[],
        ),
        "buffer.branch" | "buffer.branch_drop" | "buffer.branch_promote" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                ("path", s("Open virtual buffer file path.")),
                (
                    "branch",
                    s("Copy-on-Write branch identifier (e.g. 'attempt-1')."),
                ),
            ],
            &["ticket_id", "path", "branch"],
        ),
        "virtual.merge" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_ids",
                    str_arr(
                        "Optional list of specific ticket IDs to merge (defaults to all ready active ticket buffers).",
                    ),
                ),
                (
                    "comment",
                    s(
                        "Default concrete technical commit comment applied to merged tickets unless overridden in ticket_comments (>= 15 chars, >= 3 distinct non-generic tokens).",
                    ),
                ),
                (
                    "ticket_comments",
                    json!({
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional per-ticket {ticket_id: comment} map overriding the default comment."
                    }),
                ),
                (
                    "parity_explanations",
                    json!({
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "symbol": s("Missing/changed symbol name or JSON path."),
                                "path": s("Optional relative file path."),
                                "reason": s("Concrete technical cause (>= 15 chars, >= 3 non-generic tokens)."),
                                "impact": s("Concrete caller or user-visible impact."),
                                "replacement": s("Existing replacement symbol/path in staged buffers, or 'none'.")
                            },
                            "required": ["symbol", "reason", "impact", "replacement"]
                        },
                        "description": "Optional per-symbol explanations for Commit Parity Gate evaluation."
                    }),
                ),
                (
                    "split_mappings",
                    json!({
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "from_path": s("Original relative file path."),
                                "from_symbol": s("Original symbol name."),
                                "to_path": s("Destination split file path."),
                                "to_symbol": s("Destination symbol name.")
                            },
                            "required": ["from_path", "from_symbol", "to_path", "to_symbol"]
                        },
                        "description": "Optional explicit cross-file symbol split/rename mappings."
                    }),
                ),
            ],
            &[],
        ),
        "symbol.list" => schema_with(
            session_prop,
            vec![(
                "path",
                s(
                    "Relative file path in the workspace project_dir (Rust, TS/TSX, JS, Python, Go, GDScript).",
                ),
            )],
            &["path"],
        ),
        "symbol.find" => schema_with(
            session_prop,
            vec![
                (
                    "name",
                    s("Symbol name to find (e.g. 'add' or 'Service::greet')."),
                ),
                (
                    "path",
                    s(
                        "Optional relative file path; when omitted, searches across the entire workspace symbol index.",
                    ),
                ),
            ],
            &["name"],
        ),
        "symbol.references" => schema_with(
            session_prop,
            vec![
                ("name", s("Symbol name to trace references for.")),
                (
                    "path",
                    s(
                        "Optional relative file path; when omitted (or scope='workspace'), queries cross-file references across the entire workspace.",
                    ),
                ),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["file", "workspace"], "description": "Optional lookup scope ('workspace' searches all indexed files)." }),
                ),
            ],
            &["name"],
        ),
        "symbol.hover" => schema_with(
            session_prop,
            vec![
                ("path", s("Relative file path inside the workspace.")),
                (
                    "name",
                    s("Optional symbol name to hover over (used when line/column are omitted)."),
                ),
                (
                    "line",
                    json!({ "type": "integer", "minimum": 0, "description": "Optional 0-based line number for hover position." }),
                ),
                (
                    "column",
                    json!({ "type": "integer", "minimum": 0, "description": "Optional 0-based UTF-16 column offset for hover position." }),
                ),
            ],
            &["path"],
        ),
        "symbol.workspace_symbols" => schema_with(
            session_prop,
            vec![
                (
                    "query",
                    s("Symbol search query string (may be empty to list workspace symbols)."),
                ),
                (
                    "path",
                    s(
                        "Optional relative file path used to select the language server (defaults to workspace root detection).",
                    ),
                ),
                (
                    "limit",
                    json!({ "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum number of symbols to return (default 50, bounded by symbol_info_budget)." }),
                ),
            ],
            &["query"],
        ),
        "symbol.replace" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s("Open virtual buffer file path (Rust, TS/TSX, JS, Python, Go, GDScript)."),
                ),
                ("symbol", s("Target AST symbol name to replace.")),
                ("content", s("Complete replacement item code.")),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "symbol", "content"],
        ),
        "symbol.insert" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s("Open virtual buffer file path (Rust, TS/TSX, JS, Python, Go, GDScript)."),
                ),
                ("symbol", s("Anchor AST symbol name.")),
                (
                    "position",
                    json!({ "type": "string", "enum": ["before", "after"], "default": "after" }),
                ),
                (
                    "text",
                    s("Code to insert before or after the anchor symbol."),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "symbol", "text"],
        ),
        "symbol.rename" => schema_with(
            session_prop,
            vec![
                ("old_name", s("Current AST symbol name.")),
                ("new_name", s("New valid identifier.")),
                (
                    "ticket_id",
                    s(
                        "Claimed ticket ID (required when preview is false; optional in preview=true to check manifest coverage).",
                    ),
                ),
                (
                    "path",
                    s("Open virtual buffer file path (required when preview is false)."),
                ),
                (
                    "preview",
                    b(
                        "When true, inspects cross-file impact (via LSP rename when delegated/active or workspace symbol_index) and reports out_of_manifest_files without mutating buffers.",
                    ),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["old_name", "new_name"],
        ),
        "symbol.delete" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s("Open virtual buffer file path (Rust, TS/TSX, JS, Python, Go, GDScript)."),
                ),
                ("symbol", s("Target AST symbol name to delete.")),
                (
                    "force",
                    b("Force deletion even if references exist (default false)."),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "symbol"],
        ),
        "symbol.transform" => schema_with(
            session_prop,
            vec![
                (
                    "query",
                    s(
                        "Tree-sitter S-expression query with named captures (e.g. '(function_item (visibility_modifier) name: (identifier) @name) @target').",
                    ),
                ),
                (
                    "replacement",
                    s("Replacement template supporting @capture, @{capture}, and @@ (literal @)."),
                ),
                (
                    "target_capture",
                    s(
                        "Optional capture name whose span is replaced (default 'target', single capture, or outermost match span).",
                    ),
                ),
                (
                    "where",
                    json!({
                        "type": "object",
                        "description": "Optional capture predicate map ({ capture_name: literal | { eq, ne, contains, regex, in, gt, gte, lt, lte, exists } })."
                    }),
                ),
                (
                    "preview",
                    b(
                        "When true, performs a dry-run across `path` or all matching workspace files (reporting preflight_ok & out_of_manifest_files) without mutating buffers.",
                    ),
                ),
                (
                    "ticket_id",
                    s(
                        "Claimed ticket ID (required when preview is false; optional in preview=true to check manifest coverage).",
                    ),
                ),
                (
                    "path",
                    s(
                        "File path (required when preview is false; optional in preview=true to scope preview to one file).",
                    ),
                ),
                (
                    "language",
                    s(
                        "Optional language filter for workspace-wide preview (rust, typescript, tsx, javascript, python, go, gdscript).",
                    ),
                ),
                (
                    "path_prefix",
                    s(
                        "Optional relative path prefix filter for workspace-wide preview (e.g. 'src/').",
                    ),
                ),
                (
                    "max_matches",
                    json!({ "type": "integer", "minimum": 1, "maximum": 256, "description": "Optional cap on applied/previewed matches per file (default 128)." }),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["query", "replacement"],
        ),
        "batch.exec" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("Optional default ticket_id inherited by steps that omit ticket_id."),
                ),
                (
                    "return_only_final",
                    b(
                        "If true (default), return only the final step's result to save context tokens.",
                    ),
                ),
                (
                    "stop_on_error",
                    b("Stop immediately on the first failing step (default true)."),
                ),
                (
                    "project",
                    json!({ "type": "array", "items": { "type": "string" }, "description": "Optional field paths (e.g. ['definitions[].path', 'total']) to project from the final result." }),
                ),
                (
                    "aggregate",
                    json!({
                        "type": "object",
                        "description": "Optional server-side aggregation ({ field, op: 'count'|'group_by'|'distinct'|'sort_by'|'pluck', by, order, mode, limit }) applied to the final result.",
                        "properties": {
                            "field": s("Array field path when the input result is an object."),
                            "op": json!({ "type": "string", "enum": ["count", "group_by", "distinct", "sort_by", "pluck"] }),
                            "by": s("Field path (supports nested dot-paths) used by group_by, distinct, sort_by, or pluck."),
                            "order": json!({ "type": "string", "enum": ["asc", "desc"] }),
                            "mode": json!({ "type": "string", "enum": ["count", "items"] }),
                            "limit": json!({ "type": "integer", "minimum": 1 })
                        }
                    }),
                ),
                (
                    "steps",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": s("Optional step identifier referenced by later steps as $step.<id>.<field_path>."),
                                "name": s("Canonical MCP tool name to invoke (group.* facades are not allowed inside batch.exec)."),
                                "when": json!({
                                    "type": "object",
                                    "description": "Optional conditional predicate ({ ref, eq, ne, gt, gte, lt, lte, contains, regex, in, exists, truthy, all, any, not }). Skips step when false."
                                }),
                                "for_each": json!({
                                    "description": "Optional array or $step.<id>.<path> / $prev reference (max 64 items) to fan out this step across each item via $item / $index."
                                }),
                                "as": s("Optional loop item variable name for for_each (default 'item', referenced as $item.<path>)."),
                                "arguments": json!({ "type": "object", "description": "Tool arguments object; supports $step.<id>.<field_path>, $prev.<field_path>, $item.<field_path>, and ${...} interpolation." }),
                                "filter": json!({
                                    "type": "object",
                                    "description": "Optional array filter ({ field, where, limit }) supporting nested dot-paths and operators eq, ne, contains, regex, in, gt, gte, lt, lte, exists.",
                                    "properties": {
                                        "field": s("Array field name in step output."),
                                        "where": json!({ "type": "object", "description": "Map of field path to literal value or operator object ({ eq, ne, contains, regex, in, gt, gte, lt, lte, exists })." }),
                                        "limit": json!({ "type": "integer", "minimum": 1 })
                                    }
                                }),
                                "project": json!({ "type": "array", "items": { "type": "string" }, "description": "Optional field paths to project from this step's output before piping/returning." }),
                                "aggregate": json!({
                                    "type": "object",
                                    "description": "Optional server-side aggregation ({ field, op: 'count'|'group_by'|'distinct'|'sort_by'|'pluck', by, order, mode, limit }) to compact step output."
                                })
                            },
                            "required": ["name"]
                        }
                    }),
                ),
            ],
            &["steps"],
        ),
        "tools.schema" => schema_with(
            session_prop,
            vec![
                (
                    "group",
                    s(
                        "Group whose callable tools to describe (e.g. 'group.editor' or 'editor'). Mutually exclusive with 'tool'.",
                    ),
                ),
                (
                    "tool",
                    s(
                        "Single canonical tool name to describe (e.g. 'ticket.create'). Mutually exclusive with 'group'.",
                    ),
                ),
            ],
            &[],
        ),
        _ => return None,
    })
}
