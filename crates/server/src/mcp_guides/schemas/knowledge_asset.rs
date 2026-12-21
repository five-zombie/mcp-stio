//! Memory, knowledge, and raw asset tool schemas.

use serde_json::{Value, json};

use super::helpers::{b, i, s, schema_with};

pub(super) fn schema_for(tool: &str, session_prop: Value) -> Option<Value> {
    Some(match tool {
        "memory.list" => schema_with(
            session_prop,
            vec![
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
                (
                    "topic",
                    s("Optional topic prefix filter (e.g. 'frontend')."),
                ),
                (
                    "include_ignored",
                    b("Include memories marked ignored (default false)."),
                ),
            ],
            &[],
        ),
        "memory.read" => schema_with(
            session_prop,
            vec![
                (
                    "name",
                    s(
                        "Memory name (prefix with 'global/' or set scope='global' for global memory).",
                    ),
                ),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["name"],
        ),
        "memory.write" => schema_with(
            session_prop,
            vec![
                (
                    "name",
                    s("Memory name (no '..', no control chars; optional 'topic/name' hierarchy)."),
                ),
                ("content", s("UTF-8 Markdown content.")),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["name", "content"],
        ),
        "memory.rename" => schema_with(
            session_prop,
            vec![
                ("old_name", s("Current memory name.")),
                (
                    "new_name",
                    s("New memory name (atomically updates `mem:...` links in mutable memories)."),
                ),
                (
                    "old_scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
                (
                    "new_scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["old_name", "new_name"],
        ),
        "memory.delete" => schema_with(
            session_prop,
            vec![
                ("name", s("Memory name to delete.")),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["name"],
        ),
        "memory.onboarding" => schema_with(
            session_prop,
            vec![(
                "summary",
                s(
                    "Optional build/test onboarding Markdown notes (recorded idempotently once per workspace).",
                ),
            )],
            &[],
        ),
        "knowledge.list" => schema_with(session_prop, vec![], &[]),
        "knowledge.read" => schema_with(
            session_prop,
            vec![(
                "path",
                s("Relative path under <knowledge_dir>/ (e.g. '<knowledge_dir>/docs/prd.md')."),
            )],
            &["path"],
        ),
        "knowledge.write" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s(
                        "Relative path under <knowledge_dir>/ (requires Dashboard knowledge.write delegation).",
                    ),
                ),
                ("content", s("Markdown or JSON content to write.")),
                (
                    "append",
                    b("Append to existing file instead of overwriting (default false)."),
                ),
            ],
            &["path", "content"],
        ),
        "knowledge.scaffold" => schema_with(
            session_prop,
            vec![
                (
                    "preset",
                    json!({ "type": "string", "enum": ["minimal", "full", "feature"], "default": "minimal" }),
                ),
                (
                    "feature_slug",
                    s("Required kebab-case slug when preset is 'feature' (e.g. 'jwt-auth')."),
                ),
                (
                    "project_name",
                    s("Optional project display name for template headers."),
                ),
                (
                    "overwrite",
                    b("Overwrite existing files if true (default false)."),
                ),
            ],
            &["preset"],
        ),
        "asset.list" => schema_with(
            session_prop,
            vec![
                (
                    "category",
                    json!({
                        "type": "string",
                        "enum": ["images", "svgs", "html", "videos", "raws"],
                        "description": "Optional category filter."
                    }),
                ),
                (
                    "query",
                    s("Optional case-insensitive filename/category search substring."),
                ),
                (
                    "limit",
                    i("Optional maximum items to return (1..=500, default 200)."),
                ),
            ],
            &[],
        ),
        "asset.meta" => schema_with(
            session_prop,
            vec![(
                "path",
                s("Relative raw asset path (e.g. '<knowledge_dir>/raw-assets/images/logo.png')."),
            )],
            &["path"],
        ),
        "asset.read" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Relative raw asset path under <knowledge_dir>/raw-assets/."),
                ),
                (
                    "offset",
                    i("Optional byte offset for UTF-8 text assets (default 0)."),
                ),
                (
                    "limit",
                    i("Optional byte limit for UTF-8 text assets (default 32768, max 131072)."),
                ),
            ],
            &["path"],
        ),
        "asset.extract" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Relative raw asset path under <knowledge_dir>/raw-assets/."),
                ),
                (
                    "page",
                    i("Optional 1-based page/slide number for PDF/PPTX/ODP extraction."),
                ),
                (
                    "sheet",
                    s("Optional worksheet name for XLSX/ODS extraction."),
                ),
                ("offset", i("Optional byte offset for extracted text.")),
                (
                    "limit",
                    i("Optional byte limit for extracted text (max 131072)."),
                ),
            ],
            &["path"],
        ),
        "asset.video_frames" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Relative video asset path under <knowledge_dir>/raw-assets/videos/."),
                ),
                (
                    "at_sec",
                    json!({
                        "type": "number",
                        "description": "Starting timestamp in seconds (non-negative, default 0)."
                    }),
                ),
                (
                    "count",
                    i("Number of frames to sample at 1s intervals (1..=6, default 1)."),
                ),
                (
                    "max_width",
                    i("Maximum frame width in pixels (64..=1280, default 960)."),
                ),
            ],
            &["path"],
        ),
        "asset.copy" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("Active ticket ID owned by this agent authorizing dest_path."),
                ),
                (
                    "source_path",
                    s("Source asset path under <knowledge_dir>/raw-assets/."),
                ),
                (
                    "dest_path",
                    s(
                        "Destination relative path in project source tree (same file extension as source_path; cannot target <knowledge_dir>/).",
                    ),
                ),
                (
                    "on_conflict",
                    json!({
                        "type": "string",
                        "enum": ["reject", "overwrite", "rename"],
                        "default": "reject",
                        "description": "Conflict policy if dest_path already exists."
                    }),
                ),
                (
                    "expected_sha256",
                    s("Optional 64-char hex SHA-256 checksum to verify source_path before copy."),
                ),
            ],
            &["ticket_id", "source_path", "dest_path"],
        ),
        _ => return None,
    })
}
