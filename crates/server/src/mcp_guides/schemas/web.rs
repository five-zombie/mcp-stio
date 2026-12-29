//! Web fetch and crawl tool schemas (`F46` / `T-46.4`).

use serde_json::{Value, json};

use super::helpers::{i, s, schema_with};

pub(super) fn schema_for(tool: &str, session_prop: Value) -> Option<Value> {
    Some(match tool {
        "web.fetch" => schema_with(
            session_prop,
            vec![
                (
                    "url",
                    s(
                        "Public HTTP(S) URL to fetch (max 2048 bytes, no embedded credentials; public GitHub blob URLs map to raw.githubusercontent.com). Requires tools:job (which also allows job.start/cmd.exec/session.run_probe). Not allowed inside batch.exec.",
                    ),
                ),
                (
                    "method",
                    json!({
                        "type": "string",
                        "enum": ["GET", "HEAD"],
                        "description": "HTTP method (default 'GET'; no custom headers or request body)."
                    }),
                ),
                (
                    "offset",
                    i("Byte offset for UTF-8-safe text slice pagination (default 0)."),
                ),
                (
                    "limit",
                    i(
                        "Maximum text bytes to return (1..=131072, default 32768; total JSON envelope is capped by default_max_tool_answer_chars).",
                    ),
                ),
            ],
            &["url"],
        ),
        "web.crawl" => schema_with(
            session_prop,
            vec![
                (
                    "url",
                    s(
                        "Starting public HTTP(S) URL for same-origin BFS crawl (max 2048 bytes, no embedded credentials, 70s total deadline with min(10s, remaining) per request). Requires tools:job (which also allows job.start/cmd.exec/session.run_probe). Not allowed inside batch.exec.",
                    ),
                ),
                (
                    "max_depth",
                    i("Maximum BFS link depth from start URL (0..=5, default 2)."),
                ),
                (
                    "max_pages",
                    i("Maximum number of pages to fetch (1..=50, default 10)."),
                ),
                (
                    "offset",
                    i(
                        "Byte offset applied to each crawled page's UTF-8-safe text slice (default 0).",
                    ),
                ),
                (
                    "limit",
                    i(
                        "Shared total text byte budget returned across crawled pages (1..=131072, default 32768; total JSON envelope is capped by default_max_tool_answer_chars).",
                    ),
                ),
            ],
            &["url"],
        ),
        _ => return None,
    })
}
