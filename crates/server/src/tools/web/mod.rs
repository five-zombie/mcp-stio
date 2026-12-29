//! Native `group.web` MCP tools (`F46` / `T-46.1`–`T-46.2`):
//! pure in-memory `web.fetch` and `web.crawl` backed by `ureq = "2"`,
//! strict per-hop SSRF + DNS verification, local raster magic-bytes checks,
//! bounded stream reads (anti gzip bomb), and a shared 30% available-RAM CAS ledger.

use std::fmt;
use std::time::Duration;

use serde_json::Value;

use mcp_studio_core::queue::ToolFailure;

use super::ToolRuntime;

pub(super) mod crawl;
pub(super) mod fetch;
pub(super) mod media;
pub(super) mod ram;
pub(super) mod url;

use ram::SHARED_WEB_RAM_LEDGER;

/// Maximum raw raster image size allowed by `web.fetch` (1 MiB).
/// Base64 encoding expands this to 1,398,104 bytes (~1.33 MiB), leaving ~682 KiB
/// headroom under `MAX_TRACE_RESPONSE_CAPTURE` (2 MiB) in `http/trace.rs`.
pub(crate) const MAX_WEB_IMAGE_BYTES: usize = 1_048_576;

/// Maximum raw text body read from a single HTTP response before slicing (1 MiB).
pub(crate) const MAX_WEB_TEXT_BYTES: usize = 1_048_576;

/// Default and maximum text slice sizes for `limit`/`offset` pagination.
pub(crate) const DEFAULT_TEXT_SLICE_BYTES: usize = 32_768;
pub(crate) const MAX_TEXT_SLICE_BYTES: usize = 131_072;

/// Network deadlines for `web.fetch` and `web.crawl`.
pub(crate) const MAX_FETCH_DEADLINE: Duration = Duration::from_secs(10);
pub(crate) const MAX_CRAWL_DEADLINE: Duration = Duration::from_secs(70);

/// Minimum queue deadline applied exclusively to `web.crawl` (70s crawl + ~15s headroom).
pub(super) const MIN_CRAWL_QUEUE_TIMEOUT_MS: i64 = 85_000;

/// Compute the queue deadline timestamp for a tool call.
/// Only `web.crawl` receives the 85_000 ms floor; all other tools keep `default_timeout_ms`.
pub(super) fn effective_deadline_at(tool: &str, now: i64, default_timeout_ms: i64) -> i64 {
    let timeout_ms = if tool == "web.crawl" {
        default_timeout_ms.max(MIN_CRAWL_QUEUE_TIMEOUT_MS)
    } else {
        default_timeout_ms
    };
    now.saturating_add(timeout_ms)
}

/// Default and hard-capped crawl bounds.
pub(crate) const DEFAULT_CRAWL_MAX_DEPTH: usize = 2;
pub(crate) const MAX_CRAWL_DEPTH_CAP: usize = 5;
pub(crate) const DEFAULT_CRAWL_MAX_PAGES: usize = 10;
pub(crate) const MAX_CRAWL_PAGES_CAP: usize = 50;

/// Maximum extracted links kept per crawled HTML page to bound memory.
pub(crate) const MAX_LINKS_PER_PAGE: usize = 256;

/// Maximum share of available RAM reserved across all in-flight `web.*` calls (30%).
pub(crate) const WEB_RAM_SHARE_NUM: u64 = 30;
pub(crate) const WEB_RAM_SHARE_DEN: u64 = 100;

/// Estimated peak RAM multiplier for raster image buffering + Base64 + JSON envelope.
pub(crate) const IMAGE_RAM_PEAK_FACTOR: u64 = 3;

/// Default retry hint returned on `memory_pressure` (HTTP 503 + `Retry-After`).
pub(crate) const DEFAULT_MEMORY_RETRY_AFTER_MS: u64 = 1_000;

/// Typed errors emitted by `group.web` helpers and handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WebError {
    InvalidParams(String),
    UnsafeUrl(String),
    CrossOriginRedirect(String),
    TooManyRedirects,
    UnsupportedContentType(String),
    ResponseTooLarge(usize),
    InvalidImage(String),
    Timeout(String),
    MemoryPressure {
        requested_bytes: u64,
        inflight_bytes: u64,
        budget_bytes: u64,
        retry_after_ms: u64,
    },
    Io(String),
}

impl WebError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            WebError::InvalidParams(_) => "invalid_params",
            WebError::UnsafeUrl(_) => "unsafe_url",
            WebError::CrossOriginRedirect(_) => "cross_origin_redirect",
            WebError::TooManyRedirects => "too_many_redirects",
            WebError::UnsupportedContentType(_) => "unsupported_content_type",
            WebError::ResponseTooLarge(_) => "response_too_large",
            WebError::InvalidImage(_) => "invalid_image",
            WebError::Timeout(_) => "timeout",
            WebError::MemoryPressure { .. } => "memory_pressure",
            WebError::Io(_) => "io_error",
        }
    }

    pub(crate) fn retry_after_ms(&self) -> Option<u64> {
        match self {
            WebError::MemoryPressure { retry_after_ms, .. } => Some(*retry_after_ms),
            _ => None,
        }
    }

    pub(crate) fn to_tool_failure(&self) -> ToolFailure {
        let failure = ToolFailure::new(self.code(), self.to_string());
        match self.retry_after_ms() {
            Some(ms) => failure.with_retry_after_ms(ms),
            None => failure,
        }
    }
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebError::InvalidParams(msg) => write!(f, "invalid parameter: {msg}"),
            WebError::UnsafeUrl(msg) => write!(f, "unsafe URL: {msg}"),
            WebError::CrossOriginRedirect(target) => {
                write!(f, "cross-origin redirect rejected during crawl: {target}")
            }
            WebError::TooManyRedirects => write!(f, "too many redirects"),
            WebError::UnsupportedContentType(ct) => {
                write!(f, "unsupported content type: {ct}")
            }
            WebError::ResponseTooLarge(limit) => {
                write!(f, "response body exceeds the {limit}-byte limit")
            }
            WebError::InvalidImage(msg) => write!(f, "invalid image payload: {msg}"),
            WebError::Timeout(msg) => write!(f, "web request timed out: {msg}"),
            WebError::MemoryPressure {
                requested_bytes,
                inflight_bytes,
                budget_bytes,
                ..
            } => write!(
                f,
                "web RAM budget exceeded (requested={requested_bytes}, inflight={inflight_bytes}, budget={budget_bytes})"
            ),
            WebError::Io(msg) => write!(f, "I/O error while reading response: {msg}"),
        }
    }
}

impl ToolRuntime {
    /// Entrypoint for `web.fetch` and `web.crawl`.
    pub(super) fn handle_web_tool(&self, tool: &str, args: &Value) -> Result<Value, ToolFailure> {
        #[cfg(test)]
        let env = {
            let override_opt = *mcp_studio_core::lock(&self.web_test_env_override);
            match override_opt {
                Some((policy, budget_override)) => fetch::FetchEnv::for_test(
                    &SHARED_WEB_RAM_LEDGER,
                    &self.governor,
                    policy,
                    policy,
                    budget_override,
                ),
                None => fetch::FetchEnv::production(&SHARED_WEB_RAM_LEDGER, &self.governor),
            }
        };
        #[cfg(not(test))]
        let env = fetch::FetchEnv::production(&SHARED_WEB_RAM_LEDGER, &self.governor);
        match tool {
            "web.fetch" => fetch::handle_web_fetch(&env, args),
            "web.crawl" => crawl::handle_web_crawl(&env, args),
            _ => Err(ToolFailure::new(
                "unknown_tool",
                format!("unknown web tool: {tool}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_runtime() -> Arc<ToolRuntime> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-web-wiring-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).expect("open temp db");
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000)
            .expect("migrate temp db");
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).expect("seed workspace");
        ToolRuntime::new(db, 60_000)
    }

    fn grouped_names(list: &Value) -> Vec<String> {
        list["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect()
    }

    #[test]
    fn web_tools_require_tools_job_and_hide_from_read_and_virtual_write() {
        assert_eq!(crate::auth::required_scope("web.fetch"), "tools:job");
        assert_eq!(crate::auth::required_scope("web.crawl"), "tools:job");

        let rt = test_runtime();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;

        for hidden_scope in ["tools:read", "virtual:write"] {
            let list = super::super::groups::tools_list_json_grouped(
                &rt,
                ws,
                &[hidden_scope.to_string()],
                &[],
            );
            let names = grouped_names(&list);
            assert!(
                !names.iter().any(|n| n == "group.web"),
                "scope={hidden_scope} must not see group.web: {names:?}"
            );
        }

        let job_list =
            super::super::groups::tools_list_json_grouped(&rt, ws, &["tools:job".to_string()], &[]);
        let names = grouped_names(&job_list);
        assert!(names.iter().any(|n| n == "group.web"), "{names:?}");
        let web_group = job_list["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|t| t["name"] == "group.web")
            .expect("group.web entry");
        let actions: Vec<&str> = web_group["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .expect("action enum")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(actions, vec!["web.fetch", "web.crawl"]);
    }

    #[test]
    fn web_tools_are_non_idempotent_and_only_crawl_overrides_deadline() {
        assert!(!mcp_studio_core::queue::is_tool_idempotent("web.fetch"));
        assert!(!mcp_studio_core::queue::is_tool_idempotent("web.crawl"));

        let now = 1_000_000;
        assert_eq!(
            effective_deadline_at("web.fetch", now, 60_000),
            now + 60_000
        );
        assert_eq!(
            effective_deadline_at("ticket.list", now, 60_000),
            now + 60_000
        );
        assert_eq!(
            effective_deadline_at("web.crawl", now, 60_000),
            now + 85_000
        );
        assert_eq!(
            effective_deadline_at("web.crawl", now, 120_000),
            now + 120_000
        );
    }

    #[test]
    fn batch_exec_rejects_web_fetch_and_web_crawl() {
        let rt = test_runtime();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        for tool in ["web.fetch", "web.crawl"] {
            let err = rt
                .dispatch_args(
                    ws,
                    "batch.exec",
                    "agent-1",
                    None,
                    &json!({
                        "steps": [{
                            "name": tool,
                            "arguments": { "url": "https://example.test/" }
                        }]
                    }),
                    "c_test",
                )
                .expect_err("batch.exec must reject web.*");
            assert_eq!(err.code, "invalid_params", "tool={tool}");
        }
    }
}
