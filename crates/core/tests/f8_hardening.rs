//! Phase 8 — Hardening: Fuzz/Property Test (T-8.1), Benchmark (T-8.2),
//! and Multi-Agent Load + Backpressure Test (T-8.3).
//!
//! All tests are deterministic (fixed seed, no external network).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;

use mcp_studio_core::cors::{CorsConfig, evaluate_cors, parse_cidrs};
use mcp_studio_core::editor::buffer::{BufferConfig, BufferStore, MapTrunk};
use mcp_studio_core::editor::commit::{CommitPipeline, CommitRequest};
use mcp_studio_core::editor::preflight::syntax_preflight;
use mcp_studio_core::editor::stitcher::BlockEdit;
use mcp_studio_core::policy::resolve_safe_path;
use mcp_studio_core::proxy::{SsrfPolicy, parse_sse_jsonrpc, validate_upstream_url};
use mcp_studio_core::queue::{Job, Queue, QueueConfig};

/// Lightweight deterministic PRNG (SplitMix64) for property/fuzz tests with no new dep.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn gen_string(&mut self, max_len: usize, alphabet: &[u8]) -> String {
        let len = (self.next_u64() as usize) % (max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = (self.next_u64() as usize) % alphabet.len();
            out.push(alphabet[idx] as char);
        }
        out
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("mcp-f8-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

// ---------------------------------------------------------------- T-8.1 Fuzz / Property Tests

#[test]
fn t8_1_fuzz_url_ssrf_cidr_sse_and_cors_never_panic() {
    let mut rng = Rng::new(0xF801_2026);
    let url_chars = b"abcdefghijklmnopqrstuvwxyz0123456789:/.-_@?#[]:% \r\n\t";
    let prod = SsrfPolicy::default();

    for _ in 0..500 {
        let raw = rng.gen_string(96, url_chars);
        let _ = validate_upstream_url(&raw, prod);
        let _ = parse_cidrs(std::slice::from_ref(&raw));
        let _ = parse_sse_jsonrpc(&raw);
    }

    // CORS property: Origin "null" is ALWAYS rejected in auto/custom mode
    for mode in ["auto", "custom"] {
        let cfg = CorsConfig {
            mode: mode.into(),
            allowed_origins: vec!["https://app.example.com".into(), "*".into()],
            allow_public_url: true,
            allow_subdomain_wildcard: true,
            allowed_methods: Some(vec!["POST".into(), "OPTIONS".into()]),
            allowed_headers: Some(vec!["Content-Type".into(), "Authorization".into()]),
            expose_headers: Some(vec!["Mcp-Session-Id".into()]),
            allow_credentials: false,
            max_age: 600,
        };
        let dec = evaluate_cors(
            &cfg,
            Some("null"),
            Some("https://mcp.example.com"),
            &[],
            true,
        );
        assert!(!dec.allowed, "Origin 'null' must always be rejected");
    }
}

#[test]
fn t8_1_fuzz_path_traversal_and_ast_preflight_never_panic() {
    let root = temp_dir("fuzz-path");
    let trusted = vec![root.clone()];
    let ignored = vec![".git".to_string(), "target".to_string()];

    for bad in [
        "../outside.rs",
        "a/../../outside.rs",
        "/etc/passwd",
        ".git/config",
        "target/debug/bin",
        "",
        "src/\0evil.rs",
    ] {
        assert!(
            resolve_safe_path(&root, bad, &ignored, true, &trusted).is_err(),
            "dangerous path '{bad}' must be rejected"
        );
    }

    // Fuzz AST preflight parser with 200 random/broken Rust inputs: must not panic
    let mut rng = Rng::new(0xA57F_0001);
    let rust_chars = b"fn pub struct enum impl {}()[]<>;:,.'\" \n\tabc123_/*!@#";
    for _ in 0..200 {
        let src = rng.gen_string(160, rust_chars);
        let _ = syntax_preflight(src.as_bytes());
    }

    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------- T-8.2 Benchmarks

#[tokio::test]
async fn t8_2_benchmark_queue_dispatch_commit_and_ram_budget() {
    // 1. Queue dispatch throughput: 400 light jobs must finish < 5 seconds
    let queue = Queue::start(
        QueueConfig {
            max_depth: 512,
            workers: 8,
            per_agent_inflight: 64,
        },
        Arc::new(|job: Job| Box::pin(async move { Ok(json!({ "id": job.call_id })) })),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(400);
    for i in 0..400usize {
        let q = queue.clone();
        handles.push(tokio::spawn(async move {
            let job = Job {
                call_id: format!("bench-{i}"),
                workspace_id: "ws-bench".into(),
                tool: "ticket.list".into(),
                agent_id: format!("agent-{}", i % 8),
                session_id: None,
                ticket_id: None,
                args: json!({}),
                deadline_at: now + 30_000,
            };
            match q.submit(job) {
                Ok(rx) => rx.await.ok().is_some_and(|r| r.is_ok()),
                Err(_) => false,
            }
        }));
    }
    let mut ok = 0usize;
    for h in handles {
        if h.await.unwrap() {
            ok += 1;
        }
    }
    let q_elapsed = t0.elapsed();
    assert_eq!(ok, 400);
    assert!(
        q_elapsed < Duration::from_secs(5),
        "queue benchmark too slow: {q_elapsed:?}"
    );

    // 2. Commit pipeline benchmark: 30 sequential atomic commits + AST preflight
    let root = temp_dir("bench-commit");
    std::fs::create_dir_all(root.join("src")).unwrap();
    let file = "src/lib.rs";
    let mut cur = "pub fn counter() -> u32 { 0 }\n".to_string();
    std::fs::write(root.join(file), &cur).unwrap();

    let mut store = BufferStore::new(
        root.join("buffers"),
        "ws-bench",
        BufferConfig {
            ram_budget_bytes: 64 * 1024,
            ..BufferConfig::default()
        },
    )
    .unwrap();
    let mut pipe = CommitPipeline::new(root.clone(), 2_000);
    let c0 = Instant::now();
    for i in 1..=30u32 {
        let ticket = format!("t-{i}");
        let mut trunk = MapTrunk::new();
        trunk.insert(file, cur.as_bytes());
        store.open(&ticket, &trunk).unwrap();
        store.begin_file(&ticket, file, cur.as_bytes()).unwrap();
        let next = format!("pub fn counter() -> u32 {{ {i} }}\n");
        let edits = vec![BlockEdit {
            ticket_id: ticket.clone(),
            block: "fn::counter".into(),
            start: 0,
            end: cur.len(),
            replacement: next.clone(),
        }];
        let req = CommitRequest {
            ticket_id: &ticket,
            path: file,
            base_trunk: cur.as_bytes(),
            edits,
            committed_since_base: Vec::new(),
        };
        pipe.commit(&mut store, &req, syntax_preflight, i64::from(i))
            .unwrap();
        cur = next;
    }
    let c_elapsed = c0.elapsed();
    assert!(
        c_elapsed < Duration::from_secs(5),
        "commit pipeline benchmark too slow: {c_elapsed:?}"
    );
    let final_disk = std::fs::read_to_string(root.join(file)).unwrap();
    assert_eq!(final_disk, "pub fn counter() -> u32 { 30 }\n");

    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------- T-8.3 Multi-Agent Load & Backpressure

#[tokio::test]
async fn t8_3_load_test_multi_agent_and_explicit_backpressure() {
    let executed = Arc::new(AtomicUsize::new(0));
    let exec_c = executed.clone();
    let queue = Queue::start(
        QueueConfig {
            max_depth: 16,
            workers: 4,
            per_agent_inflight: 2,
        },
        Arc::new(move |job: Job| {
            let c = exec_c.clone();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                c.fetch_add(1, Ordering::SeqCst);
                Ok(json!({ "ok": true, "id": job.call_id }))
            })
        }),
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    // 16 parallel agents x 8 requests = 128 concurrent requests to a 16-capacity queue
    let mut handles = Vec::with_capacity(128);
    for agent in 0..16usize {
        for seq in 0..8usize {
            let q = queue.clone();
            handles.push(tokio::spawn(async move {
                let job = Job {
                    call_id: format!("load-{agent}-{seq}"),
                    workspace_id: "ws-load".into(),
                    tool: "ticket.list".into(),
                    agent_id: format!("agent-{agent}"),
                    session_id: None,
                    ticket_id: None,
                    args: json!({}),
                    deadline_at: now + 30_000,
                };
                match q.submit(job) {
                    Ok(rx) => match rx.await {
                        Ok(Ok(_)) => "ok",
                        Ok(Err(_)) => "failed",
                        Err(_) => "dropped",
                    },
                    Err(e) if e.code() == "queue_full" => "queue_full",
                    Err(_) => "other_err",
                }
            }));
        }
    }

    let mut succeeded = 0usize;
    let mut rejected_full = 0usize;
    for h in handles {
        match h.await.unwrap() {
            "ok" => succeeded += 1,
            "queue_full" => rejected_full += 1,
            other => panic!("unexpected failure status: {other}"),
        }
    }

    // No request lost: all end explicitly (ok or queue_full).
    assert_eq!(succeeded + rejected_full, 128);
    assert!(
        succeeded > 0,
        "some requests must have executed successfully"
    );
    assert!(
        rejected_full > 0,
        "backpressure queue_full must trigger when load exceeds capacity"
    );
    assert_eq!(executed.load(Ordering::SeqCst), succeeded);
    assert_eq!(
        queue.depth(),
        0,
        "queue must return to empty after finishing"
    );
}
