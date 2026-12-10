//! Queue core (T-1.2–T-1.4): admission (depth + per-agent), worker pool,
//! deadline, cancel. In-memory queue (D7); persistent history in `tool_calls`
//! (written by the executor in the server).
//!
//! MVP fairness: FIFO + per-agent in-flight limit; a smarter scheduler can follow
//! if needed (YAGNI for now).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{Semaphore, mpsc, oneshot};

/// Boot-time recovery policy for unfinished durable queue checkpoints (F20: T-20.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplayPolicy {
    /// Never replay unfinished jobs after a restart; mark them `abandoned_on_restart`.
    #[default]
    None,
    /// Replay only jobs explicitly marked `is_idempotent = true` within their attempt budget;
    /// mutating / non-idempotent jobs are always marked `abandoned_on_restart`.
    IdempotentOnly,
}

impl ReplayPolicy {
    pub fn parse(raw: &str) -> Option<ReplayPolicy> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Some(ReplayPolicy::None),
            "idempotent_only" | "idempotent" => Some(ReplayPolicy::IdempotentOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ReplayPolicy::None => "none",
            ReplayPolicy::IdempotentOnly => "idempotent_only",
        }
    }
}

/// Conservative allowlist of read-only / idempotent MCP tools safe for controlled replay.
/// Any mutating or unknown tool defaults to `false` so it is never replayed silently.
pub fn is_tool_idempotent(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "workflow.status"
            | "profile.get"
            | "ticket.list"
            | "ticket.read"
            | "ticket.history"
            | "ticket.check"
            | "ticket.notices"
            | "plan.list"
            | "plan.read"
            | "plan.validate"
            | "buffer.preview"
            | "buffer.provenance"
            | "file.read"
            | "file.list"
            | "code.grep"
            | "symbol.list"
            | "symbol.find"
            | "symbol.references"
            | "knowledge.list"
            | "knowledge.read"
            | "memory.list"
            | "memory.read"
            | "job.status"
            | "job.wait"
            | "job.list"
            | "cmd.list"
            | "cmd.status"
            | "git.status"
            | "git.diff"
            | "git.log"
            | "git.branch_list"
            | "gh.actions_list"
            | "gh.actions_view"
            | "gh.actions_logs"
            | "gh.pr_list"
            | "gh.pr_view"
    )
}

#[derive(Debug, Clone)]
pub struct QueueConfig {
    /// Total job limit in the queue (admission; explicit backpressure).
    pub max_depth: usize,
    /// Parallel execution limit (worker pool).
    pub workers: usize,
    /// Per-agent in-flight limit.
    pub per_agent_inflight: usize,
}

impl Default for QueueConfig {
    fn default() -> Self {
        QueueConfig {
            max_depth: 256,
            workers: 8,
            per_agent_inflight: 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Job {
    pub call_id: String,
    pub workspace_id: String,
    pub tool: String,
    pub agent_id: String,
    pub session_id: Option<String>,
    pub ticket_id: Option<String>,
    pub args: Value,
    /// Absolute deadline (ms epoch). Past before execution → `expired`;
    /// execution past it → `timed_out`.
    pub deadline_at: i64,
}

#[derive(Debug)]
pub enum EnqueueError {
    /// Explicit backpressure (T-1.4): full depth or per-agent limit.
    QueueFull,
}

impl EnqueueError {
    pub fn code(&self) -> &'static str {
        match self {
            EnqueueError::QueueFull => "queue_full",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolFailure {
    pub code: String,
    pub message: String,
}

impl ToolFailure {
    pub fn new(code: &str, message: impl Into<String>) -> ToolFailure {
        ToolFailure {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Tool executor — built in the server (dispatches to ticket handlers, etc.).
pub type Executor = Arc<
    dyn Fn(Job) -> Pin<Box<dyn Future<Output = Result<Value, ToolFailure>> + Send>> + Send + Sync,
>;

struct Inner {
    depth: usize,
    per_agent: HashMap<String, usize>,
    pending: HashMap<String, Job>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// RAII guard ensuring an agent's in-flight slot is always released even if an executor panics (AUD-T5-01).
struct AgentSlotGuard {
    inner: Arc<Mutex<Inner>>,
    agent_id: String,
    active: bool,
}

impl AgentSlotGuard {
    fn new(inner: Arc<Mutex<Inner>>, agent_id: String) -> Self {
        Self {
            inner,
            agent_id,
            active: true,
        }
    }

    fn release_now(&mut self) {
        if self.active {
            self.active = false;
            let mut g = crate::lock(&self.inner);
            release_agent(&mut g, &self.agent_id);
        }
    }
}

impl Drop for AgentSlotGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// In-memory queue with explicit admission.
pub struct Queue {
    tx: mpsc::Sender<(String, oneshot::Sender<Result<Value, ToolFailure>>)>,
    inner: Arc<Mutex<Inner>>,
    cfg: QueueConfig,
}

impl Queue {
    /// Start the queue + dispatcher. `workers` = parallel execution limit;
    /// `tool_calls` status persistence (queued → running → final) is the
    /// responsibility of the executor.
    pub fn start(cfg: QueueConfig, executor: Executor) -> Arc<Queue> {
        let (tx, mut rx) = mpsc::channel::<(String, oneshot::Sender<Result<Value, ToolFailure>>)>(
            cfg.max_depth.max(1),
        );
        let inner: Arc<Mutex<Inner>> = Arc::new(Mutex::new(Inner {
            depth: 0,
            per_agent: HashMap::new(),
            pending: HashMap::new(),
        }));
        let permits = Arc::new(Semaphore::new(cfg.workers.max(1)));

        // Single dispatcher: FIFO by submit order; parallel execution
        // is bounded by the semaphore (worker pool).
        let inner_for_dispatcher = inner.clone();
        tokio::spawn(async move {
            let inner = inner_for_dispatcher;
            while let Some((call_id, done)) = rx.recv().await {
                let permit = match permits.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break, // semaphore closed
                };
                let inner = inner.clone();
                let executor = executor.clone();
                tokio::spawn(async move {
                    let _permit = permit;

                    // Take job. None = canceled while still queued (pending
                    // was already removed by cancel(); depth was corrected there)
                    // → receiver gets Err because the channel is closed here.
                    let Some(job) = ({
                        let mut g = crate::lock(&inner);
                        let job = g.pending.remove(&call_id);
                        if job.is_some() {
                            g.depth = g.depth.saturating_sub(1);
                        }
                        job
                    }) else {
                        drop(done);
                        return;
                    };

                    let mut slot_guard = AgentSlotGuard::new(inner.clone(), job.agent_id.clone());
                    let now = now_ms();
                    let result = if now >= job.deadline_at {
                        // Deadline passed before execution → `expired` (not timed_out).
                        Err(ToolFailure::new(
                            "expired",
                            "deadline passed before execution",
                        ))
                    } else {
                        let remaining = Duration::from_millis(
                            (job.deadline_at - now).clamp(1, u32::MAX as i64) as u64,
                        );
                        match tokio::time::timeout(remaining, executor(job)).await {
                            Ok(r) => r,
                            Err(_) => {
                                Err(ToolFailure::new("timed_out", "execution exceeded deadline"))
                            }
                        }
                    };

                    // Done: release the per-agent in-flight limit immediately before notifying caller.
                    slot_guard.release_now();
                    // The receiver may already be gone (agent disconnect):
                    // the result is still recorded by the executor (tool_calls) —
                    // a send failure only means there is no receiver.
                    if done.send(result).is_err() { /* receiver dropped (agent disconnected); result already persisted in tool_calls */
                    }
                });
            }
        });

        Arc::new(Queue { tx, inner, cfg })
    }

    /// Admission + enqueue. Returns a result receiver; `tool_calls` status
    /// persistence (queued → running → final) is the executor's responsibility.
    pub fn submit(
        &self,
        job: Job,
    ) -> Result<oneshot::Receiver<Result<Value, ToolFailure>>, EnqueueError> {
        let call_id = job.call_id.clone();
        let agent_id = job.agent_id.clone();
        let (done_tx, done_rx) = oneshot::channel();
        {
            let mut g = crate::lock(&self.inner);
            if g.depth >= self.cfg.max_depth {
                return Err(EnqueueError::QueueFull);
            }
            let inflight = g.per_agent.get(&agent_id).copied().unwrap_or(0);
            if inflight >= self.cfg.per_agent_inflight {
                return Err(EnqueueError::QueueFull);
            }

            g.depth += 1;
            *g.per_agent.entry(agent_id.clone()).or_insert(0) += 1;
            g.pending.insert(call_id.clone(), job);
        }
        if self.tx.try_send((call_id.clone(), done_tx)).is_err() {
            // Roll back admission accounting so canceled tombstones / closed channels never leak capacity (AUD-T5-01).
            let mut g = crate::lock(&self.inner);
            if g.pending.remove(&call_id).is_some() {
                g.depth = g.depth.saturating_sub(1);
                release_agent(&mut g, &agent_id);
            }
            return Err(EnqueueError::QueueFull);
        }
        Ok(done_rx)
    }

    /// Cancel a job still queued (not yet taken by a worker).
    pub fn cancel(&self, call_id: &str) -> bool {
        let mut g = crate::lock(&self.inner);
        if let Some(job) = g.pending.remove(call_id) {
            g.depth = g.depth.saturating_sub(1);
            release_agent(&mut g, &job.agent_id);
            true
        } else {
            false
        }
    }

    /// Current depth (T-1.7 telemetry).
    pub fn depth(&self) -> usize {
        crate::lock(&self.inner).depth
    }
}

fn release_agent(g: &mut Inner, agent: &str) {
    if let Some(c) = g.per_agent.get_mut(agent) {
        *c = c.saturating_sub(1);
        if *c == 0 {
            g.per_agent.remove(agent);
        }
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn job(call_id: &str, agent: &str, deadline_ms: u64) -> Job {
        Job {
            call_id: call_id.to_string(),
            workspace_id: "ws-dev-0001".into(),
            tool: "test.tool".into(),
            agent_id: agent.to_string(),
            session_id: None,
            ticket_id: None,
            args: serde_json::json!({}),
            deadline_at: now_ms() + deadline_ms as i64,
        }
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Test helper: send the release signal once (hanging executor).
    type HangParts = (
        Executor,
        Arc<Mutex<Option<oneshot::Sender<()>>>>,
        oneshot::Receiver<()>,
    );

    fn hanging_executor() -> HangParts {
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let holder: Arc<Mutex<Option<oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(Some(release_tx)));
        let holder_for_exec = holder.clone();
        let executor: Executor = Arc::new(move |_job| {
            let holder = holder_for_exec.clone();
            Box::pin(async move {
                // Send the release signal once (take from the Mutex).
                if let Some(tx) = holder.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                Ok(serde_json::json!({}))
            })
        });
        (executor, holder, release_rx)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn submit_execution_and_result() {
        let q = Queue::start(
            QueueConfig::default(),
            Arc::new(|job| {
                Box::pin(
                    async move { Ok(serde_json::json!({ "echo": job.tool, "call": job.call_id })) },
                )
            }),
        );
        let rx = q.submit(job("c1", "agent-1", 1000)).unwrap();
        let res = rx.await.unwrap().unwrap();
        assert_eq!(res["echo"], "test.tool");
        assert_eq!(q.depth(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn queue_full_when_all_workers_hang() {
        // max_depth 1: first job hangs → second submit is rejected.
        let (executor, _holder, release_rx) = hanging_executor();
        let q = Queue::start(
            QueueConfig {
                max_depth: 1,
                workers: 1,
                per_agent_inflight: 10,
            },
            executor,
        );

        let first = q.submit(job("c1", "agent-1", 5000)).unwrap();
        let err = q.submit(job("c2", "agent-2", 5000)).unwrap_err();
        assert!(matches!(err, EnqueueError::QueueFull));
        assert_eq!(err.code(), "queue_full");

        let res = first.await.unwrap().unwrap();
        assert_eq!(res, serde_json::json!({}));
        drop(release_rx);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_timed_out() {
        let q = Queue::start(
            QueueConfig::default(),
            Arc::new(|_job| {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    Ok(serde_json::json!({}))
                })
            }),
        );
        let rx = q.submit(job("c1", "agent-1", 30)).unwrap();
        let res = rx.await.unwrap().unwrap_err();
        assert_eq!(res.code, "timed_out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn long_deadline_expired() {
        // Deadline already passed before execution → `expired` (not timed_out).
        let q = Queue::start(
            QueueConfig::default(),
            Arc::new(|_job| Box::pin(async move { Ok(serde_json::json!({})) })),
        );
        let mut j = job("c1", "agent-1", 5000);
        j.deadline_at = now_ms() - 1;
        let rx = q.submit(j).unwrap();
        let res = rx.await.unwrap().unwrap_err();
        assert_eq!(res.code, "expired");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_before_execution() {
        let (executor, _holder, release_rx) = hanging_executor();
        let q = Queue::start(
            QueueConfig {
                max_depth: 10,
                workers: 1,
                per_agent_inflight: 10,
            },
            executor,
        );

        let first = q.submit(job("c1", "agent-1", 5000)).unwrap(); // holds the only worker
        tokio::time::sleep(Duration::from_millis(20)).await;

        let second = q.submit(job("c2", "agent-1", 5000)).unwrap(); // antre
        assert!(q.cancel("c2"), "c2 still queued → cancel succeeds");
        // Channel closed by dispatcher → RecvError = cancelled.
        let res = second
            .await
            .unwrap_or_else(|_| Err(ToolFailure::new("cancelled", "channel closed")))
            .unwrap_err();
        assert_eq!(res.code, "cancelled");

        let _ = release_rx.await;
        let _ = first.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn per_agent_inflight_is_bounded() {
        let (executor, _holder, release_rx) = hanging_executor();
        let q = Queue::start(
            QueueConfig {
                max_depth: 10,
                workers: 4,
                per_agent_inflight: 2,
            },
            executor,
        );

        let a1 = q.submit(job("c1", "agent-1", 5000)).unwrap();
        let a2 = q.submit(job("c2", "agent-1", 5000)).unwrap();
        let err = q.submit(job("c3", "agent-1", 5000)).unwrap_err();
        assert!(matches!(err, EnqueueError::QueueFull));

        // other agents are unaffected
        assert!(q.submit(job("c4", "agent-2", 5000)).is_ok());

        let _ = release_rx.await;
        let _ = tokio::join!(a1, a2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aud_t5_01_panic_releases_agent_slot_via_raii_guard() {
        let executor: Executor = Arc::new(|j: Job| {
            Box::pin(async move {
                if j.call_id == "panic-1" {
                    panic!("simulated executor panic");
                }
                Ok(serde_json::json!({ "ok": true, "id": j.call_id }))
            })
        });
        let q = Queue::start(
            QueueConfig {
                max_depth: 4,
                workers: 2,
                per_agent_inflight: 1,
            },
            executor,
        );

        let rx1 = q.submit(job("panic-1", "agent-panic", 5_000)).unwrap();
        // Panicking worker drops `done` sender, closing channel; AgentSlotGuard releases slot on unwind.
        assert!(rx1.await.is_err());

        // Subsequent job for the same agent must be admitted immediately (no permanent slot leak).
        let rx2 = q
            .submit(job("after-panic", "agent-panic", 5_000))
            .expect("agent slot must be released after worker panic");
        let out = rx2.await.unwrap().unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["id"], "after-panic");
    }
}
