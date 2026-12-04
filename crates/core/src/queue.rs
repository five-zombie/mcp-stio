//! Queue core (T-1.2–T-1.4): admission (depth + per-agent), worker pool,
//! deadline, cancel. Queue in-memory (D7); riwayat persisten di `tool_calls`
//! (ditulis executor di server).
//!
//! Fairness MVP: FIFO + batas in-flight per agen; scheduler cerdas menyusul
//! bila butuh (YAGNI sekarang).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{Semaphore, mpsc, oneshot};

#[derive(Debug, Clone)]
pub struct QueueConfig {
    /// Batas total job dalam queue (admission; backpressure eksplisit).
    pub max_depth: usize,
    /// Batas paralel eksekusi (worker pool).
    pub workers: usize,
    /// Batas in-flight per agen.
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
    pub ticket_id: Option<String>,
    pub args: Value,
    /// Deadline absolut (ms epoch). Lewat sebelum dijalankan → `expired`;
    /// eksekusi melewatinya → `timed_out`.
    pub deadline_at: i64,
}

#[derive(Debug)]
pub enum EnqueueError {
    /// Backpressure eksplisit (T-1.4): depth penuh atau batas per-agen.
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

/// Eksekutor tool — dibangun di server (dispatcher ke handler tiket dsb.).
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

/// Queue in-memory dengan admission eksplisit.
pub struct Queue {
    tx: mpsc::Sender<(String, oneshot::Sender<Result<Value, ToolFailure>>)>,
    inner: Arc<Mutex<Inner>>,
    cfg: QueueConfig,
}

impl Queue {
    /// Start queue + dispatcher. `workers` = batas paralel eksekusi;
    /// persistence status `tool_calls` (queued → running → final) menjadi
    /// tanggung jawab executor.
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

        // Dispatcher tunggal: FIFO sesuai urutan submit; eksekusi paralel
        // dibatasi semaphore (worker pool).
        let inner_for_dispatcher = inner.clone();
        tokio::spawn(async move {
            let inner = inner_for_dispatcher;
            while let Some((call_id, done)) = rx.recv().await {
                let permit = match permits.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break, // semaphore ditutup
                };
                let inner = inner.clone();
                let executor = executor.clone();
                tokio::spawn(async move {
                    let _permit = permit;

                    // Ambil job. None = dicancel saat masih antre (pending
                    // sudah dihapus cancel(); depth sudah dikoreksi di sana)
                    // → receiver mendapat Err karena channel ditutup di sini.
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

                    let agent_id = job.agent_id.clone();
                    let now = now_ms();
                    let result = if now >= job.deadline_at {
                        // Deadline lewat sebelum berjalan → `expired` (bukan timed_out).
                        Err(ToolFailure::new(
                            "expired",
                            "deadline lewat sebelum eksekusi",
                        ))
                    } else {
                        let remaining = Duration::from_millis(
                            (job.deadline_at - now).clamp(1, u32::MAX as i64) as u64,
                        );
                        match tokio::time::timeout(remaining, executor(job)).await {
                            Ok(r) => r,
                            Err(_) => {
                                Err(ToolFailure::new("timed_out", "eksekusi melewati deadline"))
                            }
                        }
                    };

                    // Selesai: lepaskan batas in-flight per agen.
                    {
                        let mut g = crate::lock(&inner);
                        release_agent(&mut g, &agent_id);
                    }
                    // Receiver bisa saja sudah pergi (agent disconnect):
                    // hasil tetap tercatat oleh executor (tool_calls) —
                    // kegagalan kirim hanya berarti tidak ada penerima.
                    let _ = done.send(result);
                });
            }
        });

        Arc::new(Queue { tx, inner, cfg })
    }

    /// Admission + enqueue. Mengembalikan receiver hasil; persistence status
    /// `tool_calls` (queued → running → final) menjadi tanggung jawab executor.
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
            *g.per_agent.entry(agent_id).or_insert(0) += 1;
            g.pending.insert(call_id.clone(), job);
        }
        self.tx
            .try_send((call_id, done_tx))
            .map_err(|_| EnqueueError::QueueFull)?;
        Ok(done_rx)
    }

    /// Cancel job yang masih antre (belum diambil worker).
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

    /// Depth saat ini (telemetri T-1.7).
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

    /// Helper test: kirim sinyal release sekali (executor gantung).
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
                // Kirim sinyal release sekali (take dari Mutex).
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
    async fn submit_eksekusi_dan_hasil() {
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
    async fn queue_full_ketika_semua_worker_menggantung() {
        // max_depth 1: job pertama menggantung → submit kedua ditolak.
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
    async fn deadline_lama_expired() {
        // Deadline sudah lewat sebelum eksekusi → `expired` (bukan timed_out).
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
    async fn cancel_sebelum_eksekusi() {
        let (executor, _holder, release_rx) = hanging_executor();
        let q = Queue::start(
            QueueConfig {
                max_depth: 10,
                workers: 1,
                per_agent_inflight: 10,
            },
            executor,
        );

        let first = q.submit(job("c1", "agent-1", 5000)).unwrap(); // menahan satu-satunya worker
        tokio::time::sleep(Duration::from_millis(20)).await;

        let second = q.submit(job("c2", "agent-1", 5000)).unwrap(); // antre
        assert!(q.cancel("c2"), "c2 masih antre → cancel berhasil");
        // Channel ditutup dispatcher → RecvError = dibatalkan.
        let res = second
            .await
            .unwrap_or_else(|_| Err(ToolFailure::new("cancelled", "channel ditutup")))
            .unwrap_err();
        assert_eq!(res.code, "cancelled");

        let _ = release_rx.await;
        let _ = first.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn per_agent_inflight_dibatasi() {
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

        // agen lain tidak terpengaruh
        assert!(q.submit(job("c4", "agent-2", 5000)).is_ok());

        let _ = release_rx.await;
        let _ = tokio::join!(a1, a2);
    }
}
