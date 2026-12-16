//! Background Job Manager with Heartbeat & Completion Notice (A9).
//!
//! Designed for heavy/long-running operations (`cargo test`, `cargo clippy`, `verify`,
//! `knl-view sources sync`, etc.) so that:
//! - `job.start` returns a `job_id` quickly (< 50ms) without blocking MCP.
//! - The worker runs in the background (`spawn_blocking`), updates heartbeats
//!   periodically, caps stdout/stderr size, and enforces timeout & cancel
//!   with `kill()` + `wait()` (no zombie processes).
//! - `job.wait` provides bounded long-polling that wakes immediately on completion
//!   or returns a heartbeat snapshot while still running.
//! - When a job finishes, a completion notice is enqueued per
//!   `(workspace_id, agent_id)` to be piggybacked on the next `tools/call` response
//!   response (D23 + A9).

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

pub const MAX_JOBS: usize = 256;
pub const MAX_CONCURRENT_PER_WORKSPACE: usize = 8;
pub const MAX_OUTPUT_TAIL_BYTES: usize = 16 * 1024;
pub const MAX_LOG_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_JOB_LOG_LIMIT_BYTES: usize = 32 * 1024;
pub const MAX_JOB_LOG_LIMIT_BYTES: usize = 256 * 1024;
pub const DEFAULT_JOB_TIMEOUT_MS: i64 = 120_000;
pub const MIN_JOB_TIMEOUT_MS: i64 = 1_000;
pub const MAX_JOB_TIMEOUT_MS: i64 = 600_000;
pub const DEFAULT_WAIT_MS: u64 = 10_000;
pub const MIN_WAIT_MS: u64 = 50;
pub const MAX_WAIT_MS: u64 = 30_000;
pub const HEARTBEAT_INTERVAL_MS: i64 = 2_000;
const MAX_NOTICES_PER_AGENT: usize = 64;
const JOB_PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const JOB_WAIT_POLL_FAST_MS: u64 = 40;
const JOB_WAIT_POLL_STEADY_MS: u64 = 100;
const JOB_WAIT_FAST_WINDOW_MS: i64 = 2_000;

/// Sensitive environment variables that are ALWAYS stripped from background child processes.
const STRIPPED_ENV_VARS: &[&str] = &[
    "MCP_STUDIO_MASTER_KEY",
    "TUNNEL_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Running => "running",
            JobStatus::Succeeded => "succeeded",
            JobStatus::Failed => "failed",
            JobStatus::TimedOut => "timed_out",
            JobStatus::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, JobStatus::Running)
    }
}

#[derive(Debug, Clone)]
pub struct JobSnapshot {
    pub id: String,
    pub workspace_id: String,
    pub agent_id: String,
    pub label: String,
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    pub started_at_ms: i64,
    pub updated_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub last_heartbeat_ms: i64,
    pub elapsed_ms: i64,
    pub timeout_ms: i64,
    pub output_tail: String,
    pub output_truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JobLogPage {
    pub job_id: String,
    pub status: JobStatus,
    pub offset: u64,
    pub next_offset: u64,
    pub base_offset: u64,
    pub total_bytes: u64,
    pub has_more: bool,
    pub eof: bool,
    pub truncated_before: bool,
    pub chunk: String,
}

#[derive(Debug, Clone)]
pub struct JobNotice {
    pub job_id: String,
    pub workspace_id: String,
    pub agent_id: String,
    pub label: String,
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    pub elapsed_ms: i64,
    pub summary: String,
    pub finished_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobError {
    InvalidCommand(&'static str),
    CapacityReached,
    WorkspaceLimitReached,
    NotFound,
}

impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JobError::InvalidCommand(m) => write!(f, "invalid background job command: {m}"),
            JobError::CapacityReached => write!(f, "maximum background job capacity reached"),
            JobError::WorkspaceLimitReached => {
                write!(f, "active parallel job limit per workspace reached")
            }
            JobError::NotFound => write!(f, "background job not found"),
        }
    }
}

impl std::error::Error for JobError {}

pub struct StartCommandReq {
    pub workspace_id: String,
    pub agent_id: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub label: Option<String>,
    pub timeout_ms: Option<i64>,
}

#[derive(Default)]
struct LogBuffer {
    buf: VecDeque<u8>,
    base_offset: u64,
    total_bytes: u64,
}

impl LogBuffer {
    fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(JOB_PIPE_READ_CHUNK_BYTES),
            base_offset: 0,
            total_bytes: 0,
        }
    }

    fn push_chunk(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if data.len() >= MAX_LOG_BYTES {
            let drop_from_buf = self.buf.len() as u64;
            let drop_from_data = (data.len() - MAX_LOG_BYTES) as u64;
            self.base_offset = self
                .base_offset
                .saturating_add(drop_from_buf)
                .saturating_add(drop_from_data);
            self.buf.clear();
            self.buf.extend(&data[data.len() - MAX_LOG_BYTES..]);
        } else {
            let overflow = (self.buf.len() + data.len()).saturating_sub(MAX_LOG_BYTES);
            if overflow > 0 {
                drop(self.buf.drain(..overflow));
                self.base_offset = self.base_offset.saturating_add(overflow as u64);
            }
            self.buf.extend(data);
        }
    }

    fn tail_bytes(&self) -> (Vec<u8>, bool) {
        let truncated = self.total_bytes > MAX_OUTPUT_TAIL_BYTES as u64;
        let skip = self.buf.len().saturating_sub(MAX_OUTPUT_TAIL_BYTES);
        let bytes = self.slice_range(skip, self.buf.len().saturating_sub(skip));
        (bytes, truncated)
    }

    fn slice_range(&self, rel_start: usize, len: usize) -> Vec<u8> {
        if len == 0 || rel_start >= self.buf.len() {
            return Vec::new();
        }
        let take = len.min(self.buf.len() - rel_start);
        let (a, b) = self.buf.as_slices();
        let mut out = Vec::with_capacity(take);
        if rel_start < a.len() {
            let from_a = (a.len() - rel_start).min(take);
            out.extend_from_slice(&a[rel_start..rel_start + from_a]);
            let rem = take - from_a;
            if rem > 0 {
                out.extend_from_slice(&b[..rem]);
            }
        } else {
            let b_start = rel_start - a.len();
            out.extend_from_slice(&b[b_start..b_start + take]);
        }
        out
    }

    fn read_page(
        &self,
        job_id: &str,
        status: JobStatus,
        requested_offset: u64,
        limit: usize,
    ) -> JobLogPage {
        let clamped_limit = limit.clamp(1, MAX_JOB_LOG_LIMIT_BYTES);
        let start_offset = requested_offset.max(self.base_offset).min(self.total_bytes);
        let rel_start = start_offset.saturating_sub(self.base_offset) as usize;
        let avail = self.buf.len().saturating_sub(rel_start);
        let take = avail.min(clamped_limit);
        let bytes = self.slice_range(rel_start, take);
        let next_offset = start_offset.saturating_add(bytes.len() as u64);
        let has_more = next_offset < self.total_bytes;
        JobLogPage {
            job_id: job_id.to_string(),
            status,
            offset: start_offset,
            next_offset,
            base_offset: self.base_offset,
            total_bytes: self.total_bytes,
            has_more,
            eof: !has_more && status.is_terminal(),
            truncated_before: requested_offset < self.base_offset,
            chunk: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

struct JobEntry {
    id: String,
    workspace_id: String,
    agent_id: String,
    label: String,
    status: JobStatus,
    exit_code: Option<i32>,
    started_at_ms: i64,
    updated_at_ms: i64,
    finished_at_ms: Option<i64>,
    last_heartbeat_ms: i64,
    timeout_ms: i64,
    output_tail: Vec<u8>,
    output_truncated: bool,
    log: Arc<Mutex<LogBuffer>>,
    error: Option<String>,
    cancel_flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl JobEntry {
    fn snapshot(&self, now: i64) -> JobSnapshot {
        let end = self.finished_at_ms.unwrap_or(now);
        JobSnapshot {
            id: self.id.clone(),
            workspace_id: self.workspace_id.clone(),
            agent_id: self.agent_id.clone(),
            label: self.label.clone(),
            status: self.status,
            exit_code: self.exit_code,
            started_at_ms: self.started_at_ms,
            updated_at_ms: self.updated_at_ms,
            finished_at_ms: self.finished_at_ms,
            last_heartbeat_ms: self.last_heartbeat_ms,
            elapsed_ms: end.saturating_sub(self.started_at_ms).max(0),
            timeout_ms: self.timeout_ms,
            output_tail: String::from_utf8_lossy(&self.output_tail).into_owned(),
            output_truncated: self.output_truncated,
            error: self.error.clone(),
        }
    }
}

#[derive(Default)]
struct Inner {
    jobs: HashMap<String, JobEntry>,
    /// Completion notice queue per `(workspace_id, agent_id)`.
    notices: HashMap<(String, String), VecDeque<JobNotice>>,
}

/// In-memory background job manager that is concurrency-safe and workspace-isolated.
#[derive(Default)]
pub struct BackgroundJobs {
    inner: Mutex<Inner>,
}

impl Drop for BackgroundJobs {
    fn drop(&mut self) {
        // Signal cancel to all active jobs when the manager is dropped so workers kill + wait promptly.
        let g = crate::lock(&self.inner);
        for entry in g.jobs.values() {
            if !entry.status.is_terminal() {
                entry.cancel_flag.store(true, Ordering::SeqCst);
                entry.notify.notify_waiters();
            }
        }
    }
}

impl BackgroundJobs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Start an external command in the background without a shell (`Command::new(program).args(args)`).
    pub fn start_command(self: &Arc<Self>, req: StartCommandReq) -> Result<JobSnapshot, JobError> {
        let program = req.program.trim().to_string();
        if program.is_empty() || program.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(JobError::InvalidCommand(
                "program is empty or contains illegal characters",
            ));
        }
        for a in &req.args {
            if a.bytes().any(|b| b == 0) {
                return Err(JobError::InvalidCommand("argument contains a null byte"));
            }
        }

        let timeout_ms = req
            .timeout_ms
            .unwrap_or(DEFAULT_JOB_TIMEOUT_MS)
            .clamp(MIN_JOB_TIMEOUT_MS, MAX_JOB_TIMEOUT_MS);
        let label = req
            .label
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if req.args.is_empty() {
                    program.clone()
                } else {
                    format!("{program} {}", req.args.join(" "))
                }
            });

        let now = now_ms();
        let job_id = new_job_id();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let log = Arc::new(Mutex::new(LogBuffer::new()));

        let snapshot = {
            let mut g = crate::lock(&self.inner);
            let active_in_ws = g
                .jobs
                .values()
                .filter(|j| j.workspace_id == req.workspace_id && !j.status.is_terminal())
                .count();
            if active_in_ws >= MAX_CONCURRENT_PER_WORKSPACE {
                return Err(JobError::WorkspaceLimitReached);
            }
            if g.jobs.len() >= MAX_JOBS {
                // Evict the oldest finished job
                let oldest_done = g
                    .jobs
                    .iter()
                    .filter(|(_, j)| j.status.is_terminal())
                    .min_by_key(|(_, j)| j.finished_at_ms.unwrap_or(j.updated_at_ms))
                    .map(|(k, _)| k.clone());
                match oldest_done {
                    Some(k) => {
                        g.jobs.remove(&k);
                    }
                    None => return Err(JobError::CapacityReached),
                }
            }
            let entry = JobEntry {
                id: job_id.clone(),
                workspace_id: req.workspace_id,
                agent_id: req.agent_id,
                label,
                status: JobStatus::Running,
                exit_code: None,
                started_at_ms: now,
                updated_at_ms: now,
                finished_at_ms: None,
                last_heartbeat_ms: now,
                timeout_ms,
                output_tail: Vec::new(),
                output_truncated: false,
                log: Arc::clone(&log),
                error: None,
                cancel_flag: cancel_flag.clone(),
                notify: notify.clone(),
            };
            let snap = entry.snapshot(now);
            g.jobs.insert(job_id.clone(), entry);
            snap
        };

        let mgr = Arc::clone(self);
        let args = req.args;
        let cwd = req.cwd;
        tokio::task::spawn_blocking(move || {
            run_command_worker(
                mgr,
                job_id,
                program,
                args,
                cwd,
                timeout_ms,
                cancel_flag,
                notify,
                log,
            );
        });

        Ok(snapshot)
    }

    /// Get job status (scoped to `workspace_id`).
    pub fn status(&self, workspace_id: &str, job_id: &str) -> Result<JobSnapshot, JobError> {
        let now = now_ms();
        let g = crate::lock(&self.inner);
        let entry = g.jobs.get(job_id).ok_or(JobError::NotFound)?;
        if entry.workspace_id != workspace_id {
            return Err(JobError::NotFound);
        }
        Ok(entry.snapshot(now))
    }

    /// List jobs in a workspace (optional `status` filter).
    pub fn list(&self, workspace_id: &str, status_filter: Option<&str>) -> Vec<JobSnapshot> {
        let now = now_ms();
        let g = crate::lock(&self.inner);
        let mut out: Vec<JobSnapshot> = g
            .jobs
            .values()
            .filter(|j| j.workspace_id == workspace_id)
            .filter(|j| status_filter.is_none_or(|f| j.status.as_str() == f))
            .map(|j| j.snapshot(now))
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.started_at_ms));
        out
    }

    /// Bounded long-poll: wake immediately when the job finishes, or return a
    /// heartbeat snapshot (`is_heartbeat = true`) if still running after `max_wait_ms`.
    pub async fn wait(
        &self,
        workspace_id: &str,
        job_id: &str,
        max_wait_ms: Option<u64>,
    ) -> Result<(JobSnapshot, bool), JobError> {
        let wait_ms = max_wait_ms
            .unwrap_or(DEFAULT_WAIT_MS)
            .clamp(MIN_WAIT_MS, MAX_WAIT_MS);
        let notify = {
            let now = now_ms();
            let g = crate::lock(&self.inner);
            let entry = g.jobs.get(job_id).ok_or(JobError::NotFound)?;
            if entry.workspace_id != workspace_id {
                return Err(JobError::NotFound);
            }
            if entry.status.is_terminal() {
                return Ok((entry.snapshot(now), false));
            }
            entry.notify.clone()
        };

        // Wait for completion notification or heartbeat timeout without holding the lock.
        let notified = notify.notified();
        // Elapsed timeout simply wakes the poll loop to re-check terminal job state.
        match tokio::time::timeout(Duration::from_millis(wait_ms), notified).await {
            Ok(()) | Err(_) => {}
        }

        let snap = self.status(workspace_id, job_id)?;
        let is_heartbeat = !snap.status.is_terminal();
        Ok((snap, is_heartbeat))
    }

    /// Signal cancellation to all non-terminal background jobs on graceful shutdown (AUD-T5-02).
    pub fn cancel_all(&self) -> usize {
        let now = now_ms();
        let mut g = crate::lock(&self.inner);
        let mut count = 0usize;
        for entry in g.jobs.values_mut() {
            if !entry.status.is_terminal() {
                entry.cancel_flag.store(true, Ordering::SeqCst);
                entry.updated_at_ms = now;
                entry.notify.notify_waiters();
                count += 1;
            }
        }
        count
    }

    /// Read a paginated slice of a job's retained output log (scoped to `workspace_id`).
    pub fn read_log(
        &self,
        workspace_id: &str,
        job_id: &str,
        offset: u64,
        limit: usize,
    ) -> Result<JobLogPage, JobError> {
        let (status, log) = {
            let g = crate::lock(&self.inner);
            let entry = g.jobs.get(job_id).ok_or(JobError::NotFound)?;
            if entry.workspace_id != workspace_id {
                return Err(JobError::NotFound);
            }
            (entry.status, Arc::clone(&entry.log))
        };
        let buf = crate::lock(&log);
        Ok(buf.read_page(job_id, status, offset, limit))
    }

    /// Cancel an active job: set the cancel flag so the worker promptly `kill()`s + `wait()`s.
    pub fn cancel(&self, workspace_id: &str, job_id: &str) -> Result<JobSnapshot, JobError> {
        let now = now_ms();
        let mut g = crate::lock(&self.inner);
        let entry = g.jobs.get_mut(job_id).ok_or(JobError::NotFound)?;
        if entry.workspace_id != workspace_id {
            return Err(JobError::NotFound);
        }
        if !entry.status.is_terminal() {
            entry.cancel_flag.store(true, Ordering::SeqCst);
            entry.updated_at_ms = now;
        }
        Ok(entry.snapshot(now))
    }

    /// Take and clear all completion notices for `(workspace_id, agent_id)`.
    /// Called on the `notices` piggyback path (D23 + A9).
    pub fn take_notices(&self, workspace_id: &str, agent_id: &str) -> Vec<JobNotice> {
        let mut g = crate::lock(&self.inner);
        let key = (workspace_id.to_string(), agent_id.to_string());
        g.notices
            .remove(&key)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Return `(workspace_id, agent_id)` pairs for all currently running background jobs.
    pub fn running_workspace_agents(&self) -> Vec<(String, String)> {
        let g = crate::lock(&self.inner);
        g.jobs
            .values()
            .filter(|e| !e.status.is_terminal())
            .map(|e| (e.workspace_id.clone(), e.agent_id.clone()))
            .collect()
    }

    fn record_heartbeat(&self, job_id: &str, now: i64) {
        let mut g = crate::lock(&self.inner);
        if let Some(entry) = g.jobs.get_mut(job_id)
            && !entry.status.is_terminal()
        {
            entry.last_heartbeat_ms = now;
            entry.updated_at_ms = now;
        }
    }

    #[allow(clippy::too_many_arguments)] // internal helper, sole caller from worker
    fn finish_job(
        &self,
        job_id: &str,
        status: JobStatus,
        exit_code: Option<i32>,
        output_tail: Vec<u8>,
        output_truncated: bool,
        error: Option<String>,
        now: i64,
    ) {
        let notify = {
            let mut g = crate::lock(&self.inner);
            let Some(entry) = g.jobs.get_mut(job_id) else {
                return;
            };
            entry.status = status;
            entry.exit_code = exit_code;
            entry.output_tail = output_tail;
            entry.output_truncated = output_truncated;
            entry.error = error.clone();
            entry.updated_at_ms = now;
            entry.last_heartbeat_ms = now;
            entry.finished_at_ms = Some(now);

            let elapsed_ms = now.saturating_sub(entry.started_at_ms).max(0);
            let summary = match (&error, exit_code) {
                (Some(e), _) => format!("{} ({})", status.as_str(), e),
                (None, Some(code)) => format!("{} (exit={code}, {elapsed_ms}ms)", status.as_str()),
                (None, None) => format!("{} ({elapsed_ms}ms)", status.as_str()),
            };
            let notice = JobNotice {
                job_id: entry.id.clone(),
                workspace_id: entry.workspace_id.clone(),
                agent_id: entry.agent_id.clone(),
                label: entry.label.clone(),
                status,
                exit_code,
                elapsed_ms,
                summary,
                finished_at_ms: now,
            };
            let key = (entry.workspace_id.clone(), entry.agent_id.clone());
            let notify = entry.notify.clone();
            let q = g.notices.entry(key).or_default();
            if q.len() >= MAX_NOTICES_PER_AGENT {
                q.pop_front();
            }
            q.push_back(notice);
            notify
        };
        notify.notify_waiters();
    }
}

#[allow(clippy::too_many_arguments)] // internal worker, sole caller from start_command
fn run_command_worker(
    mgr: Arc<BackgroundJobs>,
    job_id: String,
    program: String,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    timeout_ms: i64,
    cancel_flag: Arc<AtomicBool>,
    _notify: Arc<Notify>,
    out_buf: Arc<Mutex<LogBuffer>>,
) {
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in STRIPPED_ENV_VARS {
        cmd.env_remove(var);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            mgr.finish_job(
                &job_id,
                JobStatus::Failed,
                None,
                Vec::new(),
                false,
                Some(format!("failed to run '{program}': {e}")),
                now_ms(),
            );
            return;
        }
    };

    // Read stdout & stderr on separate threads so the pipe does not deadlock on large output.
    let out_reader = child.stdout.take().map(|r| {
        let buf = Arc::clone(&out_buf);
        std::thread::spawn(move || drain_capped(r, &buf))
    });
    let err_reader = child.stderr.take().map(|r| {
        let buf = Arc::clone(&out_buf);
        std::thread::spawn(move || drain_capped(r, &buf))
    });

    let started = now_ms();
    let mut last_hb = started;
    let final_status;
    let mut final_code: Option<i32> = None;
    let mut final_err: Option<String> = None;

    loop {
        let now = now_ms();
        if cancel_flag.load(Ordering::SeqCst) {
            // Explicit cleanup so the child process does not become a zombie (A3/A9).
            // Best-effort kill + reap of timed-out or cancelled child process.
            crate::terminate_child(&mut child);
            final_status = JobStatus::Cancelled;
            final_err = Some("cancelled by agent".to_string());
            break;
        }
        if now.saturating_sub(started) >= timeout_ms {
            // Timeout: force-stop & reap the child process (A3/A9).
            // Best-effort kill + reap of timed-out or cancelled child process.
            crate::terminate_child(&mut child);
            final_status = JobStatus::TimedOut;
            final_err = Some(format!("exceeded time limit {timeout_ms}ms"));
            break;
        }
        match child.try_wait() {
            Ok(Some(st)) => {
                final_code = st.code();
                if st.success() {
                    final_status = JobStatus::Succeeded;
                } else {
                    final_status = JobStatus::Failed;
                    final_err = Some(format!(
                        "process exited with code {}",
                        final_code.unwrap_or(-1)
                    ));
                }
                break;
            }
            Ok(None) => {
                if now.saturating_sub(last_hb) >= HEARTBEAT_INTERVAL_MS {
                    mgr.record_heartbeat(&job_id, now);
                    last_hb = now;
                }
                let poll_ms = if now.saturating_sub(started) < JOB_WAIT_FAST_WINDOW_MS {
                    JOB_WAIT_POLL_FAST_MS
                } else {
                    JOB_WAIT_POLL_STEADY_MS
                };
                std::thread::sleep(Duration::from_millis(poll_ms));
            }
            Err(e) => {
                // Best-effort kill & reap after try_wait error; error status is recorded below.
                // Best-effort kill + reap when job exceeds output/runtime limits.
                crate::terminate_child(&mut child);
                final_status = JobStatus::Failed;
                final_err = Some(format!("failed to check process status: {e}"));
                break;
            }
        }
    }

    if matches!(final_status, JobStatus::Succeeded | JobStatus::Failed) {
        if let Some(h) = out_reader {
            // Best-effort join so full output is collected before finish_job.
            if h.join().is_err() {
                eprintln!("mcp-studio-core: background job output reader thread panicked");
            }
        }
        if let Some(h) = err_reader {
            // Best-effort join so full output is collected before finish_job.
            if h.join().is_err() {
                eprintln!("mcp-studio-core: background job output reader thread panicked");
            }
        }
    }

    let (tail, truncated) = {
        let g = crate::lock(&out_buf);
        g.tail_bytes()
    };
    mgr.finish_job(
        &job_id,
        final_status,
        final_code,
        tail,
        truncated,
        final_err,
        now_ms(),
    );
}

fn drain_capped<R: Read>(mut reader: R, target: &Mutex<LogBuffer>) {
    let mut chunk = [0u8; JOB_PIPE_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut g = crate::lock(target);
                g.push_chunk(&chunk[..n]);
            }
        }
    }
}

fn new_job_id() -> String {
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
    format!("job_{}", hex::encode(b))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_job_success_wait_and_completion_notice() {
        let mgr = BackgroundJobs::new();
        let started = mgr
            .start_command(StartCommandReq {
                workspace_id: "ws-1".into(),
                agent_id: "agent-a".into(),
                program: "sh".into(),
                args: vec!["-c".into(), "echo halo-bg".into()],
                cwd: None,
                label: Some("echo-test".into()),
                timeout_ms: Some(10_000),
            })
            .unwrap();
        assert_eq!(started.status, JobStatus::Running);

        let (done, hb) = mgr.wait("ws-1", &started.id, Some(5_000)).await.unwrap();
        assert!(!hb);
        assert_eq!(done.status, JobStatus::Succeeded);
        assert_eq!(done.exit_code, Some(0));
        assert!(done.output_tail.contains("halo-bg"));

        // Workspace isolation: ws-2 cannot see ws-1's job
        assert_eq!(
            mgr.status("ws-2", &started.id).unwrap_err(),
            JobError::NotFound
        );

        // Completion notice delivered once to (ws-1, agent-a)
        let notices = mgr.take_notices("ws-1", "agent-a");
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].job_id, started.id);
        assert_eq!(notices[0].status, JobStatus::Succeeded);
        assert!(mgr.take_notices("ws-1", "agent-a").is_empty());
    }

    #[tokio::test]
    async fn background_job_heartbeat_and_cancel() {
        let mgr = BackgroundJobs::new();
        let started = mgr
            .start_command(StartCommandReq {
                workspace_id: "ws-1".into(),
                agent_id: "agent-b".into(),
                program: "sh".into(),
                args: vec!["-c".into(), "sleep 5".into()],
                cwd: None,
                label: Some("slow-job".into()),
                timeout_ms: Some(10_000),
            })
            .unwrap();

        // Short wait → return heartbeat (still running)
        let (mid, hb) = mgr.wait("ws-1", &started.id, Some(100)).await.unwrap();
        assert!(hb);
        assert_eq!(mid.status, JobStatus::Running);

        // Cancel → worker kill + wait → status cancelled + notice
        mgr.cancel("ws-1", &started.id).unwrap();
        let (done, hb2) = mgr.wait("ws-1", &started.id, Some(3_000)).await.unwrap();
        assert!(!hb2);
        assert_eq!(done.status, JobStatus::Cancelled);

        let notices = mgr.take_notices("ws-1", "agent-b");
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].status, JobStatus::Cancelled);
    }

    #[test]
    fn ring_buffer_drain_capped_retains_tail_and_marks_truncated() {
        let mut payload = vec![b'x'; MAX_OUTPUT_TAIL_BYTES + 9_001];
        let marker = b"JOB-TAIL-OK";
        let tail_start = payload.len() - marker.len();
        payload[tail_start..].copy_from_slice(marker);

        let target = Mutex::new(LogBuffer::new());
        drain_capped(std::io::Cursor::new(payload), &target);

        let g = crate::lock(&target);
        let (tail, truncated) = g.tail_bytes();
        assert!(truncated);
        assert_eq!(tail.len(), MAX_OUTPUT_TAIL_BYTES);
        assert!(tail.ends_with(marker));
    }

    #[test]
    fn log_buffer_paging_and_ring_wrap() {
        let mut payload = Vec::new();
        for i in 0..2_500 {
            payload.extend_from_slice(format!("line-{i:04}: output-payload\n").as_bytes());
        }
        let target = Mutex::new(LogBuffer::new());
        drain_capped(std::io::Cursor::new(payload.clone()), &target);

        let g = crate::lock(&target);
        assert_eq!(g.total_bytes, payload.len() as u64);
        assert_eq!(g.base_offset, 0);

        let mut reconstructed = String::new();
        let mut offset = 0u64;
        loop {
            let page = g.read_page("job-1", JobStatus::Succeeded, offset, 4096);
            assert!(!page.truncated_before);
            reconstructed.push_str(&page.chunk);
            if !page.has_more {
                assert!(page.eof);
                assert_eq!(page.next_offset, g.total_bytes);
                break;
            }
            assert!(!page.eof);
            offset = page.next_offset;
        }
        assert_eq!(reconstructed.as_bytes(), payload.as_slice());
        drop(g);

        // Push > MAX_LOG_BYTES to verify bounded ring-buffer eviction & base_offset
        let big = vec![b'z'; MAX_LOG_BYTES + 500];
        drain_capped(std::io::Cursor::new(big), &target);
        let g = crate::lock(&target);
        assert!(g.base_offset > 0);
        let page = g.read_page("job-1", JobStatus::Running, 0, 1024);
        assert!(page.truncated_before);
        assert_eq!(page.offset, g.base_offset);
        assert!(!page.eof);
    }
}
