//! Structured logging: JSON Lines to stderr, without heavy allocation.
//! Format: {"ts":"...","level":"info","msg":"...","<field>":...}
//! Rule: never fill a field with a secret (see threat model T3).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::config::Level;

const MAX_LOG_RING: usize = 500;

/// Structured log entry in the in-memory ring buffer for `/api/v1/workspaces/{id}/logs`.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub ts_ms: i64,
    pub ts: String,
    pub level: Level,
    pub msg: String,
    pub fields: Vec<(String, String)>,
}

/// Check whether a field name is sensitive and must be redacted from the ring buffer / UI.
pub fn is_sensitive_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("totp")
        || lower.contains("otpauth")
        || lower.contains("recovery_code")
        || lower == "otp"
        || lower == "key"
}

#[derive(Clone)]
pub enum Value {
    SRef(String),
    I(i64),
}

#[derive(Clone)]
pub struct Field {
    pub name: &'static str,
    pub value: Value,
}

pub fn field(name: &'static str, v: &str) -> Field {
    Field {
        name,
        value: Value::SRef(v.to_string()),
    }
}

pub fn int_field(name: &'static str, v: i64) -> Field {
    Field {
        name,
        value: Value::I(v),
    }
}

/// Rotate a per-workspace JSONL log file once it exceeds 5 MiB.
const MAX_WS_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Bounded queue depth for asynchronous log writes (`T-PERF.1.4`).
const LOG_CHANNEL_CAPACITY: usize = 4_096;

/// Maximum open per-workspace log file handles retained in the writer LRU cache (`T-PERF.1.4`).
const MAX_OPEN_WS_LOG_HANDLES: usize = 32;

/// Default bounded wait when flushing queued logs to stderr/disk.
const LOG_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounded queue depth for asynchronous HTTP trace materialization and SSE broadcast (`T-PERF.2.1`).
const TRACE_CHANNEL_CAPACITY: usize = 64;

/// Maximum raw captured payload bytes buffered across queued async trace jobs (`T-PERF.2.1`).
const TRACE_QUEUE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Default bounded wait when flushing queued HTTP trace jobs on shutdown (`T-PERF.2.1`).
const TRACE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum captured HTTP request/response traces retained per workspace.
/// Any request beyond this cap automatically evicts the oldest entry.
pub const MAX_WORKSPACE_REQUEST_TRACES: usize = 20;

/// Captured HTTP request + response entry for a workspace MCP listener.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HttpTraceEntry {
    pub id: u64,
    pub ts: String,
    pub ts_ms: i64,
    pub workspace_id: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub rpc_method: Option<String>,
    pub status: u16,
    pub duration_ms: u64,
    pub request_headers: Vec<(String, String)>,
    pub request_body: String,
    pub request_body_bytes: usize,
    pub request_body_truncated: bool,
    pub response_headers: Vec<(String, String)>,
    pub response_body: String,
    pub response_body_bytes: usize,
    pub response_body_truncated: bool,
}

type TraceBuilder = Box<dyn FnOnce() -> HttpTraceEntry + Send>;

enum StoredTrace {
    Ready(Box<HttpTraceEntry>),
    Deferred(TraceBuilder),
}

impl StoredTrace {
    fn materialize_clone(&mut self) -> HttpTraceEntry {
        match self {
            StoredTrace::Ready(entry) => (**entry).clone(),
            StoredTrace::Deferred(_) => {
                let empty = StoredTrace::Ready(Box::new(HttpTraceEntry {
                    id: 0,
                    ts: String::new(),
                    ts_ms: 0,
                    workspace_id: String::new(),
                    method: String::new(),
                    path: String::new(),
                    query: None,
                    rpc_method: None,
                    status: 0,
                    duration_ms: 0,
                    request_headers: Vec::new(),
                    request_body: String::new(),
                    request_body_bytes: 0,
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    response_body: String::new(),
                    response_body_bytes: 0,
                    response_body_truncated: false,
                }));
                match std::mem::replace(self, empty) {
                    StoredTrace::Deferred(build) => {
                        let built = build();
                        *self = StoredTrace::Ready(Box::new(built.clone()));
                        built
                    }
                    StoredTrace::Ready(entry) => {
                        let cloned = (*entry).clone();
                        *self = StoredTrace::Ready(entry);
                        cloned
                    }
                }
            }
        }
    }
}

type TraceReadyHook = Box<dyn FnOnce(&HttpTraceEntry) + Send>;

struct TraceAsyncJob {
    workspace_id: String,
    approx_bytes: usize,
    build: TraceBuilder,
    on_ready: Option<TraceReadyHook>,
}

enum TraceCmd {
    Build(TraceAsyncJob),
    Flush(SyncSender<()>),
}

#[derive(Default)]
struct TraceQueueState {
    pending: VecDeque<TraceCmd>,
    pending_jobs: usize,
    pending_bytes: usize,
    in_flight_workspace: Option<String>,
    in_flight_cancelled: bool,
    closed: bool,
}

/// Shared state for `HttpTraceStore` and its lazy background worker thread.
/// Lock order invariant: always acquire `by_workspace` before `queue` when both are needed;
/// never hold `HttpTraceStore::worker` while acquiring either lock.
struct TraceWorkerInner {
    by_workspace: Mutex<HashMap<String, VecDeque<StoredTrace>>>,
    queue: Mutex<TraceQueueState>,
    cv: Condvar,
    dropped_traces: AtomicU64,
}

impl Default for TraceWorkerInner {
    fn default() -> Self {
        Self {
            by_workspace: Mutex::new(HashMap::new()),
            queue: Mutex::new(TraceQueueState::default()),
            cv: Condvar::new(),
            dropped_traces: AtomicU64::new(0),
        }
    }
}

struct TraceWorkerExitGuard {
    inner: Arc<TraceWorkerInner>,
}

impl Drop for TraceWorkerExitGuard {
    fn drop(&mut self) {
        let mut q = mcp_studio_core::lock(&self.inner.queue);
        q.closed = true;
        q.in_flight_workspace = None;
        q.in_flight_cancelled = false;
        self.inner.cv.notify_all();
    }
}

fn push_ready_trace(map: &mut HashMap<String, VecDeque<StoredTrace>>, entry: HttpTraceEntry) {
    let ring = map
        .entry(entry.workspace_id.clone())
        .or_insert_with(|| VecDeque::with_capacity(MAX_WORKSPACE_REQUEST_TRACES));
    while ring.len() >= MAX_WORKSPACE_REQUEST_TRACES {
        ring.pop_front();
    }
    ring.push_back(StoredTrace::Ready(Box::new(entry)));
}

fn run_trace_worker_loop(inner: Arc<TraceWorkerInner>) {
    let _exit_guard = TraceWorkerExitGuard {
        inner: Arc::clone(&inner),
    };
    loop {
        let cmd = {
            let mut q = mcp_studio_core::lock(&inner.queue);
            loop {
                if let Some(cmd) = q.pending.pop_front() {
                    if let TraceCmd::Build(ref job) = cmd {
                        q.pending_jobs = q.pending_jobs.saturating_sub(1);
                        q.pending_bytes = q.pending_bytes.saturating_sub(job.approx_bytes);
                        q.in_flight_workspace = Some(job.workspace_id.clone());
                        q.in_flight_cancelled = false;
                    }
                    break Some(cmd);
                }
                if q.closed {
                    break None;
                }
                q = match inner.cv.wait(q) {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        };

        let Some(cmd) = cmd else {
            break;
        };

        match cmd {
            TraceCmd::Build(job) => {
                let entry = (job.build)();
                let cancelled = {
                    let mut map = mcp_studio_core::lock(&inner.by_workspace);
                    let mut q = mcp_studio_core::lock(&inner.queue);
                    let was_cancelled = std::mem::take(&mut q.in_flight_cancelled);
                    q.in_flight_workspace = None;
                    drop(q);
                    if !was_cancelled {
                        push_ready_trace(&mut map, entry.clone());
                    }
                    was_cancelled
                };
                if !cancelled && let Some(on_ready) = job.on_ready {
                    on_ready(&entry);
                }
            }
            TraceCmd::Flush(ack) => {
                if ack.send(()).is_err() {
                    /* caller stopped waiting before trace flush completed */
                }
            }
        }
    }
}

fn spawn_trace_worker(inner: Arc<TraceWorkerInner>) -> Option<JoinHandle<()>> {
    match std::thread::Builder::new()
        .name("mcp-trace-writer".to_string())
        .spawn(move || run_trace_worker_loop(inner))
    {
        Ok(join) => Some(join),
        Err(e) => {
            eprintln!("warning: failed to spawn async trace worker thread: {e}");
            None
        }
    }
}

/// Thread-safe per-workspace HTTP trace ring buffer (max 20 newest per workspace).
/// Supports deferred materialization when no SSE listener is attached and a bounded
/// background worker thread (`T-PERF.2.1`) for JSON parsing, redaction, and SSE
/// broadcast when live dashboard subscribers are connected.
pub struct HttpTraceStore {
    next_id: AtomicU64,
    inner: Arc<TraceWorkerInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Default for HttpTraceStore {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(0),
            inner: Arc::new(TraceWorkerInner::default()),
            worker: Mutex::new(None),
        }
    }
}

impl Drop for HttpTraceStore {
    fn drop(&mut self) {
        {
            let mut q = mcp_studio_core::lock(&self.inner.queue);
            q.closed = true;
            self.inner.cv.notify_all();
        }
        let join = {
            let mut guard = mcp_studio_core::lock(&self.worker);
            guard.take()
        };
        if let Some(h) = join
            && h.join().is_err()
        {
            eprintln!("warning: async trace worker thread panicked during shutdown");
        }
    }
}

impl HttpTraceStore {
    pub fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Total async trace jobs dropped due to queue limits, shutdown, worker unavailability,
    /// or memory-pressure reclamation (`T-PERF.2.1`).
    pub fn dropped_traces(&self) -> u64 {
        self.inner.dropped_traces.load(Ordering::Relaxed)
    }

    pub fn record(&self, entry: HttpTraceEntry) {
        let mut map = mcp_studio_core::lock(&self.inner.by_workspace);
        push_ready_trace(&mut map, entry);
    }

    pub fn record_deferred<F>(&self, workspace_id: String, build: F)
    where
        F: FnOnce() -> HttpTraceEntry + Send + 'static,
    {
        let mut map = mcp_studio_core::lock(&self.inner.by_workspace);
        let ring = map
            .entry(workspace_id)
            .or_insert_with(|| VecDeque::with_capacity(MAX_WORKSPACE_REQUEST_TRACES));
        while ring.len() >= MAX_WORKSPACE_REQUEST_TRACES {
            ring.pop_front();
        }
        ring.push_back(StoredTrace::Deferred(Box::new(build)));
    }

    /// Enqueue trace formatting, recording, and SSE broadcast on the bounded background worker.
    /// Returns `false` and increments `dropped_traces` if the queue is closed, unavailable,
    /// or exceeds `TRACE_CHANNEL_CAPACITY` / `TRACE_QUEUE_MAX_BYTES`.
    pub fn enqueue_async<B, R>(
        &self,
        workspace_id: String,
        approx_bytes: usize,
        build: B,
        on_ready: R,
    ) -> bool
    where
        B: FnOnce() -> HttpTraceEntry + Send + 'static,
        R: FnOnce(&HttpTraceEntry) + Send + 'static,
    {
        let worker_ok = {
            let mut guard = mcp_studio_core::lock(&self.worker);
            if guard.is_none() {
                *guard = spawn_trace_worker(Arc::clone(&self.inner));
            }
            guard.is_some()
        };
        if !worker_ok {
            self.inner.dropped_traces.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut q = mcp_studio_core::lock(&self.inner.queue);
        if q.closed
            || q.pending_jobs >= TRACE_CHANNEL_CAPACITY
            || q.pending_bytes.saturating_add(approx_bytes) > TRACE_QUEUE_MAX_BYTES
        {
            self.inner.dropped_traces.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        q.pending_jobs = q.pending_jobs.saturating_add(1);
        q.pending_bytes = q.pending_bytes.saturating_add(approx_bytes);
        q.pending.push_back(TraceCmd::Build(TraceAsyncJob {
            workspace_id,
            approx_bytes,
            build: Box::new(build),
            on_ready: Some(Box::new(on_ready)),
        }));
        self.inner.cv.notify_one();
        true
    }

    /// Wait for all currently queued async trace jobs to finish within a bounded timeout.
    pub fn flush(&self) {
        self.flush_timeout(TRACE_FLUSH_TIMEOUT);
    }

    fn flush_timeout(&self, timeout: Duration) {
        let has_worker = {
            let guard = mcp_studio_core::lock(&self.worker);
            guard.is_some()
        };
        if !has_worker {
            return;
        }
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        {
            let mut q = mcp_studio_core::lock(&self.inner.queue);
            if q.closed {
                return;
            }
            q.pending.push_back(TraceCmd::Flush(ack_tx));
            self.inner.cv.notify_one();
        }
        if ack_rx.recv_timeout(timeout).is_err() {
            eprintln!("warning: async trace flush acknowledgment timed out or disconnected");
        }
    }

    /// Return up to `MAX_WORKSPACE_REQUEST_TRACES` latest traces (newest first).
    pub fn recent(&self, workspace_id: &str) -> Vec<HttpTraceEntry> {
        let mut map = mcp_studio_core::lock(&self.inner.by_workspace);
        map.get_mut(workspace_id)
            .map(|ring| {
                ring.iter_mut()
                    .rev()
                    .map(StoredTrace::materialize_clone)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn clear(&self, workspace_id: &str) {
        let mut map = mcp_studio_core::lock(&self.inner.by_workspace);
        map.remove(workspace_id);
        let mut q = mcp_studio_core::lock(&self.inner.queue);
        let mut kept = VecDeque::with_capacity(q.pending.len());
        while let Some(cmd) = q.pending.pop_front() {
            match cmd {
                TraceCmd::Build(job) if job.workspace_id == workspace_id => {
                    q.pending_jobs = q.pending_jobs.saturating_sub(1);
                    q.pending_bytes = q.pending_bytes.saturating_sub(job.approx_bytes);
                }
                other => kept.push_back(other),
            }
        }
        q.pending = kept;
        if q.in_flight_workspace.as_deref() == Some(workspace_id) {
            q.in_flight_cancelled = true;
        }
    }

    /// Cooperatively reclaim buffered HTTP traces and queued async trace jobs under memory
    /// pressure (`D48` / `T-PERF.2.1`):
    /// - `Normal`: no-op
    /// - `Tight`: cap each workspace ring to half (`10`), dropping oldest deferred entries first,
    ///   and trim queued async jobs above half of capacity/byte caps
    /// - `Contention`: cap each workspace ring to `4` and drop all queued unbuilt async jobs
    /// - `Critical`: clear all trace buffers and queued unbuilt async jobs across every workspace
    pub fn reclaim(
        &self,
        level: mcp_studio_core::resources::PressureLevel,
        allow_shrink: bool,
    ) -> usize {
        use mcp_studio_core::resources::PressureLevel;
        if level == PressureLevel::Normal {
            return 0;
        }
        let mut map = mcp_studio_core::lock(&self.inner.by_workspace);
        let mut removed = 0usize;
        if level == PressureLevel::Critical {
            for ring in map.values() {
                removed = removed.saturating_add(ring.len());
            }
            map.clear();
            if allow_shrink && removed > 0 {
                map.shrink_to_fit();
            }
        } else {
            let target_cap = match level {
                PressureLevel::Tight => (MAX_WORKSPACE_REQUEST_TRACES / 2).max(1),
                PressureLevel::Contention => 4,
                PressureLevel::Normal | PressureLevel::Critical => MAX_WORKSPACE_REQUEST_TRACES,
            };
            for ring in map.values_mut() {
                // Prefer dropping oldest unmaterialized deferred closures first before ready entries.
                while ring.len() > target_cap {
                    if let Some(pos) = ring
                        .iter()
                        .position(|t| matches!(t, StoredTrace::Deferred(_)))
                    {
                        ring.remove(pos);
                    } else {
                        ring.pop_front();
                    }
                    removed = removed.saturating_add(1);
                }
                if allow_shrink {
                    ring.shrink_to_fit();
                }
            }
            map.retain(|_, ring| !ring.is_empty());
            if allow_shrink && removed > 0 {
                map.shrink_to_fit();
            }
        }

        let mut q = mcp_studio_core::lock(&self.inner.queue);
        let mut removed_queued = 0usize;
        match level {
            PressureLevel::Normal => {}
            PressureLevel::Tight => {
                let target_jobs = (TRACE_CHANNEL_CAPACITY / 2).max(1);
                let target_bytes = (TRACE_QUEUE_MAX_BYTES / 2).max(1);
                while q.pending_jobs > target_jobs || q.pending_bytes > target_bytes {
                    let Some(pos) = q
                        .pending
                        .iter()
                        .position(|c| matches!(c, TraceCmd::Build(_)))
                    else {
                        break;
                    };
                    if let Some(TraceCmd::Build(job)) = q.pending.remove(pos) {
                        q.pending_jobs = q.pending_jobs.saturating_sub(1);
                        q.pending_bytes = q.pending_bytes.saturating_sub(job.approx_bytes);
                        removed_queued = removed_queued.saturating_add(1);
                    }
                }
            }
            PressureLevel::Contention | PressureLevel::Critical => {
                let mut kept = VecDeque::new();
                while let Some(cmd) = q.pending.pop_front() {
                    match cmd {
                        TraceCmd::Build(_) => {
                            removed_queued = removed_queued.saturating_add(1);
                        }
                        flush_cmd @ TraceCmd::Flush(_) => kept.push_back(flush_cmd),
                    }
                }
                q.pending = kept;
                q.pending_jobs = 0;
                q.pending_bytes = 0;
            }
        }
        if allow_shrink && removed_queued > 0 {
            q.pending.shrink_to_fit();
        }
        if removed_queued > 0 {
            self.inner
                .dropped_traces
                .fetch_add(removed_queued as u64, Ordering::Relaxed);
        }
        removed.saturating_add(removed_queued)
    }
}

type WorkspaceLogHook = Arc<dyn Fn(&str, &LogEntry) + Send + Sync>;

enum LogCmd {
    Stderr(String),
    WorkspaceFile { path: PathBuf, line: String },
    Flush(SyncSender<()>),
}

struct CachedLogFile {
    file: fs::File,
    bytes_written: u64,
    last_used: u64,
}

struct LogWriterState {
    handles: HashMap<PathBuf, CachedLogFile>,
    max_handles: usize,
    max_file_bytes: u64,
    access_seq: u64,
}

impl LogWriterState {
    fn new(max_handles: usize, max_file_bytes: u64) -> Self {
        Self {
            handles: HashMap::new(),
            max_handles: max_handles.max(1),
            max_file_bytes: max_file_bytes.max(1),
            access_seq: 0,
        }
    }

    fn write_workspace_line(&mut self, path: &Path, line: &[u8]) {
        if let Some(existing_bytes) = self.handles.get(path).map(|h| h.bytes_written)
            && existing_bytes >= self.max_file_bytes
        {
            self.handles.remove(path);
            rotate_workspace_log_file(path);
        }

        if !self.handles.contains_key(path) {
            if self.handles.len() >= self.max_handles {
                let oldest = self
                    .handles
                    .iter()
                    .min_by_key(|(_, h)| h.last_used)
                    .map(|(k, _)| k.clone());
                if let Some(evict_path) = oldest {
                    self.handles.remove(&evict_path);
                }
            }
            let Some(cached) = self.open_workspace_file(path) else {
                return;
            };
            self.handles.insert(path.to_path_buf(), cached);
        }

        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let write_err = match self.handles.get_mut(path) {
            Some(entry) => match entry.file.write_all(line) {
                Ok(()) => {
                    entry.bytes_written = entry.bytes_written.saturating_add(line.len() as u64);
                    entry.last_used = seq;
                    None
                }
                Err(e) => Some(e),
            },
            None => None,
        };
        if let Some(e) = write_err {
            eprintln!("failed to write workspace log {}: {e}", path.display());
            self.handles.remove(path);
        }
    }

    fn open_workspace_file(&self, path: &Path) -> Option<CachedLogFile> {
        if let Some(parent) = path.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            eprintln!(
                "failed to create workspace log directory {}: {e}",
                parent.display()
            );
            return None;
        }
        if let Ok(meta) = fs::metadata(path)
            && meta.len() >= self.max_file_bytes
        {
            rotate_workspace_log_file(path);
        }
        let file = match OpenOptions::new().create(true).append(true).open(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("failed to open workspace log {}: {e}", path.display());
                return None;
            }
        };
        let bytes_written = match file.metadata() {
            Ok(meta) => meta.len(),
            Err(_) => 0,
        };
        Some(CachedLogFile {
            file,
            bytes_written,
            last_used: self.access_seq,
        })
    }

    fn flush_all(&mut self) {
        let mut failed_paths = Vec::new();
        for (path, entry) in &mut self.handles {
            if let Err(e) = entry.file.flush() {
                eprintln!("failed to flush workspace log {}: {e}", path.display());
                failed_paths.push(path.clone());
            }
        }
        for path in failed_paths {
            self.handles.remove(&path);
        }
    }
}

fn rotate_workspace_log_file(path: &Path) {
    let backup = path.with_extension("jsonl.1");
    if let Err(e) = fs::rename(path, &backup) {
        eprintln!("failed to rotate workspace log {}: {e}", path.display());
    }
}

fn run_log_writer_loop(rx: Receiver<LogCmd>, mut state: LogWriterState) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            LogCmd::Stderr(line) => {
                let stderr = std::io::stderr();
                let mut lock = stderr.lock();
                // stderr writes are best-effort so a broken pipe does not stop the server.
                if lock.write_all(line.as_bytes()).is_err() {
                    /* broken stderr pipe must not terminate server */
                }
            }
            LogCmd::WorkspaceFile { path, line } => {
                state.write_workspace_line(&path, line.as_bytes());
            }
            LogCmd::Flush(ack) => {
                state.flush_all();
                let stderr = std::io::stderr();
                let mut lock = stderr.lock();
                if lock.flush().is_err() { /* broken stderr pipe must not terminate server */ }
                if ack.send(()).is_err() { /* caller stopped waiting before flush completed */ }
            }
        }
    }
    state.flush_all();
}

struct LogWriterHandle {
    tx: Option<SyncSender<LogCmd>>,
    join: Option<JoinHandle<()>>,
}

fn spawn_log_writer() -> Option<LogWriterHandle> {
    let (tx, rx) = mpsc::sync_channel::<LogCmd>(LOG_CHANNEL_CAPACITY);
    let state = LogWriterState::new(MAX_OPEN_WS_LOG_HANDLES, MAX_WS_LOG_BYTES);
    match std::thread::Builder::new()
        .name("mcp-log-writer".to_string())
        .spawn(move || run_log_writer_loop(rx, state))
    {
        Ok(join) => Some(LogWriterHandle {
            tx: Some(tx),
            join: Some(join),
        }),
        Err(e) => {
            eprintln!("warning: failed to spawn async log writer thread: {e}");
            None
        }
    }
}

pub struct Logger {
    writer: Mutex<Option<LogWriterHandle>>,
    dropped_logs: AtomicU64,
    ring: Mutex<VecDeque<LogEntry>>,
    workspace_rings: Mutex<HashMap<String, VecDeque<LogEntry>>>,
    logs_dir: Mutex<Option<PathBuf>>,
    on_workspace_log: Mutex<Option<WorkspaceLogHook>>,
    min: Level,
}

impl Drop for Logger {
    fn drop(&mut self) {
        let handle = {
            let mut guard = mcp_studio_core::lock(&self.writer);
            guard.take()
        };
        if let Some(mut h) = handle {
            drop(h.tx.take());
            if let Some(join) = h.join.take()
                && join.join().is_err()
            {
                eprintln!("warning: async log writer thread panicked during shutdown");
            }
        }
    }
}

impl Logger {
    pub fn new(min: Level) -> Logger {
        Logger {
            writer: Mutex::new(None),
            dropped_logs: AtomicU64::new(0),
            ring: Mutex::new(VecDeque::with_capacity(MAX_LOG_RING)),
            workspace_rings: Mutex::new(HashMap::new()),
            logs_dir: Mutex::new(None),
            on_workspace_log: Mutex::new(None),
            min,
        }
    }

    /// Total log writes dropped because the bounded writer channel was full or unavailable (`T-PERF.1.4`).
    pub fn dropped_logs(&self) -> u64 {
        self.dropped_logs.load(Ordering::Relaxed)
    }

    fn enqueue(&self, cmd: LogCmd) {
        let tx_opt = {
            let mut guard = mcp_studio_core::lock(&self.writer);
            if guard.is_none() {
                *guard = spawn_log_writer();
            }
            guard.as_ref().and_then(|h| h.tx.clone())
        };
        let Some(tx) = tx_opt else {
            self.dropped_logs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match tx.try_send(cmd) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped_logs.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Flush all queued log lines to stderr and disk within a bounded wait.
    pub fn flush(&self) {
        self.flush_timeout(LOG_FLUSH_TIMEOUT);
    }

    fn flush_timeout(&self, timeout: Duration) {
        let tx_opt = {
            let guard = mcp_studio_core::lock(&self.writer);
            guard.as_ref().and_then(|h| h.tx.clone())
        };
        let Some(tx) = tx_opt else {
            return;
        };
        let deadline = Instant::now() + timeout;
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        let mut pending = Some(LogCmd::Flush(ack_tx));
        while let Some(cmd) = pending.take() {
            match tx.try_send(cmd) {
                Ok(()) => break,
                Err(TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        eprintln!("warning: log flush timed out while channel was full");
                        return;
                    }
                    pending = Some(returned);
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(TrySendError::Disconnected(_)) => {
                    eprintln!("warning: async log writer disconnected before flush");
                    return;
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if ack_rx.recv_timeout(remaining).is_err() {
            eprintln!("warning: async log flush acknowledgment timed out or disconnected");
        }
    }

    /// Attach a real-time observer invoked whenever a workspace-scoped log is recorded.
    pub fn set_workspace_log_hook(&self, hook: WorkspaceLogHook) {
        let mut guard = mcp_studio_core::lock(&self.on_workspace_log);
        *guard = Some(hook);
    }

    /// Enable persistent per-workspace JSONL log files inside `dir` (e.g. `<data_dir>/logs`).
    pub fn set_logs_dir(&self, dir: PathBuf) {
        if let Err(e) = fs::create_dir_all(&dir) {
            eprintln!(
                "warning: failed to create workspace logs directory {}: {e}",
                dir.display()
            );
        }
        let mut guard = mcp_studio_core::lock(&self.logs_dir);
        *guard = Some(dir);
    }

    /// Resolve the sanitized per-workspace JSONL log file path (if `logs_dir` is configured).
    pub fn workspace_log_path(&self, workspace_id: &str) -> Option<PathBuf> {
        let dir = mcp_studio_core::lock(&self.logs_dir).clone()?;
        Some(workspace_log_file_path(&dir, workspace_id))
    }

    /// Take the latest global log entries from the ring buffer filtered by minimum level & limit.
    #[cfg(test)]
    pub fn recent(&self, min_level: Option<Level>, limit: usize) -> Vec<LogEntry> {
        let limit = limit.clamp(1, MAX_LOG_RING);
        let guard = mcp_studio_core::lock(&self.ring);
        guard
            .iter()
            .rev()
            .filter(|e| min_level.is_none_or(|m| e.level >= m))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Take the latest log entries scoped strictly to `workspace_id` (newest first).
    /// Falls back to the persisted `<logs_dir>/<workspace_id>.jsonl` file when the
    /// in-memory ring buffer does not yet hold `limit` entries (e.g. after a restart).
    pub fn recent_for_workspace(
        &self,
        workspace_id: &str,
        min_level: Option<Level>,
        limit: usize,
    ) -> Vec<LogEntry> {
        let limit = limit.clamp(1, MAX_LOG_RING);
        let mut out: Vec<LogEntry> = {
            let guard = mcp_studio_core::lock(&self.workspace_rings);
            guard
                .get(workspace_id)
                .map(|ring| {
                    ring.iter()
                        .rev()
                        .filter(|e| min_level.is_none_or(|m| e.level >= m))
                        .take(limit)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        };

        if out.len() < limit
            && let Some(path) = self.workspace_log_path(workspace_id)
        {
            self.flush();
            if let Ok(content) = fs::read_to_string(&path) {
                let seen_min_ts = out.last().map(|e| e.ts_ms);
                let mut from_disk = Vec::new();
                for line in content.lines().rev() {
                    if let Some(entry) = parse_persisted_entry(line) {
                        if min_level.is_some_and(|m| entry.level < m) {
                            continue;
                        }
                        if seen_min_ts.is_some_and(|min_ts| entry.ts_ms >= min_ts)
                            && out
                                .iter()
                                .any(|e| e.ts_ms == entry.ts_ms && e.msg == entry.msg)
                        {
                            continue;
                        }
                        from_disk.push(entry);
                        if out.len() + from_disk.len() >= limit {
                            break;
                        }
                    }
                }
                out.extend(from_disk);
            }
        }

        out
    }

    pub fn log(&self, level: Level, msg: &str, fields: &[Field]) {
        let workspace_id = extract_workspace_id(fields);
        let emit_global = level >= self.min;
        if !emit_global && workspace_id.is_none() {
            return;
        }

        let ts_ms = now_ms();
        let ts = iso_timestamp(ts_ms);
        let (out, redacted_line, ring_fields) = format_log_lines(&ts, ts_ms, level, msg, fields);

        let entry = LogEntry {
            ts_ms,
            ts,
            level,
            msg: msg.to_string(),
            fields: ring_fields,
        };

        if let Some(ws_id) = workspace_id {
            {
                let mut rings = mcp_studio_core::lock(&self.workspace_rings);
                let ring = rings
                    .entry(ws_id.clone())
                    .or_insert_with(|| VecDeque::with_capacity(MAX_LOG_RING));
                if ring.len() >= MAX_LOG_RING {
                    ring.pop_front();
                }
                ring.push_back(entry.clone());
            }
            if let Some(path) = self.workspace_log_path(&ws_id) {
                self.enqueue(LogCmd::WorkspaceFile {
                    path,
                    line: redacted_line,
                });
            }
            let hook = mcp_studio_core::lock(&self.on_workspace_log).clone();
            if let Some(cb) = hook {
                cb(&ws_id, &entry);
            }
        }

        if emit_global {
            {
                let mut ring = mcp_studio_core::lock(&self.ring);
                if ring.len() >= MAX_LOG_RING {
                    ring.pop_front();
                }
                ring.push_back(entry);
            }

            self.enqueue(LogCmd::Stderr(out));
        }
    }

    /// Returns whether logs at `level` meet the configured global threshold.
    pub fn is_enabled(&self, level: Level) -> bool {
        level >= self.min
    }

    pub fn debug(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Debug, msg, fields);
    }

    pub fn info(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Info, msg, fields);
    }

    pub fn warn(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Warn, msg, fields);
    }

    pub fn error(&self, msg: &str, fields: &[Field]) {
        self.log(Level::Error, msg, fields);
    }

    /// Cooperatively reclaim in-memory log ring buffers under memory pressure (`D48`):
    /// - `Normal`: no-op
    /// - `Tight`: cap global & per-workspace rings to half (`250`)
    /// - `Contention`: cap global & per-workspace rings to `100`
    /// - `Critical`: retain only `Warn`/`Error` entries up to `64` newest per ring
    pub fn reclaim(
        &self,
        level: mcp_studio_core::resources::PressureLevel,
        allow_shrink: bool,
    ) -> usize {
        use mcp_studio_core::resources::PressureLevel;
        if level == PressureLevel::Normal {
            return 0;
        }
        let mut removed = 0usize;
        let trim_ring =
            |ring: &mut VecDeque<LogEntry>, lvl: PressureLevel, shrink: bool| -> usize {
                let before = ring.len();
                match lvl {
                    PressureLevel::Normal => 0,
                    PressureLevel::Tight => {
                        let cap = (MAX_LOG_RING / 2).max(1);
                        while ring.len() > cap {
                            ring.pop_front();
                        }
                        let delta = before.saturating_sub(ring.len());
                        if shrink && delta > 0 {
                            ring.shrink_to_fit();
                        }
                        delta
                    }
                    PressureLevel::Contention => {
                        const CAP: usize = 100;
                        while ring.len() > CAP {
                            ring.pop_front();
                        }
                        let delta = before.saturating_sub(ring.len());
                        if shrink && delta > 0 {
                            ring.shrink_to_fit();
                        }
                        delta
                    }
                    PressureLevel::Critical => {
                        const CRIT_CAP: usize = 64;
                        ring.retain(|e| e.level >= Level::Warn);
                        while ring.len() > CRIT_CAP {
                            ring.pop_front();
                        }
                        let delta = before.saturating_sub(ring.len());
                        if shrink && delta > 0 {
                            ring.shrink_to_fit();
                        }
                        delta
                    }
                }
            };

        {
            let mut global = mcp_studio_core::lock(&self.ring);
            removed = removed.saturating_add(trim_ring(&mut global, level, allow_shrink));
        }
        {
            let mut ws_rings = mcp_studio_core::lock(&self.workspace_rings);
            for ring in ws_rings.values_mut() {
                removed = removed.saturating_add(trim_ring(ring, level, allow_shrink));
            }
            ws_rings.retain(|_, r| !r.is_empty());
            if allow_shrink && removed > 0 {
                ws_rings.shrink_to_fit();
            }
        }
        removed
    }
}

/// Build redacted JSONL lines for both stderr (`out`) and workspace disk log (`redacted_line`),
/// plus redacted ring-buffer field tuples so secrets never leak to stderr/journald (AUD-T6-01).
fn format_log_lines(
    ts: &str,
    ts_ms: i64,
    level: Level,
    msg: &str,
    fields: &[Field],
) -> (String, String, Vec<(String, String)>) {
    let mut out = String::with_capacity(256);
    out.push_str("{\"ts\":");
    push_quoted(&mut out, ts);
    out.push_str(",\"level\":");
    push_quoted(&mut out, level.label());
    out.push_str(",\"msg\":");
    push_quoted(&mut out, msg);

    let mut redacted_line = String::with_capacity(256);
    redacted_line.push_str("{\"ts\":");
    push_quoted(&mut redacted_line, ts);
    redacted_line.push_str(",\"ts_ms\":");
    redacted_line.push_str(&ts_ms.to_string());
    redacted_line.push_str(",\"level\":");
    push_quoted(&mut redacted_line, level.label());
    redacted_line.push_str(",\"msg\":");
    push_quoted(&mut redacted_line, msg);

    let mut ring_fields = Vec::with_capacity(fields.len());
    for f in fields {
        let sensitive = is_sensitive_key(f.name);
        out.push(',');
        push_quoted(&mut out, f.name);
        out.push(':');
        let safe_val = if sensitive {
            push_quoted(&mut out, "[REDACTED]");
            "[REDACTED]".to_string()
        } else {
            match &f.value {
                Value::SRef(s) => {
                    push_quoted(&mut out, s);
                    s.clone()
                }
                Value::I(v) => {
                    let s = v.to_string();
                    out.push_str(&s);
                    s
                }
            }
        };
        redacted_line.push(',');
        push_quoted(&mut redacted_line, f.name);
        redacted_line.push(':');
        push_quoted(&mut redacted_line, &safe_val);
        ring_fields.push((f.name.to_string(), safe_val));
    }
    out.push_str("}\n");
    redacted_line.push_str("}\n");
    (out, redacted_line, ring_fields)
}

fn extract_workspace_id(fields: &[Field]) -> Option<String> {
    for f in fields {
        if f.name == "workspace_id" {
            let val = match &f.value {
                Value::SRef(s) => s.as_str(),
                Value::I(_) => continue,
            };
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn sanitize_ws_filename(workspace_id: &str) -> String {
    let mut out = String::with_capacity(workspace_id.len());
    for ch in workspace_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn workspace_log_file_path(dir: &Path, workspace_id: &str) -> PathBuf {
    dir.join(format!("{}.jsonl", sanitize_ws_filename(workspace_id)))
}

fn parse_persisted_entry(line: &str) -> Option<LogEntry> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = v.as_object()?;
    let ts = obj.get("ts")?.as_str()?.to_string();
    let ts_ms = obj.get("ts_ms").and_then(|x| x.as_i64()).unwrap_or(0);
    let level = Level::parse(obj.get("level")?.as_str()?)?;
    let msg = obj.get("msg")?.as_str()?.to_string();
    let mut fields = Vec::new();
    for (k, val) in obj {
        if matches!(k.as_str(), "ts" | "ts_ms" | "level" | "msg") {
            continue;
        }
        let s = match val {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        fields.push((k.clone(), s));
    }
    Some(LogEntry {
        ts_ms,
        ts,
        level,
        msg,
        fields,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn push_quoted(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ISO-8601 UTC from epoch ms; civil-from-days algorithm.
pub fn iso_timestamp(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1000);
    let millis = epoch_ms.rem_euclid(1000) as u32;
    let days = secs.div_euclid(86400);
    let secs_of_day = secs - days * 86400;

    // civilFromDays (valid for year > 0)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe.div_euclid(1460) + doe.div_euclid(36_524) - doe.div_euclid(146_096))
        .div_euclid(365); // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe.div_euclid(4) - yoe.div_euclid(100)); // [0, 365]
    let mp = (5 * doy + 2).div_euclid(153); // [0, 11]
    let d = doy - (153 * mp + 2).div_euclid(5) + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, m, d, hh, mm, ss, millis
    )
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_parse() {
        assert_eq!(Level::parse("debug"), Some(Level::Debug));
        assert_eq!(Level::parse("err"), Some(Level::Error));
        assert_eq!(Level::parse("error"), Some(Level::Error));
        assert_eq!(Level::parse("verbose"), None);
    }

    #[test]
    fn iso_timestamp_format() {
        // 2026-12-04T00:00:00Z = 1796342400 seconds
        let out = iso_timestamp(1_796_342_400_000);
        assert_eq!(out, "2026-12-04T00:00:00.000Z");
    }

    #[test]
    fn log_line_json_valid() {
        let lg = Logger::new(Level::Debug);
        lg.info("hello", &[field("ws", "main"), int_field("port", 8787)]);
        // No assert; the point is that it does not crash and the format is composed.
    }

    #[test]
    fn deferred_trace_skips_evicted_entries_and_caches_materialized_result() {
        use std::sync::atomic::AtomicUsize;

        let store = HttpTraceStore::default();
        let build_calls = Arc::new(AtomicUsize::new(0));

        for seq in 0..(MAX_WORKSPACE_REQUEST_TRACES + 5) {
            let calls = Arc::clone(&build_calls);
            let id = store.next_id();
            store.record_deferred("ws-lazy".to_string(), move || {
                calls.fetch_add(1, Ordering::SeqCst);
                HttpTraceEntry {
                    id,
                    ts: "2026-12-10T00:00:00.000Z".into(),
                    ts_ms: seq as i64,
                    workspace_id: "ws-lazy".into(),
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: None,
                    rpc_method: Some("ping".into()),
                    status: 200,
                    duration_ms: 1,
                    request_headers: Vec::new(),
                    request_body: format!(r#"{{"seq":{seq}}}"#),
                    request_body_bytes: 10,
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    response_body: "{}".into(),
                    response_body_bytes: 2,
                    response_body_truncated: false,
                }
            });
        }

        // Before `recent()` is called, zero formatting work has executed.
        assert_eq!(build_calls.load(Ordering::SeqCst), 0);

        // First `recent()` materializes only the 20 retained entries (5 evicted ones are never built).
        let first = store.recent("ws-lazy");
        assert_eq!(first.len(), MAX_WORKSPACE_REQUEST_TRACES);
        assert_eq!(
            build_calls.load(Ordering::SeqCst),
            MAX_WORKSPACE_REQUEST_TRACES
        );

        // Second `recent()` reuses cached entries without re-running builders.
        let second = store.recent("ws-lazy");
        assert_eq!(second.len(), MAX_WORKSPACE_REQUEST_TRACES);
        assert_eq!(
            build_calls.load(Ordering::SeqCst),
            MAX_WORKSPACE_REQUEST_TRACES
        );
    }

    #[test]
    fn aud_t6_01_stderr_json_line_redacts_sensitive_fields() {
        let (stderr_line, file_line, ring) = format_log_lines(
            "2026-12-10T00:00:00.000Z",
            1_796_860_800_000,
            Level::Warn,
            "auth check",
            &[
                field("workspace_id", "ws-1"),
                field("setup_token", "tok-super-secret"),
                field("api_key", "key-super-secret"),
                int_field("status", 401),
            ],
        );
        assert!(!stderr_line.contains("tok-super-secret"), "{stderr_line}");
        assert!(!stderr_line.contains("key-super-secret"), "{stderr_line}");
        assert!(
            stderr_line.contains("\"setup_token\":\"[REDACTED]\""),
            "{stderr_line}"
        );
        assert!(
            stderr_line.contains("\"api_key\":\"[REDACTED]\""),
            "{stderr_line}"
        );
        assert!(stderr_line.contains("\"status\":401"), "{stderr_line}");
        assert!(!file_line.contains("tok-super-secret"), "{file_line}");
        assert!(
            ring.iter()
                .any(|(k, v)| k == "api_key" && v == "[REDACTED]")
        );
    }

    #[test]
    fn http_trace_store_and_logger_reclaim_progressively_by_pressure() {
        use mcp_studio_core::resources::PressureLevel;

        let store = HttpTraceStore::default();
        for seq in 0..MAX_WORKSPACE_REQUEST_TRACES {
            let id = store.next_id();
            store.record_deferred("ws-reclaim".to_string(), move || HttpTraceEntry {
                id,
                ts: "2026-12-10T00:00:00.000Z".into(),
                ts_ms: seq as i64,
                workspace_id: "ws-reclaim".into(),
                method: "POST".into(),
                path: "/mcp".into(),
                query: None,
                rpc_method: Some("ping".into()),
                status: 200,
                duration_ms: 1,
                request_headers: Vec::new(),
                request_body: "{}".into(),
                request_body_bytes: 2,
                request_body_truncated: false,
                response_headers: Vec::new(),
                response_body: "{}".into(),
                response_body_bytes: 2,
                response_body_truncated: false,
            });
        }
        assert_eq!(store.reclaim(PressureLevel::Normal, false), 0);
        assert_eq!(store.reclaim(PressureLevel::Tight, false), 10);
        assert_eq!(store.recent("ws-reclaim").len(), 10);
        assert_eq!(store.reclaim(PressureLevel::Contention, false), 6);
        assert_eq!(store.recent("ws-reclaim").len(), 4);
        assert_eq!(store.reclaim(PressureLevel::Critical, true), 4);
        assert!(store.recent("ws-reclaim").is_empty());

        let logger = Logger::new(Level::Debug);
        for i in 0..300 {
            let lvl = if i % 50 == 0 {
                Level::Error
            } else {
                Level::Info
            };
            logger.log(lvl, "msg", &[field("workspace_id", "ws-log-reclaim")]);
        }
        assert_eq!(logger.reclaim(PressureLevel::Normal, false), 0);
        assert!(logger.reclaim(PressureLevel::Tight, false) > 0);
        assert_eq!(
            logger
                .recent_for_workspace("ws-log-reclaim", None, 500)
                .len(),
            250
        );

        assert!(logger.reclaim(PressureLevel::Contention, false) > 0);
        assert_eq!(
            logger
                .recent_for_workspace("ws-log-reclaim", None, 500)
                .len(),
            100
        );

        assert!(logger.reclaim(PressureLevel::Critical, true) > 0);
        let surviving = logger.recent_for_workspace("ws-log-reclaim", None, 500);
        assert!(!surviving.is_empty());
        assert!(surviving.iter().all(|e| e.level >= Level::Warn));
    }

    #[test]
    fn t_perf_1_4_writer_lru_eviction_and_rotation() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-log-lru-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut writer = LogWriterState::new(2, 64);
        let p1 = dir.join("ws-1.jsonl");
        let p2 = dir.join("ws-2.jsonl");
        let p3 = dir.join("ws-3.jsonl");

        writer.write_workspace_line(
            &p1,
            b"11111111111111111111111111111111
",
        );
        writer.write_workspace_line(
            &p2,
            b"22222222222222222222222222222222
",
        );
        // Access p1 again so p2 becomes the LRU handle when p3 opens.
        writer.write_workspace_line(
            &p1,
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
",
        );
        writer.write_workspace_line(
            &p3,
            b"33333333333333333333333333333333
",
        );
        writer.flush_all();

        assert_eq!(writer.handles.len(), 2);
        assert!(writer.handles.contains_key(&p1));
        assert!(writer.handles.contains_key(&p3));
        assert!(!writer.handles.contains_key(&p2));

        // p1 already wrote 66 bytes >= 64, so the next write rotates p1 to .jsonl.1.
        writer.write_workspace_line(
            &p1,
            b"after-rotate
",
        );
        writer.flush_all();
        let backup = p1.with_extension("jsonl.1");
        assert!(backup.exists());
        assert_eq!(
            fs::read_to_string(&p1).unwrap(),
            "after-rotate
"
        );
        assert!(
            fs::read_to_string(&backup)
                .unwrap()
                .contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn t_perf_1_4_bounded_channel_counts_dropped_logs_and_flushes() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-log-drop-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = mpsc::sync_channel::<LogCmd>(2);
        let logger = Logger {
            writer: Mutex::new(Some(LogWriterHandle {
                tx: Some(tx),
                join: None,
            })),
            dropped_logs: AtomicU64::new(0),
            ring: Mutex::new(VecDeque::with_capacity(MAX_LOG_RING)),
            workspace_rings: Mutex::new(HashMap::new()),
            logs_dir: Mutex::new(Some(dir.clone())),
            on_workspace_log: Mutex::new(None),
            min: Level::Error,
        };

        // 5 workspace log events into a capacity-2 channel -> 2 queued, 3 dropped.
        for i in 0..5 {
            logger.warn(
                &format!("msg-{i}"),
                &[
                    field("workspace_id", "ws-drop"),
                    field("api_key", "secret-should-redact"),
                ],
            );
        }
        assert_eq!(logger.dropped_logs(), 3);

        // Drain via real writer loop and confirm redaction survived async queueing.
        drop(mcp_studio_core::lock(&logger.writer).take());
        let state = LogWriterState::new(MAX_OPEN_WS_LOG_HANDLES, MAX_WS_LOG_BYTES);
        run_log_writer_loop(rx, state);

        let written = fs::read_to_string(dir.join("ws-drop.jsonl")).unwrap();
        assert_eq!(written.lines().count(), 2);
        assert!(!written.contains("secret-should-redact"));
        assert!(written.contains("[REDACTED]"));

        // Verify real spawned writer + flush() writes workspace logs synchronously on demand.
        let async_logger = Logger::new(Level::Error);
        async_logger.set_logs_dir(dir.clone());
        async_logger.warn("flushed-line", &[field("workspace_id", "ws-flush")]);
        async_logger.flush();
        let flushed = fs::read_to_string(dir.join("ws-flush.jsonl")).unwrap();
        assert!(flushed.contains("flushed-line"));
        assert_eq!(async_logger.dropped_logs(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn t_perf_2_1_async_trace_worker_drops_over_capacity_and_flushes() {
        use std::sync::atomic::AtomicUsize;

        fn dummy_entry(id: u64, ws: &str, tag: &str) -> HttpTraceEntry {
            HttpTraceEntry {
                id,
                ts: "2027-01-01T00:00:00.000Z".into(),
                ts_ms: id as i64,
                workspace_id: ws.into(),
                method: "POST".into(),
                path: "/mcp".into(),
                query: None,
                rpc_method: Some(tag.into()),
                status: 200,
                duration_ms: 1,
                request_headers: Vec::new(),
                request_body: "{}".into(),
                request_body_bytes: 2,
                request_body_truncated: false,
                response_headers: Vec::new(),
                response_body: "{}".into(),
                response_body_bytes: 2,
                response_body_truncated: false,
            }
        }

        let store = HttpTraceStore::default();
        let (started_tx, started_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let ready_a = Arc::new(AtomicUsize::new(0));
        let ready_b = Arc::new(AtomicUsize::new(0));

        // 1. Block worker on an in-flight ws-a job so queue saturation and clear() are deterministic.
        let id0 = store.next_id();
        let ready_a0 = Arc::clone(&ready_a);
        assert!(store.enqueue_async(
            "ws-a".to_string(),
            512,
            move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                dummy_entry(id0, "ws-a", "inflight")
            },
            move |_| {
                ready_a0.fetch_add(1, Ordering::SeqCst);
            },
        ));
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // 2. Fill queue to TRACE_CHANNEL_CAPACITY: 1 for ws-b, rest for ws-a.
        let id_b = store.next_id();
        let ready_b1 = Arc::clone(&ready_b);
        assert!(store.enqueue_async(
            "ws-b".to_string(),
            512,
            move || dummy_entry(id_b, "ws-b", "keep-b"),
            move |_| {
                ready_b1.fetch_add(1, Ordering::SeqCst);
            },
        ));
        for _ in 1..TRACE_CHANNEL_CAPACITY {
            let id_a = store.next_id();
            let ra = Arc::clone(&ready_a);
            assert!(store.enqueue_async(
                "ws-a".to_string(),
                512,
                move || dummy_entry(id_a, "ws-a", "queued-a"),
                move |_| {
                    ra.fetch_add(1, Ordering::SeqCst);
                },
            ));
        }

        // Next enqueue must drop and bump dropped_traces.
        assert!(!store.enqueue_async(
            "ws-a".to_string(),
            512,
            || dummy_entry(999, "ws-a", "overflow"),
            |_| {},
        ));
        assert_eq!(store.dropped_traces(), 1);

        // 3. Clearing ws-a cancels both queued and in-flight ws-a jobs without affecting ws-b.
        store.clear("ws-a");

        // Byte-cap overflow must also drop immediately.
        assert!(!store.enqueue_async(
            "ws-b".to_string(),
            TRACE_QUEUE_MAX_BYTES + 1,
            || dummy_entry(1000, "ws-b", "too-big"),
            |_| {},
        ));
        assert_eq!(store.dropped_traces(), 2);

        release_tx.send(()).unwrap();
        store.flush();

        assert!(store.recent("ws-a").is_empty());
        assert_eq!(ready_a.load(Ordering::SeqCst), 0);
        let b_entries = store.recent("ws-b");
        assert_eq!(b_entries.len(), 1);
        assert_eq!(b_entries[0].rpc_method.as_deref(), Some("keep-b"));
        assert_eq!(ready_b.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn t_perf_2_1_trace_queue_reclaims_under_pressure() {
        use mcp_studio_core::resources::PressureLevel;

        let store = HttpTraceStore::default();
        let (started_tx, started_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);

        assert!(store.enqueue_async(
            "ws-hold".to_string(),
            128,
            move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                HttpTraceEntry {
                    id: 1,
                    ts: "2027-01-01T00:00:00.000Z".into(),
                    ts_ms: 1,
                    workspace_id: "ws-hold".into(),
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: None,
                    rpc_method: Some("hold".into()),
                    status: 200,
                    duration_ms: 1,
                    request_headers: Vec::new(),
                    request_body: "{}".into(),
                    request_body_bytes: 2,
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    response_body: "{}".into(),
                    response_body_bytes: 2,
                    response_body_truncated: false,
                }
            },
            |_| {},
        ));
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        for i in 0..40u64 {
            assert!(store.enqueue_async(
                "ws-q".to_string(),
                1024,
                move || HttpTraceEntry {
                    id: i + 2,
                    ts: "2027-01-01T00:00:00.000Z".into(),
                    ts_ms: i as i64,
                    workspace_id: "ws-q".into(),
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: None,
                    rpc_method: Some("queued".into()),
                    status: 200,
                    duration_ms: 1,
                    request_headers: Vec::new(),
                    request_body: "{}".into(),
                    request_body_bytes: 2,
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    response_body: "{}".into(),
                    response_body_bytes: 2,
                    response_body_truncated: false,
                },
                |_| {},
            ));
        }

        // Tight caps queued jobs to TRACE_CHANNEL_CAPACITY / 2 (32), dropping 8 oldest.
        assert_eq!(store.reclaim(PressureLevel::Tight, false), 8);
        assert_eq!(store.dropped_traces(), 8);

        // Queue a flush sentinel and verify Contention drops all Build jobs while preserving Flush.
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        {
            let mut q = mcp_studio_core::lock(&store.inner.queue);
            q.pending.push_back(TraceCmd::Flush(ack_tx));
        }
        assert_eq!(store.reclaim(PressureLevel::Contention, true), 32);
        assert_eq!(store.dropped_traces(), 40);

        release_tx.send(()).unwrap();
        ack_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(store.recent("ws-q").is_empty());

        // Byte-pressure Tight reclaim drops jobs above TRACE_QUEUE_MAX_BYTES / 2 even when job count is small.
        let (s2_tx, s2_rx) = mpsc::sync_channel::<()>(1);
        let (r2_tx, r2_rx) = mpsc::sync_channel::<()>(1);
        assert!(store.enqueue_async(
            "ws-hold2".to_string(),
            128,
            move || {
                s2_tx.send(()).unwrap();
                r2_rx.recv().unwrap();
                HttpTraceEntry {
                    id: 100,
                    ts: "2027-01-01T00:00:00.000Z".into(),
                    ts_ms: 100,
                    workspace_id: "ws-hold2".into(),
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: None,
                    rpc_method: Some("hold2".into()),
                    status: 200,
                    duration_ms: 1,
                    request_headers: Vec::new(),
                    request_body: "{}".into(),
                    request_body_bytes: 2,
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    response_body: "{}".into(),
                    response_body_bytes: 2,
                    response_body_truncated: false,
                }
            },
            |_| {},
        ));
        s2_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let big_chunk = (TRACE_QUEUE_MAX_BYTES / 2) - 1024;
        for j in 0..2u64 {
            assert!(store.enqueue_async(
                "ws-big".to_string(),
                big_chunk,
                move || HttpTraceEntry {
                    id: 101 + j,
                    ts: "2027-01-01T00:00:00.000Z".into(),
                    ts_ms: 101,
                    workspace_id: "ws-big".into(),
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: None,
                    rpc_method: Some("big".into()),
                    status: 200,
                    duration_ms: 1,
                    request_headers: Vec::new(),
                    request_body: "{}".into(),
                    request_body_bytes: 2,
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    response_body: "{}".into(),
                    response_body_bytes: 2,
                    response_body_truncated: false,
                },
                |_| {},
            ));
        }
        assert_eq!(store.reclaim(PressureLevel::Tight, true), 1);
        assert_eq!(store.dropped_traces(), 41);
        r2_tx.send(()).unwrap();
        store.flush();
        assert_eq!(store.recent("ws-big").len(), 1);
    }
}
