//! Background Job Manager dengan Heartbeat & Completion Notice (A9).
//!
//! Dirancang untuk operasi berat/lama (`cargo test`, `cargo clippy`, `verify`,
//! `knl-view sources sync`, dll.) agar:
//! - `job.start` mengembalikan `job_id` secara cepat (< 50ms) tanpa memblokir MCP.
//! - Worker berjalan di background (`spawn_blocking`), memperbarui heartbeat
//!   periodik, membatasi ukuran stdout/stderr, serta menegakkan timeout & cancel
//!   dengan `kill()` + `wait()` (bebas proses zombie).
//! - `job.wait` menyediakan long-poll berbatas yang bangun segera saat selesai
//!   atau mengembalikan snapshot heartbeat bila masih berjalan.
//! - Saat job selesai, completion notice dimasukkan ke antrean per
//!   `(workspace_id, agent_id)` untuk di-piggyback pada respons `tools/call`
//!   berikutnya (D23 + A9).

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
pub const DEFAULT_JOB_TIMEOUT_MS: i64 = 120_000;
pub const MIN_JOB_TIMEOUT_MS: i64 = 1_000;
pub const MAX_JOB_TIMEOUT_MS: i64 = 600_000;
pub const DEFAULT_WAIT_MS: u64 = 10_000;
pub const MIN_WAIT_MS: u64 = 50;
pub const MAX_WAIT_MS: u64 = 30_000;
pub const HEARTBEAT_INTERVAL_MS: i64 = 2_000;
const MAX_NOTICES_PER_AGENT: usize = 64;

/// Variabel environment sensitif yang SELALU dihapus dari proses child background.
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
            JobError::InvalidCommand(m) => write!(f, "perintah background job tidak valid: {m}"),
            JobError::CapacityReached => write!(f, "kapasitas maksimum background job tercapai"),
            JobError::WorkspaceLimitReached => {
                write!(f, "batas job paralel aktif per workspace tercapai")
            }
            JobError::NotFound => write!(f, "background job tidak ditemukan"),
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
    /// Antrean completion notice per `(workspace_id, agent_id)`.
    notices: HashMap<(String, String), VecDeque<JobNotice>>,
}

/// Manager background job in-memory yang aman terhadap konkurensi & terisolasi per workspace.
#[derive(Default)]
pub struct BackgroundJobs {
    inner: Mutex<Inner>,
}

impl Drop for BackgroundJobs {
    fn drop(&mut self) {
        // Sinyal batal ke semua job aktif saat manager di-drop agar worker segera kill + wait.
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

    /// Mulai perintah eksternal di background tanpa shell (`Command::new(program).args(args)`).
    pub fn start_command(self: &Arc<Self>, req: StartCommandReq) -> Result<JobSnapshot, JobError> {
        let program = req.program.trim().to_string();
        if program.is_empty() || program.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(JobError::InvalidCommand(
                "program kosong atau mengandung karakter ilegal",
            ));
        }
        for a in &req.args {
            if a.bytes().any(|b| b == 0) {
                return Err(JobError::InvalidCommand("argumen mengandung null byte"));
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
                // Evict job selesai paling lama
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
            );
        });

        Ok(snapshot)
    }

    /// Ambil status job (terisolasi per `workspace_id`).
    pub fn status(&self, workspace_id: &str, job_id: &str) -> Result<JobSnapshot, JobError> {
        let now = now_ms();
        let g = crate::lock(&self.inner);
        let entry = g.jobs.get(job_id).ok_or(JobError::NotFound)?;
        if entry.workspace_id != workspace_id {
            return Err(JobError::NotFound);
        }
        Ok(entry.snapshot(now))
    }

    /// Daftar job dalam satu workspace (opsional filter `status`).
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

    /// Long-poll berbatas: bangun segera bila job selesai, atau kembalikan snapshot
    /// heartbeat (`is_heartbeat = true`) bila masih berjalan setelah `max_wait_ms`.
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

        // Tunggu notifikasi selesai atau batas waktu heartbeat tanpa menahan lock.
        let notified = notify.notified();
        let _ = tokio::time::timeout(Duration::from_millis(wait_ms), notified).await;

        let snap = self.status(workspace_id, job_id)?;
        let is_heartbeat = !snap.status.is_terminal();
        Ok((snap, is_heartbeat))
    }

    /// Batalkan job aktif: set flag cancel agar worker segera `kill()` + `wait()`.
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

    /// Ambil & kosongkan seluruh completion notice untuk `(workspace_id, agent_id)`.
    /// Dipanggil pada jalur piggyback `notices` (D23 + A9).
    pub fn take_notices(&self, workspace_id: &str, agent_id: &str) -> Vec<JobNotice> {
        let mut g = crate::lock(&self.inner);
        let key = (workspace_id.to_string(), agent_id.to_string());
        g.notices
            .remove(&key)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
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

    #[allow(clippy::too_many_arguments)] // helper internal satu-satunya pemanggil dari worker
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

#[allow(clippy::too_many_arguments)] // worker internal satu-satunya pemanggil dari start_command
fn run_command_worker(
    mgr: Arc<BackgroundJobs>,
    job_id: String,
    program: String,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    timeout_ms: i64,
    cancel_flag: Arc<AtomicBool>,
    _notify: Arc<Notify>,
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
                Some(format!("gagal menjalankan '{program}': {e}")),
                now_ms(),
            );
            return;
        }
    };

    // Baca stdout & stderr di thread terpisah agar pipe tidak deadlock bila output besar.
    let out_buf = Arc::new(Mutex::new((Vec::<u8>::new(), false)));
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
            // Cleanup eksplisit agar proses child tidak menjadi zombie (A3/A9).
            let _ = child.kill();
            let _ = child.wait();
            final_status = JobStatus::Cancelled;
            final_err = Some("dibatalkan oleh agen".to_string());
            break;
        }
        if now.saturating_sub(started) >= timeout_ms {
            // Timeout: hentikan paksa & reap child process (A3/A9).
            let _ = child.kill();
            let _ = child.wait();
            final_status = JobStatus::TimedOut;
            final_err = Some(format!("melewati batas waktu {timeout_ms}ms"));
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
                        "proses keluar dengan kode {}",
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
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                final_status = JobStatus::Failed;
                final_err = Some(format!("gagal memeriksa status proses: {e}"));
                break;
            }
        }
    }

    if matches!(final_status, JobStatus::Succeeded | JobStatus::Failed) {
        if let Some(h) = out_reader {
            // Join reader best-effort agar output lengkap terkumpul sebelum finish_job.
            let _ = h.join();
        }
        if let Some(h) = err_reader {
            // Join reader best-effort agar output lengkap terkumpul sebelum finish_job.
            let _ = h.join();
        }
    }

    let (tail, truncated) = {
        let g = crate::lock(&out_buf);
        (g.0.clone(), g.1)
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

fn drain_capped<R: Read>(mut reader: R, target: &Mutex<(Vec<u8>, bool)>) {
    let mut chunk = [0u8; 2048];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut g = crate::lock(target);
                let (buf, truncated) = &mut *g;
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_OUTPUT_TAIL_BYTES {
                    let excess = buf.len() - MAX_OUTPUT_TAIL_BYTES;
                    buf.drain(..excess);
                    *truncated = true;
                }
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
    async fn background_job_sukses_wait_dan_completion_notice() {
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

        // Isolasi workspace: ws-2 tidak bisa melihat job milik ws-1
        assert_eq!(
            mgr.status("ws-2", &started.id).unwrap_err(),
            JobError::NotFound
        );

        // Completion notice hanya dikirim sekali ke (ws-1, agent-a)
        let notices = mgr.take_notices("ws-1", "agent-a");
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].job_id, started.id);
        assert_eq!(notices[0].status, JobStatus::Succeeded);
        assert!(mgr.take_notices("ws-1", "agent-a").is_empty());
    }

    #[tokio::test]
    async fn background_job_heartbeat_dan_cancel() {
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

        // Wait singkat → kembalikan heartbeat (masih running)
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
}
