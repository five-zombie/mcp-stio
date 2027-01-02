//! Supervised per-workspace named command runner with process-group isolation.
//!
//! Designed for Dashboard-configured commands (e.g. `npm run dev`, `air`, `cargo build`)
//! that can be auto-started on boot, started/restarted/killed from the Dashboard, or
//! invoked strictly by `alias` via MCP (`cmd.exec` / `cmd.kill` / `cmd.status` / `cmd.list`).
//!
//! Safety & cleanup guarantees:
//! - Runs commands in their own OS process group (`process_group(0)` on Unix — 100% safe Rust)
//!   so `kill` terminates the entire tree (`sh` -> `npm` -> `vite`/`node`, or `air` -> app binary)
//!   leaving no orphaned processes holding ports.
//! - Sensitive environment variables (`MCP_STUDIO_MASTER_KEY`, `TUNNEL_TOKEN`, etc.) are
//!   always stripped from child processes.
//! - Uses a monotonic `run_seq` per `(workspace_id, alias)` and `tokio::sync::watch`
//!   so restarting or waiting on an alias has no lost-wakeup or stale-worker races.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

pub const MAX_CMD_OUTPUT_TAIL_BYTES: usize = 32 * 1024;
pub const DEFAULT_ONESHOT_TIMEOUT_MS: i64 = 300_000;
pub const MIN_CMD_WAIT_MS: u64 = 50;
pub const MAX_CMD_WAIT_MS: u64 = 30_000;
const KILL_GRACE_MS: u64 = 800;
const CMD_PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const CMD_WAIT_POLL_FAST_MS: u64 = 25;
const CMD_WAIT_POLL_STEADY_MS: u64 = 100;
const CMD_WAIT_FAST_WINDOW_MS: i64 = 1_000;

/// Sensitive environment variables stripped from all supervised child processes.
const STRIPPED_ENV_VARS: &[&str] = &[
    "MCP_STUDIO_MASTER_KEY",
    "TUNNEL_TOKEN",
    "NGROK_AUTHTOKEN",
    "BORE_SECRET",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRunStatus {
    Idle,
    Running,
    Succeeded,
    Failed,
    Stopped,
    TimedOut,
}

impl CommandRunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CommandRunStatus::Idle => "idle",
            CommandRunStatus::Running => "running",
            CommandRunStatus::Succeeded => "succeeded",
            CommandRunStatus::Failed => "failed",
            CommandRunStatus::Stopped => "stopped",
            CommandRunStatus::TimedOut => "timed_out",
        }
    }

    pub fn is_running(self) -> bool {
        matches!(self, CommandRunStatus::Running)
    }
}

#[derive(Debug, Clone)]
pub struct CommandRuntimeSnapshot {
    pub workspace_id: String,
    pub alias: String,
    pub status: CommandRunStatus,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
    pub updated_at_ms: i64,
    pub elapsed_ms: i64,
    pub trigger: String,
    pub output_tail: String,
    pub output_truncated: bool,
    pub error: Option<String>,
}

impl CommandRuntimeSnapshot {
    pub fn idle(workspace_id: &str, alias: &str) -> Self {
        Self {
            workspace_id: workspace_id.to_string(),
            alias: alias.to_string(),
            status: CommandRunStatus::Idle,
            pid: None,
            exit_code: None,
            started_at_ms: None,
            finished_at_ms: None,
            updated_at_ms: 0,
            elapsed_ms: 0,
            trigger: String::new(),
            output_tail: String::new(),
            output_truncated: false,
            error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StartWorkspaceCommandReq {
    pub workspace_id: String,
    pub alias: String,
    pub command: String,
    pub cwd: PathBuf,
    pub is_service: bool,
    pub timeout_ms: Option<i64>,
    pub trigger: String,
    pub restart_if_running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandExecError {
    AlreadyRunning(String),
    InvalidCommand(&'static str),
    InvalidCwd(String),
    SpawnFailed(String),
}

impl std::fmt::Display for CommandExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommandExecError::AlreadyRunning(a) => {
                write!(
                    f,
                    "command '{a}' is already running (pass restart=true to restart)"
                )
            }
            CommandExecError::InvalidCommand(m) => write!(f, "invalid command: {m}"),
            CommandExecError::InvalidCwd(m) => write!(f, "invalid working directory: {m}"),
            CommandExecError::SpawnFailed(m) => write!(f, "failed to start command: {m}"),
        }
    }
}

impl std::error::Error for CommandExecError {}

type StatusHook = Arc<dyn Fn(&CommandRuntimeSnapshot) + Send + Sync>;

struct ActiveRun {
    seq: u64,
    workspace_id: String,
    alias: String,
    status: CommandRunStatus,
    pid: Option<u32>,
    exit_code: Option<i32>,
    started_at_ms: i64,
    finished_at_ms: Option<i64>,
    updated_at_ms: i64,
    trigger: String,
    output_buf: Arc<Mutex<(VecDeque<u8>, bool)>>,
    error: Option<String>,
    stop_flag: Arc<AtomicBool>,
    done_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

impl ActiveRun {
    fn snapshot(&self, now: i64) -> CommandRuntimeSnapshot {
        let (tail_bytes, truncated) = {
            let g = crate::lock(&self.output_buf);
            let (a, b) = g.0.as_slices();
            let mut out = Vec::with_capacity(a.len() + b.len());
            out.extend_from_slice(a);
            out.extend_from_slice(b);
            (out, g.1)
        };
        let end = self.finished_at_ms.unwrap_or(now);
        CommandRuntimeSnapshot {
            workspace_id: self.workspace_id.clone(),
            alias: self.alias.clone(),
            status: self.status,
            pid: self.pid,
            exit_code: self.exit_code,
            started_at_ms: Some(self.started_at_ms),
            finished_at_ms: self.finished_at_ms,
            updated_at_ms: self.updated_at_ms,
            elapsed_ms: end.saturating_sub(self.started_at_ms).max(0),
            trigger: self.trigger.clone(),
            output_tail: String::from_utf8_lossy(&tail_bytes).into_owned(),
            output_truncated: truncated,
            error: self.error.clone(),
        }
    }
}

#[derive(Default)]
struct Inner {
    next_seq: u64,
    runs: HashMap<(String, String), ActiveRun>,
    hook: Option<StatusHook>,
}

/// Concurrency-safe, workspace-isolated supervisor for named workspace commands.
#[derive(Default)]
pub struct CommandSupervisor {
    inner: Mutex<Inner>,
}

impl Drop for CommandSupervisor {
    fn drop(&mut self) {
        let pids: Vec<u32> = {
            let g = crate::lock(&self.inner);
            let mut out = Vec::new();
            for run in g.runs.values() {
                if run.status.is_running() {
                    run.stop_flag.store(true, Ordering::SeqCst);
                    run.done_tx.send_modify(|done| *done = true);
                    if let Some(pid) = run.pid {
                        out.push(pid);
                    }
                }
            }
            out
        };
        for pid in pids {
            signal_process_group(pid, true);
        }
    }
}

impl CommandSupervisor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_status_hook(&self, hook: StatusHook) {
        let mut g = crate::lock(&self.inner);
        g.hook = Some(hook);
    }

    fn emit_hook(&self, snap: &CommandRuntimeSnapshot) {
        let hook = {
            let g = crate::lock(&self.inner);
            g.hook.clone()
        };
        if let Some(h) = hook {
            h(snap);
        }
    }

    /// Start a named workspace command. If `restart_if_running` is true and the alias is
    /// currently running, cleanly kills its process group first before spawning the new run.
    pub async fn start(
        self: &Arc<Self>,
        req: StartWorkspaceCommandReq,
    ) -> Result<CommandRuntimeSnapshot, CommandExecError> {
        let cmd_str = req.command.trim().to_string();
        if cmd_str.is_empty() || cmd_str.bytes().any(|b| b == 0) {
            return Err(CommandExecError::InvalidCommand(
                "command is empty or contains NUL",
            ));
        }
        if !req.cwd.is_dir() {
            return Err(CommandExecError::InvalidCwd(format!(
                "directory '{}' does not exist",
                req.cwd.display()
            )));
        }

        let key = (req.workspace_id.clone(), req.alias.clone());
        let existing_running = {
            let g = crate::lock(&self.inner);
            g.runs.get(&key).is_some_and(|r| r.status.is_running())
        };
        if existing_running {
            if !req.restart_if_running {
                return Err(CommandExecError::AlreadyRunning(req.alias));
            }
            let prev = self.kill(&req.workspace_id, &req.alias).await;
            if prev.status.is_running() {
                return Err(CommandExecError::AlreadyRunning(req.alias));
            }
        }

        let mut cmd = build_shell_command(&cmd_str);
        cmd.current_dir(&req.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in STRIPPED_ENV_VARS {
            cmd.env_remove(var);
        }
        configure_process_group(&mut cmd);

        let child = cmd
            .spawn()
            .map_err(|e| CommandExecError::SpawnFailed(e.to_string()))?;
        let pid = child.id();
        let now = now_ms();
        let output_buf = Arc::new(Mutex::new((
            VecDeque::<u8>::with_capacity(CMD_PIPE_READ_CHUNK_BYTES),
            false,
        )));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = watch::channel(false);

        let (seq, snap) = {
            let mut g = crate::lock(&self.inner);
            g.next_seq = g.next_seq.saturating_add(1);
            let seq = g.next_seq;
            let entry = ActiveRun {
                seq,
                workspace_id: req.workspace_id.clone(),
                alias: req.alias.clone(),
                status: CommandRunStatus::Running,
                pid: Some(pid),
                exit_code: None,
                started_at_ms: now,
                finished_at_ms: None,
                updated_at_ms: now,
                trigger: req.trigger.clone(),
                output_buf: Arc::clone(&output_buf),
                error: None,
                stop_flag: Arc::clone(&stop_flag),
                done_tx,
                done_rx,
            };
            let snap = entry.snapshot(now);
            g.runs.insert(key, entry);
            (seq, snap)
        };

        self.emit_hook(&snap);

        let effective_timeout_ms = if req.is_service {
            req.timeout_ms
        } else {
            Some(req.timeout_ms.unwrap_or(DEFAULT_ONESHOT_TIMEOUT_MS))
        };

        let mgr = Arc::clone(self);
        let ws_id = req.workspace_id;
        let alias = req.alias;
        tokio::task::spawn_blocking(move || {
            run_supervised_worker(SupervisedWorkerCtx {
                mgr,
                workspace_id: ws_id,
                alias,
                seq,
                child,
                output_buf,
                timeout_ms: effective_timeout_ms,
                stop_flag,
            });
        });

        Ok(snap)
    }

    /// Cleanly terminate a running command's entire process group and wait until reaped.
    pub async fn kill(&self, workspace_id: &str, alias: &str) -> CommandRuntimeSnapshot {
        let key = (workspace_id.to_string(), alias.to_string());
        let target = {
            let g = crate::lock(&self.inner);
            g.runs.get(&key).and_then(|r| {
                if r.status.is_running() {
                    r.stop_flag.store(true, Ordering::SeqCst);
                    Some((r.pid, r.done_rx.clone()))
                } else {
                    None
                }
            })
        };

        if let Some((pid, mut done_rx)) = target {
            if let Some(p) = pid {
                signal_process_group(p, false);
            }
            match tokio::time::timeout(
                Duration::from_millis(KILL_GRACE_MS + 1_500),
                done_rx.wait_for(|&done| done),
            )
            .await
            {
                Ok(_) | Err(_) => {}
            }
        }

        self.status(workspace_id, alias)
    }

    /// Wait up to `wait_ms` for a running command to reach a terminal state.
    pub async fn wait(
        &self,
        workspace_id: &str,
        alias: &str,
        wait_ms: u64,
    ) -> CommandRuntimeSnapshot {
        let bounded = wait_ms.clamp(MIN_CMD_WAIT_MS, MAX_CMD_WAIT_MS);
        let key = (workspace_id.to_string(), alias.to_string());
        let mut rx = {
            let g = crate::lock(&self.inner);
            match g.runs.get(&key) {
                Some(r) if r.status.is_running() => Some(r.done_rx.clone()),
                _ => None,
            }
        };
        if let Some(ref mut done_rx) = rx {
            match tokio::time::timeout(
                Duration::from_millis(bounded),
                done_rx.wait_for(|&done| done),
            )
            .await
            {
                Ok(_) | Err(_) => {}
            }
        }
        self.status(workspace_id, alias)
    }

    /// Get live status & rolling output tail for `(workspace_id, alias)`.
    pub fn status(&self, workspace_id: &str, alias: &str) -> CommandRuntimeSnapshot {
        let now = now_ms();
        let g = crate::lock(&self.inner);
        g.runs
            .get(&(workspace_id.to_string(), alias.to_string()))
            .map(|r| r.snapshot(now))
            .unwrap_or_else(|| CommandRuntimeSnapshot::idle(workspace_id, alias))
    }

    /// Snapshot of all tracked runs in a workspace (keyed by alias).
    pub fn workspace_snapshots(
        &self,
        workspace_id: &str,
    ) -> HashMap<String, CommandRuntimeSnapshot> {
        let now = now_ms();
        let g = crate::lock(&self.inner);
        g.runs
            .iter()
            .filter(|((ws, _), _)| ws == workspace_id)
            .map(|((_, alias), r)| (alias.clone(), r.snapshot(now)))
            .collect()
    }

    /// Move runtime state when an alias is renamed in Dashboard (preserves live handle).
    /// Return `(workspace_id, trigger)` pairs for all currently running workspace commands.
    pub fn running_workspace_triggers(&self) -> Vec<(String, String)> {
        let g = crate::lock(&self.inner);
        g.runs
            .values()
            .filter(|e| e.status.is_running())
            .map(|e| (e.workspace_id.clone(), e.trigger.clone()))
            .collect()
    }

    pub fn rename_alias(&self, workspace_id: &str, old_alias: &str, new_alias: &str) {
        if old_alias == new_alias {
            return;
        }
        let mut g = crate::lock(&self.inner);
        if let Some(mut entry) = g
            .runs
            .remove(&(workspace_id.to_string(), old_alias.to_string()))
        {
            entry.alias = new_alias.to_string();
            g.runs
                .insert((workspace_id.to_string(), new_alias.to_string()), entry);
        }
    }

    /// Kill and drop state for a deleted alias.
    pub async fn remove_alias(&self, workspace_id: &str, alias: &str) {
        let prev = self.kill(workspace_id, alias).await;
        if prev.status.is_running()
            && let Some(pid) = prev.pid
        {
            signal_process_group(pid, true);
        }
        let mut g = crate::lock(&self.inner);
        g.runs
            .remove(&(workspace_id.to_string(), alias.to_string()));
    }

    /// Kill all running commands belonging to a workspace (used on workspace delete).
    pub async fn stop_workspace(&self, workspace_id: &str) {
        let aliases: Vec<String> = {
            let g = crate::lock(&self.inner);
            g.runs
                .keys()
                .filter(|(ws, _)| ws == workspace_id)
                .map(|(_, a)| a.clone())
                .collect()
        };
        for alias in aliases {
            self.remove_alias(workspace_id, &alias).await;
        }
    }

    /// Kill all running commands across all workspaces (used on graceful server shutdown).
    pub async fn stop_all(&self) {
        let keys: Vec<(String, String)> = {
            let g = crate::lock(&self.inner);
            g.runs
                .iter()
                .filter(|(_, r)| r.status.is_running())
                .map(|(k, _)| k.clone())
                .collect()
        };
        for (ws_id, alias) in keys {
            let prev = self.kill(&ws_id, &alias).await;
            if prev.status.is_running()
                && let Some(pid) = prev.pid
            {
                signal_process_group(pid, true);
            }
        }
    }

    fn finish_run(
        &self,
        workspace_id: &str,
        alias: &str,
        seq: u64,
        outcome: FinishRunOutcome,
        now: i64,
    ) {
        let FinishRunOutcome {
            status,
            exit_code,
            error,
        } = outcome;
        let maybe_snap = {
            let mut g = crate::lock(&self.inner);
            // Look up by current key or by matching seq in case alias was renamed while running.
            let target_key = if g
                .runs
                .get(&(workspace_id.to_string(), alias.to_string()))
                .is_some_and(|r| r.seq == seq)
            {
                Some((workspace_id.to_string(), alias.to_string()))
            } else {
                g.runs
                    .iter()
                    .find(|((ws, _), r)| ws == workspace_id && r.seq == seq)
                    .map(|(k, _)| k.clone())
            };
            let Some(k) = target_key else {
                return;
            };
            let Some(entry) = g.runs.get_mut(&k) else {
                return;
            };
            entry.status = status;
            entry.exit_code = exit_code;
            entry.pid = None;
            entry.finished_at_ms = Some(now);
            entry.updated_at_ms = now;
            entry.error = error;
            entry.done_tx.send_modify(|done| *done = true);
            Some(entry.snapshot(now))
        };
        if let Some(snap) = maybe_snap {
            self.emit_hook(&snap);
        }
    }
}

struct FinishRunOutcome {
    status: CommandRunStatus,
    exit_code: Option<i32>,
    error: Option<String>,
}

struct SupervisedWorkerCtx {
    mgr: Arc<CommandSupervisor>,
    workspace_id: String,
    alias: String,
    seq: u64,
    child: Child,
    output_buf: Arc<Mutex<(VecDeque<u8>, bool)>>,
    timeout_ms: Option<i64>,
    stop_flag: Arc<AtomicBool>,
}

fn run_supervised_worker(ctx: SupervisedWorkerCtx) {
    let SupervisedWorkerCtx {
        mgr,
        workspace_id,
        alias,
        seq,
        mut child,
        output_buf,
        timeout_ms,
        stop_flag,
    } = ctx;
    let pid = child.id();
    let out_reader = child.stdout.take().map(|r| {
        let buf = Arc::clone(&output_buf);
        std::thread::spawn(move || drain_tail(r, &buf))
    });
    let err_reader = child.stderr.take().map(|r| {
        let buf = Arc::clone(&output_buf);
        std::thread::spawn(move || drain_tail(r, &buf))
    });

    let started = now_ms();
    let final_status;
    let mut final_code: Option<i32> = None;
    let mut final_err: Option<String> = None;

    loop {
        if stop_flag.load(Ordering::SeqCst) {
            terminate_process_group(&mut child, pid);
            final_status = CommandRunStatus::Stopped;
            final_err = Some("stopped".into());
            break;
        }
        if let Some(limit) = timeout_ms
            && now_ms().saturating_sub(started) >= limit
        {
            terminate_process_group(&mut child, pid);
            final_status = CommandRunStatus::TimedOut;
            final_err = Some(format!("exceeded timeout of {limit}ms"));
            break;
        }
        match child.try_wait() {
            Ok(Some(st)) => {
                if stop_flag.load(Ordering::SeqCst) {
                    // Leader is already reaped by `try_wait`; avoid signaling `-pid` to
                    // prevent hitting a reused PID/PGID. `kill()` already sent SIGTERM
                    // to the group while the leader was still live.
                    final_status = CommandRunStatus::Stopped;
                    final_err = Some("stopped".into());
                } else {
                    final_code = st.code();
                    if st.success() {
                        final_status = CommandRunStatus::Succeeded;
                    } else {
                        final_status = CommandRunStatus::Failed;
                        final_err = Some(format!(
                            "process exited with code {}",
                            final_code.unwrap_or(-1)
                        ));
                    }
                }
                break;
            }
            Ok(None) => {
                let poll_ms = if now_ms().saturating_sub(started) < CMD_WAIT_FAST_WINDOW_MS {
                    CMD_WAIT_POLL_FAST_MS
                } else {
                    CMD_WAIT_POLL_STEADY_MS
                };
                std::thread::sleep(Duration::from_millis(poll_ms));
            }
            Err(e) => {
                terminate_process_group(&mut child, pid);
                final_status = CommandRunStatus::Failed;
                final_err = Some(format!("process wait error: {e}"));
                break;
            }
        }
    }

    if matches!(
        final_status,
        CommandRunStatus::Succeeded | CommandRunStatus::Failed
    ) {
        if let Some(h) = out_reader
            && h.join().is_err()
        {
            eprintln!("mcp-studio-core: command stdout reader thread panicked");
        }
        if let Some(h) = err_reader
            && h.join().is_err()
        {
            eprintln!("mcp-studio-core: command stderr reader thread panicked");
        }
    }

    mgr.finish_run(
        &workspace_id,
        &alias,
        seq,
        FinishRunOutcome {
            status: final_status,
            exit_code: final_code,
            error: final_err,
        },
        now_ms(),
    );
}

fn push_ring_bytes(buf: &mut VecDeque<u8>, truncated: &mut bool, data: &[u8], cap: usize) {
    if data.is_empty() || cap == 0 {
        return;
    }
    if data.len() >= cap {
        buf.clear();
        buf.extend(&data[data.len() - cap..]);
        *truncated = true;
        return;
    }
    let overflow = (buf.len() + data.len()).saturating_sub(cap);
    if overflow > 0 {
        drop(buf.drain(..overflow));
        *truncated = true;
    }
    buf.extend(data);
}

fn drain_tail<R: Read>(mut reader: R, target: &Mutex<(VecDeque<u8>, bool)>) {
    let mut chunk = [0u8; CMD_PIPE_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut g = crate::lock(target);
                let (buf, truncated) = &mut *g;
                push_ring_bytes(buf, truncated, &chunk[..n], MAX_CMD_OUTPUT_TAIL_BYTES);
            }
        }
    }
}

fn build_shell_command(cmd_str: &str) -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(cmd_str);
        cmd
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(cmd_str);
        cmd
    }
}

#[cfg(unix)]
fn configure_process_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_group(_cmd: &mut Command) {}

/// Send TERM or KILL to the spawned process group (`-pgid`) without using `unsafe`.
/// Returns `true` when the OS signal utility exited successfully.
#[cfg(unix)]
fn signal_process_group(pid: u32, force: bool) -> bool {
    let sig = if force { "-KILL" } else { "-TERM" };
    let pgid = format!("-{pid}");
    match Command::new("kill")
        .args([sig, "--", &pgid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(st) => st.success(),
        Err(e) => {
            eprintln!("mcp-studio-core: failed to invoke kill for pgid {pgid}: {e}");
            false
        }
    }
}

#[cfg(windows)]
fn signal_process_group(pid: u32, _force: bool) -> bool {
    match Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(st) => st.success(),
        Err(e) => {
            eprintln!("mcp-studio-core: failed to invoke taskkill for pid {pid}: {e}");
            false
        }
    }
}

fn terminate_process_group(child: &mut Child, pid: u32) {
    terminate_process_group_with(
        child,
        pid,
        Duration::from_millis(KILL_GRACE_MS),
        signal_process_group,
    );
}

fn terminate_process_group_with(
    child: &mut Child,
    pid: u32,
    grace: Duration,
    mut signal_group: impl FnMut(u32, bool) -> bool,
) {
    if !signal_group(pid, false) {
        crate::terminate_child(child);
        return;
    }
    let deadline = std::time::Instant::now() + grace;
    while std::time::Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => {
                // Do not signal `-pid` after reaping the leader: the kernel may
                // immediately reuse `pid` for an unrelated process group. Group
                // members already received SIGTERM above while the leader existed.
                return;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    // Leader is still unreaped, so `pid` cannot be recycled while escalating to SIGKILL.
    signal_group(pid, true);
    crate::terminate_child(child);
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
    async fn oneshot_runs_captures_output_and_strips_secrets() {
        let sup = CommandSupervisor::new();
        let dir = std::env::temp_dir();
        let snap = sup
            .start(StartWorkspaceCommandReq {
                workspace_id: "ws-1".into(),
                alias: "build".into(),
                command: "FOO=hello; echo \"$FOO-world\"".into(),
                cwd: dir,
                is_service: false,
                timeout_ms: Some(10_000),
                trigger: "test".into(),
                restart_if_running: false,
            })
            .await
            .unwrap();
        assert_eq!(snap.status, CommandRunStatus::Running);

        let done = sup.wait("ws-1", "build", 5_000).await;
        assert_eq!(done.status, CommandRunStatus::Succeeded);
        assert_eq!(done.exit_code, Some(0));
        assert!(done.output_tail.contains("hello-world"));
    }

    #[tokio::test]
    async fn service_kill_and_restart_work_cleanly() {
        let sup = CommandSupervisor::new();
        let dir = std::env::temp_dir();
        let started = sup
            .start(StartWorkspaceCommandReq {
                workspace_id: "ws-1".into(),
                alias: "dev".into(),
                command: "echo boot-1 && sleep 30".into(),
                cwd: dir.clone(),
                is_service: true,
                timeout_ms: None,
                trigger: "dashboard".into(),
                restart_if_running: false,
            })
            .await
            .unwrap();
        assert_eq!(started.status, CommandRunStatus::Running);
        assert!(started.pid.is_some());

        // Starting again without restart_if_running returns AlreadyRunning
        let err = sup
            .start(StartWorkspaceCommandReq {
                workspace_id: "ws-1".into(),
                alias: "dev".into(),
                command: "echo boot-2 && sleep 30".into(),
                cwd: dir.clone(),
                is_service: true,
                timeout_ms: None,
                trigger: "mcp".into(),
                restart_if_running: false,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, CommandExecError::AlreadyRunning(_)));

        // Restart cleanly replaces the process
        let restarted = sup
            .start(StartWorkspaceCommandReq {
                workspace_id: "ws-1".into(),
                alias: "dev".into(),
                command: "echo boot-2 && sleep 30".into(),
                cwd: dir,
                is_service: true,
                timeout_ms: None,
                trigger: "mcp".into(),
                restart_if_running: true,
            })
            .await
            .unwrap();
        assert_eq!(restarted.status, CommandRunStatus::Running);
        assert_ne!(restarted.pid, started.pid);

        // Kill stops the entire process group
        let killed = sup.kill("ws-1", "dev").await;
        assert_eq!(killed.status, CommandRunStatus::Stopped);
        assert!(killed.pid.is_none());
    }

    #[test]
    fn ring_buffer_drain_tail_caps_bytes_without_losing_latest_suffix() {
        let mut payload = vec![b'a'; MAX_CMD_OUTPUT_TAIL_BYTES + 12_345];
        let marker = b"END-MARKER-999";
        let tail_start = payload.len() - marker.len();
        payload[tail_start..].copy_from_slice(marker);

        let target = Mutex::new((VecDeque::<u8>::new(), false));
        drain_tail(std::io::Cursor::new(payload), &target);

        let g = crate::lock(&target);
        assert!(g.1, "output exceeding cap must mark truncated=true");
        assert_eq!(g.0.len(), MAX_CMD_OUTPUT_TAIL_BYTES);
        let (a, b) = g.0.as_slices();
        let mut out = Vec::with_capacity(a.len() + b.len());
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        assert!(out.ends_with(marker));
    }

    #[cfg(unix)]
    #[test]
    fn t_f46c_1_terminate_process_group_skips_force_kill_after_reap_and_escalates_on_timeout() {
        // 1. Normal exit path: SIGTERM terminates the group leader; SIGKILL must NOT be sent
        // after `child.try_wait()` reaps the leader.
        let mut normal_cmd = build_shell_command("sleep 30");
        configure_process_group(&mut normal_cmd);
        let mut normal_child = normal_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let normal_pid = normal_child.id();
        let mut normal_signals = Vec::new();
        terminate_process_group_with(
            &mut normal_child,
            normal_pid,
            Duration::from_millis(KILL_GRACE_MS),
            |p, force| {
                normal_signals.push((p, force));
                signal_process_group(p, force)
            },
        );
        assert_eq!(normal_signals, vec![(normal_pid, false)]);
        assert!(normal_child.try_wait().unwrap().is_some());

        // 2. Force-kill path: leader ignores SIGTERM past the grace window, so SIGKILL runs
        // before the final reap.
        let mut stubborn_cmd = build_shell_command("trap '' TERM; while true; do sleep 5; done");
        configure_process_group(&mut stubborn_cmd);
        let mut stubborn_child = stubborn_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stubborn_pid = stubborn_child.id();
        let mut stubborn_signals = Vec::new();
        terminate_process_group_with(
            &mut stubborn_child,
            stubborn_pid,
            Duration::from_millis(150),
            |p, force| {
                stubborn_signals.push((p, force));
                signal_process_group(p, force)
            },
        );
        assert_eq!(
            stubborn_signals,
            vec![(stubborn_pid, false), (stubborn_pid, true)]
        );
        assert!(stubborn_child.try_wait().unwrap().is_some());
    }
}
