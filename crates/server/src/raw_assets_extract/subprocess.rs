//! Bounded subprocess execution, pipe readers, and concurrency limiter.

use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::raw_assets::AssetError;

use super::{
    MAX_CONCURRENT_SUBPROCESSES, MAX_STDERR_BYTES, POLL_INTERVAL, SUBPROCESS_WAIT_TIMEOUT,
};

pub(super) struct SubprocessLimiter {
    active: Mutex<usize>,
    cv: Condvar,
}

pub(super) struct SubprocessPermit<'a> {
    limiter: &'a SubprocessLimiter,
}

impl SubprocessLimiter {
    fn new() -> Self {
        Self {
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self, wait_timeout: Duration) -> Result<SubprocessPermit<'_>, AssetError> {
        let deadline = Instant::now() + wait_timeout;
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        while *guard >= MAX_CONCURRENT_SUBPROCESSES {
            let now = Instant::now();
            if now >= deadline {
                return Err(AssetError::Busy(
                    "extractor subprocess pool is busy; retry shortly".to_string(),
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            guard = match self.cv.wait_timeout(guard, remaining) {
                Ok((g, _)) => g,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        *guard += 1;
        Ok(SubprocessPermit { limiter: self })
    }
}

impl Drop for SubprocessPermit<'_> {
    fn drop(&mut self) {
        let mut guard = match self.limiter.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = guard.saturating_sub(1);
        self.limiter.cv.notify_one();
    }
}

pub(super) fn subprocess_limiter() -> &'static SubprocessLimiter {
    static LIMITER: OnceLock<SubprocessLimiter> = OnceLock::new();
    LIMITER.get_or_init(SubprocessLimiter::new)
}

pub(super) struct CommandOutput {
    pub(super) success: bool,
    pub(super) exit_code: Option<i32>,
    pub(super) stdout: Vec<u8>,
    pub(super) stdout_truncated: bool,
    pub(super) stderr_len: usize,
}

pub(super) fn read_stream_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("pipe read failed: {e}"))?;
    let truncated = out.len() > max_bytes;
    if truncated {
        out.truncate(max_bytes);
    }
    Ok((out, truncated))
}

pub(super) fn run_command_bounded(
    bin_path: &Path,
    args: &[OsString],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, AssetError> {
    let _permit = subprocess_limiter().acquire(SUBPROCESS_WAIT_TIMEOUT)?;
    let mut child = Command::new(bin_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AssetError::Io(format!("failed to spawn extractor tool: {e}")))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| AssetError::Io("missing subprocess stdout pipe".to_string()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| AssetError::Io("missing subprocess stderr pipe".to_string()))?;

    let deadline = Instant::now() + timeout;
    std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || read_stream_bounded(stdout_pipe, max_stdout_bytes));
        let err_handle = scope.spawn(move || read_stream_bounded(stderr_pipe, MAX_STDERR_BYTES));

        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        mcp_studio_core::terminate_child(&mut child);
                        break Err(AssetError::Io(
                            "extractor tool exceeded execution timeout".to_string(),
                        ));
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(e) => {
                    mcp_studio_core::terminate_child(&mut child);
                    break Err(AssetError::Io(format!(
                        "failed waiting for extractor tool: {e}"
                    )));
                }
            }
        };

        let out_res = match out_handle.join() {
            Ok(r) => r,
            Err(_) => Err("stdout reader thread panicked".to_string()),
        };
        let err_res = match err_handle.join() {
            Ok(r) => r,
            Err(_) => Err("stderr reader thread panicked".to_string()),
        };

        if timed_out {
            return exit_status.map(|_| unreachable_output());
        }
        let status = exit_status?;
        let (stdout, stdout_truncated) =
            out_res.map_err(|m| AssetError::Io(format!("extractor output error: {m}")))?;
        let (stderr, _) =
            err_res.map_err(|m| AssetError::Io(format!("extractor stderr error: {m}")))?;
        Ok(CommandOutput {
            success: status.success(),
            exit_code: status.code(),
            stdout,
            stdout_truncated,
            stderr_len: stderr.len(),
        })
    })
}

pub(super) fn unreachable_output() -> CommandOutput {
    CommandOutput {
        success: false,
        exit_code: None,
        stdout: Vec::new(),
        stdout_truncated: false,
        stderr_len: 0,
    }
}
