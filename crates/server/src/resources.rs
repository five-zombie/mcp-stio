//! Zero-dependency OS resource sampler & background loop (`F29` / `D48` / `T-29.2`).
//!
//! Reads Linux kernel telemetry directly from `/proc` and cgroup v2 without external crates:
//! - `/proc/meminfo` (`MemTotal`, `MemAvailable` — **never** `MemFree`)
//! - `/proc/pressure/memory` & `/proc/pressure/cpu` (`some avg10`, `full avg10`)
//! - `/proc/self/status` (`VmRSS`) with `/proc/self/statm` fallback
//! - cgroup v2 (`/proc/self/cgroup` → `/sys/fs/cgroup<rel>/memory.{high,max}`)
//!
//! On non-Linux platforms, safely returns a zero-telemetry fallback snapshot so
//! [`ResourceGovernor`] operates deterministically against configured static bounds.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mcp_studio_core::resources::{GovernorTickOutcome, HostMetricsSnapshot, ResourceGovernor};

/// Default background sampling interval (2 seconds).
pub const DEFAULT_SAMPLER_INTERVAL: Duration = Duration::from_secs(2);

/// Default Linux page size fallback (4 KiB) when reading `/proc/self/statm`.
pub const DEFAULT_LINUX_PAGE_SIZE: u64 = 4_096;

/// Parse `/proc/meminfo` returning `(mem_total_bytes, mem_available_bytes)`.
/// Strictly uses `MemTotal` and `MemAvailable` (never `MemFree`).
pub fn parse_proc_meminfo(content: &str) -> Option<(u64, u64)> {
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;

    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = parse_kib_field(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = parse_kib_field(rest);
        }
        if total_kib.is_some() && avail_kib.is_some() {
            break;
        }
    }

    let total = total_kib?.checked_mul(1024)?;
    let avail = avail_kib?.checked_mul(1024)?;
    if total == 0 {
        return None;
    }
    Some((total, avail.min(total)))
}

/// Parse `/proc/pressure/memory` or `/proc/pressure/cpu` returning `(some_avg10, full_avg10)`.
pub fn parse_proc_pressure(content: &str) -> (Option<f64>, Option<f64>) {
    let mut some_avg10: Option<f64> = None;
    let mut full_avg10: Option<f64> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("some ") {
            some_avg10 = parse_psi_avg10(rest);
        } else if let Some(rest) = trimmed.strip_prefix("full ") {
            full_avg10 = parse_psi_avg10(rest);
        }
    }
    (some_avg10, full_avg10)
}

fn parse_psi_avg10(rest: &str) -> Option<f64> {
    for token in rest.split_whitespace() {
        if let Some(val_str) = token.strip_prefix("avg10=")
            && let Ok(val) = val_str.parse::<f64>()
            && val.is_finite()
            && val >= 0.0
        {
            return Some(val);
        }
    }
    None
}

/// Parse `/proc/self/statm` (`size resident shared ...`) returning `resident * page_size`.
pub fn parse_proc_statm_rss_bytes(content: &str, page_size: u64) -> Option<u64> {
    if page_size == 0 {
        return None;
    }
    let mut fields = content.split_whitespace();
    let _size_pages = fields.next()?;
    let resident_pages: u64 = fields.next()?.parse().ok()?;
    resident_pages.checked_mul(page_size)
}

/// Parse `VmRSS:` from `/proc/self/status` (already expressed in KiB independent of page size).
pub fn parse_proc_status_vm_rss_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return parse_kib_field(rest)?.checked_mul(1024);
        }
    }
    None
}

/// Parse the unified cgroup v2 relative hierarchy path from `/proc/self/cgroup` (`0::/path`).
pub fn parse_cgroup_v2_rel_path(proc_self_cgroup: &str) -> Option<String> {
    for line in proc_self_cgroup.lines() {
        let trimmed = line.trim();
        if let Some(path) = trimmed.strip_prefix("0::") {
            let p = path.trim();
            if p.starts_with('/') && !p.contains("..") && !p.contains('\0') {
                return Some(p.to_string());
            }
        }
    }
    None
}

/// Parse cgroup v2 `memory.high` and `memory.max` contents into an effective byte limit.
/// `"max"` (unlimited) or `0` is ignored; when both are numeric, returns `min(high, max)`.
pub fn parse_cgroup_memory_limit_bytes(
    high_content: Option<&str>,
    max_content: Option<&str>,
) -> Option<u64> {
    let parse_one = |raw: Option<&str>| -> Option<u64> {
        let s = raw?.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("max") {
            return None;
        }
        s.parse::<u64>().ok().filter(|&v| v > 0)
    };
    match (parse_one(high_content), parse_one(max_content)) {
        (Some(h), Some(m)) => Some(h.min(m)),
        (Some(h), None) => Some(h),
        (None, Some(m)) => Some(m),
        (None, None) => None,
    }
}

/// Parse cgroup v2 `memory.current` content into bytes.
/// Returns `None` when absent, empty, `"max"`, or non-numeric.
pub fn parse_cgroup_memory_current_bytes(content: Option<&str>) -> Option<u64> {
    let s = content?.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("max") {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Compute remaining headroom for a single cgroup v2 level from its limit,
/// optional `memory.current`, and conservative `self_rss_bytes` fallback.
/// Taking `max(memory.current, self_rss_bytes)` avoids over-reporting headroom
/// when cgroup accounting under-reports or is unavailable.
pub fn cgroup_level_headroom_bytes(
    limit_bytes: u64,
    current_bytes: Option<u64>,
    self_rss_bytes: u64,
) -> u64 {
    let used = match current_bytes {
        Some(cur) => cur.max(self_rss_bytes),
        None => self_rss_bytes,
    };
    limit_bytes.saturating_sub(used)
}

fn parse_kib_field(raw: &str) -> Option<u64> {
    raw.split_whitespace().next()?.parse::<u64>().ok()
}

fn cpu_core_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

#[cfg(target_os = "linux")]
const MAX_TRACKED_TELEMETRY_ERROR_PATHS: usize = 64;

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum TelemetryLogAction {
    Log,
    LogCapReached,
    Suppress,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct TelemetryErrorTracker {
    seen: std::collections::HashMap<std::path::PathBuf, std::io::ErrorKind>,
    overflow_logged: bool,
}

#[cfg(target_os = "linux")]
impl TelemetryErrorTracker {
    fn on_error(&mut self, path: &std::path::Path, kind: std::io::ErrorKind) -> TelemetryLogAction {
        if let Some(prev) = self.seen.get_mut(path) {
            if *prev == kind {
                return TelemetryLogAction::Suppress;
            }
            *prev = kind;
            return TelemetryLogAction::Log;
        }
        if self.seen.len() >= MAX_TRACKED_TELEMETRY_ERROR_PATHS {
            if !self.overflow_logged {
                self.overflow_logged = true;
                return TelemetryLogAction::LogCapReached;
            }
            return TelemetryLogAction::Suppress;
        }
        self.seen.insert(path.to_path_buf(), kind);
        TelemetryLogAction::Log
    }

    fn clear_path(&mut self, path: &std::path::Path) -> bool {
        self.seen.remove(path);
        if self.seen.is_empty() {
            self.overflow_logged = false;
            true
        } else {
            false
        }
    }
}

#[cfg(target_os = "linux")]
static TELEMETRY_ERR_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
static TELEMETRY_ERR_TRACKER: std::sync::OnceLock<std::sync::Mutex<TelemetryErrorTracker>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
fn telemetry_error_tracker() -> &'static std::sync::Mutex<TelemetryErrorTracker> {
    TELEMETRY_ERR_TRACKER.get_or_init(|| std::sync::Mutex::new(TelemetryErrorTracker::default()))
}

#[cfg(target_os = "linux")]
fn clear_telemetry_error(path: &std::path::Path) {
    if !TELEMETRY_ERR_ACTIVE.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    let mut tracker = mcp_studio_core::lock(telemetry_error_tracker());
    if tracker.clear_path(path) {
        TELEMETRY_ERR_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
fn read_optional_telemetry_file(path: &std::path::Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(val) => {
            clear_telemetry_error(path);
            Some(val)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            clear_telemetry_error(path);
            None
        }
        Err(e) => {
            let action = {
                let mut tracker = mcp_studio_core::lock(telemetry_error_tracker());
                let action = tracker.on_error(path, e.kind());
                TELEMETRY_ERR_ACTIVE.store(true, std::sync::atomic::Ordering::Release);
                action
            };
            match action {
                TelemetryLogAction::Log => eprintln!(
                    "mcp-studio-server: failed to read telemetry file {}: {e} (suppressing repeats until recovered)",
                    path.display()
                ),
                TelemetryLogAction::LogCapReached => eprintln!(
                    "mcp-studio-server: failed to read telemetry file {}: {e} (error deduplication cap reached; suppressing further distinct paths until recovered)",
                    path.display()
                ),
                TelemetryLogAction::Suppress => {}
            }
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn read_self_rss_bytes() -> u64 {
    if let Some(status) = read_optional_telemetry_file(std::path::Path::new("/proc/self/status"))
        && let Some(rss) = parse_proc_status_vm_rss_bytes(&status)
    {
        return rss;
    }
    match read_optional_telemetry_file(std::path::Path::new("/proc/self/statm")) {
        Some(statm) => {
            parse_proc_statm_rss_bytes(&statm, DEFAULT_LINUX_PAGE_SIZE).unwrap_or_default()
        }
        None => 0,
    }
}

/// Sample current host & process telemetry synchronously (intended for `spawn_blocking`).
#[cfg(target_os = "linux")]
pub fn sample_host_metrics() -> HostMetricsSnapshot {
    let (mem_total_bytes, mem_available_bytes) =
        match read_optional_telemetry_file(std::path::Path::new("/proc/meminfo")) {
            Some(s) => parse_proc_meminfo(&s).unwrap_or_default(),
            None => (0, 0),
        };

    let (psi_mem_some10, psi_mem_full10) =
        match read_optional_telemetry_file(std::path::Path::new("/proc/pressure/memory")) {
            Some(s) => parse_proc_pressure(&s),
            None => (None, None),
        };

    let (psi_cpu_some10, _) =
        match read_optional_telemetry_file(std::path::Path::new("/proc/pressure/cpu")) {
            Some(s) => parse_proc_pressure(&s),
            None => (None, None),
        };

    let self_rss_bytes = read_self_rss_bytes();
    let cgroup_limit_bytes = sample_cgroup_v2_memory_limit();

    HostMetricsSnapshot {
        mem_total_bytes,
        mem_available_bytes,
        self_rss_bytes,
        cgroup_limit_bytes,
        psi_mem_some10,
        psi_mem_full10,
        psi_cpu_some10,
        cpu_cores: cpu_core_count(),
    }
}

#[cfg(target_os = "linux")]
fn cgroup_v2_ancestors(root: &std::path::Path, rel: &str) -> Vec<std::path::PathBuf> {
    let trimmed_rel = rel.trim_start_matches('/');
    let mut cur = if trimmed_rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed_rel)
    };
    let mut out = Vec::new();
    loop {
        if !cur.starts_with(root) {
            break;
        }
        let is_root = cur == root;
        out.push(cur.clone());
        if is_root {
            break;
        }
        match cur.parent() {
            Some(p) => cur = p.to_path_buf(),
            None => break,
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn sample_cgroup_v2_memory_limit() -> Option<u64> {
    let cgroup_raw = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = parse_cgroup_v2_rel_path(&cgroup_raw)?;
    let root = std::path::Path::new("/sys/fs/cgroup");
    let mut tightest: Option<u64> = None;
    // Walk up the cgroup v2 hierarchy to find the tightest active `memory.high` / `memory.max`.
    for dir in cgroup_v2_ancestors(root, &rel) {
        let high = read_optional_telemetry_file(&dir.join("memory.high"));
        let max = read_optional_telemetry_file(&dir.join("memory.max"));
        if let Some(lim) = parse_cgroup_memory_limit_bytes(high.as_deref(), max.as_deref()) {
            tightest = Some(tightest.map_or(lim, |prev| prev.min(lim)));
        }
    }
    tightest
}

#[cfg(target_os = "linux")]
fn cgroup_v2_headroom_at(root: &std::path::Path, rel: &str, self_rss_bytes: u64) -> Option<u64> {
    let mut tightest: Option<u64> = None;
    // Pair each ancestor's limit with `memory.current` at that same level to avoid mixing hierarchies.
    for dir in cgroup_v2_ancestors(root, rel) {
        let high = read_optional_telemetry_file(&dir.join("memory.high"));
        let max = read_optional_telemetry_file(&dir.join("memory.max"));
        if let Some(lim) = parse_cgroup_memory_limit_bytes(high.as_deref(), max.as_deref()) {
            let cur_raw = read_optional_telemetry_file(&dir.join("memory.current"));
            let cur = parse_cgroup_memory_current_bytes(cur_raw.as_deref());
            let headroom = cgroup_level_headroom_bytes(lim, cur, self_rss_bytes);
            tightest = Some(tightest.map_or(headroom, |prev| prev.min(headroom)));
        }
    }
    tightest
}

/// Sample the tightest remaining cgroup v2 memory headroom across ancestor levels,
/// pairing each level's `memory.high`/`memory.max` with its own `memory.current`
/// (falling back conservatively to `self_rss_bytes`).
#[cfg(target_os = "linux")]
pub fn sample_cgroup_v2_memory_headroom(self_rss_bytes: u64) -> Option<u64> {
    let cgroup_raw = read_optional_telemetry_file(std::path::Path::new("/proc/self/cgroup"))?;
    let rel = parse_cgroup_v2_rel_path(&cgroup_raw)?;
    cgroup_v2_headroom_at(std::path::Path::new("/sys/fs/cgroup"), &rel, self_rss_bytes)
}

/// Safe non-Linux fallback: returns zeroed OS telemetry so `ResourceGovernor` uses static caps.
#[cfg(not(target_os = "linux"))]
pub fn sample_host_metrics() -> HostMetricsSnapshot {
    HostMetricsSnapshot {
        cpu_cores: cpu_core_count(),
        ..HostMetricsSnapshot::default()
    }
}

/// Safe non-Linux fallback: no cgroup v2 headroom telemetry available.
#[cfg(not(target_os = "linux"))]
pub fn sample_cgroup_v2_memory_headroom(_self_rss_bytes: u64) -> Option<u64> {
    None
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Spawn a lightweight background sampler that updates `governor` every `interval`
/// via `spawn_blocking` (never blocking async worker threads) and notifies `on_tick`.
pub fn spawn_resource_sampler<F>(
    governor: Arc<ResourceGovernor>,
    interval: Duration,
    mut on_tick: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(GovernorTickOutcome, i64) + Send + 'static,
{
    let effective_interval = interval.max(Duration::from_millis(250));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(effective_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let host = match tokio::task::spawn_blocking(sample_host_metrics).await {
                Ok(snap) => snap,
                Err(_) => break,
            };
            let ts = now_ms();
            let outcome = governor.update_host_metrics(host, ts);
            on_tick(outcome, ts);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_studio_core::resources::GovernorConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn parse_proc_meminfo_uses_mem_available_and_ignores_mem_free() {
        let sample = "\
MemTotal:       15562668 kB
MemFree:          100000 kB
MemAvailable:    7312184 kB
Buffers:          312172 kB
Cached:          8012616 kB
";
        let (total, avail) = parse_proc_meminfo(sample).unwrap();
        assert_eq!(total, 15_562_668 * 1024);
        assert_eq!(avail, 7_312_184 * 1024);
        assert_ne!(avail, 100_000 * 1024);

        // Missing MemAvailable must return None (never silently substitute MemFree).
        let no_avail = "MemTotal: 1000000 kB\nMemFree: 500000 kB\n";
        assert_eq!(parse_proc_meminfo(no_avail), None);

        // Corrupt / empty input returns None.
        assert_eq!(parse_proc_meminfo(""), None);
        assert_eq!(
            parse_proc_meminfo("MemTotal: abc kB\nMemAvailable: 1 kB\n"),
            None
        );
    }

    #[test]
    fn parse_proc_pressure_parses_memory_and_cpu_and_rejects_corrupt() {
        let mem_psi = "\
some avg10=12.34 avg60=5.00 avg300=1.20 total=1501949
full avg10=3.50 avg60=0.40 avg300=0.00 total=1423779
";
        assert_eq!(parse_proc_pressure(mem_psi), (Some(12.34), Some(3.50)));

        let cpu_psi = "some avg10=42.75 avg60=10.00 avg300=2.00 total=59544568\n";
        assert_eq!(parse_proc_pressure(cpu_psi), (Some(42.75), None));

        let corrupt = "some avg10=NaN avg60=0\nfull avg10=-5.0 avg60=0\n";
        assert_eq!(parse_proc_pressure(corrupt), (None, None));
    }

    #[test]
    fn parse_statm_and_status_rss() {
        assert_eq!(
            parse_proc_statm_rss_bytes("12000 4096 1024 10 0 2000 0\n", 4096),
            Some(4096 * 4096)
        );
        assert_eq!(parse_proc_statm_rss_bytes("12000", 4096), None);
        assert_eq!(parse_proc_statm_rss_bytes("bad data", 4096), None);
        assert_eq!(parse_proc_statm_rss_bytes("100 200", 0), None);

        let status = "Name:\tmcp-studio\nVmSize:\t  123456 kB\nVmRSS:\t   48128 kB\n";
        assert_eq!(parse_proc_status_vm_rss_bytes(status), Some(48_128 * 1024));
        assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tmcp-studio\n"), None);
    }

    #[test]
    fn parse_cgroup_v2_path_and_limits_handles_max_and_numeric() {
        let cg = "12:pids:/user.slice\n0::/user.slice/user-1000.slice/mcp-studio.service\n";
        assert_eq!(
            parse_cgroup_v2_rel_path(cg).as_deref(),
            Some("/user.slice/user-1000.slice/mcp-studio.service")
        );
        assert_eq!(parse_cgroup_v2_rel_path("0::/\n").as_deref(), Some("/"));
        assert_eq!(parse_cgroup_v2_rel_path("0::/../escape\n"), None);
        assert_eq!(parse_cgroup_v2_rel_path("1:cpu:/legacy\n"), None);

        assert_eq!(
            parse_cgroup_memory_limit_bytes(Some("max\n"), Some("max\n")),
            None
        );
        assert_eq!(
            parse_cgroup_memory_limit_bytes(Some("268435456\n"), Some("max\n")),
            Some(268_435_456)
        );
        assert_eq!(
            parse_cgroup_memory_limit_bytes(Some("max\n"), Some("536870912\n")),
            Some(536_870_912)
        );
        assert_eq!(
            parse_cgroup_memory_limit_bytes(Some("268435456\n"), Some("134217728\n")),
            Some(134_217_728)
        );
        assert_eq!(
            parse_cgroup_memory_limit_bytes(Some("not-a-number"), Some("0")),
            None
        );
    }

    #[tokio::test]
    async fn sample_host_metrics_and_background_sampler_tick_and_abort_cleanly() {
        let snap = sample_host_metrics();
        assert!(snap.cpu_cores >= 1);
        #[cfg(target_os = "linux")]
        {
            assert!(snap.mem_total_bytes > 0);
            assert!(snap.self_rss_bytes > 0);
        }

        let gov = Arc::new(ResourceGovernor::new(GovernorConfig::default()).unwrap());
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_ref = Arc::clone(&ticks);
        let handle = spawn_resource_sampler(
            Arc::clone(&gov),
            Duration::from_millis(250),
            move |_outcome, _ts| {
                ticks_ref.fetch_add(1, Ordering::SeqCst);
            },
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while ticks.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            ticks.load(Ordering::SeqCst) >= 1,
            "sampler must emit at least one tick"
        );
        handle.abort();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_optional_telemetry_file_handles_present_missing_and_dir_error() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-resources-tel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("metric");
        std::fs::write(&file, "42\n").unwrap();

        assert_eq!(read_optional_telemetry_file(&file).as_deref(), Some("42\n"));
        assert_eq!(read_optional_telemetry_file(&dir.join("missing")), None);
        // Reading a directory triggers a non-NotFound IO error (EISDIR) and still returns None.
        assert_eq!(read_optional_telemetry_file(&dir), None);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn telemetry_error_tracker_deduplicates_tracks_kind_changes_clears_and_caps() {
        let mut tracker = TelemetryErrorTracker::default();
        let path = std::path::Path::new("/proc/pressure/memory");

        assert_eq!(
            tracker.on_error(path, std::io::ErrorKind::PermissionDenied),
            TelemetryLogAction::Log
        );
        assert_eq!(
            tracker.on_error(path, std::io::ErrorKind::PermissionDenied),
            TelemetryLogAction::Suppress
        );
        // Different error kind for the same path logs again.
        assert_eq!(
            tracker.on_error(path, std::io::ErrorKind::InvalidData),
            TelemetryLogAction::Log
        );
        assert_eq!(
            tracker.on_error(path, std::io::ErrorKind::InvalidData),
            TelemetryLogAction::Suppress
        );
        // Recovery clears the entry so a recurrence logs again.
        assert!(tracker.clear_path(path));
        assert_eq!(
            tracker.on_error(path, std::io::ErrorKind::PermissionDenied),
            TelemetryLogAction::Log
        );
        assert!(tracker.clear_path(path));

        for idx in 0..MAX_TRACKED_TELEMETRY_ERROR_PATHS {
            let p = std::path::PathBuf::from(format!("/sys/fs/cgroup/slice-{idx}/memory.max"));
            assert_eq!(
                tracker.on_error(&p, std::io::ErrorKind::PermissionDenied),
                TelemetryLogAction::Log
            );
        }
        assert_eq!(tracker.seen.len(), MAX_TRACKED_TELEMETRY_ERROR_PATHS);
        assert_eq!(
            tracker.on_error(
                std::path::Path::new("/sys/fs/cgroup/overflow-1/memory.max"),
                std::io::ErrorKind::PermissionDenied
            ),
            TelemetryLogAction::LogCapReached
        );
        assert_eq!(
            tracker.on_error(
                std::path::Path::new("/sys/fs/cgroup/overflow-2/memory.max"),
                std::io::ErrorKind::PermissionDenied
            ),
            TelemetryLogAction::Suppress
        );
        assert_eq!(tracker.seen.len(), MAX_TRACKED_TELEMETRY_ERROR_PATHS);

        // Clearing all paths resets both map and overflow notice state.
        for idx in 0..MAX_TRACKED_TELEMETRY_ERROR_PATHS {
            let p = std::path::PathBuf::from(format!("/sys/fs/cgroup/slice-{idx}/memory.max"));
            let expected_empty = idx + 1 == MAX_TRACKED_TELEMETRY_ERROR_PATHS;
            assert_eq!(tracker.clear_path(&p), expected_empty);
        }
        assert_eq!(
            tracker.on_error(path, std::io::ErrorKind::PermissionDenied),
            TelemetryLogAction::Log
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t_f46b_5_cgroup_v2_headroom_prefers_tightest_ancestor_and_falls_back_to_rss() {
        assert_eq!(
            parse_cgroup_memory_current_bytes(Some("8192\n")),
            Some(8192)
        );
        assert_eq!(parse_cgroup_memory_current_bytes(Some("max\n")), None);
        assert_eq!(parse_cgroup_memory_current_bytes(Some("bad")), None);
        assert_eq!(parse_cgroup_memory_current_bytes(None), None);
        assert_eq!(cgroup_level_headroom_bytes(500, Some(300), 100), 200);
        assert_eq!(cgroup_level_headroom_bytes(500, Some(50), 100), 400);
        assert_eq!(cgroup_level_headroom_bytes(500, None, 100), 400);

        let root = std::env::temp_dir().join(format!(
            "mcp-studio-cgroup-headroom-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let parent = root.join("user.slice");
        let child = parent.join("app.service");
        std::fs::create_dir_all(&child).unwrap();

        // Parent container slice shares 800 bytes across sibling processes (headroom = 200);
        // child service alone shows 100 bytes under 900 limit (headroom = 800).
        std::fs::write(parent.join("memory.max"), "1000\n").unwrap();
        std::fs::write(parent.join("memory.current"), "800\n").unwrap();
        std::fs::write(child.join("memory.max"), "900\n").unwrap();
        std::fs::write(child.join("memory.current"), "100\n").unwrap();
        assert_eq!(
            cgroup_v2_headroom_at(&root, "/user.slice/app.service", 80),
            Some(200)
        );

        // When `memory.current` is absent or invalid, conservatively fall back to `self_rss_bytes`.
        std::fs::remove_file(parent.join("memory.current")).unwrap();
        std::fs::write(child.join("memory.current"), "not-a-number\n").unwrap();
        assert_eq!(
            cgroup_v2_headroom_at(&root, "/user.slice/app.service", 150),
            Some(750)
        );

        std::fs::remove_dir_all(&root).ok();
    }
}
