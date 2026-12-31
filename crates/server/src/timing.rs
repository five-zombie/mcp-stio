//! Per-request phase timing instrumentation for `POST /mcp` (`T-PERF.0.1`).
//!
//! Tracks durations for CORS/resource-base, auth, quota, session maintenance,
//! queue wait, execution, analytics, trace capture, and `state.runtime.db` mutex
//! wait time without instrumenting unrelated locks or adding hot-path log I/O.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::logging::{Field, field, int_field};

/// Emit timing breakdown logs at `Info` when total `POST /mcp` latency meets or exceeds 50 ms.
pub(crate) const SLOW_MCP_REQUEST_THRESHOLD_US: u64 = 50_000;

/// Request-scoped microsecond counters accumulated across async and blocking phases.
#[derive(Debug, Default)]
pub(crate) struct McpPhaseTimer {
    cors_and_base_us: AtomicU64,
    auth_us: AtomicU64,
    quota_us: AtomicU64,
    session_us: AtomicU64,
    queue_wait_us: AtomicU64,
    exec_us: AtomicU64,
    analytics_us: AtomicU64,
    trace_us: AtomicU64,
    db_lock_wait_us: AtomicU64,
    db_lock_count: AtomicU64,
    rpc_label: Mutex<Option<String>>,
}

tokio::task_local! {
    static ASYNC_MCP_TIMER: Arc<McpPhaseTimer>;
}

thread_local! {
    static SYNC_MCP_TIMER: RefCell<Option<Arc<McpPhaseTimer>>> = const { RefCell::new(None) };
}

struct SyncTimerGuard {
    previous: Option<Arc<McpPhaseTimer>>,
}

impl Drop for SyncTimerGuard {
    fn drop(&mut self) {
        SYNC_MCP_TIMER.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// RAII span that records elapsed time into a single `McpPhaseTimer` bucket when dropped.
pub(crate) struct PhaseSpan {
    timer: Arc<McpPhaseTimer>,
    start: Instant,
    record: fn(&McpPhaseTimer, Duration),
}

impl Drop for PhaseSpan {
    fn drop(&mut self) {
        (self.record)(&self.timer, self.start.elapsed());
    }
}

/// Convert a `Duration` to microseconds with saturation on overflow.
pub(crate) fn duration_to_us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn format_ms(us: u64) -> String {
    format!("{}.{:03}", us / 1_000, us % 1_000)
}

fn clamp_u64_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl McpPhaseTimer {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn set_rpc_label(&self, label: impl Into<String>) {
        let mut slot = mcp_studio_core::lock(&self.rpc_label);
        *slot = Some(label.into());
    }

    pub(crate) fn span(self: &Arc<Self>, record: fn(&McpPhaseTimer, Duration)) -> PhaseSpan {
        PhaseSpan {
            timer: Arc::clone(self),
            start: Instant::now(),
            record,
        }
    }

    pub(crate) fn add_cors_and_base(&self, d: Duration) {
        self.cors_and_base_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_auth(&self, d: Duration) {
        self.auth_us.fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_quota(&self, d: Duration) {
        self.quota_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_session(&self, d: Duration) {
        self.session_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_queue_wait(&self, d: Duration) {
        self.queue_wait_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_exec(&self, d: Duration) {
        self.exec_us.fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_analytics(&self, d: Duration) {
        self.analytics_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn add_trace(&self, d: Duration) {
        self.trace_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
    }

    pub(crate) fn record_db_lock_wait(&self, d: Duration) {
        self.db_lock_wait_us
            .fetch_add(duration_to_us(d), Ordering::Relaxed);
        self.db_lock_count.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot_fields(
        &self,
        workspace_id: &str,
        status: u16,
        total_us: u64,
    ) -> Vec<Field> {
        let mut fields = Vec::with_capacity(15);
        fields.push(field("workspace_id", workspace_id));
        fields.push(int_field("status", i64::from(status)));
        let rpc_label = mcp_studio_core::lock(&self.rpc_label).clone();
        if let Some(rpc) = rpc_label {
            fields.push(field("rpc", &rpc));
        }
        let is_slow = total_us >= SLOW_MCP_REQUEST_THRESHOLD_US;
        fields.push(field("slow", if is_slow { "true" } else { "false" }));
        fields.push(field("total_ms", &format_ms(total_us)));
        fields.push(field(
            "cors_and_base_ms",
            &format_ms(self.cors_and_base_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "auth_ms",
            &format_ms(self.auth_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "quota_ms",
            &format_ms(self.quota_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "session_ms",
            &format_ms(self.session_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "queue_wait_ms",
            &format_ms(self.queue_wait_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "exec_ms",
            &format_ms(self.exec_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "analytics_ms",
            &format_ms(self.analytics_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "trace_ms",
            &format_ms(self.trace_us.load(Ordering::Relaxed)),
        ));
        fields.push(field(
            "db_lock_wait_ms",
            &format_ms(self.db_lock_wait_us.load(Ordering::Relaxed)),
        ));
        fields.push(int_field(
            "db_lock_count",
            clamp_u64_to_i64(self.db_lock_count.load(Ordering::Relaxed)),
        ));
        fields
    }
}

/// Start a `PhaseSpan` only when `timer` is active.
pub(crate) fn span_if_active(
    timer: &Option<Arc<McpPhaseTimer>>,
    record: fn(&McpPhaseTimer, Duration),
) -> Option<PhaseSpan> {
    timer.as_ref().map(|t| t.span(record))
}

/// Run an async operation under a request-scoped `McpPhaseTimer`.
pub(crate) async fn scope_mcp_timer<F, Fut, T>(timer: Arc<McpPhaseTimer>, f: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    ASYNC_MCP_TIMER.scope(timer, f()).await
}

/// Run a synchronous closure (such as inside `spawn_blocking`) under a request-scoped timer.
pub(crate) fn scope_blocking_mcp_timer<F, T>(timer: Arc<McpPhaseTimer>, f: F) -> T
where
    F: FnOnce() -> T,
{
    let previous = SYNC_MCP_TIMER.with(|slot| slot.borrow_mut().replace(timer));
    let _guard = SyncTimerGuard { previous };
    f()
}

/// Return the active `McpPhaseTimer` from the current async task or blocking thread scope.
pub(crate) fn current_mcp_timer() -> Option<Arc<McpPhaseTimer>> {
    match ASYNC_MCP_TIMER.try_with(Arc::clone) {
        Ok(timer) => Some(timer),
        Err(_) => SYNC_MCP_TIMER.with(|slot| slot.borrow().as_ref().map(Arc::clone)),
    }
}

/// Acquire `state.runtime.db` with poison recovery while recording mutex wait time
/// only when executed inside an active `POST /mcp` timing scope.
pub(crate) fn lock_db_timed<'a, T>(mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
    if let Some(timer) = current_mcp_timer() {
        let start = Instant::now();
        let guard = mcp_studio_core::lock(mutex);
        timer.record_db_lock_wait(start.elapsed());
        guard
    } else {
        mcp_studio_core::lock(mutex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::Value;

    fn get_str<'a>(fields: &'a [Field], name: &str) -> Option<&'a str> {
        fields.iter().find_map(|f| {
            if f.name == name {
                match &f.value {
                    Value::SRef(s) => Some(s.as_str()),
                    Value::I(_) => None,
                }
            } else {
                None
            }
        })
    }

    fn get_int(fields: &[Field], name: &str) -> Option<i64> {
        fields.iter().find_map(|f| {
            if f.name == name {
                match &f.value {
                    Value::I(n) => Some(*n),
                    Value::SRef(_) => None,
                }
            } else {
                None
            }
        })
    }

    #[test]
    fn snapshot_includes_all_phases_and_slow_flag() {
        let timer = McpPhaseTimer::new();
        timer.set_rpc_label("tools/call:file.read");
        timer.add_cors_and_base(Duration::from_micros(1_250));
        timer.add_auth(Duration::from_micros(2_500));
        timer.add_quota(Duration::from_micros(300));
        timer.add_session(Duration::from_micros(700));
        timer.add_queue_wait(Duration::from_micros(4_000));
        timer.add_exec(Duration::from_micros(40_000));
        timer.add_analytics(Duration::from_micros(500));
        timer.add_trace(Duration::from_micros(1_100));
        timer.record_db_lock_wait(Duration::from_micros(900));
        timer.record_db_lock_wait(Duration::from_micros(100));

        let fields = timer.snapshot_fields("ws-a", 200, SLOW_MCP_REQUEST_THRESHOLD_US);
        assert_eq!(get_str(&fields, "workspace_id"), Some("ws-a"));
        assert_eq!(get_int(&fields, "status"), Some(200));
        assert_eq!(get_str(&fields, "rpc"), Some("tools/call:file.read"));
        assert_eq!(get_str(&fields, "slow"), Some("true"));
        assert_eq!(get_str(&fields, "total_ms"), Some("50.000"));
        assert_eq!(get_str(&fields, "cors_and_base_ms"), Some("1.250"));
        assert_eq!(get_str(&fields, "auth_ms"), Some("2.500"));
        assert_eq!(get_str(&fields, "quota_ms"), Some("0.300"));
        assert_eq!(get_str(&fields, "session_ms"), Some("0.700"));
        assert_eq!(get_str(&fields, "queue_wait_ms"), Some("4.000"));
        assert_eq!(get_str(&fields, "exec_ms"), Some("40.000"));
        assert_eq!(get_str(&fields, "analytics_ms"), Some("0.500"));
        assert_eq!(get_str(&fields, "trace_ms"), Some("1.100"));
        assert_eq!(get_str(&fields, "db_lock_wait_ms"), Some("1.000"));
        assert_eq!(get_int(&fields, "db_lock_count"), Some(2));
    }

    #[test]
    fn outside_scope_is_noop_and_span_records_on_drop() {
        assert!(current_mcp_timer().is_none());
        let mutex = Mutex::new(7u32);
        assert_eq!(*lock_db_timed(&mutex), 7);

        let timer = McpPhaseTimer::new();
        {
            let _span = span_if_active(&Some(Arc::clone(&timer)), McpPhaseTimer::add_exec);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(timer.exec_us.load(Ordering::Relaxed) >= 1_000);
    }

    #[tokio::test]
    async fn lock_db_timed_records_contention_in_async_and_blocking_scopes() {
        let mutex = Arc::new(Mutex::new(0u32));
        let holder = Arc::clone(&mutex);
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut g = mcp_studio_core::lock(&holder);
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(15));
            *g = 42;
        });
        rx.recv().unwrap();

        let timer = McpPhaseTimer::new();
        let val = scope_mcp_timer(Arc::clone(&timer), || {
            let m = Arc::clone(&mutex);
            async move { *lock_db_timed(&m) }
        })
        .await;
        handle.join().unwrap();

        assert_eq!(val, 42);
        assert_eq!(timer.db_lock_count.load(Ordering::Relaxed), 1);
        assert!(timer.db_lock_wait_us.load(Ordering::Relaxed) >= 5_000);

        scope_blocking_mcp_timer(Arc::clone(&timer), || {
            let _g = lock_db_timed(&mutex);
        });
        assert_eq!(timer.db_lock_count.load(Ordering::Relaxed), 2);
        assert!(current_mcp_timer().is_none());
    }

    #[test]
    fn blocking_scope_restores_previous_timer_after_panic() {
        let outer = McpPhaseTimer::new();
        let inner = McpPhaseTimer::new();
        scope_blocking_mcp_timer(Arc::clone(&outer), || {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                scope_blocking_mcp_timer(Arc::clone(&inner), || {
                    panic!("simulated blocking panic");
                });
            }));
            assert!(res.is_err());
            let active = current_mcp_timer().expect("outer timer must be restored");
            assert!(Arc::ptr_eq(&active, &outer));
        });
        assert!(current_mcp_timer().is_none());
    }
}
