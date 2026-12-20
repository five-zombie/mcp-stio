//! Adaptive Resource Governor & RAII Memory Claim Budget (`F29` / `D48` / `T-29.1`).
//!
//! Pure, OS-independent domain logic for:
//! - Hard RAM ceilings (**75% soft / 80% hard** of available RAM pool — never exceeded)
//! - Non-zero minimum survival floor (never shrinks to `0 MB` or `0 workers`)
//! - 4-tier RAM & CPU graceful degradation (`Normal` → `Tight` → `Contention` → `Critical`)
//!   with fast escalation and slow 30-second cooldown recovery (anti-thrashing hysteresis)
//! - Lock-free `AtomicU64` memory reservations via RAII [`MemoryClaimGuard`] with
//!   `try_claim → single-flight reclaim_to_fit → bounded retry (<= 3x)` and QoS priorities.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

pub const DEFAULT_SOFT_RAM_PCT: u8 = 75;
pub const DEFAULT_HARD_RAM_PCT: u8 = 80;
pub const MAX_ALLOWED_HARD_RAM_PCT: u8 = 80;

pub const MIN_RAM_FLOOR_LOWER_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MIN_RAM_FLOOR_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_RAM_FLOOR_UPPER_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_CAP_BYTES: u64 = 256 * 1024 * 1024;

pub const DEFAULT_MIN_INTERACTIVE_WORKERS: usize = 2;
pub const DEFAULT_RECOVERY_COOLDOWN_MS: i64 = 30_000;
pub const DEFAULT_HEAVY_RECLAIM_COOLDOWN_MS: i64 = 15_000;

/// Fraction of `min_ram_floor_bytes` reserved exclusively for `Interactive` claims.
pub const INTERACTIVE_EMERGENCY_RESERVE_PCT: u64 = 15;

/// Bounded retry backoff schedule (ms) when a claim waits on in-flight guards or reclaim.
pub const CLAIM_RETRY_BACKOFFS_MS: [u64; 3] = [25, 75, 150];

/// Minimum SQLite working cache (KiB) even under `Critical` pressure (never 0).
pub const MIN_SQLITE_CACHE_KB: i64 = 2_048;

/// 4-tier resource pressure state driving progressive RAM & CPU degradation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PressureLevel {
    Normal = 0,
    Tight = 1,
    Contention = 2,
    Critical = 3,
}

impl PressureLevel {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::Tight,
            2 => Self::Contention,
            _ => Self::Critical,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Tight => "tight",
            Self::Contention => "contention",
            Self::Critical => "critical",
        }
    }

    /// One tier lower during cooldown recovery (`Normal` stays `Normal`).
    pub fn step_down(self) -> Self {
        match self {
            Self::Normal | Self::Tight => Self::Normal,
            Self::Contention => Self::Tight,
            Self::Critical => Self::Contention,
        }
    }

    /// Idle buffer eviction threshold (seconds) for `BufferStore`.
    pub fn idle_evict_secs(self) -> u64 {
        match self {
            Self::Normal => 600,
            Self::Tight => 90,
            Self::Contention => 30,
            Self::Critical => 0,
        }
    }

    /// Whether optional background work (`symbol_index` sync, trace pre-warm) is permitted.
    pub fn allow_background_work(self) -> bool {
        matches!(self, Self::Normal | Self::Tight)
    }

    /// Whether full workspace directory scans for `symbol_index` are permitted.
    pub fn allow_full_index_scan(self) -> bool {
        matches!(self, Self::Normal)
    }

    /// Target SQLite cache size in KiB (always >= `MIN_SQLITE_CACHE_KB` = 2 MiB).
    pub fn sqlite_target_cache_kb(self) -> i64 {
        match self {
            Self::Normal => 8_192,
            Self::Tight => 6_144,
            Self::Contention => 3_072,
            Self::Critical => MIN_SQLITE_CACHE_KB,
        }
    }

    /// Idle TTL (seconds) and maximum pooled LSP sidecar sessions per pressure tier (`D48`).
    pub fn lsp_pool_limits(self) -> (u64, usize) {
        match self {
            Self::Normal => (
                mcp_studio_ast_engine::DEFAULT_LSP_IDLE_TTL_SECS,
                mcp_studio_ast_engine::MAX_POOLED_LSP_SESSIONS,
            ),
            Self::Tight => (45, 2),
            Self::Contention => (15, 1),
            Self::Critical => (0, 0),
        }
    }

    /// Whether optional `symbol_source = "auto"` LSP sidecars may run under this pressure.
    /// Explicit `symbol_source = "lsp"` remains permitted for delegated sessions (`D44`).
    pub fn allow_auto_lsp_sidecar(self) -> bool {
        matches!(self, Self::Normal | Self::Tight)
    }
}

/// Configuration for [`ResourceGovernor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernorConfig {
    /// Proactive reclaim & degradation ceiling as % of available RAM pool (default 75, 1..=75).
    pub soft_ram_pct: u8,
    /// Absolute never-exceed ceiling as % of available RAM pool (default 80, soft < hard <= 80).
    pub hard_ram_pct: u8,
    /// Non-zero survival RAM floor (default 32 MiB, 16..=128 MiB).
    pub min_ram_floor_bytes: u64,
    /// Optional absolute upper cap on managed RAM budget (default 256 MiB).
    pub max_cap_bytes: Option<u64>,
    /// Minimum active workers retained under CPU/RAM pressure (default 2, >= 1).
    pub min_interactive_workers: usize,
    /// Sustained recovery deadband duration before stepping down one pressure tier (default 30s).
    pub recovery_cooldown_ms: i64,
    /// Minimum interval between heavy reclaim actions (`PRAGMA shrink_memory`, mass `shrink_to_fit`).
    pub heavy_reclaim_cooldown_ms: i64,
    /// Whether Linux PSI metrics contribute to pressure escalation.
    pub psi_enabled: bool,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            soft_ram_pct: DEFAULT_SOFT_RAM_PCT,
            hard_ram_pct: DEFAULT_HARD_RAM_PCT,
            min_ram_floor_bytes: DEFAULT_MIN_RAM_FLOOR_BYTES,
            max_cap_bytes: Some(DEFAULT_MAX_CAP_BYTES),
            min_interactive_workers: DEFAULT_MIN_INTERACTIVE_WORKERS,
            recovery_cooldown_ms: DEFAULT_RECOVERY_COOLDOWN_MS,
            heavy_reclaim_cooldown_ms: DEFAULT_HEAVY_RECLAIM_COOLDOWN_MS,
            psi_enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernorConfigError {
    InvalidSoftPct(u8),
    InvalidHardPct { soft: u8, hard: u8 },
    InvalidFloorBytes(u64),
    MaxCapBelowFloor { max_cap: u64, floor: u64 },
    InvalidMinWorkers(usize),
    NegativeCooldown(&'static str),
}

impl fmt::Display for GovernorConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSoftPct(p) => {
                write!(
                    f,
                    "soft_ram_pct ({p}) must be between 1 and {DEFAULT_SOFT_RAM_PCT}"
                )
            }
            Self::InvalidHardPct { soft, hard } => write!(
                f,
                "hard_ram_pct ({hard}) must be > soft_ram_pct ({soft}) and <= {MAX_ALLOWED_HARD_RAM_PCT}"
            ),
            Self::InvalidFloorBytes(b) => write!(
                f,
                "min_ram_floor_bytes ({b}) must be within {MIN_RAM_FLOOR_LOWER_BYTES}..={MAX_RAM_FLOOR_UPPER_BYTES}"
            ),
            Self::MaxCapBelowFloor { max_cap, floor } => write!(
                f,
                "max_cap_bytes ({max_cap}) must be >= min_ram_floor_bytes ({floor})"
            ),
            Self::InvalidMinWorkers(w) => {
                write!(f, "min_interactive_workers ({w}) must be >= 1")
            }
            Self::NegativeCooldown(field) => write!(f, "{field} must be >= 0"),
        }
    }
}

impl std::error::Error for GovernorConfigError {}

impl GovernorConfig {
    pub fn validate(&self) -> Result<(), GovernorConfigError> {
        if self.soft_ram_pct == 0 || self.soft_ram_pct > DEFAULT_SOFT_RAM_PCT {
            return Err(GovernorConfigError::InvalidSoftPct(self.soft_ram_pct));
        }
        if self.hard_ram_pct <= self.soft_ram_pct || self.hard_ram_pct > MAX_ALLOWED_HARD_RAM_PCT {
            return Err(GovernorConfigError::InvalidHardPct {
                soft: self.soft_ram_pct,
                hard: self.hard_ram_pct,
            });
        }
        if !(MIN_RAM_FLOOR_LOWER_BYTES..=MAX_RAM_FLOOR_UPPER_BYTES)
            .contains(&self.min_ram_floor_bytes)
        {
            return Err(GovernorConfigError::InvalidFloorBytes(
                self.min_ram_floor_bytes,
            ));
        }
        if let Some(cap) = self.max_cap_bytes
            && cap < self.min_ram_floor_bytes
        {
            return Err(GovernorConfigError::MaxCapBelowFloor {
                max_cap: cap,
                floor: self.min_ram_floor_bytes,
            });
        }
        if self.min_interactive_workers == 0 {
            return Err(GovernorConfigError::InvalidMinWorkers(
                self.min_interactive_workers,
            ));
        }
        if self.recovery_cooldown_ms < 0 {
            return Err(GovernorConfigError::NegativeCooldown(
                "recovery_cooldown_ms",
            ));
        }
        if self.heavy_reclaim_cooldown_ms < 0 {
            return Err(GovernorConfigError::NegativeCooldown(
                "heavy_reclaim_cooldown_ms",
            ));
        }
        Ok(())
    }
}

/// Periodic host & process telemetry sampled by the OS adapter (or injected in tests).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct HostMetricsSnapshot {
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub self_rss_bytes: u64,
    pub cgroup_limit_bytes: Option<u64>,
    pub psi_mem_some10: Option<f64>,
    pub psi_mem_full10: Option<f64>,
    pub psi_cpu_some10: Option<f64>,
    pub cpu_cores: usize,
}

/// QoS priority for [`MemoryBudget`] reservations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimPriority {
    /// Interactive MCP tool calls (`buffer.open`, `file.read`, `buffer.patch`).
    /// Permitted to use the 15% emergency reserve inside `min_ram_floor_bytes`.
    Interactive,
    /// Deferrable background work (`symbol_index` full sync, trace pre-warm).
    /// Immediately shed at `Contention` / `Critical` and never touches emergency reserve.
    Background,
    /// Completion/release operations (`buffer.commit`, `buffer.discard`, `ticket.release`).
    /// Always admitted so in-flight work can finish and free memory without hanging.
    ReleaseOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimError {
    /// Background task shed cleanly because pressure is `Contention` or `Critical`.
    BackgroundShed {
        level: PressureLevel,
        retry_after_ms: u64,
    },
    /// Memory budget or 80% hard ceiling would be exceeded even after reclaim + bounded retries.
    MemoryPressure {
        requested_bytes: u64,
        effective_budget_bytes: u64,
        hard_ceiling_bytes: u64,
        claimed_bytes: u64,
        level: PressureLevel,
        retry_after_ms: u64,
    },
}

impl ClaimError {
    pub fn code(&self) -> &'static str {
        "memory_pressure"
    }

    pub fn retry_after_ms(&self) -> u64 {
        match self {
            Self::BackgroundShed { retry_after_ms, .. }
            | Self::MemoryPressure { retry_after_ms, .. } => *retry_after_ms,
        }
    }
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackgroundShed {
                level,
                retry_after_ms,
            } => write!(
                f,
                "background allocation deferred under {} resource pressure (retry_after_ms={retry_after_ms})",
                level.as_str()
            ),
            Self::MemoryPressure {
                requested_bytes,
                effective_budget_bytes,
                hard_ceiling_bytes,
                claimed_bytes,
                level,
                retry_after_ms,
            } => write!(
                f,
                "memory_pressure ({}): cannot claim {requested_bytes} bytes (claimed={claimed_bytes}, budget={effective_budget_bytes}, hard_ceiling={hard_ceiling_bytes}, retry_after_ms={retry_after_ms})",
                level.as_str()
            ),
        }
    }
}

impl std::error::Error for ClaimError {}

/// Lock-free observable snapshot of current governor limits and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceMetricsSnapshot {
    pub pressure_level: PressureLevel,
    pub rss_bytes: u64,
    pub effective_pool_bytes: u64,
    pub soft_ceiling_bytes: u64,
    pub hard_ceiling_bytes: u64,
    pub floor_bytes: u64,
    pub effective_budget_bytes: u64,
    pub claimed_bytes: u64,
    pub survival_freeze: bool,
    pub reclaim_events_total: u64,
    pub claim_retries_total: u64,
    pub claim_rejected_total: u64,
}

/// Lock-free reservation ledger shared between [`ResourceGovernor`] and RAII [`MemoryClaimGuard`]s.
pub struct MemoryBudget {
    claimed_bytes: AtomicU64,
    effective_budget_bytes: AtomicU64,
    hard_ceiling_bytes: AtomicU64,
    untracked_rss_bytes: AtomicU64,
    floor_bytes: AtomicU64,
    level: AtomicU8,
    survival_freeze: AtomicBool,
    reclaim_in_flight: AtomicBool,
    reclaim_done: Notify,
    release_notify: Notify,
    reclaim_events_total: AtomicU64,
    claim_retries_total: AtomicU64,
    claim_rejected_total: AtomicU64,
}

impl MemoryBudget {
    fn new(cfg: &GovernorConfig) -> Self {
        let initial_cap = cfg
            .max_cap_bytes
            .unwrap_or(DEFAULT_MAX_CAP_BYTES)
            .max(cfg.min_ram_floor_bytes);
        Self {
            claimed_bytes: AtomicU64::new(0),
            effective_budget_bytes: AtomicU64::new(initial_cap),
            hard_ceiling_bytes: AtomicU64::new(initial_cap),
            untracked_rss_bytes: AtomicU64::new(0),
            floor_bytes: AtomicU64::new(cfg.min_ram_floor_bytes),
            level: AtomicU8::new(PressureLevel::Normal.as_u8()),
            survival_freeze: AtomicBool::new(false),
            reclaim_in_flight: AtomicBool::new(false),
            reclaim_done: Notify::new(),
            release_notify: Notify::new(),
            reclaim_events_total: AtomicU64::new(0),
            claim_retries_total: AtomicU64::new(0),
            claim_rejected_total: AtomicU64::new(0),
        }
    }

    pub fn claimed_bytes(&self) -> u64 {
        self.claimed_bytes.load(Ordering::Acquire)
    }

    pub fn level(&self) -> PressureLevel {
        PressureLevel::from_u8(self.level.load(Ordering::Acquire))
    }

    pub fn survival_freeze(&self) -> bool {
        self.survival_freeze.load(Ordering::Acquire)
    }

    pub fn record_reclaim_event(&self) {
        self.reclaim_events_total.fetch_add(1, Ordering::Relaxed);
    }

    fn apply_limits(
        &self,
        level: PressureLevel,
        effective_budget: u64,
        hard_ceiling: u64,
        untracked_rss: u64,
        floor: u64,
        survival_freeze: bool,
    ) {
        self.level.store(level.as_u8(), Ordering::Release);
        self.effective_budget_bytes
            .store(effective_budget, Ordering::Release);
        self.hard_ceiling_bytes
            .store(hard_ceiling, Ordering::Release);
        self.untracked_rss_bytes
            .store(untracked_rss, Ordering::Release);
        self.floor_bytes.store(floor, Ordering::Release);
        self.survival_freeze
            .store(survival_freeze, Ordering::Release);
        if !survival_freeze {
            self.release_notify.notify_waiters();
        }
    }

    fn allowed_limit_for(&self, priority: ClaimPriority) -> Result<u64, ClaimError> {
        let level = self.level();
        let effective_budget = self.effective_budget_bytes.load(Ordering::Acquire);
        let hard_ceiling = self.hard_ceiling_bytes.load(Ordering::Acquire);
        let untracked_rss = self.untracked_rss_bytes.load(Ordering::Acquire);
        let floor = self.floor_bytes.load(Ordering::Acquire);
        let freeze = self.survival_freeze.load(Ordering::Acquire);

        if priority == ClaimPriority::ReleaseOnly {
            return Ok(u64::MAX);
        }

        if priority == ClaimPriority::Background && (!level.allow_background_work() || freeze) {
            return Err(ClaimError::BackgroundShed {
                level,
                retry_after_ms: retry_hint_ms(level),
            });
        }

        if freeze {
            return Err(ClaimError::MemoryPressure {
                requested_bytes: 0,
                effective_budget_bytes: effective_budget,
                hard_ceiling_bytes: hard_ceiling,
                claimed_bytes: self.claimed_bytes(),
                level,
                retry_after_ms: retry_hint_ms(level),
            });
        }

        // Total process RAM must never exceed `hard_ceiling` (80% of available pool).
        let rss_headroom = hard_ceiling.saturating_sub(untracked_rss);
        let interactive_cap = effective_budget.min(hard_ceiling).min(rss_headroom);

        match priority {
            ClaimPriority::Interactive => Ok(interactive_cap),
            ClaimPriority::Background => {
                // Keep 15% of `min_ram_floor_bytes` exclusively for interactive claims.
                let emergency_reserve =
                    floor.saturating_mul(INTERACTIVE_EMERGENCY_RESERVE_PCT) / 100;
                Ok(interactive_cap.saturating_sub(emergency_reserve))
            }
            ClaimPriority::ReleaseOnly => Ok(u64::MAX),
        }
    }

    /// Attempt an immediate lock-free reservation via CAS.
    pub fn try_claim(
        self: &Arc<Self>,
        bytes: u64,
        priority: ClaimPriority,
    ) -> Result<MemoryClaimGuard, ClaimError> {
        if priority == ClaimPriority::ReleaseOnly {
            let mut cur = self.claimed_bytes.load(Ordering::Acquire);
            loop {
                let next = cur.saturating_add(bytes);
                match self.claimed_bytes.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Ok(MemoryClaimGuard {
                            budget: Arc::clone(self),
                            bytes,
                            priority,
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
        }

        let limit = match self.allowed_limit_for(priority) {
            Ok(l) => l,
            Err(ClaimError::MemoryPressure {
                effective_budget_bytes,
                hard_ceiling_bytes,
                claimed_bytes,
                level,
                retry_after_ms,
                ..
            }) => {
                return Err(ClaimError::MemoryPressure {
                    requested_bytes: bytes,
                    effective_budget_bytes,
                    hard_ceiling_bytes,
                    claimed_bytes,
                    level,
                    retry_after_ms,
                });
            }
            Err(e) => return Err(e),
        };

        let mut cur = self.claimed_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return Err(self.pressure_err(bytes, cur));
            };
            if next > limit {
                return Err(self.pressure_err(bytes, cur));
            }
            match self.claimed_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(MemoryClaimGuard {
                        budget: Arc::clone(self),
                        bytes,
                        priority,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Execute `try_claim → single-flight reclaim_to_fit → bounded retry (<= 3x)`.
    pub async fn claim_with_reclaim<F>(
        self: &Arc<Self>,
        bytes: u64,
        priority: ClaimPriority,
        mut reclaim_to_fit: F,
    ) -> Result<MemoryClaimGuard, ClaimError>
    where
        F: FnMut(u64) -> u64,
    {
        match self.try_claim(bytes, priority) {
            Ok(guard) => return Ok(guard),
            Err(e @ ClaimError::BackgroundShed { .. }) => {
                self.claim_rejected_total.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            Err(e) if self.survival_freeze() => {
                self.claim_rejected_total.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            Err(_) => {}
        }

        let mut last_err = self.pressure_err(bytes, self.claimed_bytes());
        for backoff_ms in CLAIM_RETRY_BACKOFFS_MS {
            self.claim_retries_total.fetch_add(1, Ordering::Relaxed);

            // Single-flight reclaim coordination: only one caller executes `reclaim_to_fit` at a time.
            if self
                .reclaim_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let _sf = SingleFlightReset {
                    flag: &self.reclaim_in_flight,
                    notify: &self.reclaim_done,
                };
                let freed = reclaim_to_fit(bytes);
                if freed > 0 {
                    self.reclaim_events_total.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let done_wait = self.reclaim_done.notified();
                tokio::pin!(done_wait);
                done_wait.as_mut().enable();
                if self.reclaim_in_flight.load(Ordering::Acquire) {
                    match tokio::time::timeout(Duration::from_millis(backoff_ms), done_wait).await {
                        Ok(()) | Err(_) => {}
                    }
                }
            }

            match self.try_claim(bytes, priority) {
                Ok(guard) => return Ok(guard),
                Err(e @ ClaimError::BackgroundShed { .. }) => {
                    self.claim_rejected_total.fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
                Err(ClaimError::MemoryPressure { .. }) => {}
            }

            // Wait up to `backoff_ms` or wake immediately when another MemoryClaimGuard drops.
            let release_wait = self.release_notify.notified();
            tokio::pin!(release_wait);
            release_wait.as_mut().enable();
            match self.try_claim(bytes, priority) {
                Ok(guard) => return Ok(guard),
                Err(e @ ClaimError::BackgroundShed { .. }) => {
                    self.claim_rejected_total.fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
                Err(ClaimError::MemoryPressure { .. }) => {}
            }
            match tokio::time::timeout(Duration::from_millis(backoff_ms), release_wait).await {
                Ok(()) | Err(_) => {}
            }
            match self.try_claim(bytes, priority) {
                Ok(guard) => return Ok(guard),
                Err(e @ ClaimError::BackgroundShed { .. }) => {
                    self.claim_rejected_total.fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
                Err(e) => last_err = e,
            }
        }

        self.claim_rejected_total.fetch_add(1, Ordering::Relaxed);
        Err(last_err)
    }

    fn pressure_err(&self, requested_bytes: u64, claimed_bytes: u64) -> ClaimError {
        let level = self.level();
        ClaimError::MemoryPressure {
            requested_bytes,
            effective_budget_bytes: self.effective_budget_bytes.load(Ordering::Acquire),
            hard_ceiling_bytes: self.hard_ceiling_bytes.load(Ordering::Acquire),
            claimed_bytes,
            level,
            retry_after_ms: retry_hint_ms(level),
        }
    }

    fn release_bytes(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.claimed_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.claimed_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.release_notify.notify_waiters();
    }
}

struct SingleFlightReset<'a> {
    flag: &'a AtomicBool,
    notify: &'a Notify,
}

impl Drop for SingleFlightReset<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
        self.notify.notify_waiters();
    }
}

/// RAII memory reservation guard. Always releases reserved bytes on drop (normal, `Err`, cancel, or panic).
pub struct MemoryClaimGuard {
    budget: Arc<MemoryBudget>,
    bytes: u64,
    priority: ClaimPriority,
}

impl MemoryClaimGuard {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn priority(&self) -> ClaimPriority {
        self.priority
    }
}

impl Drop for MemoryClaimGuard {
    fn drop(&mut self) {
        self.budget.release_bytes(self.bytes);
    }
}

impl fmt::Debug for MemoryClaimGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryClaimGuard")
            .field("bytes", &self.bytes)
            .field("priority", &self.priority)
            .finish()
    }
}

/// Outcome returned after feeding a new [`HostMetricsSnapshot`] into [`ResourceGovernor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernorTickOutcome {
    pub previous_level: PressureLevel,
    pub current_level: PressureLevel,
    pub escalated: bool,
    pub recovered: bool,
    pub reclaim_recommended: bool,
    pub snapshot: ResourceMetricsSnapshot,
}

struct GovernorState {
    level: PressureLevel,
    escalation_streak: u8,
    recovery_since_ms: Option<i64>,
    last_heavy_reclaim_ms: Option<i64>,
    last_host: HostMetricsSnapshot,
    effective_pool_bytes: u64,
    soft_ceiling_bytes: u64,
    hard_ceiling_bytes: u64,
    effective_budget_bytes: u64,
    survival_freeze: bool,
}

/// Pure, thread-safe adaptive resource governor enforcing 75%–80% RAM ceilings,
/// non-zero survival floors, hysteresis degradation, and RAII memory claims.
pub struct ResourceGovernor {
    config: GovernorConfig,
    budget: Arc<MemoryBudget>,
    state: Mutex<GovernorState>,
}

impl Default for ResourceGovernor {
    fn default() -> Self {
        let config = GovernorConfig::default();
        Self::new_unchecked(config)
    }
}

impl ResourceGovernor {
    pub fn new(config: GovernorConfig) -> Result<Self, GovernorConfigError> {
        config.validate()?;
        Ok(Self::new_unchecked(config))
    }

    fn new_unchecked(config: GovernorConfig) -> Self {
        let budget = Arc::new(MemoryBudget::new(&config));
        let initial_cap = config
            .max_cap_bytes
            .unwrap_or(DEFAULT_MAX_CAP_BYTES)
            .max(config.min_ram_floor_bytes);
        let state = GovernorState {
            level: PressureLevel::Normal,
            escalation_streak: 0,
            recovery_since_ms: None,
            last_heavy_reclaim_ms: None,
            last_host: HostMetricsSnapshot::default(),
            effective_pool_bytes: 0,
            soft_ceiling_bytes: initial_cap,
            hard_ceiling_bytes: initial_cap,
            effective_budget_bytes: initial_cap,
            survival_freeze: false,
        };
        Self {
            config,
            budget,
            state: Mutex::new(state),
        }
    }

    pub fn config(&self) -> &GovernorConfig {
        &self.config
    }

    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    pub fn level(&self) -> PressureLevel {
        self.budget.level()
    }

    pub fn allow_background_work(&self) -> bool {
        self.level().allow_background_work() && !self.budget.survival_freeze()
    }

    pub fn allow_full_index_scan(&self) -> bool {
        self.level().allow_full_index_scan() && !self.budget.survival_freeze()
    }

    /// Compute degraded worker concurrency (`100% -> 75% -> 50% -> min_interactive_workers`).
    /// Guaranteed `>= 1` and `<= base_workers` (never `0`).
    pub fn effective_worker_limit(&self, base_workers: usize) -> usize {
        let base = base_workers.max(1);
        let floor = self.config.min_interactive_workers.max(1).min(base);
        let scaled = match self.level() {
            PressureLevel::Normal => base,
            PressureLevel::Tight => base.saturating_mul(75).div_ceil(100),
            PressureLevel::Contention => base.saturating_mul(50).div_ceil(100),
            PressureLevel::Critical => floor,
        };
        scaled.clamp(floor, base)
    }

    /// Rate-limit heavy reclaim actions (`PRAGMA shrink_memory`, mass `shrink_to_fit`)
    /// to at most once per `heavy_reclaim_cooldown_ms` (default 15 seconds).
    pub fn try_acquire_heavy_reclaim_slot(&self, now_ms: i64) -> bool {
        let mut st = crate::lock(&self.state);
        if let Some(last) = st.last_heavy_reclaim_ms
            && now_ms.saturating_sub(last) < self.config.heavy_reclaim_cooldown_ms
        {
            return false;
        }
        st.last_heavy_reclaim_ms = Some(now_ms);
        true
    }

    pub fn try_claim(
        &self,
        bytes: u64,
        priority: ClaimPriority,
    ) -> Result<MemoryClaimGuard, ClaimError> {
        self.budget.try_claim(bytes, priority)
    }

    pub async fn claim_with_reclaim<F>(
        &self,
        bytes: u64,
        priority: ClaimPriority,
        reclaim_to_fit: F,
    ) -> Result<MemoryClaimGuard, ClaimError>
    where
        F: FnMut(u64) -> u64,
    {
        self.budget
            .claim_with_reclaim(bytes, priority, reclaim_to_fit)
            .await
    }

    /// Feed a newly sampled [`HostMetricsSnapshot`] at `now_ms`, updating pressure tier
    /// with fast escalation and 30-second deadband recovery hysteresis.
    pub fn update_host_metrics(
        &self,
        host: HostMetricsSnapshot,
        now_ms: i64,
    ) -> GovernorTickOutcome {
        let (effective_pool, soft_ceiling, hard_ceiling) =
            compute_pool_and_ceilings(&self.config, &host);
        let floor = self.config.min_ram_floor_bytes;
        let survival_freeze = hard_ceiling < floor;

        let psi_mem_some = if self.config.psi_enabled {
            sanitize_psi(host.psi_mem_some10)
        } else {
            0.0
        };
        let psi_mem_full = if self.config.psi_enabled {
            sanitize_psi(host.psi_mem_full10)
        } else {
            0.0
        };
        let psi_cpu_some = if self.config.psi_enabled {
            sanitize_psi(host.psi_cpu_some10)
        } else {
            0.0
        };

        let mem_avail_pct = if host.mem_total_bytes > 0 {
            (host.mem_available_bytes as f64 / host.mem_total_bytes as f64) * 100.0
        } else {
            100.0
        };
        let rss_pool_pct = if effective_pool > 0 {
            (host.self_rss_bytes as f64 / effective_pool as f64) * 100.0
        } else {
            0.0
        };

        let raw_level = classify_raw_pressure(
            &host,
            effective_pool,
            soft_ceiling,
            hard_ceiling,
            survival_freeze,
            mem_avail_pct,
            rss_pool_pct,
            psi_mem_some,
            psi_mem_full,
            psi_cpu_some,
        );

        let mut st = crate::lock(&self.state);
        let prev_level = st.level;

        if raw_level > st.level {
            st.recovery_since_ms = None;
            if raw_level == PressureLevel::Critical {
                // Immediate 1-tick escalation into Critical / hard ceiling.
                st.level = PressureLevel::Critical;
                st.escalation_streak = 0;
            } else {
                st.escalation_streak = st.escalation_streak.saturating_add(1);
                if st.escalation_streak >= 2 {
                    st.level = raw_level;
                    st.escalation_streak = 0;
                }
            }
        } else if raw_level == st.level {
            st.escalation_streak = 0;
            st.recovery_since_ms = None;
        } else {
            st.escalation_streak = 0;
            let can_step_down = can_recover_step_down(
                st.level,
                &self.config,
                survival_freeze,
                host.mem_total_bytes,
                mem_avail_pct,
                rss_pool_pct,
                psi_mem_some,
                psi_mem_full,
                psi_cpu_some,
            );
            if can_step_down {
                match st.recovery_since_ms {
                    None => {
                        if self.config.recovery_cooldown_ms == 0 {
                            st.level = st.level.step_down();
                        } else {
                            st.recovery_since_ms = Some(now_ms);
                        }
                    }
                    Some(since)
                        if now_ms.saturating_sub(since) >= self.config.recovery_cooldown_ms =>
                    {
                        st.level = st.level.step_down();
                        st.recovery_since_ms = None;
                    }
                    Some(_) => {}
                }
            } else {
                st.recovery_since_ms = None;
            }
        }

        let current_level = st.level;
        let effective_budget = compute_effective_budget(
            &self.config,
            current_level,
            soft_ceiling,
            hard_ceiling,
            survival_freeze,
        );
        let claimed_now = self.budget.claimed_bytes();
        let untracked_rss = host.self_rss_bytes.saturating_sub(claimed_now);

        st.last_host = host;
        st.effective_pool_bytes = effective_pool;
        st.soft_ceiling_bytes = soft_ceiling;
        st.hard_ceiling_bytes = hard_ceiling;
        st.effective_budget_bytes = effective_budget;
        st.survival_freeze = survival_freeze;

        self.budget.apply_limits(
            current_level,
            effective_budget,
            hard_ceiling,
            untracked_rss,
            floor,
            survival_freeze,
        );

        let snapshot = self.snapshot_locked(&st);
        let escalated = current_level > prev_level;
        let recovered = current_level < prev_level;
        let reclaim_recommended = escalated
            || current_level >= PressureLevel::Contention
            || (effective_pool > 0 && host.self_rss_bytes >= soft_ceiling)
            || claimed_now > effective_budget;

        GovernorTickOutcome {
            previous_level: prev_level,
            current_level,
            escalated,
            recovered,
            reclaim_recommended,
            snapshot,
        }
    }

    pub fn snapshot(&self) -> ResourceMetricsSnapshot {
        let st = crate::lock(&self.state);
        self.snapshot_locked(&st)
    }

    fn snapshot_locked(&self, st: &GovernorState) -> ResourceMetricsSnapshot {
        ResourceMetricsSnapshot {
            pressure_level: st.level,
            rss_bytes: st.last_host.self_rss_bytes,
            effective_pool_bytes: st.effective_pool_bytes,
            soft_ceiling_bytes: st.soft_ceiling_bytes,
            hard_ceiling_bytes: st.hard_ceiling_bytes,
            floor_bytes: self.config.min_ram_floor_bytes,
            effective_budget_bytes: st.effective_budget_bytes,
            claimed_bytes: self.budget.claimed_bytes(),
            survival_freeze: st.survival_freeze,
            reclaim_events_total: self.budget.reclaim_events_total.load(Ordering::Relaxed),
            claim_retries_total: self.budget.claim_retries_total.load(Ordering::Relaxed),
            claim_rejected_total: self.budget.claim_rejected_total.load(Ordering::Relaxed),
        }
    }
}

fn sanitize_psi(v: Option<f64>) -> f64 {
    match v {
        Some(x) if x.is_finite() && x > 0.0 => x,
        _ => 0.0,
    }
}

fn retry_hint_ms(level: PressureLevel) -> u64 {
    match level {
        PressureLevel::Normal => 100,
        PressureLevel::Tight => 250,
        PressureLevel::Contention => 500,
        PressureLevel::Critical => 1_000,
    }
}

fn compute_pool_and_ceilings(cfg: &GovernorConfig, host: &HostMetricsSnapshot) -> (u64, u64, u64) {
    let host_pool = host.mem_available_bytes.saturating_add(host.self_rss_bytes);
    let cgroup_cap = host.cgroup_limit_bytes.filter(|&v| v > 0);

    let effective_pool = match (host_pool > 0, cgroup_cap) {
        (true, Some(cg)) => host_pool.min(cg),
        (true, None) => host_pool,
        (false, Some(cg)) => cg,
        (false, None) => {
            // Non-Linux / unavailable OS telemetry fallback: derive pool from configured cap.
            let fallback_cap = cfg
                .max_cap_bytes
                .unwrap_or(DEFAULT_MAX_CAP_BYTES)
                .max(cfg.min_ram_floor_bytes);
            let pool =
                ((fallback_cap as u128).saturating_mul(100) / u128::from(cfg.hard_ram_pct)) as u64;
            let soft = ((pool as u128).saturating_mul(u128::from(cfg.soft_ram_pct)) / 100) as u64;
            return (pool, soft, fallback_cap);
        }
    };

    let soft_ceiling =
        ((effective_pool as u128).saturating_mul(u128::from(cfg.soft_ram_pct)) / 100) as u64;
    let hard_ceiling =
        ((effective_pool as u128).saturating_mul(u128::from(cfg.hard_ram_pct)) / 100) as u64;
    (effective_pool, soft_ceiling, hard_ceiling)
}

fn compute_effective_budget(
    cfg: &GovernorConfig,
    level: PressureLevel,
    soft_ceiling: u64,
    hard_ceiling: u64,
    survival_freeze: bool,
) -> u64 {
    let floor = cfg.min_ram_floor_bytes;
    if survival_freeze {
        // Never shrink survival floor to 0 MB; new non-release claims are blocked by `survival_freeze`.
        return floor;
    }
    let upper_bound = match cfg.max_cap_bytes {
        Some(cap) => soft_ceiling.min(cap),
        None => soft_ceiling,
    };
    let scaled = match level {
        PressureLevel::Normal => upper_bound,
        PressureLevel::Tight => ((upper_bound as u128).saturating_mul(65) / 100) as u64,
        PressureLevel::Contention => ((upper_bound as u128).saturating_mul(35) / 100) as u64,
        PressureLevel::Critical => floor,
    };
    // Always protect `floor` (>= 16 MiB) while never exceeding `hard_ceiling` (80%).
    scaled.max(floor).min(hard_ceiling)
}

#[allow(clippy::too_many_arguments)] // pure domain classification from telemetry metrics
fn classify_raw_pressure(
    host: &HostMetricsSnapshot,
    effective_pool: u64,
    soft_ceiling: u64,
    hard_ceiling: u64,
    survival_freeze: bool,
    mem_avail_pct: f64,
    rss_pool_pct: f64,
    psi_mem_some: f64,
    psi_mem_full: f64,
    psi_cpu_some: f64,
) -> PressureLevel {
    if survival_freeze
        || (effective_pool > 0 && host.self_rss_bytes >= hard_ceiling)
        || (host.mem_total_bytes > 0 && mem_avail_pct <= 6.0)
        || psi_mem_full >= 15.0
    {
        return PressureLevel::Critical;
    }

    if (effective_pool > 0 && host.self_rss_bytes >= soft_ceiling)
        || (host.mem_total_bytes > 0 && mem_avail_pct <= 12.0)
        || psi_mem_some >= 20.0
        || psi_mem_full >= 5.0
        || psi_cpu_some >= 40.0
    {
        return PressureLevel::Contention;
    }

    if rss_pool_pct > 60.0
        || (host.mem_total_bytes > 0 && mem_avail_pct <= 25.0)
        || psi_mem_some >= 5.0
        || psi_cpu_some >= 15.0
    {
        return PressureLevel::Tight;
    }

    PressureLevel::Normal
}

#[allow(clippy::too_many_arguments)] // pure deadband recovery predicate per tier
fn can_recover_step_down(
    current: PressureLevel,
    cfg: &GovernorConfig,
    survival_freeze: bool,
    mem_total_bytes: u64,
    mem_avail_pct: f64,
    rss_pool_pct: f64,
    psi_mem_some: f64,
    psi_mem_full: f64,
    psi_cpu_some: f64,
) -> bool {
    match current {
        PressureLevel::Normal => false,
        PressureLevel::Critical => {
            !survival_freeze
                && rss_pool_pct < f64::from(cfg.hard_ram_pct.saturating_sub(5))
                && (mem_total_bytes == 0 || mem_avail_pct > 10.0)
                && psi_mem_full < 8.0
        }
        PressureLevel::Contention => {
            rss_pool_pct < f64::from(cfg.soft_ram_pct.saturating_sub(10))
                && (mem_total_bytes == 0 || mem_avail_pct > 18.0)
                && psi_mem_some < 2.0
                && psi_mem_full < 1.0
                && psi_cpu_some < 20.0
        }
        PressureLevel::Tight => {
            rss_pool_pct < 50.0
                && (mem_total_bytes == 0 || mem_avail_pct > 30.0)
                && psi_mem_some < 1.0
                && psi_cpu_some < 8.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const MIB: u64 = 1024 * 1024;

    fn healthy_host(total_mib: u64, avail_mib: u64, rss_mib: u64) -> HostMetricsSnapshot {
        HostMetricsSnapshot {
            mem_total_bytes: total_mib * MIB,
            mem_available_bytes: avail_mib * MIB,
            self_rss_bytes: rss_mib * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(0.0),
            psi_mem_full10: Some(0.0),
            psi_cpu_some10: Some(0.0),
            cpu_cores: 8,
        }
    }

    #[test]
    fn config_validation_enforces_75_80_ceilings_and_nonzero_floors() {
        assert!(GovernorConfig::default().validate().is_ok());

        let bad_hard = GovernorConfig {
            hard_ram_pct: 85,
            ..Default::default()
        };
        assert!(matches!(
            bad_hard.validate(),
            Err(GovernorConfigError::InvalidHardPct { .. })
        ));

        let bad_soft = GovernorConfig {
            soft_ram_pct: 76,
            ..Default::default()
        };
        assert!(matches!(
            bad_soft.validate(),
            Err(GovernorConfigError::InvalidSoftPct(76))
        ));

        let zero_floor = GovernorConfig {
            min_ram_floor_bytes: 0,
            ..Default::default()
        };
        assert!(matches!(
            zero_floor.validate(),
            Err(GovernorConfigError::InvalidFloorBytes(0))
        ));

        let zero_workers = GovernorConfig {
            min_interactive_workers: 0,
            ..Default::default()
        };
        assert!(matches!(
            zero_workers.validate(),
            Err(GovernorConfigError::InvalidMinWorkers(0))
        ));

        let cap_below_floor = GovernorConfig {
            min_ram_floor_bytes: 32 * MIB,
            max_cap_bytes: Some(16 * MIB),
            ..Default::default()
        };
        assert!(matches!(
            cap_below_floor.validate(),
            Err(GovernorConfigError::MaxCapBelowFloor { .. })
        ));
    }

    #[test]
    fn enforces_75_soft_and_80_hard_ceiling_and_never_allows_claims_past_80_pct() {
        let cfg = GovernorConfig {
            max_cap_bytes: None,
            ..Default::default()
        };
        let gov = ResourceGovernor::new(cfg).unwrap();

        // Host pool = 80 MiB avail + 20 MiB self_rss = 100 MiB.
        // soft_ceiling = 75 MiB, hard_ceiling = 80 MiB, untracked_rss = 20 MiB.
        // Max additional managed claim before hitting 80 MiB total RSS = 60 MiB.
        let out = gov.update_host_metrics(healthy_host(1000, 80, 20), 1_000);
        assert_eq!(out.snapshot.effective_pool_bytes, 100 * MIB);
        assert_eq!(out.snapshot.soft_ceiling_bytes, 75 * MIB);
        assert_eq!(out.snapshot.hard_ceiling_bytes, 80 * MIB);
        assert!(!out.snapshot.survival_freeze);

        // Claiming 60 MiB brings total projected RAM to 20 + 60 = 80 MiB (exact 80% hard ceiling): allowed.
        let g = gov.try_claim(60 * MIB, ClaimPriority::Interactive).unwrap();
        assert_eq!(g.bytes(), 60 * MIB);

        // Claiming even 1 extra byte past 80% must be rejected!
        let err = gov.try_claim(1, ClaimPriority::Interactive).unwrap_err();
        assert!(matches!(err, ClaimError::MemoryPressure { .. }));
        drop(g);
        assert_eq!(gov.budget().claimed_bytes(), 0);
    }

    #[test]
    fn extreme_starvation_protects_nonzero_floor_while_freezing_non_release_claims() {
        let gov = ResourceGovernor::new(GovernorConfig::default()).unwrap();

        // Effective pool = 30 MiB -> hard_ceiling (80%) = 24 MiB < 32 MiB floor.
        let out = gov.update_host_metrics(healthy_host(1000, 20, 10), 1_000);
        assert_eq!(out.current_level, PressureLevel::Critical);
        assert!(out.snapshot.survival_freeze);
        // Survival floor must NEVER drop to 0 MB!
        assert_eq!(out.snapshot.floor_bytes, DEFAULT_MIN_RAM_FLOOR_BYTES);
        assert_eq!(
            out.snapshot.effective_budget_bytes,
            DEFAULT_MIN_RAM_FLOOR_BYTES
        );

        // Interactive & Background new allocations are frozen cleanly.
        assert!(matches!(
            gov.try_claim(1024, ClaimPriority::Interactive),
            Err(ClaimError::MemoryPressure { .. })
        ));
        assert!(matches!(
            gov.try_claim(1024, ClaimPriority::Background),
            Err(ClaimError::BackgroundShed { .. })
        ));

        // ReleaseOnly operations (commit/discard/release) MUST still succeed so work can finish.
        let rel = gov.try_claim(4096, ClaimPriority::ReleaseOnly).unwrap();
        assert_eq!(rel.priority(), ClaimPriority::ReleaseOnly);
        drop(rel);
    }

    #[test]
    fn hysteresis_escalates_fast_and_recovers_one_tier_per_30s_cooldown() {
        let gov = ResourceGovernor::new(GovernorConfig::default()).unwrap();
        let mut t = 10_000i64;

        // Start Normal.
        let o0 = gov.update_host_metrics(healthy_host(16_000, 8_000, 64), t);
        assert_eq!(o0.current_level, PressureLevel::Normal);

        // 1st tick of Contention (PSI mem some10 = 25.0) -> still Normal (requires 2 consecutive ticks).
        t += 2_000;
        let mut contend = healthy_host(16_000, 4_000, 64);
        contend.psi_mem_some10 = Some(25.0);
        let o1 = gov.update_host_metrics(contend, t);
        assert_eq!(o1.current_level, PressureLevel::Normal);

        // 2nd tick of Contention -> escalates to Contention!
        t += 2_000;
        let o2 = gov.update_host_metrics(contend, t);
        assert_eq!(o2.current_level, PressureLevel::Contention);
        assert!(o2.escalated);
        assert!(o2.reclaim_recommended);

        // Critical escalates immediately in 1 tick (PSI full10 = 20.0).
        t += 2_000;
        let mut crit = healthy_host(16_000, 4_000, 64);
        crit.psi_mem_full10 = Some(20.0);
        let o3 = gov.update_host_metrics(crit, t);
        assert_eq!(o3.current_level, PressureLevel::Critical);
        assert!(o3.escalated);

        // Return to healthy metrics: must NOT drop immediately before 30s cooldown.
        let ok = healthy_host(16_000, 10_000, 64);
        t += 2_000;
        assert_eq!(
            gov.update_host_metrics(ok, t).current_level,
            PressureLevel::Critical
        );
        t += 29_000;
        assert_eq!(
            gov.update_host_metrics(ok, t).current_level,
            PressureLevel::Critical
        );

        // At 30s elapsed -> steps down 1 tier: Critical -> Contention.
        t += 1_000;
        let r1 = gov.update_host_metrics(ok, t);
        assert_eq!(r1.current_level, PressureLevel::Contention);
        assert!(r1.recovered);

        // Next step down (Contention -> Tight) requires another 30s cooldown.
        t += 2_000;
        assert_eq!(
            gov.update_host_metrics(ok, t).current_level,
            PressureLevel::Contention
        );
        t += 30_000;
        assert_eq!(
            gov.update_host_metrics(ok, t).current_level,
            PressureLevel::Tight
        );

        // Final step down (Tight -> Normal) after another 30s.
        t += 2_000;
        assert_eq!(
            gov.update_host_metrics(ok, t).current_level,
            PressureLevel::Tight
        );
        t += 30_000;
        assert_eq!(
            gov.update_host_metrics(ok, t).current_level,
            PressureLevel::Normal
        );
    }

    #[test]
    fn cpu_worker_degradation_steps_down_smoothly_and_never_reaches_zero() {
        let gov = ResourceGovernor::new(GovernorConfig::default()).unwrap();
        assert_eq!(gov.effective_worker_limit(8), 8);

        // Tight (2 ticks) -> 75% of 8 = 6
        let mut tight = healthy_host(16_000, 8_000, 64);
        tight.psi_cpu_some10 = Some(20.0);
        gov.update_host_metrics(tight, 1_000);
        gov.update_host_metrics(tight, 3_000);
        assert_eq!(gov.level(), PressureLevel::Tight);
        assert_eq!(gov.effective_worker_limit(8), 6);
        assert!(!gov.allow_full_index_scan());
        assert!(gov.allow_background_work());

        // Contention (2 ticks) -> 50% of 8 = 4
        let mut cont = healthy_host(16_000, 8_000, 64);
        cont.psi_cpu_some10 = Some(45.0);
        gov.update_host_metrics(cont, 5_000);
        gov.update_host_metrics(cont, 7_000);
        assert_eq!(gov.level(), PressureLevel::Contention);
        assert_eq!(gov.effective_worker_limit(8), 4);
        assert!(!gov.allow_background_work());

        // Critical (1 tick) -> floor = 2 (never 0), and on 1-worker host -> 1 (never 0)
        let mut crit = healthy_host(16_000, 500, 64);
        crit.psi_mem_full10 = Some(20.0);
        gov.update_host_metrics(crit, 9_000);
        assert_eq!(gov.level(), PressureLevel::Critical);
        assert_eq!(gov.effective_worker_limit(8), 2);
        assert_eq!(gov.effective_worker_limit(1), 1);
    }

    #[test]
    fn qos_interactive_emergency_reserve_and_raii_panic_release() {
        let cfg = GovernorConfig {
            min_ram_floor_bytes: 32 * MIB,
            max_cap_bytes: Some(32 * MIB),
            ..Default::default()
        };
        let gov = ResourceGovernor::new(cfg).unwrap();
        gov.update_host_metrics(healthy_host(16_000, 8_000, 0), 1_000);

        // Emergency reserve = 15% of 32 MiB = 4.8 MiB; Background max = 32 MiB - 4.8 MiB.
        let reserve = (32 * MIB * INTERACTIVE_EMERGENCY_RESERVE_PCT) / 100;
        let bg_max = 32 * MIB - reserve;
        let bg_guard = gov.try_claim(bg_max, ClaimPriority::Background).unwrap();
        // Background cannot dip into the interactive reserve.
        assert!(matches!(
            gov.try_claim(1024, ClaimPriority::Background),
            Err(ClaimError::MemoryPressure { .. })
        ));
        // Interactive CAN use the reserved 15% floor headroom!
        let int_guard = gov.try_claim(reserve, ClaimPriority::Interactive).unwrap();
        assert_eq!(gov.budget().claimed_bytes(), 32 * MIB);
        drop(int_guard);
        drop(bg_guard);
        assert_eq!(gov.budget().claimed_bytes(), 0);

        // Panic safety: dropping MemoryClaimGuard during unwind releases bytes.
        let budget_clone = Arc::clone(gov.budget());
        let panicked = std::panic::catch_unwind(move || {
            let _g = budget_clone
                .try_claim(10 * MIB, ClaimPriority::Interactive)
                .unwrap();
            assert_eq!(budget_clone.claimed_bytes(), 10 * MIB);
            panic!("simulated panic holding MemoryClaimGuard");
        });
        assert!(panicked.is_err());
        assert_eq!(gov.budget().claimed_bytes(), 0);
    }

    #[tokio::test]
    async fn claim_with_reclaim_succeeds_after_reclaim_and_fails_cleanly_after_bounded_retries() {
        let cfg = GovernorConfig {
            min_ram_floor_bytes: 32 * MIB,
            max_cap_bytes: Some(32 * MIB),
            ..Default::default()
        };
        let gov = Arc::new(ResourceGovernor::new(cfg).unwrap());
        gov.update_host_metrics(healthy_host(16_000, 8_000, 0), 1_000);

        // Hold 24 MiB in an existing guard; ask for 16 MiB (exceeds 32 MiB cap).
        let held = Arc::new(Mutex::new(Some(
            gov.try_claim(24 * MIB, ClaimPriority::Interactive).unwrap(),
        )));
        let held_for_reclaim = Arc::clone(&held);
        let reclaim_calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&reclaim_calls);

        let guard = gov
            .claim_with_reclaim(16 * MIB, ClaimPriority::Interactive, move |_| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                if let Some(g) = crate::lock(&held_for_reclaim).take() {
                    let b = g.bytes();
                    drop(g);
                    b
                } else {
                    0
                }
            })
            .await
            .expect("claim should succeed once reclaim frees 24 MiB");
        assert_eq!(guard.bytes(), 16 * MIB);
        assert_eq!(reclaim_calls.load(Ordering::SeqCst), 1);
        assert_eq!(gov.snapshot().reclaim_events_total, 1);

        // Request 40 MiB (> 32 MiB budget) with no reclaimable memory -> fails after 3 bounded retries.
        let fail_calls = Arc::new(AtomicUsize::new(0));
        let fail_ref = Arc::clone(&fail_calls);
        let err = gov
            .claim_with_reclaim(40 * MIB, ClaimPriority::Interactive, move |_| {
                fail_ref.fetch_add(1, Ordering::SeqCst);
                0
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ClaimError::MemoryPressure { .. }));
        assert_eq!(
            fail_calls.load(Ordering::SeqCst),
            CLAIM_RETRY_BACKOFFS_MS.len()
        );
        assert_eq!(gov.snapshot().claim_rejected_total, 1);
        drop(guard);
    }

    #[test]
    fn heavy_reclaim_cooldown_limits_shrink_frequency() {
        let gov = ResourceGovernor::new(GovernorConfig::default()).unwrap();
        assert!(gov.try_acquire_heavy_reclaim_slot(1_000));
        assert!(!gov.try_acquire_heavy_reclaim_slot(10_000));
        assert!(!gov.try_acquire_heavy_reclaim_slot(15_999));
        assert!(gov.try_acquire_heavy_reclaim_slot(16_000));
    }

    #[test]
    fn cgroup_limit_caps_effective_pool_below_host_memory() {
        let cfg = GovernorConfig {
            max_cap_bytes: None,
            ..Default::default()
        };
        let gov = ResourceGovernor::new(cfg).unwrap();
        let mut snap = healthy_host(16_000, 8_000, 32);
        snap.cgroup_limit_bytes = Some(200 * MIB);

        let out = gov.update_host_metrics(snap, 1_000);
        assert_eq!(out.snapshot.effective_pool_bytes, 200 * MIB);
        assert_eq!(out.snapshot.soft_ceiling_bytes, 150 * MIB);
        assert_eq!(out.snapshot.hard_ceiling_bytes, 160 * MIB);
    }

    #[tokio::test]
    async fn claim_with_reclaim_wakes_early_when_inflight_guard_drops() {
        let cfg = GovernorConfig {
            min_ram_floor_bytes: 32 * MIB,
            max_cap_bytes: Some(32 * MIB),
            ..Default::default()
        };
        let gov = Arc::new(ResourceGovernor::new(cfg).unwrap());
        gov.update_host_metrics(healthy_host(16_000, 8_000, 0), 1_000);

        let g_hold = gov.try_claim(24 * MIB, ClaimPriority::Interactive).unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(g_hold);
        });

        let g2 = gov
            .claim_with_reclaim(16 * MIB, ClaimPriority::Interactive, |_| 0)
            .await
            .expect("should wake up and claim as soon as in-flight guard drops");
        assert_eq!(g2.bytes(), 16 * MIB);
        drop(g2);
    }

    #[test]
    fn lsp_pool_limits_and_auto_sidecar_policy_follow_pressure_tiers() {
        assert_eq!(
            PressureLevel::Normal.lsp_pool_limits(),
            (
                mcp_studio_ast_engine::DEFAULT_LSP_IDLE_TTL_SECS,
                mcp_studio_ast_engine::MAX_POOLED_LSP_SESSIONS,
            )
        );
        assert_eq!(PressureLevel::Tight.lsp_pool_limits(), (45, 2));
        assert_eq!(PressureLevel::Contention.lsp_pool_limits(), (15, 1));
        assert_eq!(PressureLevel::Critical.lsp_pool_limits(), (0, 0));

        assert!(PressureLevel::Normal.allow_auto_lsp_sidecar());
        assert!(PressureLevel::Tight.allow_auto_lsp_sidecar());
        assert!(!PressureLevel::Contention.allow_auto_lsp_sidecar());
        assert!(!PressureLevel::Critical.allow_auto_lsp_sidecar());
    }
}
