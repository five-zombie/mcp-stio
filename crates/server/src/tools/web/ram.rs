//! Shared 30% available-RAM CAS ledger and RAII guard for all in-flight `web.*` calls.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use mcp_studio_core::resources::{ClaimPriority, MemoryClaimGuard, ResourceGovernor};

use super::{DEFAULT_MEMORY_RETRY_AFTER_MS, WEB_RAM_SHARE_DEN, WEB_RAM_SHARE_NUM, WebError};

/// Global process-wide ledger shared across all in-flight `web.fetch` and `web.crawl` calls.
pub(crate) static SHARED_WEB_RAM_LEDGER: WebRamLedger = WebRamLedger::new();

/// Compute the shared 30% RAM budget for all in-flight `web.*` calls.
///
/// - On Linux (`mem_available_bytes > 0`): uses `min(mem_available_bytes, cgroup_headroom)`
///   when cgroup v2 headroom telemetry is present (`limit - max(memory.current, self_rss)`).
/// - On non-Linux or when `/proc/meminfo` fails (`mem_available_bytes == 0`): falls back to
///   30% of the remaining governor effective budget (`effective_budget - claimed`).
pub(crate) fn compute_web_ram_budget_bytes(
    mem_available_bytes: u64,
    cgroup_headroom_bytes: Option<u64>,
    governor_effective_budget_bytes: u64,
    governor_claimed_bytes: u64,
) -> u64 {
    let available = if mem_available_bytes > 0 {
        match cgroup_headroom_bytes {
            Some(headroom) => mem_available_bytes.min(headroom),
            None => mem_available_bytes,
        }
    } else {
        governor_effective_budget_bytes.saturating_sub(governor_claimed_bytes)
    };
    available.saturating_mul(WEB_RAM_SHARE_NUM) / WEB_RAM_SHARE_DEN
}

/// Lock-free CAS ledger tracking total bytes reserved by in-flight `web.*` calls.
pub(crate) struct WebRamLedger {
    inflight_bytes: AtomicU64,
}

impl WebRamLedger {
    pub(crate) const fn new() -> Self {
        Self {
            inflight_bytes: AtomicU64::new(0),
        }
    }

    pub(crate) fn inflight_bytes(&self) -> u64 {
        self.inflight_bytes.load(Ordering::Acquire)
    }

    /// Atomically reserve `bytes` if `inflight + bytes <= budget_bytes`.
    /// Releases automatically when the returned [`WebRamGuard`] is dropped.
    pub(crate) fn try_reserve(
        &self,
        bytes: u64,
        budget_bytes: u64,
    ) -> Result<WebRamGuard<'_>, WebError> {
        let mut current = self.inflight_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_add(bytes);
            if bytes > budget_bytes || next > budget_bytes {
                return Err(WebError::MemoryPressure {
                    requested_bytes: bytes,
                    inflight_bytes: current,
                    budget_bytes,
                    retry_after_ms: DEFAULT_MEMORY_RETRY_AFTER_MS,
                });
            }
            match self.inflight_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(WebRamGuard {
                        ledger: self,
                        bytes,
                        _governor_guard: None,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl fmt::Debug for WebRamLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebRamLedger")
            .field("inflight_bytes", &self.inflight_bytes())
            .finish()
    }
}

/// RAII guard releasing both the local `WebRamLedger` reservation and any paired
/// `ResourceGovernor` claim immediately on drop.
pub(crate) struct WebRamGuard<'a> {
    ledger: &'a WebRamLedger,
    bytes: u64,
    _governor_guard: Option<MemoryClaimGuard>,
}

impl fmt::Debug for WebRamGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebRamGuard")
            .field("bytes", &self.bytes)
            .field("has_governor_guard", &self._governor_guard.is_some())
            .finish()
    }
}

impl Drop for WebRamGuard<'_> {
    fn drop(&mut self) {
        self.ledger
            .inflight_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Reserve `bytes` against both a caller-supplied ledger budget and the global
/// `ResourceGovernor` (`ClaimPriority::Interactive`), rolling back the ledger
/// reservation before sampling `inflight_bytes` if the governor rejects the claim.
pub(crate) fn reserve_web_ram_with_budget<'a>(
    ledger: &'a WebRamLedger,
    governor: &ResourceGovernor,
    bytes: u64,
    budget_bytes: u64,
) -> Result<WebRamGuard<'a>, WebError> {
    let mut guard = ledger.try_reserve(bytes, budget_bytes)?;
    match governor.try_claim(bytes, ClaimPriority::Interactive) {
        Ok(gov_guard) => {
            guard._governor_guard = Some(gov_guard);
            Ok(guard)
        }
        Err(e) => {
            drop(guard);
            Err(WebError::MemoryPressure {
                requested_bytes: bytes,
                inflight_bytes: ledger.inflight_bytes(),
                budget_bytes,
                retry_after_ms: e.retry_after_ms(),
            })
        }
    }
}

/// Reserve `bytes` against both the shared 30% `WebRamLedger` and the global
/// `ResourceGovernor` (`ClaimPriority::Interactive`).
pub(crate) fn reserve_web_ram_with_governor<'a>(
    ledger: &'a WebRamLedger,
    governor: &ResourceGovernor,
    bytes: u64,
) -> Result<WebRamGuard<'a>, WebError> {
    let host = crate::resources::sample_host_metrics();
    let cgroup_headroom_bytes = if host.mem_available_bytes > 0 && host.cgroup_limit_bytes.is_some()
    {
        crate::resources::sample_cgroup_v2_memory_headroom(host.self_rss_bytes).or_else(|| {
            host.cgroup_limit_bytes
                .filter(|&lim| lim > 0)
                .map(|lim| lim.saturating_sub(host.self_rss_bytes))
        })
    } else {
        None
    };
    let snap = governor.snapshot();
    let budget = compute_web_ram_budget_bytes(
        host.mem_available_bytes,
        cgroup_headroom_bytes,
        snap.effective_budget_bytes,
        snap.claimed_bytes,
    );
    reserve_web_ram_with_budget(ledger, governor, bytes, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_ram_budget_uses_30_percent_and_cgroup_or_governor_fallback() {
        assert_eq!(compute_web_ram_budget_bytes(1000, None, 240, 0), 300);
        // Single-process fallback: limit 500 - self_rss 100 = 400 headroom -> 30% = 120.
        let single_headroom = crate::resources::cgroup_level_headroom_bytes(500, None, 100);
        assert_eq!(
            compute_web_ram_budget_bytes(1000, Some(single_headroom), 240, 0),
            120
        );
        // Multi-process container: memory.current 300 > self_rss 100 -> 200 headroom -> 30% = 60.
        let multi_headroom = crate::resources::cgroup_level_headroom_bytes(500, Some(300), 100);
        assert_eq!(
            compute_web_ram_budget_bytes(1000, Some(multi_headroom), 240, 0),
            60
        );
        // Exhausted cgroup headroom fails closed to 0.
        assert_eq!(compute_web_ram_budget_bytes(1000, Some(0), 240, 0), 0);
        assert_eq!(compute_web_ram_budget_bytes(0, None, 240, 40), 60);
    }

    #[test]
    fn web_ram_ledger_enforces_cas_cap_and_releases_on_drop() {
        let ledger = WebRamLedger::new();
        let g1 = ledger.try_reserve(60, 100).expect("first claim fits");
        assert_eq!(ledger.inflight_bytes(), 60);
        let err = ledger
            .try_reserve(50, 100)
            .expect_err("exceeding 100 budget must fail closed");
        assert_eq!(err.code(), "memory_pressure");
        assert_eq!(err.retry_after_ms(), Some(DEFAULT_MEMORY_RETRY_AFTER_MS));
        assert_eq!(ledger.inflight_bytes(), 60);
        let g2 = ledger.try_reserve(40, 100).expect("exact remaining fits");
        assert_eq!(ledger.inflight_bytes(), 100);
        drop(g1);
        assert_eq!(ledger.inflight_bytes(), 40);
        drop(g2);
        assert_eq!(ledger.inflight_bytes(), 0);
    }

    #[test]
    fn reserve_web_ram_rolls_back_ledger_before_reporting_governor_rejection() {
        let floor = 16 * 1024 * 1024;
        let cfg = mcp_studio_core::resources::GovernorConfig {
            min_ram_floor_bytes: floor,
            max_cap_bytes: Some(floor),
            ..mcp_studio_core::resources::GovernorConfig::default()
        };
        let governor = ResourceGovernor::new(cfg).expect("valid governor config");
        let _exhaust = governor
            .try_claim(floor, ClaimPriority::Interactive)
            .expect("initial claim exhausts governor budget");

        let ledger = WebRamLedger::new();
        let existing = ledger
            .try_reserve(128, 10_000)
            .expect("pre-existing claim fits");
        assert_eq!(ledger.inflight_bytes(), 128);

        let err = reserve_web_ram_with_budget(&ledger, &governor, 512, 10_000)
            .expect_err("governor rejection must surface memory_pressure");
        assert_eq!(
            err,
            WebError::MemoryPressure {
                requested_bytes: 512,
                inflight_bytes: 128,
                budget_bytes: 10_000,
                retry_after_ms: err.retry_after_ms().expect("retry_after_ms present"),
            }
        );
        assert_eq!(ledger.inflight_bytes(), 128);

        drop(existing);
        assert_eq!(ledger.inflight_bytes(), 0);
    }
}
