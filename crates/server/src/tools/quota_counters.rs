//! Bounded per-workspace in-memory quota counters (`T-PERF.2.3`).
//!
//! Caches `daily_tokens` (keyed per workspace with active UTC `bucket_day`) and `symbol_count`
//! separately from [`super::workspace_meta_cache::WorkspaceMetaCache`] so unrelated config edits
//! (CORS, headers, quotas) do not force counter reseeds. Counter misses always seed fail-closed
//! from SQLite and never default to `0` on database errors.

use std::collections::HashMap;

use mcp_studio_core::resources::PressureLevel;

use super::ToolRuntime;

/// Maximum entries retained per counter map before LRU eviction.
pub const MAX_WORKSPACE_COUNTER_ENTRIES: usize = 256;

struct DailyTokensEntry {
    bucket_day: String,
    total: u64,
    last_access_seq: u64,
}

struct SymbolCountEntry {
    count: u64,
    last_access_seq: u64,
}

/// Bounded LRU cache for per-workspace `daily_tokens` and `symbol_count` quota counters (`T-PERF.2.3`).
///
/// Separate invalidation epochs guard out-of-lock SQLite seeds and index-delta updates so
/// concurrent writes or invalidations are never overwritten by stale reads.
pub struct WorkspaceCounterCache {
    daily_tokens: HashMap<String, DailyTokensEntry>,
    daily_tokens_epoch: u64,
    symbol_count: HashMap<String, SymbolCountEntry>,
    symbol_count_epoch: u64,
    max_entries: usize,
    access_seq: u64,
}

impl Default for WorkspaceCounterCache {
    fn default() -> Self {
        Self::with_capacity(MAX_WORKSPACE_COUNTER_ENTRIES)
    }
}

impl WorkspaceCounterCache {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            daily_tokens: HashMap::new(),
            daily_tokens_epoch: 0,
            symbol_count: HashMap::new(),
            symbol_count_epoch: 0,
            max_entries: max_entries.max(1),
            access_seq: 0,
        }
    }

    pub fn daily_tokens_epoch(&self) -> u64 {
        self.daily_tokens_epoch
    }

    pub fn symbol_count_epoch(&self) -> u64 {
        self.symbol_count_epoch
    }

    fn touch_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    pub fn get_daily_tokens(&mut self, workspace_id: &str, bucket_day: &str) -> (u64, Option<u64>) {
        let epoch = self.daily_tokens_epoch;
        let matches = self
            .daily_tokens
            .get(workspace_id)
            .is_some_and(|e| e.bucket_day == bucket_day);
        if !matches {
            return (epoch, None);
        }
        let seq = self.touch_seq();
        let Some(entry) = self.daily_tokens.get_mut(workspace_id) else {
            return (epoch, None);
        };
        entry.last_access_seq = seq;
        (epoch, Some(entry.total))
    }

    pub fn seed_daily_tokens(
        &mut self,
        workspace_id: &str,
        bucket_day: &str,
        total: u64,
        observed_epoch: u64,
    ) -> bool {
        if self.daily_tokens_epoch != observed_epoch {
            return false;
        }
        if !self.daily_tokens.contains_key(workspace_id) {
            while self.daily_tokens.len() >= self.max_entries {
                let oldest = self
                    .daily_tokens
                    .iter()
                    .min_by_key(|(_, v)| v.last_access_seq)
                    .map(|(k, _)| k.clone());
                if let Some(evict_key) = oldest {
                    self.daily_tokens.remove(&evict_key);
                } else {
                    break;
                }
            }
        }
        let seq = self.touch_seq();
        self.daily_tokens.insert(
            workspace_id.to_string(),
            DailyTokensEntry {
                bucket_day: bucket_day.to_string(),
                total,
                last_access_seq: seq,
            },
        );
        true
    }

    /// Apply a committed `record_token_usage` increment without ever creating a partial entry from `0`.
    ///
    /// Always bumps `daily_tokens_epoch` so an in-flight pre-write seed read cannot overwrite the
    /// incremented total.
    pub fn add_daily_tokens(&mut self, workspace_id: &str, bucket_day: &str, delta: u64) {
        self.daily_tokens_epoch = self.daily_tokens_epoch.wrapping_add(1);
        let matches = self
            .daily_tokens
            .get(workspace_id)
            .is_some_and(|e| e.bucket_day == bucket_day);
        if matches {
            let seq = self.touch_seq();
            if let Some(entry) = self.daily_tokens.get_mut(workspace_id) {
                entry.total = entry.total.saturating_add(delta);
                entry.last_access_seq = seq;
            }
        } else {
            // Day rollover or unseeded entry: drop any stale bucket so the next read reseeds from SQLite.
            self.daily_tokens.remove(workspace_id);
        }
    }

    pub fn invalidate_daily_tokens(&mut self, workspace_id: &str) {
        self.daily_tokens_epoch = self.daily_tokens_epoch.wrapping_add(1);
        self.daily_tokens.remove(workspace_id);
    }

    pub fn get_symbol_count(&mut self, workspace_id: &str) -> (u64, Option<u64>) {
        let epoch = self.symbol_count_epoch;
        if !self.symbol_count.contains_key(workspace_id) {
            return (epoch, None);
        }
        let seq = self.touch_seq();
        let Some(entry) = self.symbol_count.get_mut(workspace_id) else {
            return (epoch, None);
        };
        entry.last_access_seq = seq;
        (epoch, Some(entry.count))
    }

    pub fn seed_symbol_count(
        &mut self,
        workspace_id: &str,
        count: u64,
        observed_epoch: u64,
    ) -> bool {
        if self.symbol_count_epoch != observed_epoch {
            return false;
        }
        self.insert_symbol_count_entry(workspace_id, count);
        true
    }

    /// Update `symbol_count` from `apply_workspace_index_delta`'s `stats.total_symbols`.
    ///
    /// Returns `false` and invalidates the entry if another mutation raced with the delta write.
    pub fn set_symbol_count_after_delta(
        &mut self,
        workspace_id: &str,
        count: u64,
        observed_epoch: u64,
    ) -> bool {
        if self.symbol_count_epoch != observed_epoch {
            self.invalidate_symbol_count(workspace_id);
            return false;
        }
        self.symbol_count_epoch = self.symbol_count_epoch.wrapping_add(1);
        self.insert_symbol_count_entry(workspace_id, count);
        true
    }

    fn insert_symbol_count_entry(&mut self, workspace_id: &str, count: u64) {
        if !self.symbol_count.contains_key(workspace_id) {
            while self.symbol_count.len() >= self.max_entries {
                let oldest = self
                    .symbol_count
                    .iter()
                    .min_by_key(|(_, v)| v.last_access_seq)
                    .map(|(k, _)| k.clone());
                if let Some(evict_key) = oldest {
                    self.symbol_count.remove(&evict_key);
                } else {
                    break;
                }
            }
        }
        let seq = self.touch_seq();
        self.symbol_count.insert(
            workspace_id.to_string(),
            SymbolCountEntry {
                count,
                last_access_seq: seq,
            },
        );
    }

    pub fn invalidate_symbol_count(&mut self, workspace_id: &str) {
        self.symbol_count_epoch = self.symbol_count_epoch.wrapping_add(1);
        self.symbol_count.remove(workspace_id);
    }

    pub fn clear_workspace(&mut self, workspace_id: &str) {
        self.invalidate_daily_tokens(workspace_id);
        self.invalidate_symbol_count(workspace_id);
    }

    pub fn clear_all(&mut self) {
        self.daily_tokens_epoch = self.daily_tokens_epoch.wrapping_add(1);
        self.symbol_count_epoch = self.symbol_count_epoch.wrapping_add(1);
        self.daily_tokens.clear();
        self.symbol_count.clear();
    }

    /// Cooperatively shrink cached counters under memory pressure (`D48`).
    pub fn reclaim(&mut self, level: PressureLevel, allow_shrink: bool) -> usize {
        if level == PressureLevel::Normal {
            return 0;
        }
        let before = self
            .daily_tokens
            .len()
            .saturating_add(self.symbol_count.len());
        if level == PressureLevel::Critical {
            self.clear_all();
            if allow_shrink && before > 0 {
                self.daily_tokens.shrink_to_fit();
                self.symbol_count.shrink_to_fit();
            }
            return before;
        }
        let cap = match level {
            PressureLevel::Tight => (self.max_entries / 2).max(1),
            PressureLevel::Contention => (self.max_entries / 4).max(1),
            PressureLevel::Normal | PressureLevel::Critical => self.max_entries,
        };
        let dt_before = self.daily_tokens.len();
        while self.daily_tokens.len() > cap {
            let oldest = self
                .daily_tokens
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = oldest {
                self.daily_tokens.remove(&evict_key);
            } else {
                break;
            }
        }
        if self.daily_tokens.len() < dt_before {
            self.daily_tokens_epoch = self.daily_tokens_epoch.wrapping_add(1);
            if allow_shrink {
                self.daily_tokens.shrink_to_fit();
            }
        }

        let sc_before = self.symbol_count.len();
        while self.symbol_count.len() > cap {
            let oldest = self
                .symbol_count
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = oldest {
                self.symbol_count.remove(&evict_key);
            } else {
                break;
            }
        }
        if self.symbol_count.len() < sc_before {
            self.symbol_count_epoch = self.symbol_count_epoch.wrapping_add(1);
            if allow_shrink {
                self.symbol_count.shrink_to_fit();
            }
        }

        before.saturating_sub(
            self.daily_tokens
                .len()
                .saturating_add(self.symbol_count.len()),
        )
    }
}

impl ToolRuntime {
    pub fn invalidate_daily_tokens(&self, workspace_id: &str) {
        let mut cache = mcp_studio_core::lock(&self.quota_counters);
        cache.invalidate_daily_tokens(workspace_id);
    }

    pub fn record_daily_tokens_flushed(&self, workspace_id: &str, bucket_day: &str, delta: u64) {
        let mut cache = mcp_studio_core::lock(&self.quota_counters);
        cache.add_daily_tokens(workspace_id, bucket_day, delta);
    }

    pub fn symbol_count_epoch(&self) -> u64 {
        let cache = mcp_studio_core::lock(&self.quota_counters);
        cache.symbol_count_epoch()
    }

    pub fn invalidate_symbol_count(&self, workspace_id: &str) {
        let mut cache = mcp_studio_core::lock(&self.quota_counters);
        cache.invalidate_symbol_count(workspace_id);
    }

    pub fn update_symbol_count_after_delta(
        &self,
        workspace_id: &str,
        total_symbols: usize,
        observed_epoch: u64,
    ) {
        let mut cache = mcp_studio_core::lock(&self.quota_counters);
        cache.set_symbol_count_after_delta(workspace_id, total_symbols as u64, observed_epoch);
    }

    pub fn clear_workspace_counters(&self, workspace_id: &str) {
        let mut cache = mcp_studio_core::lock(&self.quota_counters);
        cache.clear_workspace(workspace_id);
    }

    pub fn clear_all_workspace_counters(&self) {
        let mut cache = mcp_studio_core::lock(&self.quota_counters);
        cache.clear_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_perf_2_3_counter_cache_lru_rollover_reclaim_and_epoch_guards() {
        let mut cache = WorkspaceCounterCache::with_capacity(2);
        let d0 = cache.daily_tokens_epoch();
        let s0 = cache.symbol_count_epoch();

        // Adding while unseeded bumps epoch and never stores a partial total starting from 0.
        cache.add_daily_tokens("ws-a", "2027-01-01", 50);
        assert_ne!(cache.daily_tokens_epoch(), d0);
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-01").1, None);
        // Stale pre-write seed is rejected.
        assert!(!cache.seed_daily_tokens("ws-a", "2027-01-01", 10, d0));
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-01").1, None);

        // Fresh seed + increment + LRU eviction.
        let d1 = cache.daily_tokens_epoch();
        assert!(cache.seed_daily_tokens("ws-a", "2027-01-01", 100, d1));
        assert!(cache.seed_daily_tokens("ws-b", "2027-01-01", 200, d1));
        cache.add_daily_tokens("ws-a", "2027-01-01", 25);
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-01").1, Some(125));
        let d2 = cache.daily_tokens_epoch();
        assert!(cache.seed_daily_tokens("ws-c", "2027-01-01", 300, d2));
        // ws-b was LRU and should have been evicted.
        assert_eq!(cache.get_daily_tokens("ws-b", "2027-01-01").1, None);
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-01").1, Some(125));
        assert_eq!(cache.get_daily_tokens("ws-c", "2027-01-01").1, Some(300));

        // Day rollover misses and drops old bucket on write.
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-02").1, None);
        cache.add_daily_tokens("ws-a", "2027-01-02", 10);
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-01").1, None);
        assert_eq!(cache.get_daily_tokens("ws-a", "2027-01-02").1, None);

        // Symbol count stale-fill and delta-race guard.
        assert!(cache.seed_symbol_count("ws-a", 40, s0));
        let s1 = cache.symbol_count_epoch();
        cache.invalidate_symbol_count("ws-a");
        assert!(!cache.seed_symbol_count("ws-a", 40, s1));
        assert!(!cache.set_symbol_count_after_delta("ws-a", 55, s1));
        assert_eq!(cache.get_symbol_count("ws-a").1, None);
        let s2 = cache.symbol_count_epoch();
        assert!(cache.set_symbol_count_after_delta("ws-a", 55, s2));
        assert_ne!(cache.symbol_count_epoch(), s2);
        assert_eq!(cache.get_symbol_count("ws-a").1, Some(55));
        // Older concurrent seed captured at s2 is rejected.
        assert!(!cache.seed_symbol_count("ws-a", 40, s2));
        assert_eq!(cache.get_symbol_count("ws-a").1, Some(55));

        // Reclaim Tight / Contention / Critical.
        let mut c2 = WorkspaceCounterCache::with_capacity(4);
        let cd = c2.daily_tokens_epoch();
        let cs = c2.symbol_count_epoch();
        for i in 0..4u64 {
            assert!(c2.seed_daily_tokens(&format!("w{i}"), "2027-01-01", i, cd));
            assert!(c2.seed_symbol_count(&format!("w{i}"), i * 10, cs));
        }
        assert_eq!(c2.reclaim(PressureLevel::Normal, false), 0);
        assert_eq!(c2.reclaim(PressureLevel::Tight, true), 4);
        assert_eq!(c2.daily_tokens.len(), 2);
        assert_eq!(c2.symbol_count.len(), 2);
        assert_eq!(c2.reclaim(PressureLevel::Contention, true), 2);
        assert_eq!(c2.daily_tokens.len(), 1);
        assert_eq!(c2.symbol_count.len(), 1);
        let pre_d = c2.daily_tokens_epoch();
        let pre_s = c2.symbol_count_epoch();
        assert_eq!(c2.reclaim(PressureLevel::Critical, true), 2);
        assert!(c2.daily_tokens.is_empty());
        assert!(c2.symbol_count.is_empty());
        assert_ne!(c2.daily_tokens_epoch(), pre_d);
        assert_ne!(c2.symbol_count_epoch(), pre_s);
    }
}
