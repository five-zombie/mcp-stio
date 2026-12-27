//! Bounded in-memory TTL + LRU cache for GitHub Releases and Compare API results (`T-45.3`).
//!
//! Aligned with `D48` / `ResourceGovernor`:
//! - Hard caps on total estimated bytes (`4 MiB`) and entry counts (`32` pages / `32` compares).
//! - Expired entries are flagged `stale = true` rather than dropped outright so callers can
//!   surface the last known metadata with a warning during GitHub rate-limit windows.
//! - Manual refresh requests are gated by a 30-second cooldown to protect the unauthenticated
//!   GitHub API quota.

use std::collections::HashMap;
use std::hash::Hash;

use super::{GitHubCompareResponse, GitHubRelease, RateLimitInfo};

/// Default TTL for cached release status, pages, and compare responses (15 minutes).
pub const DEFAULT_CACHE_TTL_MS: i64 = 15 * 60 * 1000;

/// Minimum interval between forced manual refresh requests (30 seconds).
pub const DEFAULT_REFRESH_COOLDOWN_MS: i64 = 30 * 1000;

/// Hard memory budget across release-page and compare LRU caches (4 MiB).
pub const MAX_CACHE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum cached `/releases` pages.
pub const MAX_RELEASE_PAGE_ENTRIES: usize = 32;

/// Maximum cached `/compare` responses.
pub const MAX_COMPARE_ENTRIES: usize = 32;

/// Cache read result exposing freshness metadata to CLI and Dashboard callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheLookup<T> {
    pub value: T,
    pub checked_at_ms: i64,
    pub stale: bool,
}

#[derive(Debug, Clone)]
struct TimedEntry<V> {
    value: V,
    checked_at_ms: i64,
    size_bytes: usize,
    seq: u64,
}

struct TimedLru<K, V> {
    map: HashMap<K, TimedEntry<V>>,
    used_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    seq: u64,
}

impl<K: Clone + Eq + Hash, V: Clone> TimedLru<K, V> {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            used_bytes: 0,
            max_bytes,
            max_entries,
            seq: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn get(&mut self, key: &K, now_ms: i64, ttl_ms: i64) -> Option<CacheLookup<V>> {
        let next = self.next_seq();
        let entry = self.map.get_mut(key)?;
        entry.seq = next;
        let age = now_ms.saturating_sub(entry.checked_at_ms);
        Some(CacheLookup {
            value: entry.value.clone(),
            checked_at_ms: entry.checked_at_ms,
            stale: age >= ttl_ms,
        })
    }

    fn insert(&mut self, key: K, value: V, size_bytes: usize, checked_at_ms: i64) {
        if size_bytes > self.max_bytes || self.max_entries == 0 {
            return;
        }
        if let Some(old) = self.map.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.size_bytes);
        }
        while self.map.len() >= self.max_entries
            || self.used_bytes.saturating_add(size_bytes) > self.max_bytes
        {
            let Some(oldest_key) = self
                .map
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(evicted) = self.map.remove(&oldest_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.size_bytes);
            }
        }
        let next = self.next_seq();
        self.used_bytes = self.used_bytes.saturating_add(size_bytes);
        self.map.insert(
            key,
            TimedEntry {
                value,
                checked_at_ms,
                size_bytes,
                seq: next,
            },
        );
    }

    fn clear(&mut self) {
        self.map.clear();
        self.used_bytes = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReleasePageKey {
    repo: String,
    per_page: u8,
    page: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CompareKey {
    repo: String,
    from_ref: String,
    to_ref: String,
    include_files: bool,
}

/// Bounded in-memory cache holding release status, pages, compares, and rate-limit state.
pub struct UpdaterCache {
    ttl_ms: i64,
    cooldown_ms: i64,
    status_stable: Option<(String, GitHubRelease, i64)>,
    status_pre: Option<(String, GitHubRelease, i64)>,
    release_pages: TimedLru<ReleasePageKey, Vec<GitHubRelease>>,
    compares: TimedLru<CompareKey, GitHubCompareResponse>,
    last_rate_limit: Option<(RateLimitInfo, i64)>,
    last_manual_check_ms: Option<i64>,
}

impl Default for UpdaterCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL_MS, DEFAULT_REFRESH_COOLDOWN_MS)
    }
}

impl UpdaterCache {
    /// Construct a cache with custom TTL and manual refresh cooldown, splitting the
    /// `MAX_CACHE_BYTES` budget evenly across release pages and compare responses.
    pub fn new(ttl_ms: i64, cooldown_ms: i64) -> Self {
        let half_budget = MAX_CACHE_BYTES / 2;
        Self {
            ttl_ms: ttl_ms.max(0),
            cooldown_ms: cooldown_ms.max(0),
            status_stable: None,
            status_pre: None,
            release_pages: TimedLru::new(half_budget, MAX_RELEASE_PAGE_ENTRIES),
            compares: TimedLru::new(half_budget, MAX_COMPARE_ENTRIES),
            last_rate_limit: None,
            last_manual_check_ms: None,
        }
    }

    /// Look up cached latest release metadata for `repo` and channel.
    pub fn get_latest(
        &self,
        repo: &str,
        include_prerelease: bool,
        now_ms: i64,
    ) -> Option<CacheLookup<GitHubRelease>> {
        let slot = if include_prerelease {
            self.status_pre.as_ref()
        } else {
            self.status_stable.as_ref()
        };
        let (cached_repo, release, checked_at_ms) = slot?;
        if cached_repo != repo {
            return None;
        }
        let age = now_ms.saturating_sub(*checked_at_ms);
        Some(CacheLookup {
            value: release.clone(),
            checked_at_ms: *checked_at_ms,
            stale: age >= self.ttl_ms,
        })
    }

    /// Store latest release metadata and clear any prior rate-limit notice.
    pub fn put_latest(
        &mut self,
        repo: &str,
        include_prerelease: bool,
        release: GitHubRelease,
        now_ms: i64,
    ) {
        let entry = (repo.to_string(), release, now_ms);
        if include_prerelease {
            self.status_pre = Some(entry);
        } else {
            self.status_stable = Some(entry);
        }
        self.last_rate_limit = None;
    }

    /// Look up a cached `/releases` page.
    pub fn get_release_page(
        &mut self,
        repo: &str,
        per_page: u8,
        page: u32,
        now_ms: i64,
    ) -> Option<CacheLookup<Vec<GitHubRelease>>> {
        let key = ReleasePageKey {
            repo: repo.to_string(),
            per_page,
            page,
        };
        self.release_pages.get(&key, now_ms, self.ttl_ms)
    }

    /// Insert a `/releases` page if its estimated size fits within the LRU budget.
    pub fn put_release_page(
        &mut self,
        repo: &str,
        per_page: u8,
        page: u32,
        releases: Vec<GitHubRelease>,
        now_ms: i64,
    ) {
        let key = ReleasePageKey {
            repo: repo.to_string(),
            per_page,
            page,
        };
        let size = releases.iter().map(estimate_release_bytes).sum();
        self.release_pages.insert(key, releases, size, now_ms);
        self.last_rate_limit = None;
    }

    /// Look up a cached `/compare/<from>...<to>` response.
    pub fn get_compare(
        &mut self,
        repo: &str,
        from_ref: &str,
        to_ref: &str,
        include_files: bool,
        now_ms: i64,
    ) -> Option<CacheLookup<GitHubCompareResponse>> {
        let key = CompareKey {
            repo: repo.to_string(),
            from_ref: from_ref.to_string(),
            to_ref: to_ref.to_string(),
            include_files,
        };
        self.compares.get(&key, now_ms, self.ttl_ms)
    }

    /// Insert a `/compare` response if its estimated size fits within the LRU budget.
    pub fn put_compare(
        &mut self,
        repo: &str,
        from_ref: &str,
        to_ref: &str,
        include_files: bool,
        compare: GitHubCompareResponse,
        now_ms: i64,
    ) {
        let key = CompareKey {
            repo: repo.to_string(),
            from_ref: from_ref.to_string(),
            to_ref: to_ref.to_string(),
            include_files,
        };
        let size = estimate_compare_bytes(&compare);
        self.compares.insert(key, compare, size, now_ms);
        self.last_rate_limit = None;
    }

    /// Record an upstream rate-limit response for surfacing in Dashboard status.
    pub fn record_rate_limit(&mut self, info: RateLimitInfo, now_ms: i64) {
        self.last_rate_limit = Some((info, now_ms));
    }

    /// Return active rate-limit state if its retry window has not elapsed yet.
    pub fn active_rate_limit(&self, now_ms: i64) -> Option<&RateLimitInfo> {
        let (info, recorded_ms) = self.last_rate_limit.as_ref()?;
        let now_secs = (now_ms.max(0) as u64) / 1000;
        let recorded_secs = (*recorded_ms).max(0) as u64 / 1000;
        let window_secs = info
            .effective_retry_after_secs(recorded_secs)
            .unwrap_or(60)
            .clamp(1, 3_600);
        if now_secs < recorded_secs.saturating_add(window_secs) {
            Some(info)
        } else {
            None
        }
    }

    /// Enforce the manual refresh anti-spam cooldown (`30s` by default).
    pub fn check_refresh_cooldown(&self, now_ms: i64) -> Result<(), u64> {
        let Some(last) = self.last_manual_check_ms else {
            return Ok(());
        };
        let elapsed = now_ms.saturating_sub(last);
        if elapsed < self.cooldown_ms {
            let remaining = self.cooldown_ms.saturating_sub(elapsed).max(1) as u64;
            return Err(remaining);
        }
        Ok(())
    }

    /// Record the timestamp of a manual refresh invocation.
    pub fn record_manual_check(&mut self, now_ms: i64) {
        self.last_manual_check_ms = Some(now_ms);
    }

    /// Clear cached release status and pages before a forced refresh while preserving
    /// cooldown tracking and rate-limit observability.
    pub fn clear_for_refresh(&mut self) {
        self.status_stable = None;
        self.status_pre = None;
        self.release_pages.clear();
    }

    /// Total estimated bytes held inside release-page and compare LRU caches.
    pub fn used_bytes(&self) -> usize {
        self.release_pages
            .used_bytes
            .saturating_add(self.compares.used_bytes)
    }
}

fn estimate_release_bytes(rel: &GitHubRelease) -> usize {
    let base = rel.tag_name.len()
        + rel.name.len()
        + rel.body.len()
        + rel.published_at.len()
        + rel.html_url.len()
        + 128;
    let assets: usize = rel
        .assets
        .iter()
        .map(|a| a.name.len() + a.browser_download_url.len() + a.content_type.len() + 48)
        .sum();
    base.saturating_add(assets)
}

fn estimate_compare_bytes(cmp: &GitHubCompareResponse) -> usize {
    let base = cmp.status.len() + cmp.html_url.len() + 96;
    let commits: usize = cmp
        .commits
        .iter()
        .map(|c| {
            c.sha.len()
                + c.short_sha.len()
                + c.message.len()
                + c.author.len()
                + c.date.len()
                + c.html_url.len()
                + 64
        })
        .sum();
    let files: usize = cmp
        .files
        .iter()
        .map(|f| f.filename.len() + f.status.len() + 64)
        .sum();
    base.saturating_add(commits).saturating_add(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_release(tag: &str, body_len: usize) -> GitHubRelease {
        GitHubRelease {
            tag_name: tag.to_string(),
            name: format!("Release {tag}"),
            body: "x".repeat(body_len),
            prerelease: tag.contains('-'),
            draft: false,
            published_at: "2026-12-27T00:00:00Z".to_string(),
            html_url: format!("https://github.com/five-zombie/mcp-stio/releases/tag/{tag}"),
            assets: Vec::new(),
        }
    }

    #[test]
    fn ttl_staleness_and_repo_isolation() {
        let mut cache = UpdaterCache::new(10_000, 5_000);
        cache.put_latest(
            "five-zombie/mcp-stio",
            false,
            sample_release("v0.3.0", 16),
            1_000,
        );

        let fresh = cache
            .get_latest("five-zombie/mcp-stio", false, 5_000)
            .unwrap();
        assert!(!fresh.stale);
        assert_eq!(fresh.value.tag_name, "v0.3.0");

        let stale = cache
            .get_latest("five-zombie/mcp-stio", false, 11_000)
            .unwrap();
        assert!(stale.stale);
        assert_eq!(stale.checked_at_ms, 1_000);

        assert!(cache.get_latest("other/repo", false, 5_000).is_none());
        assert!(
            cache
                .get_latest("five-zombie/mcp-stio", true, 5_000)
                .is_none()
        );
    }

    #[test]
    fn lru_evicts_oldest_entries_when_byte_or_count_budget_fills() {
        let mut cache = UpdaterCache::new(60_000, 30_000);
        cache.put_release_page("r/a", 10, 1, vec![sample_release("v1.0.0", 900_000)], 100);
        cache.put_release_page("r/a", 10, 2, vec![sample_release("v1.0.1", 900_000)], 200);
        assert!(cache.get_release_page("r/a", 10, 1, 250).is_some());
        cache.put_release_page("r/a", 10, 3, vec![sample_release("v1.0.2", 900_000)], 300);

        assert!(cache.get_release_page("r/a", 10, 1, 350).is_some());
        assert!(cache.get_release_page("r/a", 10, 2, 350).is_none());
        assert!(cache.get_release_page("r/a", 10, 3, 350).is_some());
        assert!(cache.used_bytes() <= MAX_CACHE_BYTES);

        for page in 1..=40u32 {
            cache.put_release_page("r/b", 10, page, vec![sample_release("v0.1.0", 4)], 1_000);
        }
        assert!(cache.get_release_page("r/b", 10, 1, 1_100).is_none());
        assert!(cache.get_release_page("r/b", 10, 40, 1_100).is_some());
    }

    #[test]
    fn cooldown_and_rate_limit_window_behavior() {
        let mut cache = UpdaterCache::new(60_000, 30_000);
        assert!(cache.check_refresh_cooldown(10_000).is_ok());
        cache.record_manual_check(10_000);
        assert_eq!(cache.check_refresh_cooldown(25_000), Err(15_000));
        assert!(cache.check_refresh_cooldown(40_000).is_ok());

        cache.record_rate_limit(
            RateLimitInfo {
                status: 429,
                remaining: Some(0),
                reset_at_secs: None,
                retry_after_secs: Some(60),
                message: "rate limited".to_string(),
            },
            100_000,
        );
        assert!(cache.active_rate_limit(130_000).is_some());
        assert!(cache.active_rate_limit(161_000).is_none());

        cache.clear_for_refresh();
        assert!(cache.active_rate_limit(130_000).is_some());
        cache.put_latest(
            "five-zombie/mcp-stio",
            false,
            sample_release("v0.3.1", 8),
            135_000,
        );
        assert!(cache.active_rate_limit(136_000).is_none());
    }
}
