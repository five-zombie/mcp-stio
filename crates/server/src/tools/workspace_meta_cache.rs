//! Bounded per-workspace metadata cache with synchronous invalidation (`T-PERF.2.2`).
//!
//! Stores read-mostly workspace configuration slices lazily under `ToolRuntime` so hot
//! `POST /mcp`, CORS, OAuth challenge, and quota checks avoid repeated SQLite reads while
//! keeping `self.db` and cache locks strictly non-nested. Every mutation path must call
//! [`ToolRuntime::invalidate_workspace_meta`] (or [`ToolRuntime::invalidate_all_workspace_meta`])
//! synchronously after its SQLite write commits.

use std::collections::HashMap;
use std::sync::Arc;

use mcp_studio_core::cors::CorsConfig;
use mcp_studio_core::policy::WorkspaceQuotaConfig;
use mcp_studio_core::resources::PressureLevel;
use mcp_studio_storage::auth::AuthMethodConfig;
use mcp_studio_storage::tunnels::TunnelConfig;
use mcp_studio_storage::workspaces::Workspace;

use super::ToolRuntime;

/// Maximum workspace entries kept in [`WorkspaceMetaCache`] before LRU eviction.
pub const MAX_WORKSPACE_META_ENTRIES: usize = 256;

/// Key/value header pairs parsed from `response_headers_json`.
pub type HeaderPairs = Vec<(String, String)>;

/// Error returned when loading or parsing a cached workspace metadata slice fails closed.
#[derive(Debug, Clone)]
pub enum WorkspaceMetaError {
    Db(String),
    InvalidJson { field: &'static str, detail: String },
}

#[derive(Default)]
struct WorkspaceMetaEntry {
    workspace: Option<Arc<Workspace>>,
    cors_cfg: Option<Arc<CorsConfig>>,
    require_headers: Option<Arc<Vec<String>>>,
    response_headers: Option<Arc<HeaderPairs>>,
    tunnel_cfg: Option<Arc<Option<TunnelConfig>>>,
    public_urls: Option<Arc<Vec<String>>>,
    auth_methods: Option<Arc<Vec<AuthMethodConfig>>>,
    quotas: Option<Arc<WorkspaceQuotaConfig>>,
    last_access_seq: u64,
}

/// Bounded LRU cache for workspace configuration metadata (`T-PERF.2.2`).
///
/// An invalidation epoch guards every out-of-lock SQLite load so a slow read that raced
/// with a mutation + invalidation never repopulates stale data.
pub struct WorkspaceMetaCache {
    entries: HashMap<String, WorkspaceMetaEntry>,
    max_entries: usize,
    access_seq: u64,
    epoch: u64,
}

impl Default for WorkspaceMetaCache {
    fn default() -> Self {
        Self::with_capacity(MAX_WORKSPACE_META_ENTRIES)
    }
}

impl WorkspaceMetaCache {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            access_seq: 0,
            epoch: 0,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn invalidate(&mut self, workspace_id: &str) {
        self.epoch = self.epoch.wrapping_add(1);
        self.entries.remove(workspace_id);
    }

    pub fn invalidate_all(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.entries.clear();
    }

    /// Cooperatively shrink cached metadata under memory pressure (`D48`).
    pub fn reclaim(&mut self, level: PressureLevel, allow_shrink: bool) -> usize {
        if level == PressureLevel::Normal {
            return 0;
        }
        let before = self.entries.len();
        if level == PressureLevel::Critical {
            self.epoch = self.epoch.wrapping_add(1);
            self.entries.clear();
            if allow_shrink && before > 0 {
                self.entries.shrink_to_fit();
            }
            return before;
        }
        let cap = match level {
            PressureLevel::Tight => (self.max_entries / 2).max(1),
            PressureLevel::Contention => (self.max_entries / 4).max(1),
            PressureLevel::Normal | PressureLevel::Critical => self.max_entries,
        };
        while self.entries.len() > cap {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = oldest {
                self.entries.remove(&evict_key);
            } else {
                break;
            }
        }
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            self.epoch = self.epoch.wrapping_add(1);
            if allow_shrink {
                self.entries.shrink_to_fit();
            }
        }
        removed
    }

    fn touch_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn ensure_capacity_for_insert(&mut self, workspace_id: &str) {
        if self.entries.contains_key(workspace_id) {
            return;
        }
        while self.entries.len() >= self.max_entries {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = oldest {
                self.entries.remove(&evict_key);
            } else {
                break;
            }
        }
    }

    fn get_slice<T: Clone>(
        &mut self,
        workspace_id: &str,
        pick: impl FnOnce(&WorkspaceMetaEntry) -> Option<&T>,
    ) -> (u64, Option<T>) {
        let epoch = self.epoch;
        let Some(entry) = self.entries.get_mut(workspace_id) else {
            return (epoch, None);
        };
        let Some(val) = pick(entry).cloned() else {
            return (epoch, None);
        };
        self.access_seq = self.access_seq.wrapping_add(1);
        entry.last_access_seq = self.access_seq;
        (epoch, Some(val))
    }

    fn store_slice<T>(
        &mut self,
        workspace_id: &str,
        observed_epoch: u64,
        val: T,
        put: impl FnOnce(&mut WorkspaceMetaEntry, T),
    ) -> bool {
        if self.epoch != observed_epoch {
            return false;
        }
        self.ensure_capacity_for_insert(workspace_id);
        let seq = self.touch_seq();
        let entry = self.entries.entry(workspace_id.to_string()).or_default();
        put(entry, val);
        entry.last_access_seq = seq;
        true
    }
}

impl ToolRuntime {
    /// Synchronously drop cached metadata for a single workspace after a committed mutation.
    pub fn invalidate_workspace_meta(&self, workspace_id: &str) {
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.invalidate(workspace_id);
    }

    /// Synchronously drop cached metadata for every workspace (e.g., replication apply).
    pub fn invalidate_all_workspace_meta(&self) {
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.invalidate_all();
    }

    fn cached_workspace_with_epoch(
        &self,
        workspace_id: &str,
    ) -> Result<(u64, Option<Arc<Workspace>>), String> {
        let observed_epoch = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.workspace.as_ref());
            if let Some(ws) = hit {
                return Ok((epoch, Some(ws)));
            }
            epoch
        };
        let loaded = {
            let db = crate::timing::lock_db_timed(&self.db);
            mcp_studio_storage::workspaces::get(db.conn(), workspace_id)
                .map_err(|e| e.to_string())?
        };
        let Some(ws) = loaded else {
            // Do not cache missing workspaces so concurrent creation is visible immediately.
            return Ok((observed_epoch, None));
        };
        let arc_ws = Arc::new(ws);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(workspace_id, observed_epoch, Arc::clone(&arc_ws), |e, v| {
            e.workspace = Some(v);
        });
        Ok((observed_epoch, Some(arc_ws)))
    }

    /// Load workspace config row from cache or SQLite (never caches `None` or errors).
    pub fn cached_workspace(&self, workspace_id: &str) -> Result<Option<Arc<Workspace>>, String> {
        self.cached_workspace_with_epoch(workspace_id)
            .map(|(_, ws)| ws)
    }

    /// Load parsed workspace CORS config from cache or `workspace.cors_json`.
    pub fn cached_cors_config(
        &self,
        workspace_id: &str,
    ) -> Result<Option<Arc<CorsConfig>>, WorkspaceMetaError> {
        let existing_ws = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.cors_cfg.as_ref());
            if let Some(cfg) = hit {
                return Ok(Some(cfg));
            }
            cache
                .get_slice(workspace_id, |e| e.workspace.as_ref())
                .1
                .map(|ws| (epoch, ws))
        };
        let (observed_epoch, ws) = match existing_ws {
            Some(pair) => pair,
            None => match self
                .cached_workspace_with_epoch(workspace_id)
                .map_err(WorkspaceMetaError::Db)?
            {
                (epoch, Some(ws)) => (epoch, ws),
                (_, None) => return Ok(None),
            },
        };
        let parsed: CorsConfig =
            serde_json::from_str(&ws.cors_json).map_err(|err| WorkspaceMetaError::InvalidJson {
                field: "cors_json",
                detail: err.to_string(),
            })?;
        let arc_cfg = Arc::new(parsed);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(
            workspace_id,
            observed_epoch,
            Arc::clone(&arc_cfg),
            |e, v| {
                e.cors_cfg = Some(v);
            },
        );
        Ok(Some(arc_cfg))
    }

    /// Load parsed `require_headers_json` from cache or workspace config.
    pub fn cached_require_headers(
        &self,
        workspace_id: &str,
    ) -> Result<Option<Arc<Vec<String>>>, WorkspaceMetaError> {
        let existing_ws = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.require_headers.as_ref());
            if let Some(req) = hit {
                return Ok(Some(req));
            }
            cache
                .get_slice(workspace_id, |e| e.workspace.as_ref())
                .1
                .map(|ws| (epoch, ws))
        };
        let (observed_epoch, ws) = match existing_ws {
            Some(pair) => pair,
            None => match self
                .cached_workspace_with_epoch(workspace_id)
                .map_err(WorkspaceMetaError::Db)?
            {
                (epoch, Some(ws)) => (epoch, ws),
                (_, None) => return Ok(None),
            },
        };
        let parsed: Vec<String> =
            serde_json::from_str(&ws.require_headers_json).map_err(|err| {
                WorkspaceMetaError::InvalidJson {
                    field: "require_headers_json",
                    detail: err.to_string(),
                }
            })?;
        let arc_req = Arc::new(parsed);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(
            workspace_id,
            observed_epoch,
            Arc::clone(&arc_req),
            |e, v| {
                e.require_headers = Some(v);
            },
        );
        Ok(Some(arc_req))
    }

    /// Load parsed `response_headers_json` from cache or workspace config.
    pub fn cached_response_headers(
        &self,
        workspace_id: &str,
    ) -> Result<Option<Arc<HeaderPairs>>, WorkspaceMetaError> {
        let existing_ws = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.response_headers.as_ref());
            if let Some(resp) = hit {
                return Ok(Some(resp));
            }
            cache
                .get_slice(workspace_id, |e| e.workspace.as_ref())
                .1
                .map(|ws| (epoch, ws))
        };
        let (observed_epoch, ws) = match existing_ws {
            Some(pair) => pair,
            None => match self
                .cached_workspace_with_epoch(workspace_id)
                .map_err(WorkspaceMetaError::Db)?
            {
                (epoch, Some(ws)) => (epoch, ws),
                (_, None) => return Ok(None),
            },
        };
        let parsed: Vec<(String, String)> =
            serde_json::from_str::<HashMap<String, String>>(&ws.response_headers_json)
                .map_err(|err| WorkspaceMetaError::InvalidJson {
                    field: "response_headers_json",
                    detail: err.to_string(),
                })?
                .into_iter()
                .collect();
        let arc_resp = Arc::new(parsed);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(
            workspace_id,
            observed_epoch,
            Arc::clone(&arc_resp),
            |e, v| {
                e.response_headers = Some(v);
            },
        );
        Ok(Some(arc_resp))
    }

    /// Load workspace tunnel config (`Some(None)` is cached because tunnel mutations invalidate).
    pub fn cached_tunnel_config(
        &self,
        workspace_id: &str,
    ) -> Result<Arc<Option<TunnelConfig>>, String> {
        let observed_epoch = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.tunnel_cfg.as_ref());
            if let Some(cfg) = hit {
                return Ok(cfg);
            }
            epoch
        };
        let loaded = {
            let db = crate::timing::lock_db_timed(&self.db);
            mcp_studio_storage::tunnels::get_config(db.conn(), workspace_id)
                .map_err(|e| e.to_string())?
        };
        let arc_cfg = Arc::new(loaded);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(
            workspace_id,
            observed_epoch,
            Arc::clone(&arc_cfg),
            |e, v| {
                e.tunnel_cfg = Some(v);
            },
        );
        Ok(arc_cfg)
    }

    /// Load active public URLs for workspace CORS evaluation.
    pub fn cached_public_urls(&self, workspace_id: &str) -> Result<Arc<Vec<String>>, String> {
        let observed_epoch = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.public_urls.as_ref());
            if let Some(urls) = hit {
                return Ok(urls);
            }
            epoch
        };
        let loaded = {
            let db = crate::timing::lock_db_timed(&self.db);
            mcp_studio_storage::tunnels::list_active_public_urls(db.conn(), workspace_id)
                .map_err(|e| e.to_string())?
        };
        let arc_urls = Arc::new(loaded);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(
            workspace_id,
            observed_epoch,
            Arc::clone(&arc_urls),
            |e, v| {
                e.public_urls = Some(v);
            },
        );
        Ok(arc_urls)
    }

    /// Load workspace Multi-Auth methods (`verify_token` remains uncached in SQLite).
    pub fn cached_auth_methods(
        &self,
        workspace_id: &str,
    ) -> Result<Arc<Vec<AuthMethodConfig>>, String> {
        let observed_epoch = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.auth_methods.as_ref());
            if let Some(methods) = hit {
                return Ok(methods);
            }
            epoch
        };
        let loaded = {
            let db = crate::timing::lock_db_timed(&self.db);
            mcp_studio_storage::auth::list_auth_methods(db.conn(), workspace_id)
                .map_err(|e| e.to_string())?
        };
        let arc_methods = Arc::new(loaded);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(
            workspace_id,
            observed_epoch,
            Arc::clone(&arc_methods),
            |e, v| {
                e.auth_methods = Some(v);
            },
        );
        Ok(arc_methods)
    }

    /// Load workspace quota config from cache or SQLite (errors are never cached).
    pub fn cached_quotas(&self, workspace_id: &str) -> Result<Arc<WorkspaceQuotaConfig>, String> {
        let observed_epoch = {
            let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
            let (epoch, hit) = cache.get_slice(workspace_id, |e| e.quotas.as_ref());
            if let Some(q) = hit {
                return Ok(q);
            }
            epoch
        };
        let loaded = {
            let db = crate::timing::lock_db_timed(&self.db);
            mcp_studio_storage::workspaces::get_quotas(db.conn(), workspace_id)
                .map_err(|e| e.to_string())?
        };
        let arc_q = Arc::new(loaded);
        let mut cache = mcp_studio_core::lock(&self.workspace_meta_cache);
        cache.store_slice(workspace_id, observed_epoch, Arc::clone(&arc_q), |e, v| {
            e.quotas = Some(v);
        });
        Ok(arc_q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_perf_2_2_cache_isolation_lru_reclaim_and_stale_fill_guard() {
        let mut cache = WorkspaceMetaCache::with_capacity(2);
        let e0 = cache.epoch();
        let q_a = Arc::new(WorkspaceQuotaConfig {
            max_daily_tokens: 111,
            ..Default::default()
        });
        let q_b = Arc::new(WorkspaceQuotaConfig {
            max_daily_tokens: 222,
            ..Default::default()
        });
        let q_c = Arc::new(WorkspaceQuotaConfig {
            max_daily_tokens: 333,
            ..Default::default()
        });

        assert!(cache.store_slice("ws-a", e0, Arc::clone(&q_a), |e, v| e.quotas = Some(v)));
        assert!(cache.store_slice("ws-b", e0, Arc::clone(&q_b), |e, v| e.quotas = Some(v)));

        // Touch ws-a so ws-b becomes LRU before inserting ws-c.
        assert_eq!(
            cache
                .get_slice("ws-a", |e| e.quotas.as_ref())
                .1
                .unwrap()
                .max_daily_tokens,
            111
        );
        assert!(cache.store_slice("ws-c", e0, Arc::clone(&q_c), |e, v| e.quotas = Some(v)));
        assert!(cache.get_slice("ws-b", |e| e.quotas.as_ref()).1.is_none());
        assert!(cache.get_slice("ws-a", |e| e.quotas.as_ref()).1.is_some());
        assert!(cache.get_slice("ws-c", |e| e.quotas.as_ref()).1.is_some());

        // Stale fill captured before invalidate must be rejected.
        let stale_epoch = cache.epoch();
        cache.invalidate("ws-a");
        assert!(cache.epoch() != stale_epoch);
        assert!(!cache.store_slice("ws-a", stale_epoch, q_a, |e, v| e.quotas = Some(v)));
        assert!(cache.get_slice("ws-a", |e| e.quotas.as_ref()).1.is_none());

        // Reclaim Tight caps to max_entries / 2 (1), Contention to 1, Critical clears all.
        let mut c2 = WorkspaceMetaCache::with_capacity(4);
        let ce = c2.epoch();
        for i in 0..4u64 {
            assert!(c2.store_slice(
                &format!("w{i}"),
                ce,
                Arc::new(WorkspaceQuotaConfig {
                    max_daily_tokens: i,
                    ..Default::default()
                }),
                |e, v| e.quotas = Some(v),
            ));
        }
        assert_eq!(c2.reclaim(PressureLevel::Normal, false), 0);
        assert_eq!(c2.reclaim(PressureLevel::Tight, true), 2);
        assert_eq!(c2.entries.len(), 2);
        assert_eq!(c2.reclaim(PressureLevel::Contention, true), 1);
        assert_eq!(c2.entries.len(), 1);
        let pre_crit_epoch = c2.epoch();
        assert_eq!(c2.reclaim(PressureLevel::Critical, true), 1);
        assert!(c2.entries.is_empty());
        assert_ne!(c2.epoch(), pre_crit_epoch);
    }
}
