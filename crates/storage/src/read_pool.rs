//! Small read-only SQLite connection pool for WAL parallel reads (`T-PERF.3.1`).
//!
//! Each reader connection is opened with `SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only=ON;`,
//! `PRAGMA busy_timeout=5000;`, and a bounded page cache (default `MIN_SQLITE_CACHE_KB` = 2 MiB)
//! so read paths can bypass the global writer mutex without exceeding memory ceilings.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::db::{DEFAULT_SQLITE_CACHE_KB, Db, DbError};

/// Default number of read-only SQLite connections kept alongside the single writer.
pub const DEFAULT_READ_POOL_SIZE: usize = 2;

/// Minimum allowed pool size.
pub const MIN_READ_POOL_SIZE: usize = 1;

/// Maximum allowed pool size (bounds file descriptors and page-cache memory).
pub const MAX_READ_POOL_SIZE: usize = 4;

/// Default page cache budget per reader connection (`2 MiB`, matches `MIN_SQLITE_CACHE_KB`).
pub const DEFAULT_READER_CACHE_KB: i64 = mcp_studio_core::resources::MIN_SQLITE_CACHE_KB;

/// Thread-safe round-robin pool of read-only SQLite WAL connections.
pub struct DbReadPool {
    readers: Vec<Mutex<Db>>,
    next: AtomicUsize,
    reader_cache_kb: i64,
}

impl DbReadPool {
    /// Open `size` (clamped to `1..=4`) read-only connections against `path`.
    /// Fails closed if any connection cannot be opened or configured.
    pub fn open(path: &Path, size: usize, cache_kb: i64) -> Result<Self, DbError> {
        let clamped_size = size.clamp(MIN_READ_POOL_SIZE, MAX_READ_POOL_SIZE);
        let floor_kb = mcp_studio_core::resources::MIN_SQLITE_CACHE_KB;
        let effective_cache_kb = cache_kb.clamp(floor_kb, DEFAULT_SQLITE_CACHE_KB);

        let mut readers = Vec::with_capacity(clamped_size);
        for _ in 0..clamped_size {
            let db = Db::open_read_only(path, effective_cache_kb)?;
            readers.push(Mutex::new(db));
        }

        Ok(Self {
            readers,
            next: AtomicUsize::new(0),
            reader_cache_kb: effective_cache_kb,
        })
    }

    /// Number of reader connections in this pool.
    pub fn len(&self) -> usize {
        self.readers.len()
    }

    /// Whether the pool has zero connections (always `false` after [`Self::open`]).
    pub fn is_empty(&self) -> bool {
        self.readers.is_empty()
    }

    /// Configured initial page cache size per reader in KiB.
    pub fn reader_cache_kb(&self) -> i64 {
        self.reader_cache_kb
    }

    /// Execute a read-only closure against the first uncontended reader connection
    /// (round-robin `try_lock`), falling back to a blocking lock on the start slot.
    pub fn with_conn<T>(&self, f: impl FnOnce(&Db) -> T) -> T {
        let len = self.readers.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if let Ok(guard) = self.readers[idx].try_lock() {
                return f(&guard);
            }
        }
        let guard = mcp_studio_core::lock(&self.readers[start]);
        f(&guard)
    }

    /// Cooperatively shrink each reader's page cache toward `target_cache_kb` (clamped to
    /// `>= MIN_SQLITE_CACHE_KB`) one connection at a time. Returns `(shrunk_count, estimated_freed_bytes)`.
    pub fn shrink_memory(&self, target_cache_kb: i64) -> (usize, u64) {
        let mut shrunk_count = 0usize;
        let mut freed_bytes = 0u64;
        for slot in &self.readers {
            let guard = mcp_studio_core::lock(slot);
            if let Ok(applied_kb) = guard.shrink_memory(target_cache_kb) {
                shrunk_count += 1;
                let reduced_kb = self.reader_cache_kb.saturating_sub(applied_kb).max(0) as u64;
                freed_bytes = freed_bytes.saturating_add(reduced_kb.saturating_mul(1024));
            }
        }
        (shrunk_count, freed_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-read-pool-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn t_perf_3_1_read_pool_rejects_writes_reads_under_wal_tx_and_shrinks_with_floor() {
        let dir = temp_dir("core");
        let db_path = dir.join("test.db");

        // Missing DB file fails closed.
        assert!(DbReadPool::open(&dir.join("missing.db"), 2, DEFAULT_READER_CACHE_KB).is_err());

        let writer = Db::open(&db_path).unwrap();
        migrate(&writer, &db_path, &dir.join("backups"), 1_796_342_400_000).unwrap();
        writer
            .exec("INSERT INTO app_meta (key, value) VALUES ('k1', 'v1');")
            .unwrap();

        let pool = DbReadPool::open(&db_path, DEFAULT_READ_POOL_SIZE, DEFAULT_READER_CACHE_KB)
            .expect("open read pool");
        assert_eq!(pool.len(), DEFAULT_READ_POOL_SIZE);
        assert_eq!(pool.reader_cache_kb(), DEFAULT_READER_CACHE_KB);

        // 1. Reader enforces SQLITE_OPEN_READ_ONLY + PRAGMA query_only=ON.
        let write_err = pool
            .with_conn(|db| db.exec("INSERT INTO app_meta (key, value) VALUES ('ro_bad', '1');"));
        assert!(write_err.is_err(), "read-only pool must reject writes");
        let create_err = pool.with_conn(|db| db.exec("CREATE TABLE ro_bad (x INTEGER);"));
        assert!(create_err.is_err(), "read-only pool must reject DDL");
        let query_only = pool.with_conn(|db| db.query_int("PRAGMA query_only;").unwrap().unwrap());
        assert_eq!(query_only, 1);

        // 2. Concurrent reads succeed against committed WAL snapshot while writer holds an open tx.
        writer.exec("BEGIN IMMEDIATE;").unwrap();
        writer
            .exec("INSERT INTO app_meta (key, value) VALUES ('uncommitted', 'hidden');")
            .unwrap();
        let val = pool.with_conn(|db| {
            db.query_str("SELECT value FROM app_meta WHERE key = 'k1';")
                .unwrap()
        });
        let hidden = pool.with_conn(|db| {
            db.query_str("SELECT value FROM app_meta WHERE key = 'uncommitted';")
                .unwrap()
        });
        assert_eq!(val.as_deref(), Some("v1"));
        assert_eq!(hidden, None);
        writer.exec("ROLLBACK;").unwrap();

        // 3. shrink_memory runs cleanly on read-only connections and clamps to >= MIN_SQLITE_CACHE_KB.
        let (shrunk, freed) = pool.shrink_memory(0);
        assert_eq!(shrunk, DEFAULT_READ_POOL_SIZE);
        assert_eq!(
            freed, 0,
            "reader already at 2 MiB floor should not report inflated freed_bytes"
        );
        for slot in &pool.readers {
            let guard = slot.lock().unwrap();
            assert_eq!(
                guard.query_int("PRAGMA cache_size;").unwrap().unwrap(),
                -mcp_studio_core::resources::MIN_SQLITE_CACHE_KB
            );
        }

        // Larger reader cache reports accurate reduced bytes when shrunk.
        let big_pool = DbReadPool::open(&db_path, 2, 4_096).unwrap();
        let (shrunk_big, freed_big) = big_pool.shrink_memory(2_048);
        assert_eq!(shrunk_big, 2);
        assert_eq!(freed_big, 2 * 2_048 * 1024);

        std::fs::remove_dir_all(&dir).ok();
    }
}
