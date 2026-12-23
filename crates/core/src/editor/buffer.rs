//! Per-ticket virtual buffer + append-only delta journal on SSD (D18, T-2.2).
//!
//! Model: each ticket has an isolated buffer. A patch is expressed as a
//! byte-range replacement `[start, end)` against the file's **current** contents,
//! applied in order. RAM contents = the result of applying all ops to the trunk; on
//! disk only the `base` (trunk version hash) + delta ops are stored — there is no
//! second source of truth (the trunk remains the project file).
//!
//! Durability: each op is appended + flushed to `<root>/<workspace>/<ticket>.journal`;
//! `checkpoint` performs `fsync`. Idle/over-budget buffers are evicted from RAM
//! (contents released) but remain logically alive; the next access reloads from
//! trunk + journal. A `pin`ned buffer (quiesce, F2c) is never evicted.
//! After a successful commit, the caller `discard`s to drop the buffer + journal.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};

pub const DEFAULT_RAM_BUDGET_MB: u64 = 256;
pub const DEFAULT_IDLE_EVICT_SECS: u64 = 600;

#[derive(Debug, Clone)]
pub struct BufferConfig {
    pub ram_budget_bytes: u64,
    pub idle_evict_after: Duration,
}

impl Default for BufferConfig {
    fn default() -> Self {
        BufferConfig {
            ram_budget_bytes: DEFAULT_RAM_BUDGET_MB * 1024 * 1024,
            idle_evict_after: Duration::from_secs(DEFAULT_IDLE_EVICT_SECS),
        }
    }
}

#[derive(Debug)]
pub enum BufferError {
    Io(String),
    CorruptJournal(String),
    TrunkChanged {
        path: String,
    },
    TrunkMissing {
        path: String,
    },
    UnknownTicket(String),
    UnknownPath {
        ticket: String,
        path: String,
    },
    BadRange {
        start: usize,
        end: usize,
        len: usize,
    },
    Evicted {
        ticket: String,
    },
    InvalidTicket(String),
    /// Branch id is already in use (a branch does not overwrite an existing buffer).
    BranchExists(String),
}

impl std::fmt::Display for BufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BufferError::Io(m) => write!(f, "buffer I/O: {m}"),
            BufferError::CorruptJournal(m) => write!(f, "corrupt journal: {m}"),
            BufferError::TrunkChanged { path } => {
                write!(
                    f,
                    "trunk changed for '{path}'; journal is based on a different version"
                )
            }
            BufferError::TrunkMissing { path } => write!(f, "trunk '{path}' not found"),
            BufferError::UnknownTicket(t) => write!(f, "buffer for ticket '{t}' does not exist"),
            BufferError::UnknownPath { ticket, path } => {
                write!(f, "file '{path}' is not open in ticket '{ticket}' buffer")
            }
            BufferError::BadRange { start, end, len } => {
                write!(f, "range [{start},{end}) is invalid for length {len}")
            }
            BufferError::Evicted { ticket } => {
                write!(
                    f,
                    "ticket '{ticket}' buffer was evicted; call open/reload first"
                )
            }
            BufferError::InvalidTicket(t) => write!(f, "invalid ticket id '{t}'"),
            BufferError::BranchExists(t) => write!(f, "buffer branch '{t}' already exists"),
        }
    }
}

impl std::error::Error for BufferError {}

/// Trunk content source (base project file version) for buffer reconstruction.
pub trait TrunkSource {
    fn read(&self, path: &str) -> Option<Vec<u8>>;
}

/// In-memory trunk source for tests.
#[derive(Debug, Default)]
pub struct MapTrunk(pub BTreeMap<String, Vec<u8>>);

impl MapTrunk {
    pub fn new() -> Self {
        MapTrunk(BTreeMap::new())
    }

    pub fn insert(&mut self, path: &str, content: &[u8]) {
        self.0.insert(path.to_string(), content.to_vec());
    }
}

impl TrunkSource for MapTrunk {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.0.get(path).cloned()
    }
}

/// Trunk source from a project directory. Path traversal is rejected (not absolute
/// and no `..` components).
#[derive(Debug)]
pub struct DirTrunk {
    pub root: PathBuf,
}

impl DirTrunk {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        DirTrunk { root: root.into() }
    }
}

impl TrunkSource for DirTrunk {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        let rel = safe_relative(path)?;
        std::fs::read(self.root.join(rel)).ok()
    }
}

pub fn safe_relative(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn io_err(e: std::io::Error) -> BufferError {
    BufferError::Io(e.to_string())
}

#[derive(Debug, Clone)]
struct Op {
    seq: u64,
    start: usize,
    end: usize,
    replacement: String,
}

#[derive(Debug)]
struct FileBuffer {
    trunk_hash: String,
    /// `None` = evicted from RAM (content lives in trunk + journal).
    ///
    /// Delta ops are **not** mirrored in RAM: the on-disk journal is the sole
    /// delta source (avoids a double representation; evict truly releases
    /// memory). `next_seq` is kept so op numbering continues. `Arc` so
    /// a copy-on-write branch can share content until the first patch (T-2.5).
    content: Option<Arc<[u8]>>,
    next_seq: u64,
}

#[derive(Debug)]
struct TicketBuffer {
    paths: BTreeMap<String, FileBuffer>,
    last_access: i64,
    pinned: bool,
    handle: Option<File>,
}

enum JournalRecord {
    Base {
        path: String,
        hash: String,
    },
    Op {
        seq: u64,
        path: String,
        start: usize,
        end: usize,
        repl: String,
    },
}

fn apply_ops(trunk: &[u8], ops: &[Op]) -> Result<Vec<u8>, BufferError> {
    let mut content = trunk.to_vec();
    for op in ops {
        if op.start > op.end || op.end > content.len() {
            return Err(BufferError::CorruptJournal(format!(
                "op seq {} out of bounds ({}..{} > {})",
                op.seq,
                op.start,
                op.end,
                content.len()
            )));
        }
        let mut next = Vec::with_capacity(content.len() + op.replacement.len());
        next.extend_from_slice(&content[..op.start]);
        next.extend_from_slice(op.replacement.as_bytes());
        next.extend_from_slice(&content[op.end..]);
        content = next;
    }
    Ok(content)
}

fn parse_record(line: &str) -> Result<JournalRecord, BufferError> {
    let v: serde_json::Value = serde_json::from_str(line)
        .map_err(|e| BufferError::CorruptJournal(format!("line is not JSON: {e}")))?;
    let t = v.get("t").and_then(|x| x.as_str());
    match t {
        Some("base") => {
            let path = v.get("path").and_then(|x| x.as_str());
            let hash = v.get("hash").and_then(|x| x.as_str());
            match (path, hash) {
                (Some(p), Some(h)) => Ok(JournalRecord::Base {
                    path: p.to_string(),
                    hash: h.to_string(),
                }),
                _ => Err(BufferError::CorruptJournal("base missing path/hash".into())),
            }
        }
        Some("op") => {
            let seq = v.get("seq").and_then(|x| x.as_u64());
            let path = v.get("path").and_then(|x| x.as_str());
            let start = v.get("start").and_then(|x| x.as_u64());
            let end = v.get("end").and_then(|x| x.as_u64());
            let repl = v.get("repl").and_then(|x| x.as_str());
            match (seq, path, start, end, repl) {
                (Some(s), Some(p), Some(a), Some(b), Some(r)) => Ok(JournalRecord::Op {
                    seq: s,
                    path: p.to_string(),
                    start: a as usize,
                    end: b as usize,
                    repl: r.to_string(),
                }),
                _ => Err(BufferError::CorruptJournal("incomplete op".into())),
            }
        }
        _ => Err(BufferError::CorruptJournal("unknown record type".into())),
    }
}

fn read_records(path: &Path) -> Result<Vec<JournalRecord>, BufferError> {
    let raw = std::fs::read(path).map_err(io_err)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| BufferError::CorruptJournal("journal is not valid UTF-8".into()))?;

    // Append-only journal: a crash mid-`write_all` can leave the last line
    // without a trailing newline (not yet fsynced). Drop that torn tail so
    // ops that were already fsynced can still be recovered; corruption in the
    // middle (a complete but invalid line) is still rejected.
    let text = if !text.is_empty() && !text.ends_with('\n') {
        match text.rfind('\n') {
            Some(idx) => &text[..=idx],
            None => "",
        }
    } else {
        text
    };

    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(parse_record(line)?);
    }
    Ok(out)
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Buffer store for a single workspace. All access uses `now` set via `tick`
/// so eviction can be tested deterministically.
pub struct BufferStore {
    dir: PathBuf,
    config: BufferConfig,
    now: i64,
    buffers: BTreeMap<String, TicketBuffer>,
}

impl BufferStore {
    /// `root` = buffer base directory (e.g. `data_dir/buffers`). The workspace
    /// directory `<root>/<workspace>` is created if it does not exist.
    pub fn new(
        root: impl AsRef<Path>,
        workspace: &str,
        config: BufferConfig,
    ) -> Result<Self, BufferError> {
        if !safe_component(workspace) {
            return Err(BufferError::InvalidTicket(workspace.to_string()));
        }
        let dir = root.as_ref().join(workspace);
        std::fs::create_dir_all(&dir).map_err(io_err)?;
        Ok(BufferStore {
            dir,
            config,
            now: 0,
            buffers: BTreeMap::new(),
        })
    }

    /// Set logical time (ms); eviction uses this value.
    pub fn tick(&mut self, now_ms: i64) {
        self.now = now_ms;
    }

    pub fn config(&self) -> &BufferConfig {
        &self.config
    }

    fn journal_path(&self, ticket: &str) -> Result<PathBuf, BufferError> {
        if !safe_component(ticket) {
            return Err(BufferError::InvalidTicket(ticket.to_string()));
        }
        Ok(self.dir.join(format!("{ticket}.journal")))
    }

    fn ensure_ticket(&mut self, ticket: &str) -> Result<(), BufferError> {
        self.journal_path(ticket)?; // validate id
        if !self.buffers.contains_key(ticket) {
            self.buffers.insert(
                ticket.to_string(),
                TicketBuffer {
                    paths: BTreeMap::new(),
                    last_access: self.now,
                    pinned: false,
                    handle: None,
                },
            );
        }
        Ok(())
    }

    fn mark_access(&mut self, ticket: &str) -> Result<(), BufferError> {
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        buf.last_access = self.now;
        Ok(())
    }

    fn append_record(
        &mut self,
        ticket: &str,
        value: &serde_json::Value,
    ) -> Result<(), BufferError> {
        let journal = self.journal_path(ticket)?;
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        if buf.handle.is_none() {
            buf.handle = Some(open_append(&journal).map_err(io_err)?);
        }
        let handle = buf
            .handle
            .as_mut()
            .ok_or_else(|| BufferError::Io("journal handle missing".into()))?;
        let mut line = serde_json::to_string(value)
            .map_err(|e| BufferError::Io(format!("encode journal: {e}")))?;
        line.push('\n');
        handle.write_all(line.as_bytes()).map_err(io_err)?;
        handle.flush().map_err(io_err)?;
        Ok(())
    }

    /// Load/reconstruct a ticket buffer from trunk + journal. Idempotent and
    /// also used to reload after an eviction.
    pub fn open(&mut self, ticket: &str, trunk: &dyn TrunkSource) -> Result<(), BufferError> {
        let journal = self.journal_path(ticket)?;
        if !journal.exists() {
            return self.ensure_ticket(ticket);
        }
        let records = read_records(&journal)?;

        // Collect base + ops per path from the journal (released after materialization).
        let mut staged: BTreeMap<String, (String, Vec<Op>)> = BTreeMap::new();
        for record in records {
            match record {
                JournalRecord::Base { path, hash } => {
                    staged.entry(path).or_insert((hash, Vec::new()));
                }
                JournalRecord::Op {
                    seq,
                    path,
                    start,
                    end,
                    repl,
                } => {
                    let entry = staged.get_mut(&path).ok_or_else(|| {
                        BufferError::CorruptJournal(format!("op for '{path}' without base"))
                    })?;
                    entry.1.push(Op {
                        seq,
                        start,
                        end,
                        replacement: repl,
                    });
                }
            }
        }

        let empty_hash = hash_bytes(&[]);
        let mut paths: BTreeMap<String, FileBuffer> = BTreeMap::new();
        for (path, (hash, ops)) in staged {
            let trunk_bytes = match trunk.read(&path) {
                Some(b) => b,
                None if hash == empty_hash => Vec::new(),
                None => return Err(BufferError::TrunkMissing { path: path.clone() }),
            };
            if hash_bytes(&trunk_bytes) != hash {
                return Err(BufferError::TrunkChanged { path: path.clone() });
            }
            let content = apply_ops(&trunk_bytes, &ops)?;
            let next_seq = ops.iter().map(|o| o.seq + 1).max().unwrap_or(0);
            paths.insert(
                path,
                FileBuffer {
                    trunk_hash: hash,
                    content: Some(Arc::from(content)),
                    next_seq,
                },
            );
        }

        self.buffers.insert(
            ticket.to_string(),
            TicketBuffer {
                paths,
                last_access: self.now,
                pinned: false,
                handle: None,
            },
        );
        Ok(())
    }

    /// Register a file in the ticket buffer with the trunk as its base. Idempotent
    /// as long as the trunk hash matches; a different trunk → `TrunkChanged`.
    pub fn begin_file(
        &mut self,
        ticket: &str,
        path: &str,
        trunk: &[u8],
    ) -> Result<(), BufferError> {
        self.begin_file_shared(ticket, path, Arc::from(trunk))
    }

    /// Zero-copy variant of [`Self::begin_file`] accepting a shared `Arc<[u8]>` trunk so
    /// multiple sessions or branches opening the same file do not duplicate RAM (`D48`).
    pub fn begin_file_shared(
        &mut self,
        ticket: &str,
        path: &str,
        trunk: Arc<[u8]>,
    ) -> Result<(), BufferError> {
        self.ensure_ticket(ticket)?;
        let hash = hash_bytes(&trunk);
        {
            let buf = self
                .buffers
                .get(ticket)
                .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
            if let Some(existing) = buf.paths.get(path) {
                if existing.trunk_hash != hash {
                    return Err(BufferError::TrunkChanged {
                        path: path.to_string(),
                    });
                }
                return Ok(());
            }
        }
        // Journal-first: write the `base` record before RAM loads this file.
        // If I/O fails, RAM must not contain a file whose base is unrecorded
        // (prevents follow-up ops from erroring with "without base" on reload).
        self.append_record(
            ticket,
            &serde_json::json!({ "t": "base", "path": path, "hash": &hash }),
        )?;
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        buf.paths.insert(
            path.to_string(),
            FileBuffer {
                trunk_hash: hash,
                content: Some(trunk),
                next_seq: 0,
            },
        );
        self.mark_access(ticket)
    }

    /// Apply a `[start, end)` → `replacement` patch to the live contents; writes
    /// the op to the journal and returns its `seq`.
    ///
    /// Durability order: the op is written to the journal (append + flush) **before**
    /// RAM contents are changed. If the journal write fails, RAM must not advance
    /// past the journal — otherwise a follow-up op would use offsets against
    /// content that cannot be recovered (delta lost on evict/restart).
    pub fn patch(
        &mut self,
        ticket: &str,
        path: &str,
        start: usize,
        end: usize,
        replacement: &str,
    ) -> Result<u64, BufferError> {
        let seq = self.validate_patch(ticket, path, start, end)?;
        self.append_record(
            ticket,
            &serde_json::json!({
                "t": "op",
                "seq": seq,
                "path": path,
                "start": start,
                "end": end,
                "repl": replacement,
            }),
        )?;
        self.apply_patch_memory(ticket, path, start, end, replacement)?;
        self.mark_access(ticket)?;
        Ok(seq)
    }

    /// Validate a patch and return the next `seq` without changing state.
    fn validate_patch(
        &self,
        ticket: &str,
        path: &str,
        start: usize,
        end: usize,
    ) -> Result<u64, BufferError> {
        let buf = self
            .buffers
            .get(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        let file = buf
            .paths
            .get(path)
            .ok_or_else(|| BufferError::UnknownPath {
                ticket: ticket.to_string(),
                path: path.to_string(),
            })?;
        let content = file.content.as_ref().ok_or_else(|| BufferError::Evicted {
            ticket: ticket.to_string(),
        })?;
        if start > end || end > content.len() {
            return Err(BufferError::BadRange {
                start,
                end,
                len: content.len(),
            });
        }
        Ok(file.next_seq)
    }

    /// Apply a patch to RAM (after the op is recorded in the journal); bump `next_seq`.
    fn apply_patch_memory(
        &mut self,
        ticket: &str,
        path: &str,
        start: usize,
        end: usize,
        replacement: &str,
    ) -> Result<(), BufferError> {
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        let file = buf
            .paths
            .get_mut(path)
            .ok_or_else(|| BufferError::UnknownPath {
                ticket: ticket.to_string(),
                path: path.to_string(),
            })?;
        let content = file.content.as_mut().ok_or_else(|| BufferError::Evicted {
            ticket: ticket.to_string(),
        })?;
        // Copy-on-write: build patched bytes into a new `Arc<[u8]>` without mutating shared slices.
        let mut next = Vec::with_capacity(
            content
                .len()
                .saturating_sub(end.saturating_sub(start))
                .saturating_add(replacement.len()),
        );
        next.extend_from_slice(&content[..start]);
        next.extend_from_slice(replacement.as_bytes());
        next.extend_from_slice(&content[end..]);
        *content = Arc::from(next);

        file.next_seq += 1;
        Ok(())
    }

    /// Merged contents (trunk + all ops) for display without writing to disk.
    pub fn preview(&mut self, ticket: &str, path: &str) -> Result<Vec<u8>, BufferError> {
        self.mark_access(ticket)?;
        let buf = self
            .buffers
            .get(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        let file = buf
            .paths
            .get(path)
            .ok_or_else(|| BufferError::UnknownPath {
                ticket: ticket.to_string(),
                path: path.to_string(),
            })?;
        file.content
            .as_ref()
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| BufferError::Evicted {
                ticket: ticket.to_string(),
            })
    }

    pub fn is_materialized(&self, ticket: &str, path: &str) -> bool {
        self.buffers
            .get(ticket)
            .and_then(|b| b.paths.get(path))
            .and_then(|f| f.content.as_ref())
            .is_some()
    }

    pub fn paths(&self, ticket: &str) -> Result<Vec<String>, BufferError> {
        let buf = self
            .buffers
            .get(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        Ok(buf.paths.keys().cloned().collect())
    }

    /// Count unique materialized `Arc<[u8]>` bytes in RAM (deduplicated across CoW shares).
    pub fn ram_used(&self) -> u64 {
        let mut seen = HashSet::new();
        self.ram_used_tracking(&mut seen)
    }

    /// Accumulate unique materialized `Arc<[u8]>` bytes into `seen_ptrs` so callers sharing
    /// the same `Arc<[u8]>` trunks do not double-count physical RAM (`D48`).
    pub fn ram_used_tracking(&self, seen_ptrs: &mut HashSet<usize>) -> u64 {
        let mut total = 0u64;
        for f in self.buffers.values().flat_map(|b| b.paths.values()) {
            if let Some(ref c) = f.content {
                let ptr = Arc::as_ptr(c) as *const u8 as usize;
                if seen_ptrs.insert(ptr) {
                    total = total.saturating_add(c.len() as u64);
                }
            }
        }
        total
    }

    /// fsync the ticket journal (checkpoint).
    pub fn checkpoint(&mut self, ticket: &str) -> Result<(), BufferError> {
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        if let Some(handle) = buf.handle.as_mut() {
            handle.sync_all().map_err(io_err)?;
        }
        Ok(())
    }

    /// Pin a buffer (e.g. during quiesce, F2c) so it is not evicted.
    pub fn set_pinned(&mut self, ticket: &str, pinned: bool) -> Result<(), BufferError> {
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        buf.pinned = pinned;
        Ok(())
    }

    /// Evict idle buffers (past `idle_evict_after`); pinned buffers are skipped.
    /// Returns the ids of evicted tickets.
    pub fn evict_idle(&mut self) -> Vec<String> {
        self.evict_idle_with_timeout(self.config.idle_evict_after).0
    }

    /// Evict idle buffers past an explicit `idle_after` threshold (`D48` tiered pressure).
    /// Pinned buffers are never evicted. Returns `(evicted_ticket_ids, freed_bytes)`.
    pub fn evict_idle_with_timeout(&mut self, idle_after: Duration) -> (Vec<String>, u64) {
        let idle_ms = i64::try_from(idle_after.as_millis()).unwrap_or(i64::MAX);
        let now = self.now;
        let before = self.ram_used();
        let mut evicted = Vec::new();
        for (ticket, buf) in self.buffers.iter_mut() {
            if buf.pinned || now.saturating_sub(buf.last_access) < idle_ms {
                continue;
            }
            let mut any = false;
            for file in buf.paths.values_mut() {
                if file.content.take().is_some() {
                    any = true;
                }
            }
            if any {
                // Close append handle while evicted so idle tickets do not retain open FDs.
                buf.handle = None;
                evicted.push(ticket.clone());
            }
        }
        let freed = before.saturating_sub(self.ram_used());
        (evicted, freed)
    }

    /// Evict LRU until RAM usage ≤ configured budget; pinned buffers are skipped.
    pub fn enforce_ram_budget(&mut self) -> Vec<String> {
        self.enforce_ram_budget_target(self.config.ram_budget_bytes)
            .0
    }

    /// Evict LRU non-pinned materialized tickets until `ram_used() <= target_bytes` (`D48`).
    /// Pinned buffers are never evicted. Returns `(evicted_ticket_ids, freed_bytes)`.
    pub fn enforce_ram_budget_target(&mut self, target_bytes: u64) -> (Vec<String>, u64) {
        let before = self.ram_used();
        let mut evicted = Vec::new();
        while self.ram_used() > target_bytes {
            let victim = self
                .buffers
                .iter()
                .filter(|(_, b)| !b.pinned && b.paths.values().any(|f| f.content.is_some()))
                .min_by_key(|(_, b)| b.last_access)
                .map(|(t, _)| t.clone());
            match victim {
                Some(ticket) => {
                    if let Some(buf) = self.buffers.get_mut(&ticket) {
                        for file in buf.paths.values_mut() {
                            file.content = None;
                        }
                        buf.handle = None;
                    }
                    evicted.push(ticket);
                }
                None => break,
            }
        }
        let freed = before.saturating_sub(self.ram_used());
        (evicted, freed)
    }

    /// Release idle journal file handles across all buffers after bulk eviction (`D48`).
    pub fn shrink_containers(&mut self) {
        for buf in self.buffers.values_mut() {
            if !buf.pinned {
                buf.handle = None;
            }
        }
    }

    /// Drop a ticket's buffer + journal with no residue (used after a successful
    /// commit or on rollback). Idempotent.
    pub fn discard(&mut self, ticket: &str) -> Result<(), BufferError> {
        self.buffers.remove(ticket);
        let journal = self.journal_path(ticket)?;
        match std::fs::remove_file(&journal) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    /// Drop every in-memory buffer and on-disk `.journal` file whose key starts with `prefix`
    /// (used to purge stale/orphan journals on `buffer.discard` or preflight rollback, `I2-A.3`).
    pub fn discard_prefix(&mut self, prefix: &str) -> Result<usize, BufferError> {
        if !safe_component(prefix) {
            return Err(BufferError::InvalidTicket(prefix.to_string()));
        }
        let mut purged = 0usize;
        let mem_keys: Vec<String> = self
            .buffers
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        for key in mem_keys {
            self.buffers.remove(&key);
            purged = purged.saturating_add(1);
        }
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(purged),
            Err(e) => return Err(io_err(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io_err)?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(stem) = name_str.strip_suffix(".journal") else {
                continue;
            };
            if !stem.starts_with(prefix) {
                continue;
            }
            match std::fs::remove_file(entry.path()) {
                Ok(()) => purged = purged.saturating_add(1),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_err(e)),
            }
        }
        Ok(purged)
    }

    /// Return sorted buffer keys and on-disk `.journal` stems matching `prefix` (`AUD-D40-02`).
    pub fn journal_keys_with_prefix(&self, prefix: &str) -> Result<Vec<String>, BufferError> {
        if !safe_component(prefix) {
            return Err(BufferError::InvalidTicket(prefix.to_string()));
        }
        let mut keys: BTreeSet<String> = self
            .buffers
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        for stem in scan_journal_stems(&self.dir, prefix)? {
            keys.insert(stem);
        }
        Ok(keys.into_iter().collect())
    }

    /// Create a copy-on-write branch from buffer `src` to `dst` (T-2.5).
    /// RAM contents are shared (`Arc`) until the first patch on the branch; the
    /// journal is copied so a branch reload is equivalent. `dst` must not exist.
    pub fn branch(&mut self, src: &str, dst: &str) -> Result<(), BufferError> {
        self.journal_path(dst)?; // validate id
        if self.buffers.contains_key(dst) {
            return Err(BufferError::BranchExists(dst.to_string()));
        }
        let now = self.now;
        let src_buf = self
            .buffers
            .get(src)
            .ok_or_else(|| BufferError::UnknownTicket(src.to_string()))?;
        let mut paths = BTreeMap::new();
        for (path, f) in &src_buf.paths {
            paths.insert(
                path.clone(),
                FileBuffer {
                    trunk_hash: f.trunk_hash.clone(),
                    content: f.content.clone(),
                    next_seq: f.next_seq,
                },
            );
        }
        let src_journal = self.journal_path(src)?;
        let dst_journal = self.journal_path(dst)?;
        if src_journal.exists() {
            std::fs::copy(&src_journal, &dst_journal).map_err(io_err)?;
        }
        self.buffers.insert(
            dst.to_string(),
            TicketBuffer {
                paths,
                last_access: now,
                pinned: false,
                handle: None,
            },
        );
        Ok(())
    }
}

/// Return sorted on-disk `.journal` stems matching `prefix` for `workspace` without creating
/// the workspace journal directory (`AUD-D40-02`, post-restart check).
pub fn list_journal_keys_with_prefix(
    root: impl AsRef<Path>,
    workspace: &str,
    prefix: &str,
) -> Result<Vec<String>, BufferError> {
    if !safe_component(workspace) {
        return Err(BufferError::InvalidTicket(workspace.to_string()));
    }
    if !safe_component(prefix) {
        return Err(BufferError::InvalidTicket(prefix.to_string()));
    }
    let dir = root.as_ref().join(workspace);
    let mut keys = scan_journal_stems(&dir, prefix)?;
    keys.sort();
    keys.dedup();
    Ok(keys)
}

fn scan_journal_stems(dir: &Path, prefix: &str) -> Result<Vec<String>, BufferError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(e)),
    };
    let mut stems = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_err)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(stem) = name_str.strip_suffix(".journal") else {
            continue;
        };
        if stem.starts_with(prefix) {
            stems.push(stem.to_string());
        }
    }
    Ok(stems)
}

fn safe_component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mcp-buf-{tag}-{}-{nanos}", std::process::id()))
    }

    fn store(root: &Path, cfg: BufferConfig) -> BufferStore {
        BufferStore::new(root, "ws", cfg).unwrap()
    }

    #[test]
    fn patch_and_preview_materialization() {
        let root = temp_root("patch");
        let mut s = store(&root, BufferConfig::default());
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"hello world");

        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"hello world").unwrap();
        s.patch("t1", "src/a.rs", 6, 11, "there").unwrap();

        assert_eq!(s.preview("t1", "src/a.rs").unwrap(), b"hello there");
        assert_eq!(s.paths("t1").unwrap(), vec!["src/a.rs".to_string()]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_reconstructs_from_trunk_and_journal() {
        let root = temp_root("restart");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");

        {
            let mut s = store(&root, BufferConfig::default());
            s.open("t1", &trunk).unwrap();
            s.begin_file("t1", "src/a.rs", b"abc").unwrap();
            s.patch("t1", "src/a.rs", 0, 1, "X").unwrap();
            s.patch("t1", "src/a.rs", 2, 3, "Z").unwrap();
            s.checkpoint("t1").unwrap();
            assert_eq!(s.preview("t1", "src/a.rs").unwrap(), b"XbZ");
        }

        // Restart: new store, reconstruct from trunk + journal.
        let mut s2 = store(&root, BufferConfig::default());
        s2.open("t1", &trunk).unwrap();
        assert_eq!(s2.preview("t1", "src/a.rs").unwrap(), b"XbZ");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn evict_idle_then_reload_without_change() {
        let root = temp_root("idle");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"hello world");
        let mut s = store(&root, BufferConfig::default());

        s.tick(0);
        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"hello world").unwrap();
        s.patch("t1", "src/a.rs", 0, 5, "HELLO").unwrap();
        s.checkpoint("t1").unwrap();

        // Lewati idle_evict_after (default 600s).
        s.tick(1_000_000);
        let evicted = s.evict_idle();
        assert_eq!(evicted, vec!["t1".to_string()]);
        assert!(!s.is_materialized("t1", "src/a.rs"));
        assert_eq!(s.ram_used(), 0);
        assert!(matches!(
            s.preview("t1", "src/a.rs"),
            Err(BufferError::Evicted { .. })
        ));

        // Reload: identical contents.
        s.open("t1", &trunk).unwrap();
        assert_eq!(s.preview("t1", "src/a.rs").unwrap(), b"HELLO world");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pinned_never_evicted() {
        let root = temp_root("pin");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"hello world");
        let mut s = store(&root, BufferConfig::default());

        s.tick(0);
        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"hello world").unwrap();
        s.set_pinned("t1", true).unwrap();

        s.tick(1_000_000);
        assert!(s.evict_idle().is_empty());
        assert!(s.is_materialized("t1", "src/a.rs"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ram_budget_evict_lru() {
        let root = temp_root("ram");
        let cfg = BufferConfig {
            ram_budget_bytes: 10,
            idle_evict_after: Duration::from_secs(600),
        };
        let mut s = store(&root, cfg);

        s.tick(1);
        s.open("t1", &MapTrunk::new()).unwrap();
        s.begin_file("t1", "src/a.rs", b"12345678").unwrap();
        s.tick(2);
        s.open("t2", &MapTrunk::new()).unwrap();
        s.begin_file("t2", "src/b.rs", b"abcdefgh").unwrap();

        assert_eq!(s.ram_used(), 16);
        let evicted = s.enforce_ram_budget();
        assert_eq!(
            evicted,
            vec!["t1".to_string()],
            "LRU (t1) should be evicted"
        );
        assert!(s.ram_used() <= 10);
        assert!(!s.is_materialized("t1", "src/a.rs"));
        assert!(s.is_materialized("t2", "src/b.rs"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_journal_rejected() {
        let root = temp_root("corrupt");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");
        let mut s = store(&root, BufferConfig::default());

        std::fs::write(root.join("ws").join("t1.journal"), b"{ not json\n").unwrap();
        let err = s.open("t1", &trunk).unwrap_err();
        assert!(matches!(err, BufferError::CorruptJournal(_)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn torn_journal_tail_ignored() {
        let root = temp_root("torn");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");
        {
            let mut s = store(&root, BufferConfig::default());
            s.open("t1", &trunk).unwrap();
            s.begin_file("t1", "src/a.rs", b"abc").unwrap();
            s.patch("t1", "src/a.rs", 0, 1, "X").unwrap();
            s.checkpoint("t1").unwrap();
        }
        // Simulate a crash: op line truncated without a trailing newline.
        let journal = root.join("ws").join("t1.journal");
        let mut f = OpenOptions::new().append(true).open(&journal).unwrap();
        f.write_all(b"{\"t\":\"op\",\"seq\":99,\"path\":\"src/a.rs\",\"start\":0")
            .unwrap();
        drop(f);

        // The already-fsynced op is still recovered; the torn tail is ignored.
        let mut s2 = store(&root, BufferConfig::default());
        s2.open("t1", &trunk).unwrap();
        assert_eq!(s2.preview("t1", "src/a.rs").unwrap(), b"Xbc");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn seq_continues_after_reload() {
        let root = temp_root("seq");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abcdef");
        let mut s = store(&root, BufferConfig::default());
        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"abcdef").unwrap();
        assert_eq!(s.patch("t1", "src/a.rs", 0, 1, "A").unwrap(), 0);
        s.checkpoint("t1").unwrap();

        let mut s2 = store(&root, BufferConfig::default());
        s2.open("t1", &trunk).unwrap();
        assert_eq!(s2.patch("t1", "src/a.rs", 1, 2, "B").unwrap(), 1);
        s2.checkpoint("t1").unwrap();
        assert_eq!(s2.preview("t1", "src/a.rs").unwrap(), b"ABcdef");

        let mut s3 = store(&root, BufferConfig::default());
        s3.open("t1", &trunk).unwrap();
        assert_eq!(s3.preview("t1", "src/a.rs").unwrap(), b"ABcdef");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trunk_changed_rejected_on_reload() {
        let root = temp_root("trunk");
        let mut trunk1 = MapTrunk::new();
        trunk1.insert("src/a.rs", b"abc");
        {
            let mut s = store(&root, BufferConfig::default());
            s.open("t1", &trunk1).unwrap();
            s.begin_file("t1", "src/a.rs", b"abc").unwrap();
            s.patch("t1", "src/a.rs", 0, 3, "xyz").unwrap();
            s.checkpoint("t1").unwrap();
        }
        let mut trunk2 = MapTrunk::new();
        trunk2.insert("src/a.rs", b"different");

        let mut s2 = store(&root, BufferConfig::default());
        let err = s2.open("t1", &trunk2).unwrap_err();
        assert!(matches!(err, BufferError::TrunkChanged { .. }));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discard_removes_buffer_and_journal_without_residue() {
        let root = temp_root("discard");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");
        let mut s = store(&root, BufferConfig::default());

        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"abc").unwrap();
        s.patch("t1", "src/a.rs", 0, 1, "A").unwrap();
        let journal = root.join("ws").join("t1.journal");
        assert!(journal.exists());

        s.discard("t1").unwrap();
        assert!(!journal.exists(), "journal discarded with no residue");
        assert!(s.preview("t1", "src/a.rs").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn branch_cow_isolated_and_discard_without_residue() {
        let root = temp_root("branch");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"hello world");
        let mut s = store(&root, BufferConfig::default());

        s.open("src", &trunk).unwrap();
        s.begin_file("src", "src/a.rs", b"hello world").unwrap();
        s.patch("src", "src/a.rs", 0, 5, "HELLO").unwrap();
        s.checkpoint("src").unwrap();

        s.branch("src", "dst").unwrap();
        assert_eq!(s.preview("dst", "src/a.rs").unwrap(), b"HELLO world");

        // Patch branch → source unchanged (copy-on-write).
        s.patch("dst", "src/a.rs", 6, 11, "there").unwrap();
        assert_eq!(s.preview("dst", "src/a.rs").unwrap(), b"HELLO there");
        assert_eq!(s.preview("src", "src/a.rs").unwrap(), b"HELLO world");

        // Reload the branch from the copied journal.
        s.checkpoint("dst").unwrap();
        let mut s2 = store(&root, BufferConfig::default());
        s2.open("dst", &trunk).unwrap();
        assert_eq!(s2.preview("dst", "src/a.rs").unwrap(), b"HELLO there");

        // Drop branch with no residue; source intact.
        let dst_journal = root.join("ws").join("dst.journal");
        let src_journal = root.join("ws").join("src.journal");
        assert!(dst_journal.exists());
        s.discard("dst").unwrap();
        assert!(!dst_journal.exists());
        assert!(src_journal.exists(), "source journal untouched");
        assert_eq!(s.preview("src", "src/a.rs").unwrap(), b"HELLO world");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn t_d40_2_journal_keys_with_prefix_handles_missing_matches_and_errors() {
        let root = temp_root("journal-prefix");
        assert!(
            list_journal_keys_with_prefix(&root, "ws", "t1__f__")
                .unwrap()
                .is_empty()
        );

        let mut s = store(&root, BufferConfig::default());
        let trunk = MapTrunk::new();
        s.open("t1__f__aa", &trunk).unwrap();
        s.open("t1__f__bb", &trunk).unwrap();
        s.begin_file("t1__f__bb", "src/b.rs", b"b").unwrap();
        s.open("t2__f__cc", &trunk).unwrap();
        s.begin_file("t2__f__cc", "src/c.rs", b"c").unwrap();
        std::fs::write(root.join("ws").join("t1__f__dd.journal"), b"").unwrap();

        let keys = s.journal_keys_with_prefix("t1__f__").unwrap();
        assert_eq!(keys, vec!["t1__f__aa", "t1__f__bb", "t1__f__dd"]);

        let disk_keys = list_journal_keys_with_prefix(&root, "ws", "t1__f__").unwrap();
        assert_eq!(disk_keys, vec!["t1__f__bb", "t1__f__dd"]);

        assert!(list_journal_keys_with_prefix(&root, "../bad", "t1__f__").is_err());
        assert!(s.journal_keys_with_prefix("bad/prefix").is_err());

        // Non-directory path triggers a fail-closed I/O error rather than empty list.
        let file_root = root.join("not-a-dir");
        std::fs::write(&file_root, b"x").unwrap();
        assert!(list_journal_keys_with_prefix(&file_root, "ws", "t1__f__").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn existing_branch_id_rejected() {
        let root = temp_root("branchexists");
        let mut s = store(&root, BufferConfig::default());
        let trunk = MapTrunk::new();
        s.open("src", &trunk).unwrap();
        s.open("dst", &trunk).unwrap();
        let err = s.branch("src", "dst").unwrap_err();
        assert!(matches!(err, BufferError::BranchExists(_)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_range_rejected() {
        let root = temp_root("range");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");
        let mut s = store(&root, BufferConfig::default());
        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"abc").unwrap();

        let err = s.patch("t1", "src/a.rs", 2, 99, "x").unwrap_err();
        assert!(matches!(err, BufferError::BadRange { .. }));
        // content unchanged when patch is rejected
        assert_eq!(s.preview("t1", "src/a.rs").unwrap(), b"abc");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trunk_dir_rejects_path_traversal() {
        let root = temp_root("dirtrunk");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("ok.rs"), b"hi").unwrap();
        let t = DirTrunk::new(&root);

        assert_eq!(t.read("ok.rs").as_deref(), Some(&b"hi"[..]));
        assert!(t.read("../secret").is_none(), "parent dir rejected");
        assert!(t.read("/etc/passwd").is_none(), "absolute path rejected");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ticket_id_with_separator_rejected() {
        let root = temp_root("id");
        let mut s = store(&root, BufferConfig::default());
        let trunk = MapTrunk::new();
        let err = s.open("../evil", &trunk).unwrap_err();
        assert!(matches!(err, BufferError::InvalidTicket(_)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn shared_arc_trunk_and_dynamic_reclaim_targets_respect_pinned_buffers() {
        let root = temp_root("arc-reclaim");
        let shared: Arc<[u8]> = Arc::from(b"0123456789abcdef".as_slice());
        let mut s = store(&root, BufferConfig::default());

        s.tick(10_000);
        s.open("t1", &MapTrunk::new()).unwrap();
        s.begin_file_shared("t1", "src/a.rs", Arc::clone(&shared))
            .unwrap();
        s.open("t2", &MapTrunk::new()).unwrap();
        s.begin_file_shared("t2", "src/a.rs", Arc::clone(&shared))
            .unwrap();
        // Shared Arc<[u8]> is counted once in physical RAM (16 bytes, not 32).
        assert_eq!(s.ram_used(), 16);

        // Patching t2 allocates its own buffer (16 bytes) while t1 keeps the original 16 bytes.
        s.tick(20_000);
        s.patch("t2", "src/a.rs", 0, 1, "X").unwrap();
        assert_eq!(s.ram_used(), 32);

        // Pin t1 so dynamic reclaim skips it and evicts t2 instead.
        s.set_pinned("t1", true).unwrap();
        let (evicted, freed) = s.enforce_ram_budget_target(16);
        assert_eq!(evicted, vec!["t2".to_string()]);
        assert_eq!(freed, 16);
        assert!(s.is_materialized("t1", "src/a.rs"));
        assert!(!s.is_materialized("t2", "src/a.rs"));

        // Idle timeout eviction with custom 5s threshold skips pinned t1.
        s.tick(100_000);
        let (idle_evicted, idle_freed) = s.evict_idle_with_timeout(Duration::from_secs(5));
        assert!(idle_evicted.is_empty());
        assert_eq!(idle_freed, 0);

        // Unpin t1 and evict via custom idle timeout.
        s.set_pinned("t1", false).unwrap();
        let (idle_evicted2, idle_freed2) = s.evict_idle_with_timeout(Duration::from_secs(5));
        assert_eq!(idle_evicted2, vec!["t1".to_string()]);
        assert_eq!(idle_freed2, 16);
        assert_eq!(s.ram_used(), 0);
        s.shrink_containers();

        let _ = std::fs::remove_dir_all(&root);
    }
}
