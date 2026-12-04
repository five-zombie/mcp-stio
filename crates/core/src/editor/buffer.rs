//! Buffer virtual per tiket + journal delta append-only ke SSD (D18, T-2.2).
//!
//! Model: setiap tiket punya buffer terisolasi. Patch dinyatakan sebagai
//! penggantian rentang byte `[start, end)` terhadap isi berkas **saat ini**,
//! diterapkan berurutan. Isi RAM = hasil menerapkan seluruh op ke trunk; di
//! disk hanya tersimpan `base` (hash versi trunk) + op delta — tidak ada dua
//! sumber kebenaran (trunk tetap di berkas proyek).
//!
//! Durabilitas: setiap op di-append + flush ke `<root>/<workspace>/<tiket>.journal`;
//! `checkpoint` melakukan `fsync`. Buffer idle/beban berlebih di-evict dari RAM
//! (isi dilepas) tetapi tetap hidup logis; akses berikutnya memuat ulang dari
//! trunk + journal. Buffer yang di-`pin` (quiesce, F2c) tidak pernah di-evict.
//! Setelah commit sukses, pemanggil `discard` untuk membuang buffer + journal.

use std::collections::BTreeMap;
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
    /// Id cabang sudah dipakai (branch tidak menimpa buffer yang ada).
    BranchExists(String),
}

impl std::fmt::Display for BufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BufferError::Io(m) => write!(f, "io buffer: {m}"),
            BufferError::CorruptJournal(m) => write!(f, "journal korup: {m}"),
            BufferError::TrunkChanged { path } => {
                write!(
                    f,
                    "trunk berubah untuk '{path}'; journal berdasarkan versi lain"
                )
            }
            BufferError::TrunkMissing { path } => write!(f, "trunk '{path}' tidak ditemukan"),
            BufferError::UnknownTicket(t) => write!(f, "buffer tiket '{t}' tidak ada"),
            BufferError::UnknownPath { ticket, path } => {
                write!(f, "berkas '{path}' belum dibuka di buffer tiket '{ticket}'")
            }
            BufferError::BadRange { start, end, len } => {
                write!(f, "rentang [{start},{end}) tidak valid untuk panjang {len}")
            }
            BufferError::Evicted { ticket } => {
                write!(
                    f,
                    "buffer tiket '{ticket}' ter-evict; panggil open/reload dulu"
                )
            }
            BufferError::InvalidTicket(t) => write!(f, "id tiket '{t}' tidak valid"),
            BufferError::BranchExists(t) => write!(f, "cabang buffer '{t}' sudah ada"),
        }
    }
}

impl std::error::Error for BufferError {}

/// Sumber isi trunk (berkas proyek versi dasar) untuk rekonstruksi buffer.
pub trait TrunkSource {
    fn read(&self, path: &str) -> Option<Vec<u8>>;
}

/// Sumber trunk in-memory untuk test.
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

/// Sumber trunk dari direktori proyek. Path traversal ditolak (bukan absolute
/// dan tanpa komponen `..`).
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

pub(crate) fn safe_relative(path: &str) -> Option<PathBuf> {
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
    /// `None` = ter-evict dari RAM (isi ada di trunk + journal).
    ///
    /// Op delta **tidak** dimirror di RAM: journal di disk adalah satu-satunya
    /// sumber delta (menghindari representasi ganda; evict benar-benar melepas
    /// memori). `next_seq` disimpan agar penomoran op berlanjut. `Arc` agar
    /// branch copy-on-write berbagi isi sampai patch pertama (T-2.5).
    content: Option<Arc<Vec<u8>>>,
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
                "op seq {} di luar batas ({}..{} > {})",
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
        .map_err(|e| BufferError::CorruptJournal(format!("baris bukan JSON: {e}")))?;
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
                _ => Err(BufferError::CorruptJournal("base tanpa path/hash".into())),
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
                _ => Err(BufferError::CorruptJournal("op tidak lengkap".into())),
            }
        }
        _ => Err(BufferError::CorruptJournal(
            "tipe record tidak dikenal".into(),
        )),
    }
}

fn read_records(path: &Path) -> Result<Vec<JournalRecord>, BufferError> {
    let raw = std::fs::read(path).map_err(io_err)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| BufferError::CorruptJournal("journal bukan UTF-8 valid".into()))?;

    // Journal append-only: crash di tengah `write_all` bisa menyisakan baris
    // terakhir tanpa newline penutup (belum ter-fsync). Buang ekor tornado itu
    // agar op yang sudah ter-fsync tetap bisa dipulihkan; korupsi di tengah
    // (baris lengkap namun tidak valid) tetap ditolak.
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

/// Store buffer untuk satu workspace. Semua akses memakai `now` yang di-set
/// lewat `tick` agar eviction bisa diuji deterministik.
pub struct BufferStore {
    dir: PathBuf,
    config: BufferConfig,
    now: i64,
    buffers: BTreeMap<String, TicketBuffer>,
}

impl BufferStore {
    /// `root` = direktori basis buffer (mis. `data_dir/buffers`). Direktori
    /// workspace `<root>/<workspace>` dibuat bila belum ada.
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

    /// Set waktu logis (ms); eviction memakai nilai ini.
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
        self.journal_path(ticket)?; // validasi id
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
            .ok_or_else(|| BufferError::Io("handle journal hilang".into()))?;
        let mut line = serde_json::to_string(value)
            .map_err(|e| BufferError::Io(format!("encode journal: {e}")))?;
        line.push('\n');
        handle.write_all(line.as_bytes()).map_err(io_err)?;
        handle.flush().map_err(io_err)?;
        Ok(())
    }

    /// Muat/rekonstruksi buffer tiket dari trunk + journal. Idempoten dan
    /// dipakai juga untuk reload setelah evict.
    pub fn open(&mut self, ticket: &str, trunk: &dyn TrunkSource) -> Result<(), BufferError> {
        let journal = self.journal_path(ticket)?;
        if !journal.exists() {
            return self.ensure_ticket(ticket);
        }
        let records = read_records(&journal)?;

        // Kumpulkan base + op per path dari journal (dilepas setelah materialisasi).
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
                        BufferError::CorruptJournal(format!("op untuk '{path}' tanpa base"))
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

        let mut paths: BTreeMap<String, FileBuffer> = BTreeMap::new();
        for (path, (hash, ops)) in staged {
            let trunk_bytes = trunk
                .read(&path)
                .ok_or_else(|| BufferError::TrunkMissing { path: path.clone() })?;
            if hash_bytes(&trunk_bytes) != hash {
                return Err(BufferError::TrunkChanged { path: path.clone() });
            }
            let content = apply_ops(&trunk_bytes, &ops)?;
            let next_seq = ops.iter().map(|o| o.seq + 1).max().unwrap_or(0);
            paths.insert(
                path,
                FileBuffer {
                    trunk_hash: hash,
                    content: Some(Arc::new(content)),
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

    /// Daftarkan berkas ke buffer tiket dengan trunk sebagai basis. Idempoten
    /// selama hash trunk sama; trunk berbeda → `TrunkChanged`.
    pub fn begin_file(
        &mut self,
        ticket: &str,
        path: &str,
        trunk: &[u8],
    ) -> Result<(), BufferError> {
        self.ensure_ticket(ticket)?;
        let hash = hash_bytes(trunk);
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
        // Journal-first: tulis record `base` sebelum RAM memuat berkas ini.
        // Bila I/O gagal, RAM tidak berisi berkas yang basisnya tak tercatat
        // (mencegah op lanjutan error "tanpa base" saat reload).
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
                content: Some(Arc::new(trunk.to_vec())),
                next_seq: 0,
            },
        );
        self.mark_access(ticket)
    }

    /// Terapkan patch `[start, end)` → `replacement` pada isi berjalan; menulis
    /// op ke journal dan mengembalikan `seq`.
    ///
    /// Urutan durabilitas: op ditulis ke journal (append + flush) **sebelum**
    /// isi RAM diubah. Bila penulisan journal gagal, RAM tidak boleh lebih maju
    /// dari journal — jika tidak, op lanjutan akan memakai offset terhadap isi
    /// yang tak dapat dipulihkan (delta hilang saat evict/restart).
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

    /// Validasi patch dan kembalikan `seq` berikutnya tanpa mengubah state.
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

    /// Terapkan patch ke RAM (setelah op tercatat di journal); naikkan `next_seq`.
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
        // Copy-on-write: clone isi hanya bila cabang berbagi `Arc` (branch).
        let content = Arc::make_mut(content);
        let mut next = Vec::with_capacity(content.len() + replacement.len());
        next.extend_from_slice(&content[..start]);
        next.extend_from_slice(replacement.as_bytes());
        next.extend_from_slice(&content[end..]);
        *content = next;

        file.next_seq += 1;
        Ok(())
    }

    /// Isi gabungan (trunk + seluruh op) untuk ditampilkan tanpa menulis disk.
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
            .map(|c| c.as_ref().clone())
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

    pub fn ram_used(&self) -> u64 {
        self.buffers
            .values()
            .flat_map(|b| b.paths.values())
            .filter_map(|f| f.content.as_ref())
            .map(|c| c.len() as u64)
            .sum()
    }

    /// fsync journal tiket (checkpoint).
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

    /// Pin buffer (mis. saat quiesce, F2c) agar tidak di-evict.
    pub fn set_pinned(&mut self, ticket: &str, pinned: bool) -> Result<(), BufferError> {
        let buf = self
            .buffers
            .get_mut(ticket)
            .ok_or_else(|| BufferError::UnknownTicket(ticket.to_string()))?;
        buf.pinned = pinned;
        Ok(())
    }

    /// Evict buffer idle (melewati `idle_evict_after`); pinned dilewati.
    /// Mengembalikan id tiket yang di-evict.
    pub fn evict_idle(&mut self) -> Vec<String> {
        let idle_ms = self.config.idle_evict_after.as_millis() as i64;
        let now = self.now;
        let mut evicted = Vec::new();
        for (ticket, buf) in self.buffers.iter_mut() {
            if buf.pinned || now - buf.last_access < idle_ms {
                continue;
            }
            let mut any = false;
            for file in buf.paths.values_mut() {
                if file.content.take().is_some() {
                    any = true;
                }
            }
            if any {
                evicted.push(ticket.clone());
            }
        }
        evicted
    }

    /// Evict LRU sampai pemakaian RAM ≤ anggaran; pinned dilewati. Bila semua
    /// tersisa pinned, berhenti (tidak bisa dipaksa tanpa merusak invariant).
    pub fn enforce_ram_budget(&mut self) -> Vec<String> {
        let mut evicted = Vec::new();
        while self.ram_used() > self.config.ram_budget_bytes {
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
                    }
                    evicted.push(ticket);
                }
                None => break,
            }
        }
        evicted
    }

    /// Buang buffer + journal tiket tanpa residu (dipakai setelah commit sukses
    /// atau saat rollback). Idempoten.
    pub fn discard(&mut self, ticket: &str) -> Result<(), BufferError> {
        self.buffers.remove(ticket);
        let journal = self.journal_path(ticket)?;
        match std::fs::remove_file(&journal) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    /// Buat cabang copy-on-write dari buffer `src` menjadi `dst` (T-2.5).
    /// Isi RAM dibagi (`Arc`) sampai patch pertama pada cabang; journal
    /// disalin agar reload cabang setara. `dst` harus belum ada.
    pub fn branch(&mut self, src: &str, dst: &str) -> Result<(), BufferError> {
        self.journal_path(dst)?; // validasi id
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
    fn patch_dan_preview_materialisasi() {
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
    fn restart_rekonstruksi_dari_trunk_dan_journal() {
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

        // Restart: store baru, rekonstruksi dari trunk + journal.
        let mut s2 = store(&root, BufferConfig::default());
        s2.open("t1", &trunk).unwrap();
        assert_eq!(s2.preview("t1", "src/a.rs").unwrap(), b"XbZ");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn evict_idle_lalu_reload_tanpa_perubahan() {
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

        // Reload: isi identik.
        s.open("t1", &trunk).unwrap();
        assert_eq!(s.preview("t1", "src/a.rs").unwrap(), b"HELLO world");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pinned_tidak_pernah_di_evict() {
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
        assert_eq!(evicted, vec!["t1".to_string()], "LRU (t1) yang di-evict");
        assert!(s.ram_used() <= 10);
        assert!(!s.is_materialized("t1", "src/a.rs"));
        assert!(s.is_materialized("t2", "src/b.rs"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn journal_korup_ditolak() {
        let root = temp_root("corrupt");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");
        let mut s = store(&root, BufferConfig::default());

        std::fs::write(root.join("ws").join("t1.journal"), b"{ bukan json\n").unwrap();
        let err = s.open("t1", &trunk).unwrap_err();
        assert!(matches!(err, BufferError::CorruptJournal(_)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn journal_ekor_torn_diabaikan() {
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
        // Simulasikan crash: baris op terpotong tanpa newline penutup.
        let journal = root.join("ws").join("t1.journal");
        let mut f = OpenOptions::new().append(true).open(&journal).unwrap();
        f.write_all(b"{\"t\":\"op\",\"seq\":99,\"path\":\"src/a.rs\",\"start\":0")
            .unwrap();
        drop(f);

        // Op yang sudah ter-fsync tetap pulih; ekor tornado diabaikan.
        let mut s2 = store(&root, BufferConfig::default());
        s2.open("t1", &trunk).unwrap();
        assert_eq!(s2.preview("t1", "src/a.rs").unwrap(), b"Xbc");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn seq_berlanjut_setelah_reload() {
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
    fn trunk_berubah_ditolak_saat_reload() {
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
    fn discard_menghapus_buffer_dan_journal_tanpa_residu() {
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
        assert!(!journal.exists(), "journal dibuang tanpa residu");
        assert!(s.preview("t1", "src/a.rs").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn branch_cow_terisolasi_dan_discard_tanpa_residu() {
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

        // Patch cabang → sumber tetap (copy-on-write).
        s.patch("dst", "src/a.rs", 6, 11, "there").unwrap();
        assert_eq!(s.preview("dst", "src/a.rs").unwrap(), b"HELLO there");
        assert_eq!(s.preview("src", "src/a.rs").unwrap(), b"HELLO world");

        // Reload cabang dari journal hasil salinan.
        s.checkpoint("dst").unwrap();
        let mut s2 = store(&root, BufferConfig::default());
        s2.open("dst", &trunk).unwrap();
        assert_eq!(s2.preview("dst", "src/a.rs").unwrap(), b"HELLO there");

        // Drop cabang tanpa residu; sumber utuh.
        let dst_journal = root.join("ws").join("dst.journal");
        let src_journal = root.join("ws").join("src.journal");
        assert!(dst_journal.exists());
        s.discard("dst").unwrap();
        assert!(!dst_journal.exists());
        assert!(src_journal.exists(), "journal sumber tidak tersentuh");
        assert_eq!(s.preview("src", "src/a.rs").unwrap(), b"HELLO world");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn branch_id_sudah_ada_ditolak() {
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
    fn rentang_tidak_valid_ditolak() {
        let root = temp_root("range");
        let mut trunk = MapTrunk::new();
        trunk.insert("src/a.rs", b"abc");
        let mut s = store(&root, BufferConfig::default());
        s.open("t1", &trunk).unwrap();
        s.begin_file("t1", "src/a.rs", b"abc").unwrap();

        let err = s.patch("t1", "src/a.rs", 2, 99, "x").unwrap_err();
        assert!(matches!(err, BufferError::BadRange { .. }));
        // isi tidak berubah saat patch ditolak
        assert_eq!(s.preview("t1", "src/a.rs").unwrap(), b"abc");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dir_trunk_menolak_path_traversal() {
        let root = temp_root("dirtrunk");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("ok.rs"), b"hi").unwrap();
        let t = DirTrunk::new(&root);

        assert_eq!(t.read("ok.rs").as_deref(), Some(&b"hi"[..]));
        assert!(t.read("../secret").is_none(), "parent dir ditolak");
        assert!(t.read("/etc/passwd").is_none(), "absolut ditolak");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn id_tiket_dengan_separator_ditolak() {
        let root = temp_root("id");
        let mut s = store(&root, BufferConfig::default());
        let trunk = MapTrunk::new();
        let err = s.open("../evil", &trunk).unwrap_err();
        assert!(matches!(err, BufferError::InvalidTicket(_)));
        let _ = std::fs::remove_dir_all(&root);
    }
}
