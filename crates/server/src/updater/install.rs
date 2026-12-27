//! Safe binary staging, zero-extra-dep `.tar.gz` extraction, SHA-256 verification,
//! smoke testing, pre-update backups, atomic replacement, and rollback (`F45` / `T-45.4`).
//!
//! Security and durability invariants:
//! - Target directory writability is verified before extracting or mutating any files.
//! - Release artifacts are verified in constant time against `SHA256SUMS.txt` before unpacking.
//! - The POSIX tar reader runs directly over `flate2::read::GzDecoder` with strict decompression
//!   byte caps, header checksum checks, traversal rejection, and symlink/hardlink/device refusal
//!   for the target binary name.
//! - Staging binaries execute `--help` (bounded timeout) before replacing the active binary.
//! - Pre-update backups are written atomically (`mcp-studio.prev`, WAL-safe SQLite
//!   `data_dir/backups/pre-update-<old>-to-<new>.db` for `minor-breaking`, or sibling
//!   `data_dir.bak-<old>` archive for `major-breaking` override).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use mcp_studio_core::versioning::{
    ArchiveKind, PlatformAsset, UpdateTier, parse_sha256sums_for_asset,
};
use mcp_studio_core::{remove_temp_file, sync_dir_best_effort, terminate_child};
use sha2::{Digest, Sha256};

use super::UpdaterError;

/// Suffix appended to the active executable name for the rollback binary backup.
pub const PREV_BINARY_SUFFIX: &str = ".prev";

/// Suffix appended to the active Windows executable name during in-place swap.
pub const WINDOWS_OLD_SUFFIX: &str = ".old";

/// Filename of the SQLite database inside `data_dir`.
pub const DB_FILENAME: &str = "mcp-studio.db";

/// Subdirectory inside `data_dir` storing pre-update SQLite snapshots.
pub const BACKUPS_DIRNAME: &str = "backups";

/// Hard cap on extracted binary size to prevent tar-bomb disk exhaustion (250 MiB).
pub const MAX_EXTRACTED_BINARY_BYTES: u64 = 250 * 1024 * 1024;

/// Hard cap on total decompressed tar stream bytes read (512 MiB).
pub const MAX_TAR_STREAM_BYTES: u64 = 512 * 1024 * 1024;

/// Hard cap on tar header entries processed while scanning a release archive.
pub const MAX_TAR_HEADER_ENTRIES: usize = 4_096;

/// Bounded wait timeout for the post-stage `--help` smoke test.
pub const SMOKE_TEST_TIMEOUT: Duration = Duration::from_secs(10);

const IO_CHUNK_BYTES: usize = 64 * 1024;
const TAR_BLOCK_SIZE: usize = 512;
const MAX_PAX_HEADER_BYTES: u64 = 64 * 1024;
const MAX_GNU_LONGNAME_BYTES: u64 = 4 * 1024;
const MAX_SMOKE_STDERR_BYTES: u64 = 1024;
const SMOKE_POLL_INTERVAL: Duration = Duration::from_millis(25);

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Installation environment classification used by both CLI and Dashboard helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMode {
    UserWritable,
    SystemReadonly,
    Container,
}

impl InstallMode {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallMode::UserWritable => "user_writable",
            InstallMode::SystemReadonly => "system_readonly",
            InstallMode::Container => "container",
        }
    }
}

impl std::fmt::Display for InstallMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inputs required to verify, stage, back up, smoke-test, and install a release artifact.
#[derive(Debug, Clone)]
pub struct InstallRequest<'a> {
    pub exe_path: &'a Path,
    pub data_dir: Option<&'a Path>,
    pub current_version: &'a str,
    pub target_version: &'a str,
    pub tier: UpdateTier,
    pub asset: PlatformAsset,
    pub archive_path: &'a Path,
    pub expected_sha256: &'a str,
    pub create_backup: bool,
}

/// Artifacts produced and verified by a completed self-update installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub installed_path: PathBuf,
    pub backup_binary_path: Option<PathBuf>,
    pub db_backup_path: Option<PathBuf>,
    pub data_dir_archive_path: Option<PathBuf>,
    pub verified_sha256: String,
    pub was_symlink: bool,
}

/// Result of restoring the previous binary from `mcp-studio.prev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackOutcome {
    pub restored_path: PathBuf,
    pub from_backup_path: PathBuf,
}

/// Removes a staged temp file automatically on early error returns unless disarmed.
struct StagingGuard(Option<PathBuf>);

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            remove_temp_file(&path);
        }
    }
}

/// Wraps a reader to fail closed once total bytes consumed exceed `limit`.
struct BoundedReader<R> {
    inner: R,
    read_total: u64,
    limit: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            read_total: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.read_total);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tar stream exceeded maximum decompressed byte limit",
            ));
        }
        let max_len = buf.len().min(remaining as usize);
        let n = self.inner.read(&mut buf[..max_len])?;
        self.read_total = self.read_total.saturating_add(n as u64);
        Ok(n)
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn next_unique_suffix() -> String {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}-{seq}", std::process::id(), now_millis())
}

fn exe_file_name(path: &Path) -> Result<String, UpdaterError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UpdaterError::InvalidConfig(format!(
                "executable path has no valid filename: {}",
                path.display()
            ))
        })?;
    Ok(name.to_string())
}

fn exe_parent_dir(path: &Path) -> Result<&Path, UpdaterError> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            UpdaterError::InvalidConfig(format!(
                "executable path has no parent directory: {}",
                path.display()
            ))
        })
}

fn sanitize_version_token(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim_matches(['.', '-']);
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Resolve symlinks on `exe_path`, returning `(canonical_path, was_symlink)`.
pub fn resolve_canonical_exe(exe_path: &Path) -> Result<(PathBuf, bool), UpdaterError> {
    let meta = fs::symlink_metadata(exe_path).map_err(|e| {
        UpdaterError::Io(format!(
            "failed to inspect executable {}: {e}",
            exe_path.display()
        ))
    })?;
    let was_symlink = meta.file_type().is_symlink();
    let canonical = fs::canonicalize(exe_path).map_err(|e| {
        UpdaterError::Io(format!(
            "failed to canonicalize executable {}: {e}",
            exe_path.display()
        ))
    })?;
    Ok((canonical, was_symlink))
}

/// Compute the rollback binary backup path (`<parent>/<exe_name>.prev`).
pub fn prev_binary_path(exe_path: &Path) -> Result<PathBuf, UpdaterError> {
    let parent = exe_parent_dir(exe_path)?;
    let name = exe_file_name(exe_path)?;
    Ok(parent.join(format!("{name}{PREV_BINARY_SUFFIX}")))
}

/// Compute the temporary Windows old-binary path (`<parent>/<exe_name>.old`).
pub fn windows_old_binary_path(exe_path: &Path) -> Result<PathBuf, UpdaterError> {
    let parent = exe_parent_dir(exe_path)?;
    let name = exe_file_name(exe_path)?;
    Ok(parent.join(format!("{name}{WINDOWS_OLD_SUFFIX}")))
}

/// Detect whether the process appears to run inside a Linux/OCI container.
pub fn is_container_environment() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string("/proc/1/cgroup") {
            Ok(text) => {
                let lower = text.to_ascii_lowercase();
                if lower.contains("docker")
                    || lower.contains("containerd")
                    || lower.contains("kubepods")
                    || lower.contains("podman")
                {
                    return true;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) => {}
            Err(_) => {}
        }
    }
    false
}

/// Probe whether `dir` allows creating and removing files (fail-closed before downloads).
pub fn check_target_dir_writable(dir: &Path) -> Result<(), UpdaterError> {
    let probe = dir.join(format!(".mcp-studio-write-probe-{}", next_unique_suffix()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
                UpdaterError::PermissionDenied(format!(
                    "target directory {} is not writable ({e}); run with sudo or relocate the binary to a user-writable directory",
                    dir.display()
                ))
            }
            _ => UpdaterError::Io(format!(
                "failed to verify write access in {}: {e}",
                dir.display()
            )),
        })?;
    drop(file);
    remove_temp_file(&probe);
    Ok(())
}

/// Classify installation mode for `exe_path` using the live container probe.
pub fn detect_install_mode(exe_path: &Path) -> InstallMode {
    detect_install_mode_with(exe_path, is_container_environment())
}

/// Pure helper allowing deterministic classification tests without relying on host markers.
pub fn detect_install_mode_with(exe_path: &Path, is_container: bool) -> InstallMode {
    if is_container {
        return InstallMode::Container;
    }
    let resolved = match resolve_canonical_exe(exe_path) {
        Ok((canon, _)) => canon,
        Err(_) => exe_path.to_path_buf(),
    };
    let Some(parent) = resolved.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return InstallMode::SystemReadonly;
    };
    match check_target_dir_writable(parent) {
        Ok(()) => InstallMode::UserWritable,
        Err(_) => InstallMode::SystemReadonly,
    }
}

/// Stream `path` in fixed chunks and return its lowercase SHA-256 hex digest.
pub fn compute_file_sha256(path: &Path) -> Result<String, UpdaterError> {
    let mut file = File::open(path).map_err(|e| {
        UpdaterError::Io(format!(
            "failed to open {} for SHA-256 verification: {e}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            UpdaterError::Io(format!(
                "failed reading {} during SHA-256 verification: {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify `path` against an expected SHA-256 hex string using constant-time comparison.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, UpdaterError> {
    let normalized = expected_hex.trim().to_ascii_lowercase();
    let expected_bytes = hex::decode(&normalized).map_err(|_| UpdaterError::ChecksumMismatch {
        expected: normalized.clone(),
        actual: "<invalid-expected-hex>".to_string(),
    })?;
    if expected_bytes.len() != 32 {
        return Err(UpdaterError::ChecksumMismatch {
            expected: normalized,
            actual: "<invalid-expected-length>".to_string(),
        });
    }
    let actual_hex = compute_file_sha256(path)?;
    let actual_bytes = hex::decode(&actual_hex).map_err(|_| UpdaterError::ChecksumMismatch {
        expected: normalized.clone(),
        actual: actual_hex.clone(),
    })?;
    if !ct_eq_bytes(&expected_bytes, &actual_bytes) {
        return Err(UpdaterError::ChecksumMismatch {
            expected: normalized,
            actual: actual_hex,
        });
    }
    Ok(actual_hex)
}

/// Parse `SHA256SUMS.txt` for `asset_name` and verify `file_path` in constant time.
pub fn verify_download_sha256(
    file_path: &Path,
    sha256sums_txt: &str,
    asset_name: &str,
) -> Result<String, UpdaterError> {
    let expected = parse_sha256sums_for_asset(sha256sums_txt, asset_name)?;
    verify_file_sha256(file_path, &expected)
}

/// Extract exactly one root-level regular file named `target_binary_name` from a `.tar.gz`
/// archive into a newly created `staging_path` without external `tar` crate dependencies.
pub fn extract_binary_from_tar_gz(
    archive_path: &Path,
    target_binary_name: &str,
    staging_path: &Path,
) -> Result<u64, UpdaterError> {
    validate_target_binary_name(target_binary_name)?;

    let archive_file = File::open(archive_path).map_err(|e| {
        UpdaterError::Io(format!(
            "failed to open release archive {}: {e}",
            archive_path.display()
        ))
    })?;
    let gz = GzDecoder::new(archive_file);
    let mut reader = BoundedReader::new(gz, MAX_TAR_STREAM_BYTES);

    let mut extracted_bytes: Option<u64> = None;
    let mut pax_path_override: Option<String> = None;
    let mut pax_size_override: Option<u64> = None;
    let mut gnu_longname_override: Option<String> = None;

    for _entry_idx in 0..MAX_TAR_HEADER_ENTRIES {
        let mut header = [0u8; TAR_BLOCK_SIZE];
        if !read_tar_header_block(&mut reader, &mut header)? {
            break;
        }
        verify_tar_header_checksum(&header)?;

        let header_size = parse_tar_octal(&header[124..136])?;
        let typeflag = header[156];

        match typeflag {
            b'x' => {
                if header_size > MAX_PAX_HEADER_BYTES {
                    return Err(UpdaterError::InvalidArchive(
                        "PAX extended header exceeds safety cap".to_string(),
                    ));
                }
                let data = read_exact_vec(&mut reader, header_size as usize)?;
                skip_tar_padding(&mut reader, header_size)?;
                let (p, s) = parse_pax_records(&data)?;
                if p.is_some() {
                    pax_path_override = p;
                }
                if s.is_some() {
                    pax_size_override = s;
                }
                continue;
            }
            b'g' => {
                if header_size > MAX_PAX_HEADER_BYTES {
                    return Err(UpdaterError::InvalidArchive(
                        "PAX global header exceeds safety cap".to_string(),
                    ));
                }
                skip_bytes_and_padding(&mut reader, header_size)?;
                continue;
            }
            b'L' => {
                if header_size > MAX_GNU_LONGNAME_BYTES {
                    return Err(UpdaterError::InvalidArchive(
                        "GNU longname header exceeds safety cap".to_string(),
                    ));
                }
                let data = read_exact_vec(&mut reader, header_size as usize)?;
                skip_tar_padding(&mut reader, header_size)?;
                let trimmed = data.split(|&b| b == 0).next().unwrap_or(&[]);
                let name = std::str::from_utf8(trimmed).map_err(|_| {
                    UpdaterError::InvalidArchive("GNU longname is not valid UTF-8".to_string())
                })?;
                gnu_longname_override = Some(name.to_string());
                continue;
            }
            _ => {}
        }

        let effective_size = pax_size_override.take().unwrap_or(header_size);
        let raw_name = if let Some(p) = pax_path_override.take() {
            gnu_longname_override = None;
            p
        } else if let Some(g) = gnu_longname_override.take() {
            g
        } else {
            parse_header_name(&header)?
        };
        let normalized_name = normalize_and_validate_tar_path(&raw_name)?;

        let is_target = normalized_name == target_binary_name;
        if typeflag != b'0' && typeflag != b'\0' {
            if is_target {
                return Err(UpdaterError::InvalidArchive(format!(
                    "target binary {target_binary_name:?} is not a regular file (typeflag {typeflag})"
                )));
            }
            skip_bytes_and_padding(&mut reader, effective_size)?;
            continue;
        }

        if !is_target {
            skip_bytes_and_padding(&mut reader, effective_size)?;
            continue;
        }

        if extracted_bytes.is_some() {
            return Err(UpdaterError::InvalidArchive(format!(
                "duplicate entries found for target binary {target_binary_name:?}"
            )));
        }
        if effective_size == 0 {
            return Err(UpdaterError::InvalidArchive(format!(
                "target binary {target_binary_name:?} is empty"
            )));
        }
        if effective_size > MAX_EXTRACTED_BINARY_BYTES {
            return Err(UpdaterError::ResponseTooLarge {
                limit_bytes: MAX_EXTRACTED_BINARY_BYTES,
            });
        }

        write_staged_binary(&mut reader, effective_size, staging_path)?;
        skip_tar_padding(&mut reader, effective_size)?;
        extracted_bytes = Some(effective_size);
    }

    match extracted_bytes {
        Some(n) => Ok(n),
        None => Err(UpdaterError::InvalidArchive(format!(
            "release archive does not contain root-level binary {target_binary_name:?}"
        ))),
    }
}

fn validate_target_binary_name(name: &str) -> Result<(), UpdaterError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(UpdaterError::InvalidConfig(format!(
            "invalid target binary name: {name:?}"
        )));
    }
    Ok(())
}

fn read_tar_header_block<R: Read>(
    reader: &mut R,
    header: &mut [u8; TAR_BLOCK_SIZE],
) -> Result<bool, UpdaterError> {
    let mut filled = 0usize;
    while filled < TAR_BLOCK_SIZE {
        let n = reader.read(&mut header[filled..]).map_err(|e| {
            UpdaterError::InvalidArchive(format!("failed reading tar header block: {e}"))
        })?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(UpdaterError::InvalidArchive(
                "truncated tar header block".to_string(),
            ));
        }
        filled += n;
    }
    Ok(!header.iter().all(|&b| b == 0))
}

fn verify_tar_header_checksum(header: &[u8; TAR_BLOCK_SIZE]) -> Result<(), UpdaterError> {
    let expected = parse_tar_octal(&header[148..156])?;
    let mut computed: u64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        if (148..156).contains(&idx) {
            computed += u64::from(b' ');
        } else {
            computed += u64::from(b);
        }
    }
    if computed != expected {
        return Err(UpdaterError::InvalidArchive(format!(
            "tar header checksum mismatch (expected {expected}, got {computed})"
        )));
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, UpdaterError> {
    let trimmed = field.split(|&b| b == 0).next().unwrap_or(&[]).trim_ascii();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(trimmed)
        .map_err(|_| UpdaterError::InvalidArchive("non-UTF-8 numeric tar field".to_string()))?;
    u64::from_str_radix(s, 8).map_err(|_| {
        UpdaterError::InvalidArchive(format!("invalid octal value in tar header: {s:?}"))
    })
}

fn parse_header_name(header: &[u8; TAR_BLOCK_SIZE]) -> Result<String, UpdaterError> {
    let name_bytes = header[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
    let name = std::str::from_utf8(name_bytes).map_err(|_| {
        UpdaterError::InvalidArchive("tar entry name is not valid UTF-8".to_string())
    })?;
    let is_ustar = &header[257..263] == b"ustar\0" || &header[257..263] == b"ustar ";
    if is_ustar {
        let prefix_bytes = header[345..500].split(|&b| b == 0).next().unwrap_or(&[]);
        if !prefix_bytes.is_empty() {
            let prefix = std::str::from_utf8(prefix_bytes).map_err(|_| {
                UpdaterError::InvalidArchive("tar entry prefix is not valid UTF-8".to_string())
            })?;
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name.to_string())
}

fn parse_pax_records(data: &[u8]) -> Result<(Option<String>, Option<u64>), UpdaterError> {
    let text = std::str::from_utf8(data)
        .map_err(|_| UpdaterError::InvalidArchive("PAX header is not valid UTF-8".to_string()))?;
    let mut path_val: Option<String> = None;
    let mut size_val: Option<u64> = None;
    let mut cursor = 0usize;

    while cursor < text.len() {
        let rest = &text[cursor..];
        let Some(space_rel) = rest.find(' ') else {
            return Err(UpdaterError::InvalidArchive(
                "malformed PAX record (missing length delimiter)".to_string(),
            ));
        };
        let len_str = &rest[..space_rel];
        let rec_len: usize = len_str.parse().map_err(|_| {
            UpdaterError::InvalidArchive(format!("invalid PAX record length: {len_str:?}"))
        })?;
        if rec_len <= space_rel + 2 || rec_len > rest.len() {
            return Err(UpdaterError::InvalidArchive(
                "PAX record length out of bounds".to_string(),
            ));
        }
        let rec = &rest[..rec_len];
        if !rec.ends_with('\n') {
            return Err(UpdaterError::InvalidArchive(
                "PAX record missing trailing newline".to_string(),
            ));
        }
        let kv = &rec[space_rel + 1..rec_len - 1];
        if let Some((key, val)) = kv.split_once('=') {
            match key {
                "path" => path_val = Some(val.to_string()),
                "size" => {
                    let parsed = val.parse::<u64>().map_err(|_| {
                        UpdaterError::InvalidArchive(format!("invalid PAX size value: {val:?}"))
                    })?;
                    size_val = Some(parsed);
                }
                _ => {}
            }
        }
        cursor += rec_len;
    }

    Ok((path_val, size_val))
}

fn normalize_and_validate_tar_path(raw: &str) -> Result<String, UpdaterError> {
    if raw.contains('\0') {
        return Err(UpdaterError::InvalidArchive(
            "tar entry path contains NUL byte".to_string(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains('\\') {
        return Err(UpdaterError::InvalidArchive(format!(
            "tar entry path must be relative POSIX: {raw:?}"
        )));
    }
    if raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' {
        return Err(UpdaterError::InvalidArchive(format!(
            "tar entry path contains drive prefix: {raw:?}"
        )));
    }
    let mut trimmed = raw;
    while let Some(stripped) = trimmed.strip_prefix("./") {
        trimmed = stripped;
    }
    let cleaned = trimmed.trim_end_matches('/');
    if cleaned.split('/').any(|seg| seg == "..") {
        return Err(UpdaterError::InvalidArchive(format!(
            "tar entry path escapes archive root: {raw:?}"
        )));
    }
    Ok(cleaned.to_string())
}

fn read_exact_vec<R: Read>(reader: &mut R, len: usize) -> Result<Vec<u8>, UpdaterError> {
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| UpdaterError::InvalidArchive(format!("truncated tar metadata entry: {e}")))?;
    Ok(buf)
}

fn skip_bytes_and_padding<R: Read>(reader: &mut R, size: u64) -> Result<(), UpdaterError> {
    let pad = (TAR_BLOCK_SIZE as u64 - (size % TAR_BLOCK_SIZE as u64)) % TAR_BLOCK_SIZE as u64;
    let total = size.saturating_add(pad);
    if total == 0 {
        return Ok(());
    }
    let mut limited = reader.by_ref().take(total);
    let copied = io::copy(&mut limited, &mut io::sink()).map_err(|e| {
        UpdaterError::InvalidArchive(format!("failed skipping tar entry payload: {e}"))
    })?;
    if copied != total {
        return Err(UpdaterError::InvalidArchive(
            "unexpected EOF while skipping tar entry payload".to_string(),
        ));
    }
    Ok(())
}

fn skip_tar_padding<R: Read>(reader: &mut R, size: u64) -> Result<(), UpdaterError> {
    let pad = (TAR_BLOCK_SIZE as u64 - (size % TAR_BLOCK_SIZE as u64)) % TAR_BLOCK_SIZE as u64;
    if pad == 0 {
        return Ok(());
    }
    let mut buf = [0u8; TAR_BLOCK_SIZE];
    reader.read_exact(&mut buf[..pad as usize]).map_err(|e| {
        UpdaterError::InvalidArchive(format!("unexpected EOF in tar entry padding: {e}"))
    })?;
    Ok(())
}

fn create_staging_file(staging_path: &Path) -> Result<File, UpdaterError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755);
    }
    opts.open(staging_path).map_err(|e| {
        UpdaterError::Io(format!(
            "failed to create staging file {}: {e}",
            staging_path.display()
        ))
    })
}

fn write_staged_binary<R: Read>(
    reader: &mut R,
    size: u64,
    staging_path: &Path,
) -> Result<(), UpdaterError> {
    let mut out = create_staging_file(staging_path)?;
    let mut limited = reader.by_ref().take(size);
    let copied = io::copy(&mut limited, &mut out).map_err(|e| {
        UpdaterError::Io(format!(
            "failed writing staged binary {}: {e}",
            staging_path.display()
        ))
    })?;
    if copied != size {
        return Err(UpdaterError::InvalidArchive(
            "unexpected EOF while extracting target binary".to_string(),
        ));
    }
    out.sync_all().map_err(|e| {
        UpdaterError::Io(format!(
            "failed syncing staged binary {}: {e}",
            staging_path.display()
        ))
    })?;
    set_executable_mode(staging_path)?;
    Ok(())
}

fn copy_raw_binary_to_staging(
    source_path: &Path,
    staging_path: &Path,
) -> Result<u64, UpdaterError> {
    let src = File::open(source_path).map_err(|e| {
        UpdaterError::Io(format!(
            "failed to open downloaded binary {}: {e}",
            source_path.display()
        ))
    })?;
    let mut bounded = BoundedReader::new(src, MAX_EXTRACTED_BINARY_BYTES);
    let mut out = create_staging_file(staging_path)?;
    let copied = io::copy(&mut bounded, &mut out).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData {
            UpdaterError::ResponseTooLarge {
                limit_bytes: MAX_EXTRACTED_BINARY_BYTES,
            }
        } else {
            UpdaterError::Io(format!(
                "failed copying binary to staging file {}: {e}",
                staging_path.display()
            ))
        }
    })?;
    if copied == 0 {
        return Err(UpdaterError::InvalidArchive(
            "downloaded standalone binary is empty".to_string(),
        ));
    }
    out.sync_all().map_err(|e| {
        UpdaterError::Io(format!(
            "failed syncing staged binary {}: {e}",
            staging_path.display()
        ))
    })?;
    set_executable_mode(staging_path)?;
    Ok(copied)
}

fn set_executable_mode(path: &Path) -> Result<(), UpdaterError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(path, perms).map_err(|e| {
            UpdaterError::Io(format!(
                "failed setting executable permissions on {}: {e}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn sync_parent_dir(path: &Path) {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    match File::open(parent) {
        Ok(dir) => sync_dir_best_effort(&dir),
        Err(e) => eprintln!(
            "mcp-studio: failed opening parent directory {} for fsync: {e}",
            parent.display()
        ),
    }
}

/// Run the staged binary with `--help` using a bounded timeout before atomic replacement.
pub fn smoke_test_binary(binary_path: &Path) -> Result<(), UpdaterError> {
    let mut child = Command::new(binary_path)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            UpdaterError::SmokeTestFailed(format!(
                "failed to spawn staged binary {}: {e}",
                binary_path.display()
            ))
        })?;

    let deadline = Instant::now() + SMOKE_TEST_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_child(&mut child);
                    return Err(UpdaterError::SmokeTestFailed(format!(
                        "smoke test (`--help`) timed out after {}s",
                        SMOKE_TEST_TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(SMOKE_POLL_INTERVAL);
            }
            Err(e) => {
                terminate_child(&mut child);
                return Err(UpdaterError::SmokeTestFailed(format!(
                    "failed waiting for smoke test process: {e}"
                )));
            }
        }
    };

    if status.success() {
        return Ok(());
    }

    let mut stderr_buf = Vec::new();
    if let Some(stderr) = child.stderr.take()
        && let Err(e) = stderr
            .take(MAX_SMOKE_STDERR_BYTES)
            .read_to_end(&mut stderr_buf)
    {
        eprintln!("mcp-studio: failed reading smoke test stderr: {e}");
    }
    let detail: String = String::from_utf8_lossy(&stderr_buf)
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect();
    if detail.is_empty() {
        Err(UpdaterError::SmokeTestFailed(format!(
            "smoke test (`--help`) exited with status {status}"
        )))
    } else {
        Err(UpdaterError::SmokeTestFailed(format!(
            "smoke test (`--help`) exited with status {status}: {detail}"
        )))
    }
}

/// Atomically copy `exe_path` to `backup_path` (same-directory temp file + rename).
pub fn backup_binary(exe_path: &Path, backup_path: &Path) -> Result<(), UpdaterError> {
    let parent = exe_parent_dir(backup_path)?;
    let name = exe_file_name(backup_path)?;
    let tmp_path = parent.join(format!(".{name}.tmp-{}", next_unique_suffix()));
    let mut guard = StagingGuard::new(tmp_path.clone());

    copy_raw_binary_to_staging(exe_path, &tmp_path)
        .map_err(|e| UpdaterError::BackupFailed(format!("failed copying binary backup: {e}")))?;
    fs::rename(&tmp_path, backup_path).map_err(|e| {
        UpdaterError::BackupFailed(format!(
            "failed finalizing binary backup {}: {e}",
            backup_path.display()
        ))
    })?;
    guard.disarm();
    sync_parent_dir(backup_path);
    Ok(())
}

/// Create a WAL-safe SQLite snapshot at `data_dir/backups/pre-update-<old>-to-<new>.db`.
///
/// Returns `Ok(None)` when `mcp-studio.db` does not exist yet (fresh instance).
pub fn backup_sqlite_pre_update(
    data_dir: &Path,
    current_version: &str,
    target_version: &str,
) -> Result<Option<PathBuf>, UpdaterError> {
    let db_path = data_dir.join(DB_FILENAME);
    if !db_path.exists() {
        return Ok(None);
    }
    let backup_dir = data_dir.join(BACKUPS_DIRNAME);
    fs::create_dir_all(&backup_dir).map_err(|e| {
        UpdaterError::BackupFailed(format!(
            "failed creating backup directory {}: {e}",
            backup_dir.display()
        ))
    })?;

    let old_tok = sanitize_version_token(current_version);
    let new_tok = sanitize_version_token(target_version);
    let mut out_path = backup_dir.join(format!("pre-update-{old_tok}-to-{new_tok}.db"));
    if out_path.exists() {
        out_path = backup_dir.join(format!(
            "pre-update-{old_tok}-to-{new_tok}-{}.db",
            next_unique_suffix()
        ));
    }

    let db = mcp_studio_storage::db::Db::open(&db_path).map_err(|e| {
        UpdaterError::BackupFailed(format!(
            "failed opening SQLite database {} for pre-update backup: {e}",
            db_path.display()
        ))
    })?;
    mcp_studio_storage::db::backup_database_to_path(&db, &out_path).map_err(|e| {
        UpdaterError::BackupFailed(format!(
            "failed writing pre-update SQLite snapshot {}: {e}",
            out_path.display()
        ))
    })?;
    Ok(Some(out_path))
}

/// Archive `data_dir` to sibling `data_dir.bak-<old_version>` on `major-breaking` override.
///
/// Returns `Ok(None)` if `data_dir` does not exist.
pub fn archive_data_dir_for_major(
    data_dir: &Path,
    current_version: &str,
) -> Result<Option<PathBuf>, UpdaterError> {
    if !data_dir.exists() {
        return Ok(None);
    }
    let parent = data_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            UpdaterError::BackupFailed(format!(
                "cannot archive root data directory without parent: {}",
                data_dir.display()
            ))
        })?;
    let name = data_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UpdaterError::BackupFailed(format!(
                "data directory has no valid name: {}",
                data_dir.display()
            ))
        })?;
    let old_tok = sanitize_version_token(current_version);
    let mut archive_path = parent.join(format!("{name}.bak-{old_tok}"));
    if archive_path.exists() {
        archive_path = parent.join(format!("{name}.bak-{old_tok}-{}", next_unique_suffix()));
    }
    fs::rename(data_dir, &archive_path).map_err(|e| {
        UpdaterError::BackupFailed(format!(
            "failed archiving data directory {} to {}: {e}",
            data_dir.display(),
            archive_path.display()
        ))
    })?;
    sync_parent_dir(&archive_path);
    Ok(Some(archive_path))
}

/// Atomically replace `target_exe` with `staging_path` (same-filesystem rename).
///
/// On Windows, the running executable is moved aside to `<exe_name>.old` first.
pub fn atomic_replace_binary(staging_path: &Path, target_exe: &Path) -> Result<(), UpdaterError> {
    set_executable_mode(staging_path)?;

    #[cfg(not(windows))]
    {
        fs::rename(staging_path, target_exe).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
                UpdaterError::PermissionDenied(format!(
                    "failed to replace {}: {e}; run with sudo or relocate binary to a user-writable directory",
                    target_exe.display()
                ))
            }
            _ => UpdaterError::Io(format!(
                "atomic rename failed ({} -> {}): {e}",
                staging_path.display(),
                target_exe.display()
            )),
        })?;
        sync_parent_dir(target_exe);
        Ok(())
    }

    #[cfg(windows)]
    {
        let old_path = windows_old_binary_path(target_exe)?;
        remove_temp_file(&old_path);
        fs::rename(target_exe, &old_path).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => UpdaterError::PermissionDenied(format!(
                "failed to move active binary {} aside: {e}",
                target_exe.display()
            )),
            _ => UpdaterError::Io(format!(
                "failed moving active binary {} aside: {e}",
                target_exe.display()
            )),
        })?;
        if let Err(e) = fs::rename(staging_path, target_exe) {
            if let Err(restore_err) = fs::rename(&old_path, target_exe) {
                eprintln!(
                    "mcp-studio: critical error restoring {} from {}: {restore_err}",
                    target_exe.display(),
                    old_path.display()
                );
            }
            return Err(UpdaterError::Io(format!(
                "failed promoting staged binary {} into {}: {e}",
                staging_path.display(),
                target_exe.display()
            )));
        }
        sync_parent_dir(target_exe);
        Ok(())
    }
}

/// Remove any leftover `<exe_name>.old` binary produced by a previous Windows self-update.
pub fn cleanup_windows_old_binary(exe_path: &Path) {
    let resolved = match resolve_canonical_exe(exe_path) {
        Ok((canon, _)) => canon,
        Err(_) => exe_path.to_path_buf(),
    };
    if let Ok(old_path) = windows_old_binary_path(&resolved) {
        remove_temp_file(&old_path);
    }
}

/// Execute the full fail-closed installation pipeline for an already-downloaded archive.
pub fn install_verified_archive(req: &InstallRequest<'_>) -> Result<InstallOutcome, UpdaterError> {
    let (canonical_exe, was_symlink) = resolve_canonical_exe(req.exe_path)?;
    let target_dir = exe_parent_dir(&canonical_exe)?;
    let exe_name = exe_file_name(&canonical_exe)?;

    // Verify writability upfront before unpacking or backing up.
    check_target_dir_writable(target_dir)?;

    let verified_sha256 = verify_file_sha256(req.archive_path, req.expected_sha256)?;

    let staging_path = target_dir.join(format!(".{exe_name}.staging-{}", next_unique_suffix()));
    let mut staging_guard = StagingGuard::new(staging_path.clone());

    match req.asset.archive_kind {
        ArchiveKind::TarGz => {
            extract_binary_from_tar_gz(req.archive_path, req.asset.binary_name, &staging_path)?;
        }
        ArchiveKind::RawExe => {
            copy_raw_binary_to_staging(req.archive_path, &staging_path)?;
        }
    }

    smoke_test_binary(&staging_path)?;

    let backup_binary_path = if req.create_backup {
        let prev_path = prev_binary_path(&canonical_exe)?;
        backup_binary(&canonical_exe, &prev_path)?;
        Some(prev_path)
    } else {
        None
    };

    let mut db_backup_path = None;
    let mut data_dir_archive_path = None;
    if let Some(data_dir) = req.data_dir {
        match req.tier {
            UpdateTier::Safe => {}
            UpdateTier::MinorBreaking => {
                db_backup_path =
                    backup_sqlite_pre_update(data_dir, req.current_version, req.target_version)?;
            }
            UpdateTier::MajorBreaking => {
                data_dir_archive_path = archive_data_dir_for_major(data_dir, req.current_version)?;
            }
        }
    }

    if let Some(staged) = staging_guard.path() {
        atomic_replace_binary(staged, &canonical_exe)?;
        staging_guard.disarm();
    }

    Ok(InstallOutcome {
        installed_path: canonical_exe,
        backup_binary_path,
        db_backup_path,
        data_dir_archive_path,
        verified_sha256,
        was_symlink,
    })
}

/// Restore the active executable from `<exe_name>.prev` after passing a `--help` smoke test.
pub fn rollback_binary(exe_path: &Path) -> Result<RollbackOutcome, UpdaterError> {
    let (canonical_exe, _) = resolve_canonical_exe(exe_path)?;
    let target_dir = exe_parent_dir(&canonical_exe)?;
    let exe_name = exe_file_name(&canonical_exe)?;
    let prev_path = prev_binary_path(&canonical_exe)?;

    if !prev_path.exists() {
        return Err(UpdaterError::NotFound(format!(
            "rollback backup not found at {}",
            prev_path.display()
        )));
    }
    check_target_dir_writable(target_dir)?;

    let staging_path = target_dir.join(format!(".{exe_name}.rollback-{}", next_unique_suffix()));
    let mut guard = StagingGuard::new(staging_path.clone());
    copy_raw_binary_to_staging(&prev_path, &staging_path)?;
    smoke_test_binary(&staging_path)?;

    if let Some(staged) = guard.path() {
        atomic_replace_binary(staged, &canonical_exe)?;
        guard.disarm();
    }

    Ok(RollbackOutcome {
        restored_path: canonical_exe,
        from_backup_path: prev_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-install-{tag}-{}", next_unique_suffix()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_tar_header(buf: &mut Vec<u8>, name: &str, typeflag: u8, size: u64) {
        let mut h = [0u8; TAR_BLOCK_SIZE];
        let nb = name.as_bytes();
        h[..nb.len()].copy_from_slice(nb);
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{size:011o}\0");
        h[124..136].copy_from_slice(size_oct.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let sum_oct = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(sum_oct.as_bytes());
        buf.extend_from_slice(&h);
    }

    fn append_tar_entry(tar: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
        write_tar_header(tar, name, typeflag, payload.len() as u64);
        tar.extend_from_slice(payload);
        let pad = (TAR_BLOCK_SIZE - (payload.len() % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE;
        tar.resize(tar.len() + pad, 0);
    }

    fn make_tar_gz(path: &Path, entries: &[(&str, u8, &[u8])]) {
        let mut tar = Vec::new();
        for &(name, typeflag, payload) in entries {
            append_tar_entry(&mut tar, name, typeflag, payload);
        }
        tar.resize(tar.len() + TAR_BLOCK_SIZE * 2, 0);

        let file = File::create(path).unwrap();
        let mut gz = GzEncoder::new(file, Compression::default());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap();
    }

    #[cfg(unix)]
    fn write_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn tar_gz_extractor_selects_root_binary_and_rejects_traversal_and_symlinks() {
        let dir = temp_dir("tar-extract");

        let ok_archive = dir.join("ok.tar.gz");
        make_tar_gz(
            &ok_archive,
            &[
                ("./", b'5', b""),
                ("./README.md", b'0', b"readme"),
                ("./nested/mcp-studio", b'0', b"wrong-nested"),
                ("./mcp-studio", b'0', b"real-binary-bytes"),
            ],
        );
        let out_bin = dir.join("staged-ok");
        let n = extract_binary_from_tar_gz(&ok_archive, "mcp-studio", &out_bin).unwrap();
        assert_eq!(n, 17);
        assert_eq!(fs::read(&out_bin).unwrap(), b"real-binary-bytes");

        // PAX path override works cleanly.
        let pax_archive = dir.join("pax.tar.gz");
        let mut pax_rec = "path=./mcp-studio\n".to_string();
        let rec_len = format!("{} ", pax_rec.len() + 3).len() + pax_rec.len();
        pax_rec = format!("{rec_len} {pax_rec}");
        make_tar_gz(
            &pax_archive,
            &[
                ("PaxHeaders/entry", b'x', pax_rec.as_bytes()),
                ("placeholder-name", b'0', b"pax-binary"),
            ],
        );
        let out_pax = dir.join("staged-pax");
        extract_binary_from_tar_gz(&pax_archive, "mcp-studio", &out_pax).unwrap();
        assert_eq!(fs::read(&out_pax).unwrap(), b"pax-binary");

        // Path traversal must fail closed.
        let bad_trav = dir.join("trav.tar.gz");
        make_tar_gz(&bad_trav, &[("../mcp-studio", b'0', b"evil")]);
        assert!(matches!(
            extract_binary_from_tar_gz(&bad_trav, "mcp-studio", &dir.join("s1")),
            Err(UpdaterError::InvalidArchive(_))
        ));

        // Symlink posing as target binary must fail closed.
        let bad_link = dir.join("link.tar.gz");
        make_tar_gz(&bad_link, &[("./mcp-studio", b'2', b"")]);
        assert!(matches!(
            extract_binary_from_tar_gz(&bad_link, "mcp-studio", &dir.join("s2")),
            Err(UpdaterError::InvalidArchive(_))
        ));

        // Duplicate entries for target binary must fail closed.
        let dup_bin = dir.join("dup.tar.gz");
        make_tar_gz(
            &dup_bin,
            &[
                ("./mcp-studio", b'0', b"one"),
                ("./mcp-studio", b'0', b"two"),
            ],
        );
        assert!(matches!(
            extract_binary_from_tar_gz(&dup_bin, "mcp-studio", &dir.join("s3")),
            Err(UpdaterError::InvalidArchive(_))
        ));

        // Missing target binary must fail closed.
        let miss = dir.join("miss.tar.gz");
        make_tar_gz(&miss, &[("./README.md", b'0', b"docs")]);
        assert!(matches!(
            extract_binary_from_tar_gz(&miss, "mcp-studio", &dir.join("s4")),
            Err(UpdaterError::InvalidArchive(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_mode_classification_and_sha256_verification() {
        let dir = temp_dir("mode-sha");
        let bin = dir.join("mcp-studio");
        fs::write(&bin, b"hello").unwrap();
        assert_eq!(detect_install_mode_with(&bin, true), InstallMode::Container);
        assert_eq!(
            detect_install_mode_with(&bin, false),
            InstallMode::UserWritable
        );

        let expected = hex::encode(Sha256::digest(b"hello"));
        let sums = format!("{expected}  mcp-studio-linux-amd64.tar.gz\n");
        assert_eq!(
            verify_download_sha256(&bin, &sums, "mcp-studio-linux-amd64.tar.gz").unwrap(),
            expected
        );
        assert!(matches!(
            verify_file_sha256(
                &bin,
                "0000000000000000000000000000000000000000000000000000000000000000"
            ),
            Err(UpdaterError::ChecksumMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn full_install_minor_backup_smoke_failure_and_rollback_cycle() {
        let dir = temp_dir("full-cycle");
        let bin_dir = dir.join("bin");
        let data_dir = dir.join("data");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let exe = bin_dir.join("mcp-studio");
        write_script(&exe, "#!/bin/sh\necho old-v0.2.5\nexit 0\n");

        // Prepare live SQLite DB to verify pre-update backup creation.
        let db_path = data_dir.join(DB_FILENAME);
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &data_dir.join(BACKUPS_DIRNAME), 100)
            .unwrap();
        drop(db);

        // 1. Failing smoke test leaves active binary untouched and cleans up staging.
        let bad_archive = dir.join("bad-smoke.tar.gz");
        make_tar_gz(
            &bad_archive,
            &[("./mcp-studio", b'0', b"#!/bin/sh\necho boom >&2\nexit 1\n")],
        );
        let bad_sha = compute_file_sha256(&bad_archive).unwrap();
        let asset = PlatformAsset {
            asset_name: "mcp-studio-linux-amd64.tar.gz",
            binary_name: "mcp-studio",
            archive_kind: ArchiveKind::TarGz,
        };
        let bad_res = install_verified_archive(&InstallRequest {
            exe_path: &exe,
            data_dir: Some(&data_dir),
            current_version: "v0.2.5",
            target_version: "v0.3.0",
            tier: UpdateTier::MinorBreaking,
            asset,
            archive_path: &bad_archive,
            expected_sha256: &bad_sha,
            create_backup: true,
        });
        assert!(matches!(bad_res, Err(UpdaterError::SmokeTestFailed(_))));
        assert!(fs::read_to_string(&exe).unwrap().contains("old-v0.2.5"));

        // 2. Valid minor-breaking update replaces binary, saves `.prev`, and backs up SQLite.
        let good_archive = dir.join("good.tar.gz");
        make_tar_gz(
            &good_archive,
            &[(
                "./mcp-studio",
                b'0',
                b"#!/bin/sh\necho new-v0.3.0\nexit 0\n",
            )],
        );
        let good_sha = compute_file_sha256(&good_archive).unwrap();
        let outcome = install_verified_archive(&InstallRequest {
            exe_path: &exe,
            data_dir: Some(&data_dir),
            current_version: "v0.2.5",
            target_version: "v0.3.0",
            tier: UpdateTier::MinorBreaking,
            asset,
            archive_path: &good_archive,
            expected_sha256: &good_sha,
            create_backup: true,
        })
        .unwrap();
        assert!(fs::read_to_string(&exe).unwrap().contains("new-v0.3.0"));
        assert!(outcome.backup_binary_path.as_ref().unwrap().exists());
        let db_bak = outcome.db_backup_path.as_ref().unwrap();
        assert!(db_bak.exists());
        assert!(
            db_bak
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("pre-update-v0.2.5-to-v0.3.0")
        );

        // 3. Rollback restores old-v0.2.5 cleanly while leaving `.prev` intact.
        let rb = rollback_binary(&exe).unwrap();
        assert!(fs::read_to_string(&exe).unwrap().contains("old-v0.2.5"));
        assert!(rb.from_backup_path.exists());

        // 4. Major-breaking override archives data_dir cleanly.
        let major_archive = dir.join("major.tar.gz");
        make_tar_gz(
            &major_archive,
            &[(
                "./mcp-studio",
                b'0',
                b"#!/bin/sh\necho major-v1.0.0\nexit 0\n",
            )],
        );
        let major_sha = compute_file_sha256(&major_archive).unwrap();
        let major_out = install_verified_archive(&InstallRequest {
            exe_path: &exe,
            data_dir: Some(&data_dir),
            current_version: "v0.2.5",
            target_version: "v1.0.0",
            tier: UpdateTier::MajorBreaking,
            asset,
            archive_path: &major_archive,
            expected_sha256: &major_sha,
            create_backup: true,
        })
        .unwrap();
        let archived = major_out.data_dir_archive_path.unwrap();
        assert!(archived.exists());
        assert!(!data_dir.exists());
        assert!(fs::read_to_string(&exe).unwrap().contains("major-v1.0.0"));

        let _ = fs::remove_dir_all(&dir);
    }
}
