//! Workspace-contained `file://` URI encoding/decoding and bounded cross-file UTF-8 source caching.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(super) const MAX_CROSS_FILE_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CROSS_FILE_SOURCE_CACHE_BYTES: usize = 8 * 1024 * 1024;

fn percent_encode_uri_path(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        let safe = matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        );
        if safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_uri_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_file_uri_path(uri: &str) -> Option<PathBuf> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    // Strip raw query/fragment before decoding so percent-encoded `%23`/`%3F` in filenames survive.
    let before_query = rest.split(['?', '#']).next().unwrap_or(rest);
    let slash_idx = before_query.find('/')?;
    let authority = &before_query[..slash_idx];
    let raw_path = &before_query[slash_idx..];
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let decoded = percent_decode_uri_path(raw_path)?;
    if decoded.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    #[cfg(windows)]
    let normalized = {
        let b = decoded.as_bytes();
        if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
            decoded[1..].to_string()
        } else {
            decoded
        }
    };
    #[cfg(not(windows))]
    let normalized = decoded;
    let candidate = PathBuf::from(normalized);
    if !candidate.is_absolute() {
        return None;
    }
    Some(candidate)
}

pub(super) fn file_uris_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (decode_file_uri_path(a), decode_file_uri_path(b)) {
        (Some(pa), Some(pb)) => pa == pb,
        _ => false,
    }
}

/// Convert a `file://` LSP URI to a workspace-relative POSIX path, enforcing strict
/// percent-decoding (rejecting non-hex escapes, NUL bytes, and invalid UTF-8), empty or
/// `localhost` authority, no `..` traversal, and canonicalized containment inside `project_dir`
/// (rejecting symlinks and dangling intermediate symlinks that escape the workspace).
pub fn file_uri_to_rel_path(project_dir: &Path, uri: &str) -> Option<String> {
    let candidate = decode_file_uri_path(uri)?;
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let root = fs::canonicalize(project_dir).ok()?;
    let resolved = match fs::canonicalize(&candidate) {
        Ok(canon) => canon,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Walk up to the deepest existing ancestor while rejecting any dangling symlink.
            let mut cur = candidate.as_path();
            let mut tail: Vec<std::ffi::OsString> = Vec::new();
            let canon_anc = loop {
                if let Ok(meta) = fs::symlink_metadata(cur)
                    && meta.file_type().is_symlink()
                {
                    return None;
                }
                match fs::canonicalize(cur) {
                    Ok(anc) => break anc,
                    Err(ae) if ae.kind() == std::io::ErrorKind::NotFound => {
                        let name = cur.file_name()?;
                        tail.push(name.to_os_string());
                        cur = cur.parent()?;
                    }
                    Err(_) => return None,
                }
            };
            let mut rebuilt = canon_anc;
            for part in tail.into_iter().rev() {
                if part == "." {
                    continue;
                }
                rebuilt.push(part);
            }
            rebuilt
        }
        Err(_) => return None,
    };
    if !resolved.starts_with(&root) {
        return None;
    }
    let rel = resolved.strip_prefix(&root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

pub(super) fn path_to_file_uri(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = percent_encode_uri_path(&abs.to_string_lossy().replace('\\', "/"));
    if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

fn read_bounded_project_utf8(root: &Path, rel_path: &str, max_bytes: usize) -> Option<String> {
    let full = root.join(rel_path);
    let sym_meta = fs::symlink_metadata(&full).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
    let canon = fs::canonicalize(&full).ok()?;
    if !canon.starts_with(root) || canon == *root {
        return None;
    }
    let file = fs::File::open(&canon).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

pub(super) struct CrossFileSourceCache<'a> {
    root: Option<PathBuf>,
    active_doc: Option<(&'a str, &'a str)>,
    disk_cache: HashMap<String, Option<String>>,
    cached_bytes: usize,
}

impl<'a> CrossFileSourceCache<'a> {
    pub(super) fn new(project_dir: &Path, active_doc: Option<(&'a str, &'a str)>) -> Self {
        let root = match fs::canonicalize(project_dir) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!(
                    "mcp-studio-ast-engine: failed to canonicalize project_dir for cross-file read '{}': {e}",
                    project_dir.display()
                );
                None
            }
        };
        Self {
            root,
            active_doc,
            disk_cache: HashMap::new(),
            cached_bytes: 0,
        }
    }

    pub(super) fn get(&mut self, rel_path: &str) -> Option<&str> {
        if let Some((active_rel, active_src)) = self.active_doc
            && active_rel == rel_path
        {
            return Some(active_src);
        }
        if !self.disk_cache.contains_key(rel_path) {
            let loaded = self.root.as_ref().and_then(|root| {
                read_bounded_project_utf8(root, rel_path, MAX_CROSS_FILE_SOURCE_BYTES)
            });
            let added = loaded.as_ref().map_or(0, String::len);
            if loaded.is_some()
                && self.cached_bytes.saturating_add(added) <= MAX_CROSS_FILE_SOURCE_CACHE_BYTES
            {
                self.cached_bytes = self.cached_bytes.saturating_add(added);
                self.disk_cache.insert(rel_path.to_string(), loaded);
            } else {
                // Record `None` to avoid re-reading oversized/unreadable files or exceeding cache cap.
                self.disk_cache.insert(rel_path.to_string(), None);
            }
        }
        self.disk_cache.get(rel_path).and_then(|o| o.as_deref())
    }
}
