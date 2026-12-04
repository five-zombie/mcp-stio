//! Kebijakan scope, path & symlink guard, serta isolasi lintas workspace
//! (F3b: T-3.8, T-3.9; features/security-routing.md, D21).
//!
//! Prinsip:
//! - Deny by default untuk path di luar `project_dir`, symlink yang keluar root,
//!   mutasi di luar `trusted_dir_projects`, `ignored_paths`, dan tool di luar
//!   allowlist/dalam denylist.
//! - Satu agen, satu workspace untuk menulis (D21); tulis lintas workspace
//!   selalu ditolak; baca lintas hanya untuk tool read-only terbatas.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Tool read-only terbatas yang diizinkan untuk baca lintas workspace (D21).
pub const CROSS_WORKSPACE_READ_TOOLS: &[&str] = &[
    "code.grep",
    "code.symbol",
    "code.preview",
    "symbol.find",
    "symbol.overview",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPolicyError {
    EmptyPath,
    InvalidPath,
    PathTraversal,
    SymlinkEscape,
    OutsideProjectRoot,
    IgnoredPath,
    UntrustedProjectDir,
    Io(String),
}

impl std::fmt::Display for PathPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathPolicyError::EmptyPath => write!(f, "path tidak boleh kosong"),
            PathPolicyError::InvalidPath => write!(f, "path tidak valid"),
            PathPolicyError::PathTraversal => write!(f, "path traversal ditolak"),
            PathPolicyError::SymlinkEscape => {
                write!(f, "symlink keluar dari batas direktori ditolak")
            }
            PathPolicyError::OutsideProjectRoot => write!(f, "path di luar root proyek"),
            PathPolicyError::IgnoredPath => write!(f, "path masuk daftar ignored_paths"),
            PathPolicyError::UntrustedProjectDir => {
                write!(f, "direktori proyek di luar trusted_dir_projects")
            }
            PathPolicyError::Io(m) => write!(f, "I/O path gagal: {m}"),
        }
    }
}

/// Validasi dan kanonikalisasi `project_dir` terhadap `trusted_dir_projects`.
///
/// Menolak direktori yang tidak ada, bukan direktori, atau (setelah resolusi
/// symlink) tidak berada di dalam salah satu `trusted_dirs`. Bila `trusted_dirs`
/// kosong → deny by default (`UntrustedProjectDir`).
pub fn validate_project_dir(
    project_dir: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, PathPolicyError> {
    if project_dir.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    let canonical =
        std::fs::canonicalize(project_dir).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canonical.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }
    if !is_within_trusted_dirs(&canonical, trusted_dirs)? {
        return Err(PathPolicyError::UntrustedProjectDir);
    }
    Ok(canonical)
}

/// Cek apakah `canonical_dir` berada di dalam salah satu `trusted_dirs`
/// (masing-masing dikanonikalisasi agar symlink tidak mem-bypass).
pub fn is_within_trusted_dirs(
    canonical_dir: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<bool, PathPolicyError> {
    if trusted_dirs.is_empty() {
        return Ok(false);
    }
    for root in trusted_dirs {
        if let Ok(canon_root) = std::fs::canonicalize(root)
            && canonical_dir.starts_with(&canon_root)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolusi path relatif di dalam `project_root` dengan:
/// 1. Tolak path kosong, NUL byte, absolute path, dan `..` traversal.
/// 2. Symlink guard: setiap komponen (termasuk target baru yang belum ada,
///    diperiksa via ancestor terdekat) tidak boleh keluar dari `project_root`.
/// 3. `ignored_paths`: tolak bila path relatif cocok pola abaikan.
/// 4. Untuk `is_mutation == true`: pastikan `project_root` ada di `trusted_dirs`.
pub fn resolve_safe_path(
    project_root: &Path,
    rel_path: &str,
    ignored_paths: &[String],
    is_mutation: bool,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, PathPolicyError> {
    if rel_path.is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    if rel_path.contains('\0') {
        return Err(PathPolicyError::InvalidPath);
    }

    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(PathPolicyError::PathTraversal);
    }

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => clean_rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::PathTraversal);
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }

    let canon_root =
        std::fs::canonicalize(project_root).map_err(|e| PathPolicyError::Io(e.to_string()))?;
    if !canon_root.is_dir() {
        return Err(PathPolicyError::InvalidPath);
    }

    if is_mutation && !is_within_trusted_dirs(&canon_root, trusted_dirs)? {
        return Err(PathPolicyError::UntrustedProjectDir);
    }

    let rel_norm = clean_rel.to_string_lossy().replace('\\', "/");
    if is_ignored(&rel_norm, ignored_paths) {
        return Err(PathPolicyError::IgnoredPath);
    }

    // Periksa setiap segmen yang sudah ada di disk: bila symlink keluar root → tolak.
    let mut cur = canon_root.clone();
    let mut remaining = Vec::new();
    let mut found_missing = false;

    for comp in clean_rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(PathPolicyError::PathTraversal);
        };
        if found_missing {
            remaining.push(seg.to_os_string());
            continue;
        }
        let next = cur.join(seg);
        match std::fs::symlink_metadata(&next) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    let resolved =
                        std::fs::canonicalize(&next).map_err(|_| PathPolicyError::SymlinkEscape)?;
                    if !resolved.starts_with(&canon_root) {
                        return Err(PathPolicyError::SymlinkEscape);
                    }
                    cur = resolved;
                } else {
                    cur = next;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                found_missing = true;
                remaining.push(seg.to_os_string());
            }
            Err(e) => return Err(PathPolicyError::Io(e.to_string())),
        }
    }

    let mut final_path = if cur.exists() {
        std::fs::canonicalize(&cur).map_err(|e| PathPolicyError::Io(e.to_string()))?
    } else {
        cur
    };
    if !final_path.starts_with(&canon_root) {
        return Err(PathPolicyError::OutsideProjectRoot);
    }
    for seg in remaining {
        final_path.push(seg);
    }

    // Pastikan hasil akhir juga tidak kena ignored_paths bila symlink menunjuk
    // ke path terabaikan di dalam root proyek.
    if let Ok(rel_after) = final_path.strip_prefix(&canon_root) {
        let norm_after = rel_after.to_string_lossy().replace('\\', "/");
        if is_ignored(&norm_after, ignored_paths) {
            return Err(PathPolicyError::IgnoredPath);
        }
    }

    Ok(final_path)
}

/// Cek apakah `rel_norm` (separator `/`) cocok dengan salah satu pola `ignored_paths`.
pub fn is_ignored(rel_norm: &str, patterns: &[String]) -> bool {
    let rel_norm = rel_norm.trim_start_matches('/');
    let segments: Vec<&str> = rel_norm.split('/').collect();
    for raw in patterns {
        let p = raw.trim().trim_start_matches('/').trim_end_matches('/');
        if p.is_empty() {
            continue;
        }
        if let Some(ext) = p.strip_prefix('*') {
            if rel_norm.ends_with(ext) || segments.iter().any(|s| s.ends_with(ext)) {
                return true;
            }
            continue;
        }
        if let Some(pref) = p.strip_suffix('*') {
            if rel_norm.starts_with(pref) || segments.iter().any(|s| s.starts_with(pref)) {
                return true;
            }
            continue;
        }
        if rel_norm == p
            || rel_norm.starts_with(&format!("{p}/"))
            || (!p.contains('/') && segments.contains(&p))
        {
            return true;
        }
    }
    false
}

/// Kebijakan allowlist / denylist tool per workspace (dievaluasi sebelum queue).
#[derive(Debug, Clone, Default)]
pub struct ToolPolicy {
    /// Bila `Some`, hanya tool di set ini yang diizinkan (deny by default).
    pub allowlist: Option<HashSet<String>>,
    /// Denylist selalu menang atas allowlist.
    pub denylist: HashSet<String>,
}

impl ToolPolicy {
    pub fn allow_all() -> Self {
        Self::default()
    }

    pub fn with_allowlist<I, S>(tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowlist: Some(tools.into_iter().map(Into::into).collect()),
            denylist: HashSet::new(),
        }
    }

    pub fn deny(mut self, tool: impl Into<String>) -> Self {
        self.denylist.insert(tool.into());
        self
    }

    pub fn is_allowed(&self, tool: &str) -> bool {
        if self.denylist.contains(tool) {
            return false;
        }
        match &self.allowlist {
            Some(allow) => allow.contains(tool),
            None => true,
        }
    }
}

/// Evaluasi akses lintas workspace (D21):
/// - Same workspace → selalu boleh (subjek ke scope normal).
/// - Cross workspace write → SELALU ditolak.
/// - Cross workspace read → hanya boleh bila `cross_workspace_read == true`
///   DAN tool ada di `CROSS_WORKSPACE_READ_TOOLS`.
pub fn allow_cross_workspace(
    caller_workspace: &str,
    target_workspace: &str,
    tool: &str,
    is_write: bool,
    cross_workspace_read: bool,
) -> bool {
    if caller_workspace == target_workspace {
        return true;
    }
    if is_write {
        return false;
    }
    cross_workspace_read && CROSS_WORKSPACE_READ_TOOLS.contains(&tool)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-policy-{tag}-{}-{}",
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
    fn trusted_dir_dan_symlink_project_root() {
        let base = temp_dir("trusted");
        let trusted = base.join("trusted");
        let project = trusted.join("app");
        let outside = base.join("outside");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // trusted_dirs kosong → deny by default
        assert_eq!(
            validate_project_dir(&project, &[]).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // di dalam trusted → lolos
        let canon = validate_project_dir(&project, std::slice::from_ref(&trusted)).unwrap();
        assert_eq!(canon, std::fs::canonicalize(&project).unwrap());

        // di luar trusted → ditolak
        assert_eq!(
            validate_project_dir(&outside, std::slice::from_ref(&trusted)).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // symlink di dalam trusted yang menunjuk ke outside → ditolak
        #[cfg(unix)]
        {
            let link = trusted.join("sneaky");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert_eq!(
                validate_project_dir(&link, std::slice::from_ref(&trusted)).unwrap_err(),
                PathPolicyError::UntrustedProjectDir
            );
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn resolve_safe_path_menolak_traversal_symlink_ignored_dan_untrusted() {
        let base = temp_dir("safe-path");
        let trusted = base.join("trusted");
        let project = trusted.join("proj");
        let outside = base.join("outside");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            project.join("src/main.rs"),
            "fn main() {}
",
        )
        .unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

        let ignored = vec![
            ".git".into(),
            ".env".into(),
            "*.key".into(),
            "secrets/".into(),
        ];

        // baca sah
        let ok = resolve_safe_path(
            &project,
            "src/main.rs",
            &ignored,
            false,
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert!(ok.ends_with("src/main.rs"));

        // file baru di dalam src/ untuk mutasi di trusted dir → sah
        let new_file = resolve_safe_path(
            &project,
            "src/new_mod.rs",
            &ignored,
            true,
            std::slice::from_ref(&trusted),
        )
        .unwrap();
        assert!(new_file.ends_with("src/new_mod.rs"));

        // mutasi saat trusted_dirs kosong → ditolak
        assert_eq!(
            resolve_safe_path(&project, "src/main.rs", &ignored, true, &[]).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );

        // path traversal & absolute path → ditolak
        assert_eq!(
            resolve_safe_path(&project, "../outside/secret.txt", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::PathTraversal
        );
        assert_eq!(
            resolve_safe_path(&project, "/etc/passwd", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::PathTraversal
        );

        // ignored paths → ditolak
        assert_eq!(
            resolve_safe_path(&project, ".env", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "sub/.env", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "certs/tls.key", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );
        assert_eq!(
            resolve_safe_path(&project, "secrets/api.txt", &ignored, false, &[]).unwrap_err(),
            PathPolicyError::IgnoredPath
        );

        // symlink escape ke luar root proyek → ditolak
        #[cfg(unix)]
        {
            let escape_link = project.join("src/escape.txt");
            std::os::unix::fs::symlink(outside.join("secret.txt"), &escape_link).unwrap();
            assert_eq!(
                resolve_safe_path(
                    &project,
                    "src/escape.txt",
                    &ignored,
                    false,
                    std::slice::from_ref(&trusted),
                )
                .unwrap_err(),
                PathPolicyError::SymlinkEscape
            );

            // symlink direktori ke luar root + akses file baru di dalamnya → ditolak
            let dir_link = project.join("ext");
            std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
            assert_eq!(
                resolve_safe_path(
                    &project,
                    "ext/new.txt",
                    &ignored,
                    true,
                    std::slice::from_ref(&trusted),
                )
                .unwrap_err(),
                PathPolicyError::SymlinkEscape
            );
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn tool_policy_dan_cross_workspace_d21() {
        let p = ToolPolicy::with_allowlist(["ticket.list", "ticket.create"]).deny("ticket.create");
        assert!(p.is_allowed("ticket.list"));
        assert!(!p.is_allowed("ticket.create")); // denylist menang
        assert!(!p.is_allowed("ticket.freeze")); // di luar allowlist

        // same workspace selalu boleh
        assert!(allow_cross_workspace(
            "ws-a",
            "ws-a",
            "ticket.create",
            true,
            false
        ));
        // cross-workspace write selalu ditolak meski flag true
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            true,
            true
        ));
        // cross-workspace read tanpa flag ditolak
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            false,
            false
        ));
        // cross-workspace read dengan flag & tool terbatas diizinkan
        assert!(allow_cross_workspace(
            "ws-a",
            "ws-b",
            "code.grep",
            false,
            true
        ));
        // cross-workspace read dengan tool non-read-only ditolak
        assert!(!allow_cross_workspace(
            "ws-a",
            "ws-b",
            "ticket.list",
            false,
            true
        ));
    }
}
