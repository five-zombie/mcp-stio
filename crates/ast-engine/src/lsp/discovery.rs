//! LSP binary discovery, environment overrides, Godot classification, and loopback TCP endpoint validation.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::symbol::{AstError, AstLanguage};

use super::LspPoolTransport;

pub(super) fn is_candidate_allowed_for_project(
    lang: AstLanguage,
    resolved: &Path,
    project_dir: Option<&Path>,
) -> bool {
    if lang == AstLanguage::GdScript && is_godot_editor_binary(resolved) {
        return project_dir.is_some_and(|dir| dir.join("project.godot").is_file());
    }
    true
}

fn detect_lsp_binary(lang: AstLanguage, project_dir: Option<&Path>) -> Option<PathBuf> {
    // Do not fall through to unrelated binaries when an explicit TCP env var is set or malformed.
    match env_lsp_tcp_for(lang) {
        Ok(Some(_)) => return None,
        Err(e) => {
            eprintln!("mcp-studio-ast-engine: {e}");
            return None;
        }
        Ok(None) => {}
    }
    let env_bin = match env_lsp_binary_for(lang) {
        Ok(opt) => opt,
        Err(e) => {
            eprintln!("mcp-studio-ast-engine: {e}");
            return None;
        }
    };
    if let Some(env_bin) = env_bin
        && let Some(resolved) = resolve_executable(&env_bin)
    {
        return Some(resolved);
    }
    for (cand, _) in default_candidates_for(lang) {
        if let Some(resolved) = resolve_executable(cand)
            && is_candidate_allowed_for_project(lang, &resolved, project_dir)
        {
            return Some(resolved);
        }
    }
    None
}

/// Detect whether any default (or env-configured) LSP binary is installed in `PATH` for `lang`.
///
/// Godot editor binaries are skipped here because no project directory is supplied to verify
/// `project.godot`; use [`detect_lsp_in_path_for_project`] when checking a specific workspace.
pub fn detect_lsp_in_path(lang: AstLanguage) -> Option<PathBuf> {
    detect_lsp_binary(lang, None)
}

/// Detect an installed LSP binary for `lang` within `project_dir`, matching `LspSidecarSource`
/// discovery rules (including requiring `project.godot` before selecting `godot`/`godot4`).
pub fn detect_lsp_in_path_for_project(lang: AstLanguage, project_dir: &Path) -> Option<PathBuf> {
    detect_lsp_binary(lang, Some(project_dir))
}

fn is_loopback_tcp_host(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn is_valid_tcp_host_port(host: &str, port: u16) -> bool {
    port > 0
        && !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#'))
        && is_loopback_tcp_host(host)
}

/// Parse a loopback-only LSP TCP endpoint formatted as `tcp://host:port`, `host:port`,
/// `tcp://[::1]:port`, or `[::1]:port`. Accepts only `127.0.0.0/8`, `::1`, or `localhost`
/// and rejects non-loopback hosts, zero ports, paths, whitespace, and non-`tcp` schemes.
pub fn parse_tcp_endpoint(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let addr = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("tcp") {
            return None;
        }
        rest
    } else if trimmed.contains("://") {
        return None;
    } else {
        trimmed
    };
    let (host, port_str) = if let Some(after_open) = addr.strip_prefix('[') {
        let (v6_host, rest) = after_open.split_once(']')?;
        let port_str = rest.strip_prefix(':')?;
        (v6_host, port_str)
    } else {
        addr.rsplit_once(':')?
    };
    if host.contains(':') && !addr.starts_with('[') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if !is_valid_tcp_host_port(host, port) {
        return None;
    }
    Some((host.to_string(), port))
}

pub(super) fn is_godot_editor_binary(bin: &Path) -> bool {
    let fname = bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname.contains("gdscript-language-server") {
        return false;
    }
    let stem = fname.strip_suffix(".exe").unwrap_or(&fname);
    stem == "godot"
        || stem == "godot4"
        || stem.starts_with("godot-")
        || stem.starts_with("godot_")
        || stem.starts_with("godot4-")
        || stem.starts_with("godot4_")
}

pub(super) fn classify_binary_transport(
    bin: PathBuf,
    args: Vec<String>,
    lang: AstLanguage,
) -> LspPoolTransport {
    if lang == AstLanguage::GdScript && is_godot_editor_binary(&bin) {
        LspPoolTransport::GodotTcp { bin, args }
    } else {
        LspPoolTransport::Stdio { bin, args }
    }
}

pub(super) fn starts_with_tcp_scheme(s: &str) -> bool {
    // Use `str::get` so multi-byte UTF-8 values spanning byte 6 never panic.
    s.get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tcp://"))
}

pub(super) fn parse_env_tcp_endpoints(
    dedicated: Result<String, std::env::VarError>,
    generic: Result<String, std::env::VarError>,
) -> Result<Option<(String, u16)>, AstError> {
    match dedicated {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return parse_tcp_endpoint(trimmed).map(Some).ok_or_else(|| {
                    AstError::ExternalUnavailable(format!(
                        "invalid or non-loopback MCP_STUDIO_LSP_GDSCRIPT_TCP endpoint: '{trimmed}' (only loopback hosts are permitted)"
                    ))
                });
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(
                "MCP_STUDIO_LSP_GDSCRIPT_TCP must be valid UTF-8".to_string(),
            ));
        }
    }
    match generic {
        Ok(raw) => {
            let trimmed = raw.trim();
            if starts_with_tcp_scheme(trimmed) {
                return parse_tcp_endpoint(trimmed).map(Some).ok_or_else(|| {
                    AstError::ExternalUnavailable(format!(
                        "invalid or non-loopback MCP_STUDIO_LSP_GDSCRIPT TCP endpoint: '{trimmed}' (only loopback hosts are permitted)"
                    ))
                });
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(
                "MCP_STUDIO_LSP_GDSCRIPT must be valid UTF-8".to_string(),
            ));
        }
    }
    Ok(None)
}

pub(super) fn env_lsp_tcp_for(lang: AstLanguage) -> Result<Option<(String, u16)>, AstError> {
    if lang != AstLanguage::GdScript {
        return Ok(None);
    }
    parse_env_tcp_endpoints(
        std::env::var("MCP_STUDIO_LSP_GDSCRIPT_TCP"),
        std::env::var("MCP_STUDIO_LSP_GDSCRIPT"),
    )
}

fn env_lsp_binary_key(lang: AstLanguage) -> &'static str {
    match lang {
        AstLanguage::Rust => "MCP_STUDIO_LSP_RUST",
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            "MCP_STUDIO_LSP_TYPESCRIPT"
        }
        AstLanguage::Python => "MCP_STUDIO_LSP_PYTHON",
        AstLanguage::Go => "MCP_STUDIO_LSP_GO",
        AstLanguage::GdScript => "MCP_STUDIO_LSP_GDSCRIPT",
    }
}

pub(super) fn parse_env_lsp_binary(
    specific_key: &str,
    specific: Result<String, std::env::VarError>,
    global: Result<String, std::env::VarError>,
) -> Result<Option<String>, AstError> {
    match specific {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !starts_with_tcp_scheme(trimmed) {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(format!(
                "{specific_key} must be valid UTF-8"
            )));
        }
    }
    match global {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(
                "MCP_STUDIO_LSP_BIN must be valid UTF-8".to_string(),
            ));
        }
    }
    Ok(None)
}

pub(super) fn env_lsp_binary_for(lang: AstLanguage) -> Result<Option<String>, AstError> {
    let specific_key = env_lsp_binary_key(lang);
    parse_env_lsp_binary(
        specific_key,
        std::env::var(specific_key),
        std::env::var("MCP_STUDIO_LSP_BIN"),
    )
}

pub(super) fn default_candidates_for(
    lang: AstLanguage,
) -> &'static [(&'static str, &'static [&'static str])] {
    match lang {
        AstLanguage::Rust => &[("rust-analyzer", &[])],
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            &[("typescript-language-server", &["--stdio"])]
        }
        AstLanguage::Python => &[("pyright-langserver", &["--stdio"]), ("pylsp", &[])],
        AstLanguage::Go => &[("gopls", &[])],
        AstLanguage::GdScript => &[
            ("gdscript-language-server", &["--stdio"]),
            ("godot", &[]),
            ("godot4", &[]),
        ],
    }
}

pub(super) fn default_args_for_binary(bin: &Path, lang: AstLanguage) -> Vec<String> {
    let fname = bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname.contains("typescript-language-server") || fname.contains("pyright-langserver") {
        return vec!["--stdio".to_string()];
    }
    if fname.contains("rust-analyzer")
        || fname.contains("gopls")
        || fname.contains("pylsp")
        || is_godot_editor_binary(bin)
    {
        return Vec::new();
    }
    default_candidates_for(lang)
        .first()
        .map(|(_, args)| args.iter().map(|s| (*s).to_string()).collect())
        .unwrap_or_default()
}

fn is_executable_file(path: &Path) -> bool {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound
                && e.kind() != std::io::ErrorKind::NotADirectory
            {
                eprintln!(
                    "mcp-studio-ast-engine: failed inspecting candidate executable '{}': {e}",
                    path.display()
                );
            }
            return false;
        }
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(super) fn resolve_executable(name_or_path: &str) -> Option<PathBuf> {
    let p = Path::new(name_or_path);
    if p.components().count() > 1 {
        return is_executable_file(p).then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name_or_path);
        if is_executable_file(&cand) {
            return Some(cand);
        }
        if !exe_suffix.is_empty() && !name_or_path.ends_with(exe_suffix) {
            let cand_exe = dir.join(format!("{name_or_path}{exe_suffix}"));
            if is_executable_file(&cand_exe) {
                return Some(cand_exe);
            }
        }
    }
    None
}

pub(super) fn lsp_language_id(lang: AstLanguage) -> &'static str {
    match lang {
        AstLanguage::Rust => "rust",
        AstLanguage::TypeScript => "typescript",
        AstLanguage::Tsx => "typescriptreact",
        AstLanguage::JavaScript => "javascript",
        AstLanguage::Python => "python",
        AstLanguage::Go => "go",
        AstLanguage::GdScript => "gdscript",
    }
}
