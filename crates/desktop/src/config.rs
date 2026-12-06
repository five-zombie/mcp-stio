//! Desktop launcher configuration, loopback port selection & local `mcp-studio` binary discovery.

use std::ffi::OsStr;
use std::fmt;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8787;
pub const DEFAULT_WINDOW_TITLE: &str = "MCP Studio";
pub const DEFAULT_WINDOW_WIDTH: u32 = 1280;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 840;
pub const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 15_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    HelpRequested,
    NonLoopbackHost(String),
    InvalidPort(String),
    InvalidArgument(String),
    PortUnavailable(String),
    ServerBinaryNotFound,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::HelpRequested => write!(f, "{}", help_text()),
            ConfigError::NonLoopbackHost(h) => write!(
                f,
                "desktop wrapper only permits loopback hosts (127.0.0.1, ::1, localhost), got '{h}'"
            ),
            ConfigError::InvalidPort(p) => {
                write!(f, "invalid port '{p}' (expected 1024..=65535)")
            }
            ConfigError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            ConfigError::PortUnavailable(msg) => write!(f, "unable to bind loopback port: {msg}"),
            ConfigError::ServerBinaryNotFound => write!(
                f,
                "could not locate `mcp-studio` binary (set --server-bin or MCP_STUDIO_BIN, or place it next to mcp-studio-desktop / in PATH)"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopConfig {
    pub host: String,
    pub preferred_port: Option<u16>,
    pub server_bin: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub trusted_dirs: Vec<PathBuf>,
    pub window_title: String,
    pub window_width: u32,
    pub window_height: u32,
    pub health_timeout_ms: u64,
    pub open_browser_fallback: bool,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            preferred_port: None,
            server_bin: None,
            data_dir: None,
            trusted_dirs: Vec::new(),
            window_title: DEFAULT_WINDOW_TITLE.to_string(),
            window_width: DEFAULT_WINDOW_WIDTH,
            window_height: DEFAULT_WINDOW_HEIGHT,
            health_timeout_ms: DEFAULT_HEALTH_TIMEOUT_MS,
            open_browser_fallback: true,
        }
    }
}

pub fn help_text() -> &'static str {
    "mcp-studio-desktop — lightweight native webview wrapper for MCP Studio\n\
\n\
Usage:\n\
  mcp-studio-desktop [options]\n\
\n\
Options:\n\
  --host <loopback>         Loopback bind host (127.0.0.1, ::1, localhost; default 127.0.0.1)\n\
  --port <1024..=65535>     Preferred Control Plane port (default 8787, auto-fallback if busy)\n\
  --server-bin <path>       Explicit path to the `mcp-studio` server binary\n\
  --data-dir <path>         Pass --data-dir to the supervised `mcp-studio` server\n\
  --trusted-dir <path>      Add a trusted project directory (repeatable)\n\
  --title <text>            Window title (default 'MCP Studio')\n\
  --health-timeout-ms <ms>  Startup /healthz wait timeout in ms (default 15000)\n\
  --no-browser              Do not auto-open OS browser when built without `native-webview`\n\
  -h, --help                Show this help\n\
\n\
Env:\n\
  MCP_STUDIO_BIN, MCP_STUDIO_CONTROL_PLANE_HOST, MCP_STUDIO_CONTROL_PLANE_PORT,\n\
  MCP_STUDIO_DATA_DIR\n"
}

/// Returns true only for local loopback hostnames/addresses.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Normalize loopback host for URL formatting (`[::1]` for IPv6 loopback).
pub fn format_url_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed == "::1" || trimmed == "[::1]" {
        "[::1]".to_string()
    } else if trimmed.eq_ignore_ascii_case("localhost") {
        "localhost".to_string()
    } else {
        "127.0.0.1".to_string()
    }
}

/// Format the canonical local Control Plane base URL (`<scheme>://<host>:<port>`).
pub fn control_plane_url(host: &str, port: u16) -> String {
    format!("http://{}:{port}", format_url_host(host))
}

/// Format the local `/healthz` endpoint URL.
pub fn healthz_url(host: &str, port: u16) -> String {
    format!("{}/healthz", control_plane_url(host, port))
}

impl DesktopConfig {
    /// Parse CLI arguments and environment variables into a validated [`DesktopConfig`].
    pub fn from_args_and_env<F>(args: &[String], get_env: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = DesktopConfig::default();

        if let Some(h) = get_env("MCP_STUDIO_CONTROL_PLANE_HOST")
            && !h.trim().is_empty()
        {
            if !is_loopback_host(&h) {
                return Err(ConfigError::NonLoopbackHost(h));
            }
            cfg.host = h.trim().to_string();
        }
        if let Some(p) = get_env("MCP_STUDIO_CONTROL_PLANE_PORT")
            && !p.trim().is_empty()
        {
            let parsed = parse_user_port(&p)?;
            cfg.preferred_port = Some(parsed);
        }
        if let Some(b) = get_env("MCP_STUDIO_BIN")
            && !b.trim().is_empty()
        {
            cfg.server_bin = Some(PathBuf::from(b.trim()));
        }
        if let Some(d) = get_env("MCP_STUDIO_DATA_DIR")
            && !d.trim().is_empty()
        {
            cfg.data_dir = Some(PathBuf::from(d.trim()));
        }

        let mut i = 0usize;
        while i < args.len() {
            let flag = args[i].as_str();
            let next_val = |idx: &mut usize, name: &str| -> Result<String, ConfigError> {
                *idx += 1;
                args.get(*idx).cloned().ok_or_else(|| {
                    ConfigError::InvalidArgument(format!("missing value for {name}"))
                })
            };
            match flag {
                "-h" | "--help" => return Err(ConfigError::HelpRequested),
                "--host" => {
                    let h = next_val(&mut i, "--host")?;
                    if !is_loopback_host(&h) {
                        return Err(ConfigError::NonLoopbackHost(h));
                    }
                    cfg.host = h.trim().to_string();
                }
                "--port" => {
                    let p = next_val(&mut i, "--port")?;
                    cfg.preferred_port = Some(parse_user_port(&p)?);
                }
                "--server-bin" => {
                    let b = next_val(&mut i, "--server-bin")?;
                    if b.trim().is_empty() {
                        return Err(ConfigError::InvalidArgument(
                            "--server-bin cannot be empty".into(),
                        ));
                    }
                    cfg.server_bin = Some(PathBuf::from(b.trim()));
                }
                "--data-dir" => {
                    let d = next_val(&mut i, "--data-dir")?;
                    if !d.trim().is_empty() {
                        cfg.data_dir = Some(PathBuf::from(d.trim()));
                    }
                }
                "--trusted-dir" => {
                    let d = next_val(&mut i, "--trusted-dir")?;
                    if !d.trim().is_empty() {
                        cfg.trusted_dirs.push(PathBuf::from(d.trim()));
                    }
                }
                "--title" => {
                    let t = next_val(&mut i, "--title")?;
                    if !t.trim().is_empty() {
                        cfg.window_title = t.trim().to_string();
                    }
                }
                "--health-timeout-ms" => {
                    let raw = next_val(&mut i, "--health-timeout-ms")?;
                    let ms: u64 = raw.trim().parse().map_err(|_| {
                        ConfigError::InvalidArgument(format!("invalid --health-timeout-ms '{raw}'"))
                    })?;
                    cfg.health_timeout_ms = ms.clamp(500, 120_000);
                }
                "--no-browser" => {
                    cfg.open_browser_fallback = false;
                }
                other => {
                    return Err(ConfigError::InvalidArgument(format!(
                        "unknown option '{other}'"
                    )));
                }
            }
            i += 1;
        }

        Ok(cfg)
    }

    /// Build the CLI argument vector passed to the supervised `mcp-studio` child process.
    pub fn build_server_args(&self, bound_port: u16) -> Vec<String> {
        let mut out = vec![
            "--host".to_string(),
            self.host.clone(),
            "--port".to_string(),
            bound_port.to_string(),
        ];
        if let Some(ref dir) = self.data_dir {
            out.push("--data-dir".to_string());
            out.push(dir.to_string_lossy().into_owned());
        }
        for td in &self.trusted_dirs {
            out.push("--trusted-dir".to_string());
            out.push(td.to_string_lossy().into_owned());
        }
        out
    }
}

fn parse_user_port(raw: &str) -> Result<u16, ConfigError> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| ConfigError::InvalidPort(raw.to_string()))?;
    if port < 1024 {
        return Err(ConfigError::InvalidPort(raw.to_string()));
    }
    Ok(port)
}

/// Select an available loopback port:
/// 1. Try `preferred` (or `DEFAULT_PORT` = 8787).
/// 2. If busy, ask the OS for an ephemeral free port on `127.0.0.1:0`.
pub fn pick_loopback_port(host: &str, preferred: Option<u16>) -> Result<u16, ConfigError> {
    if !is_loopback_host(host) {
        return Err(ConfigError::NonLoopbackHost(host.to_string()));
    }
    let bind_ip = if host.trim() == "::1" || host.trim() == "[::1]" {
        "::1"
    } else {
        "127.0.0.1"
    };

    let candidate = preferred.unwrap_or(DEFAULT_PORT);
    if let Ok(listener) = TcpListener::bind((bind_ip, candidate)) {
        let port = listener
            .local_addr()
            .map(|a| a.port())
            .map_err(|e| ConfigError::PortUnavailable(e.to_string()))?;
        drop(listener);
        return Ok(port);
    }

    let listener =
        TcpListener::bind((bind_ip, 0)).map_err(|e| ConfigError::PortUnavailable(e.to_string()))?;
    let port = listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| ConfigError::PortUnavailable(e.to_string()))?;
    drop(listener);
    Ok(port)
}

/// Server binary filename for the current target OS.
pub fn server_binary_name() -> &'static str {
    if cfg!(windows) {
        "mcp-studio.exe"
    } else {
        "mcp-studio"
    }
}

/// Locate the local `mcp-studio` binary in priority order:
/// 1. Explicit path (`--server-bin` / `MCP_STUDIO_BIN`).
/// 2. Sibling next to the `mcp-studio-desktop` executable.
/// 3. First match on `PATH`.
pub fn resolve_server_binary(
    explicit: Option<&Path>,
    current_exe: Option<&Path>,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
        return None;
    }

    let bin_name = server_binary_name();
    if let Some(exe) = current_exe
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }

    if let Some(path_var) = path_env {
        for dir in std::env::split_paths(path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_and_url_formatting() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.5"));
        assert!(!is_loopback_host("example.com"));

        assert_eq!(
            control_plane_url("127.0.0.1", 8787),
            format!("{}://{}:8787", "http", "127.0.0.1")
        );
        assert_eq!(
            control_plane_url("::1", 8787),
            format!("{}://{}:8787", "http", "[::1]")
        );
        assert_eq!(
            healthz_url("localhost", 9000),
            format!("{}://{}:9000/healthz", "http", "localhost")
        );
    }

    #[test]
    fn cli_and_env_reject_non_loopback_and_privileged_port() {
        let no_env = |_: &str| None;
        let args = vec![
            "--port".into(),
            "9123".into(),
            "--trusted-dir".into(),
            "/tmp/proj".into(),
            "--no-browser".into(),
        ];
        let cfg = DesktopConfig::from_args_and_env(&args, no_env).unwrap();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.preferred_port, Some(9123));
        assert_eq!(cfg.trusted_dirs, vec![PathBuf::from("/tmp/proj")]);
        assert!(!cfg.open_browser_fallback);

        let bad_host = vec!["--host".into(), "0.0.0.0".into()];
        assert!(matches!(
            DesktopConfig::from_args_and_env(&bad_host, no_env),
            Err(ConfigError::NonLoopbackHost(_))
        ));

        let bad_port = vec!["--port".into(), "80".into()];
        assert!(matches!(
            DesktopConfig::from_args_and_env(&bad_port, no_env),
            Err(ConfigError::InvalidPort(_))
        ));
    }

    #[test]
    fn pick_loopback_port_falls_back_when_preferred_is_busy() {
        let blocker = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_port = blocker.local_addr().unwrap().port();
        let picked = pick_loopback_port("127.0.0.1", Some(busy_port)).unwrap();
        assert_ne!(picked, busy_port);
        assert!(picked >= 1024);
        drop(blocker);
    }

    #[test]
    fn resolve_server_binary_prefers_explicit_then_sibling_then_path() {
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-desktop-bin-{}", std::process::id()));
        let sibling_dir = dir.join("sib");
        let path_dir = dir.join("pathdir");
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();

        let bin_name = server_binary_name();
        let sib_bin = sibling_dir.join(bin_name);
        let path_bin = path_dir.join(bin_name);
        let fake_exe = sibling_dir.join("mcp-studio-desktop");
        std::fs::write(&sib_bin, b"").unwrap();
        std::fs::write(&path_bin, b"").unwrap();
        std::fs::write(&fake_exe, b"").unwrap();

        // Explicit wins
        let found = resolve_server_binary(Some(&path_bin), Some(&fake_exe), None);
        assert_eq!(found.as_deref(), Some(path_bin.as_path()));

        // Sibling wins over PATH
        let found2 = resolve_server_binary(None, Some(&fake_exe), Some(path_dir.as_os_str()));
        assert_eq!(found2.as_deref(), Some(sib_bin.as_path()));

        // PATH fallback when sibling missing
        std::fs::remove_file(&sib_bin).unwrap();
        let found3 = resolve_server_binary(None, Some(&fake_exe), Some(path_dir.as_os_str()));
        assert_eq!(found3.as_deref(), Some(path_bin.as_path()));

        std::fs::remove_dir_all(&dir).ok();
    }
}
