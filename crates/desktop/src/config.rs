//! Desktop launcher configuration for zero-port in-process MCP Studio (F21: T-21.1).

use std::fmt;
use std::path::PathBuf;

pub const DEFAULT_WINDOW_TITLE: &str = "MCP Studio";
pub const DEFAULT_WINDOW_WIDTH: u32 = 1280;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 840;
pub const DESKTOP_PROTOCOL_SCHEME: &str = "mcpstudio";
pub const DESKTOP_ORIGIN: &str = "mcpstudio://localhost";
pub const DESKTOP_START_URL: &str = "mcpstudio://localhost/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    HelpRequested,
    InvalidArgument(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::HelpRequested => write!(f, "{}", help_text()),
            ConfigError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopConfig {
    pub data_dir: Option<PathBuf>,
    pub trusted_dirs: Vec<PathBuf>,
    pub window_title: String,
    pub window_width: u32,
    pub window_height: u32,
    pub open_browser_fallback: bool,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            trusted_dirs: Vec::new(),
            window_title: DEFAULT_WINDOW_TITLE.to_string(),
            window_width: DEFAULT_WINDOW_WIDTH,
            window_height: DEFAULT_WINDOW_HEIGHT,
            open_browser_fallback: true,
        }
    }
}

pub fn help_text() -> &'static str {
    "mcp-studio-desktop — lightweight zero-port in-process desktop wrapper for MCP Studio

Usage:
  mcp-studio-desktop [options]

Options:
  --data-dir <path>         Override MCP Studio data directory (DB, keys, buffers)
  --trusted-dir <path>      Add a trusted project directory (repeatable)
  --title <text>            Window title (default 'MCP Studio')
  --no-browser              Suppress browser fallback notice when built without `native-webview`
  -h, --help                Show this help

Env:
  MCP_STUDIO_DATA_DIR
"
}

/// Returns true only for local loopback hostnames/addresses.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

impl DesktopConfig {
    /// Parse CLI arguments and environment variables into a validated [`DesktopConfig`].
    pub fn from_args_and_env<F>(args: &[String], get_env: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = DesktopConfig::default();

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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_validation() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.5"));
        assert!(!is_loopback_host("example.com"));
    }

    #[test]
    fn cli_and_env_parse_desktop_options() {
        let env = |k: &str| {
            if k == "MCP_STUDIO_DATA_DIR" {
                Some("/tmp/mcp-desktop-data".into())
            } else {
                None
            }
        };
        let args = vec![
            "--trusted-dir".into(),
            "/tmp/proj".into(),
            "--title".into(),
            "Custom Studio".into(),
            "--no-browser".into(),
        ];
        let cfg = DesktopConfig::from_args_and_env(&args, env).unwrap();
        assert_eq!(cfg.data_dir, Some(PathBuf::from("/tmp/mcp-desktop-data")));
        assert_eq!(cfg.trusted_dirs, vec![PathBuf::from("/tmp/proj")]);
        assert_eq!(cfg.window_title, "Custom Studio");
        assert!(!cfg.open_browser_fallback);

        let unknown = vec!["--unknown-flag".into()];
        assert!(matches!(
            DesktopConfig::from_args_and_env(&unknown, |_| None),
            Err(ConfigError::InvalidArgument(_))
        ));

        let help = vec!["--help".into()];
        assert!(matches!(
            DesktopConfig::from_args_and_env(&help, |_| None),
            Err(ConfigError::HelpRequested)
        ));
    }
}
