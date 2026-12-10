//! Config loader (T-0.2), following .knowledges/docs/agent-interface-config.md:
//!
//!   Instance config : default → file → env → CLI
//!   Workspace config: default → file → DB (added in Phase 3)
//!
//! env/CLI never override workspace config (decision D2).

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "debug" => Some(Level::Debug),
            "info" => Some(Level::Info),
            "warn" => Some(Level::Warn),
            "err" | "error" => Some(Level::Error),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMode {
    #[default]
    Off,
    File,
    BehindProxy,
}

impl TlsMode {
    pub fn parse(s: &str) -> Option<TlsMode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(TlsMode::Off),
            "file" => Some(TlsMode::File),
            "behind_proxy" | "proxy" => Some(TlsMode::BehindProxy),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TlsMode::Off => "off",
            TlsMode::File => "file",
            TlsMode::BehindProxy => "behind_proxy",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Serve,
    InstallService,
    UninstallService,
    StatusTui,
    ResetPassword { username: String },
    ResetMfa { username: String },
    RotateMasterKey,
    ResetSecrets,
    ResetDevDb,
    Backup { path: PathBuf },
    Restore { path: PathBuf },
    WorkspaceSyncExport { slug: String },
    WorkspaceSyncApply { slug: String },
    ReplicationExport { path: PathBuf },
    ReplicationApply { path: PathBuf },
}

#[derive(Debug, Clone)]
pub struct Config {
    pub control_plane_host: String,
    pub control_plane_port: u16,
    pub data_dir: Option<PathBuf>, // None → defaultDataDir()
    pub log_level: Level,
    pub mcp_timeout_ms: u32,
    pub max_body_bytes: usize,
    /// Trusted project directories for mutation operations (T-3.8; deny by default).
    pub trusted_dir_projects: Vec<PathBuf>,
    /// Trusted reverse-proxy CIDRs for the control plane (X-Forwarded-Proto HTTPS / Secure cookie).
    pub control_plane_trusted_proxy_cidrs: Vec<String>,
    /// Control plane TLS mode (`off` | `file` | `behind_proxy`, F17: T-17.4).
    pub control_plane_tls_mode: TlsMode,
    /// PEM certificate chain path when `control_plane_tls_mode == TlsMode::File`.
    pub control_plane_tls_cert_file: Option<PathBuf>,
    /// PEM private key path when `control_plane_tls_mode == TlsMode::File`.
    pub control_plane_tls_key_file: Option<PathBuf>,
    /// Optional public dashboard origin (`http(s)://host[:port]`) used for OAuth consent redirects
    /// when behind a reverse proxy or before an operator logs into `/auth/me` (T-26.1).
    pub control_plane_public_origin: Option<String>,
    /// Optional explicit path to the `cloudflared` binary.
    pub cloudflared_bin: Option<PathBuf>,
    /// Maximum byte/character budget for symbol query responses (`T-10.4`).
    pub symbol_info_budget: usize,
    /// Default maximum character limit for MCP tool text answers (`T-10.4`).
    pub default_max_tool_answer_chars: usize,
    /// Line-ending convention when publishing files to disk (`native` | `lf` | `crlf`, `T-10.4`).
    pub line_ending: mcp_studio_core::editor::commit::LineEnding,
    /// Boot-time durable queue recovery policy (`none` | `idempotent_only`, F20: T-20.1).
    pub replay_policy: mcp_studio_core::queue::ReplayPolicy,
    /// Cross-machine replication CLI options (F21: T-21.2).
    pub replication_strategy: String,
    pub replication_since_ts: i64,
    pub replication_key: Option<String>,
    pub replication_machine_id: Option<String>,
    pub command: CliCommand,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            control_plane_host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
            control_plane_port: 8787,
            data_dir: None,
            log_level: Level::Info,
            mcp_timeout_ms: 60_000,
            max_body_bytes: 1_048_576, // 1 MiB, per the mcp-protocol.md limit
            trusted_dir_projects: Vec::new(),
            control_plane_trusted_proxy_cidrs: Vec::new(),
            control_plane_tls_mode: TlsMode::Off,
            control_plane_tls_cert_file: None,
            control_plane_tls_key_file: None,
            control_plane_public_origin: None,
            cloudflared_bin: None,
            symbol_info_budget: 32_768,
            default_max_tool_answer_chars: 32_768,
            line_ending: mcp_studio_core::editor::commit::LineEnding::Native,
            replay_policy: mcp_studio_core::queue::ReplayPolicy::None,
            replication_strategy: "abort_on_conflict".into(),
            replication_since_ts: 0,
            replication_key: None,
            replication_machine_id: None,
            command: CliCommand::Serve,
        }
    }
}

impl Config {
    pub fn resolve_data_dir(&self, env: &EnvLookup) -> PathBuf {
        match &self.data_dir {
            Some(p) => p.clone(),
            None => default_data_dir(env).unwrap_or_else(|| PathBuf::from(".mcp-studio-data")),
        }
    }
}

/// Injectable env lookup: runtime from the process, tests from static pairs.
pub struct EnvLookup {
    pairs: HashMap<String, String>,
}

impl EnvLookup {
    pub fn from_process() -> EnvLookup {
        EnvLookup {
            pairs: std::env::vars().collect(),
        }
    }

    #[cfg(test)]
    pub fn from_pairs(pairs: &[(&str, &str)]) -> EnvLookup {
        EnvLookup {
            pairs: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs.get(key).map(|v| v.as_str())
    }
}

/// Config error diagnostics: the last message for the operator.
#[derive(Default)]
pub struct Diag {
    msg: Option<String>,
}

impl Diag {
    pub fn set(&mut self, msg: impl Into<String>) {
        self.msg = Some(msg.into());
    }

    pub fn msg(&self) -> &str {
        self.msg.as_deref().unwrap_or("invalid config")
    }
}

#[derive(Debug)]
pub enum LoadError {
    Invalid,
    FileRead(PathBuf, std::io::Error),
    FileParse(PathBuf, String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Invalid => write!(f, "invalid config"),
            LoadError::FileRead(p, e) => write!(f, "failed to read {}: {e}", p.display()),
            LoadError::FileParse(p, e) => write!(f, "{} is not valid JSON: {e}", p.display()),
        }
    }
}

pub const USAGE: &str = "\
mcp-studio — MCP server native Rust (control plane + MCP listener)

Usage: mcp-studio [options]

Options:
  --config <path>      JSON configuration file (layer between defaults and env)
  --host <ip>          control plane host   (default 127.0.0.1)
  --port <n>           control plane port   (default 8787)
  --tls-mode <mode>    off|file|behind_proxy (default off)
  --tls-cert <path>    PEM certificate chain path (for --tls-mode file)
  --tls-key <path>     PEM private key path (for --tls-mode file)
  --public-origin <u>  public dashboard origin (http(s)://host[:port]) for OAuth consent redirects
  --data-dir <path>          data directory (default ~/.local/share/mcp-studio)
  --trusted-dir <path>       add a trusted project directory (repeatable)
  --trusted-proxy-cidr <c>   add a trusted reverse-proxy CIDR (repeatable)
  --cloudflared-bin <path>   explicit path to cloudflared binary
  --log-level <level>        debug|info|warn|err  (default info)
  --symbol-info-budget <n>   max symbol payload budget in bytes (default 32768)
  --max-tool-answer-chars <n> max characters per tool answer (default 32768)
  --line-ending <mode>       native|lf|crlf when writing files (default native)
  --replay-policy <mode>     none|idempotent_only durable queue boot replay (default none)
  --install-service          install binary to ~/.local/bin and enable systemd user service
  --uninstall-service        disable and remove the systemd user service
  --status                   show a headless/SSH TUI status summary
  --reset-password <user>    reset the dashboard account password via the local CLI
  --reset-mfa <user>         disable TOTP MFA and revoke dashboard sessions via the local CLI
  --rotate-master-key        rotate the master key + re-encrypt all secrets
  --reset-secrets            drop unreadable secrets & create a new master key
  --reset-dev-db             drop local SQLite dev DB and re-initialize clean v1 schema
  --backup <dir>             create a consistent SQLite + non-secret config backup bundle
  --restore <dir>            validate and restore a backup bundle into data_dir
  --workspace-sync-export <slug>
                             export workspace config to <project_dir>/mcp-studio.workspace.json
  --workspace-sync-apply <slug>
                             apply <project_dir>/mcp-studio.workspace.json into workspace DB
  --replication-export <file>
                             export encrypted cross-machine state delta bundle (AEAD)
  --replication-apply <file> apply encrypted cross-machine state delta bundle
  --strategy <mode>          preview|prefer_local|prefer_remote|abort_on_conflict (default abort_on_conflict)
  --replication-since <ms>   export delta watermark in epoch ms (default 0 = full)
  --replication-key <key>    shared sync passphrase (or set MCP_STUDIO_REPLICATION_KEY)
  --machine-id <id>          source machine identifier for --replication-export
  -h, --help                 show help

Env: MCP_STUDIO_CONTROL_PLANE_HOST/PORT/PUBLIC_ORIGIN/TRUSTED_PROXY_CIDRS,
     MCP_STUDIO_TLS_MODE/CERT_FILE/KEY_FILE, MCP_STUDIO_DATA_DIR,
     MCP_STUDIO_TRUSTED_DIRS, MCP_STUDIO_CLOUDFLARED_BIN,
     MCP_STUDIO_LOG_LEVEL, MCP_STUDIO_MCP_TIMEOUT_MS,
     MCP_STUDIO_MAX_BODY_BYTES, MCP_STUDIO_SYMBOL_INFO_BUDGET,
     MCP_STUDIO_MAX_TOOL_ANSWER_CHARS, MCP_STUDIO_LINE_ENDING,
     MCP_STUDIO_REPLAY_POLICY, MCP_STUDIO_MASTER_KEY,
     MCP_STUDIO_REPLICATION_KEY
";

/// Full load: default → file → env → CLI → validation.
pub fn load(args: &[String], env: &EnvLookup, diag: &mut Diag) -> Result<Config, LoadError> {
    let mut cfg = Config::default();

    // 1. default (struct init) — the default data_dir is resolved on use.

    // 2. config file (--config)
    let config_path = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1).cloned());
    if let Some(p) = config_path {
        match apply_file(&mut cfg, Path::new(&p)) {
            Ok(()) => {}
            Err(LoadError::Invalid) => {
                diag.set(format!(
                    "config: {p} contains an invalid key/value (see log)"
                ));
                return Err(LoadError::Invalid);
            }
            Err(e @ (LoadError::FileRead(..) | LoadError::FileParse(..))) => {
                diag.set(e.to_string());
                return Err(e);
            }
        }
    }

    // 3. env
    apply_env(&mut cfg, env, diag)?;

    // 4. CLI (wins)
    apply_cli(&mut cfg, args, diag)?;

    // 5. validation
    validate(&cfg, diag)?;

    Ok(cfg)
}

fn apply_file(cfg: &mut Config, path: &Path) -> Result<(), LoadError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| LoadError::FileRead(path.to_path_buf(), e))?;
    let root: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| LoadError::FileParse(path.to_path_buf(), e.to_string()))?;
    let obj = root.as_object().ok_or_else(|| {
        LoadError::FileParse(path.to_path_buf(), "root must be an object".to_string())
    })?;

    let invalid = || LoadError::FileParse(path.to_path_buf(), "invalid key/value".to_string());
    let parse_err = |msg: String| LoadError::FileParse(path.to_path_buf(), msg);

    const ALLOWED_TOP_KEYS: &[&str] = &[
        "control_plane",
        "tunnel",
        "data_dir",
        "log_level",
        "mcp_timeout_ms",
        "max_body_bytes",
        "symbol_info_budget",
        "default_max_tool_answer_chars",
        "line_ending",
        "replay_policy",
        "trusted_dir_projects",
    ];
    for key in obj.keys() {
        if !ALLOWED_TOP_KEYS.contains(&key.as_str()) {
            return Err(parse_err(format!("unknown config key '{key}'")));
        }
    }

    if let Some(cp_val) = obj.get("control_plane") {
        let cp = cp_val
            .as_object()
            .ok_or_else(|| parse_err("control_plane must be an object".to_string()))?;
        const ALLOWED_CP_KEYS: &[&str] = &[
            "host",
            "port",
            "trusted_proxy_cidrs",
            "tls",
            "public_origin",
        ];
        for key in cp.keys() {
            if !ALLOWED_CP_KEYS.contains(&key.as_str()) {
                return Err(parse_err(format!("unknown control_plane key '{key}'")));
            }
        }
        if let Some(v) = cp.get("host") {
            cfg.control_plane_host = v.as_str().ok_or_else(invalid)?.to_string();
        }
        if let Some(v) = cp.get("port") {
            cfg.control_plane_port = v.as_u64().filter(|p| *p <= 65535).ok_or_else(invalid)? as u16;
        }
        if let Some(v) = cp.get("trusted_proxy_cidrs") {
            let arr = v.as_array().ok_or_else(invalid)?;
            let mut cidrs = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(invalid)?;
                if !s.trim().is_empty() {
                    cidrs.push(s.trim().to_string());
                }
            }
            cfg.control_plane_trusted_proxy_cidrs = cidrs;
        }
        if let Some(tls_val) = cp.get("tls") {
            let tls = tls_val
                .as_object()
                .ok_or_else(|| parse_err("control_plane.tls must be an object".to_string()))?;
            const ALLOWED_TLS_KEYS: &[&str] = &["mode", "cert_file", "key_file"];
            for key in tls.keys() {
                if !ALLOWED_TLS_KEYS.contains(&key.as_str()) {
                    return Err(parse_err(format!("unknown control_plane.tls key '{key}'")));
                }
            }
            if let Some(v) = tls.get("mode") {
                let s = v.as_str().ok_or_else(invalid)?;
                cfg.control_plane_tls_mode = TlsMode::parse(s).ok_or_else(invalid)?;
            }
            if let Some(v) = tls.get("cert_file") {
                let s = v.as_str().ok_or_else(invalid)?.trim();
                if !s.is_empty() {
                    cfg.control_plane_tls_cert_file = Some(PathBuf::from(s));
                }
            }
            if let Some(v) = tls.get("key_file") {
                let s = v.as_str().ok_or_else(invalid)?.trim();
                if !s.is_empty() {
                    cfg.control_plane_tls_key_file = Some(PathBuf::from(s));
                }
            }
        }
        if let Some(v) = cp.get("public_origin") {
            let s = v.as_str().ok_or_else(invalid)?.trim();
            if !s.is_empty() {
                cfg.control_plane_public_origin =
                    Some(normalize_public_origin(s).map_err(|msg| {
                        LoadError::FileParse(path.to_path_buf(), msg.to_string())
                    })?);
            }
        }
    }
    if let Some(t_val) = obj.get("tunnel") {
        let t = t_val
            .as_object()
            .ok_or_else(|| parse_err("tunnel must be an object".to_string()))?;
        for key in t.keys() {
            if key != "cloudflared_bin" {
                return Err(parse_err(format!("unknown tunnel key '{key}'")));
            }
        }
        if let Some(v) = t.get("cloudflared_bin") {
            let s = v.as_str().ok_or_else(invalid)?.trim();
            if !s.is_empty() {
                cfg.cloudflared_bin = Some(PathBuf::from(s));
            }
        }
    }
    if let Some(v) = obj.get("data_dir") {
        cfg.data_dir = Some(PathBuf::from(v.as_str().ok_or_else(invalid)?));
    }
    if let Some(v) = obj.get("log_level") {
        let s = v.as_str().ok_or_else(invalid)?;
        cfg.log_level = Level::parse(s).ok_or_else(invalid)?;
    }
    if let Some(v) = obj.get("mcp_timeout_ms") {
        cfg.mcp_timeout_ms = match v {
            serde_json::Value::Number(n) => {
                let ms = n
                    .as_i64()
                    .filter(|m| *m > 0 && *m <= u32::MAX as i64)
                    .ok_or_else(invalid)?;
                ms as u32
            }
            serde_json::Value::String(s) => parse_duration_ms(s).ok_or_else(invalid)?,
            _ => return Err(invalid()),
        };
    }
    if let Some(v) = obj.get("max_body_bytes") {
        cfg.max_body_bytes =
            usize::try_from(v.as_u64().ok_or_else(invalid)?).map_err(|_| invalid())?;
    }
    if let Some(v) = obj.get("symbol_info_budget") {
        cfg.symbol_info_budget =
            usize::try_from(v.as_u64().ok_or_else(invalid)?).map_err(|_| invalid())?;
    }
    if let Some(v) = obj.get("default_max_tool_answer_chars") {
        cfg.default_max_tool_answer_chars =
            usize::try_from(v.as_u64().ok_or_else(invalid)?).map_err(|_| invalid())?;
    }
    if let Some(v) = obj.get("line_ending") {
        let s = v.as_str().ok_or_else(invalid)?;
        cfg.line_ending =
            mcp_studio_core::editor::commit::LineEnding::parse(s).ok_or_else(invalid)?;
    }
    if let Some(v) = obj.get("replay_policy") {
        let s = v.as_str().ok_or_else(invalid)?;
        cfg.replay_policy = mcp_studio_core::queue::ReplayPolicy::parse(s).ok_or_else(invalid)?;
    }
    if let Some(v) = obj.get("trusted_dir_projects") {
        let arr = v.as_array().ok_or_else(invalid)?;
        let mut dirs = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or_else(invalid)?;
            if !s.trim().is_empty() {
                dirs.push(PathBuf::from(s.trim()));
            }
        }
        cfg.trusted_dir_projects = dirs;
    }
    Ok(())
}

fn apply_env(cfg: &mut Config, env: &EnvLookup, diag: &mut Diag) -> Result<(), LoadError> {
    let kind_env = [
        ("MCP_STUDIO_CONTROL_PLANE_HOST", Kind::HostCp),
        ("MCP_STUDIO_CONTROL_PLANE_PORT", Kind::PortCp),
        ("MCP_STUDIO_DATA_DIR", Kind::DataDir),
        ("MCP_STUDIO_LOG_LEVEL", Kind::LogLevel),
        ("MCP_STUDIO_MCP_TIMEOUT_MS", Kind::Timeout),
        ("MCP_STUDIO_MAX_BODY_BYTES", Kind::BodyMax),
        ("MCP_STUDIO_TRUSTED_DIRS", Kind::TrustedDirs),
        (
            "MCP_STUDIO_CONTROL_PLANE_TRUSTED_PROXY_CIDRS",
            Kind::TrustedProxyCidrs,
        ),
        ("MCP_STUDIO_CLOUDFLARED_BIN", Kind::CloudflaredBin),
        ("MCP_STUDIO_SYMBOL_INFO_BUDGET", Kind::SymbolBudget),
        ("MCP_STUDIO_MAX_TOOL_ANSWER_CHARS", Kind::AnswerChars),
        ("MCP_STUDIO_LINE_ENDING", Kind::LineEnding),
        ("MCP_STUDIO_TLS_MODE", Kind::TlsMode),
        ("MCP_STUDIO_TLS_CERT_FILE", Kind::TlsCert),
        ("MCP_STUDIO_TLS_KEY_FILE", Kind::TlsKey),
        ("MCP_STUDIO_CONTROL_PLANE_PUBLIC_ORIGIN", Kind::PublicOrigin),
        ("MCP_STUDIO_REPLAY_POLICY", Kind::ReplayPolicy),
    ];
    #[derive(Clone, Copy)]
    enum Kind {
        HostCp,
        PortCp,
        DataDir,
        LogLevel,
        Timeout,
        BodyMax,
        TrustedDirs,
        TrustedProxyCidrs,
        CloudflaredBin,
        SymbolBudget,
        AnswerChars,
        LineEnding,
        TlsMode,
        TlsCert,
        TlsKey,
        PublicOrigin,
        ReplayPolicy,
    }

    for (key, kind) in kind_env {
        let Some(raw) = env.get(key) else { continue };
        let raw = raw.to_string();
        match kind {
            Kind::HostCp => cfg.control_plane_host = raw,
            Kind::DataDir => cfg.data_dir = Some(PathBuf::from(raw)),
            Kind::PortCp => match raw.parse::<u16>() {
                Ok(p) => cfg.control_plane_port = p,
                Err(_) => {
                    diag.set(format!("env {key}: not a port '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::LogLevel => match Level::parse(&raw) {
                Some(l) => cfg.log_level = l,
                None => {
                    diag.set(format!("env {key}: unknown level '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::Timeout => match parse_duration_ms(&raw) {
                Some(ms) => cfg.mcp_timeout_ms = ms,
                None => {
                    diag.set(format!("env {key}: not a duration '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::BodyMax => match raw.parse::<usize>() {
                Ok(n) => cfg.max_body_bytes = n,
                Err(_) => {
                    diag.set(format!("env {key}: not a number '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::TrustedDirs => {
                cfg.trusted_dir_projects = std::env::split_paths(&raw)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect();
            }
            Kind::TrustedProxyCidrs => {
                cfg.control_plane_trusted_proxy_cidrs = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            Kind::CloudflaredBin => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    cfg.cloudflared_bin = Some(PathBuf::from(trimmed));
                }
            }
            Kind::SymbolBudget => match raw.parse::<usize>() {
                Ok(n) => cfg.symbol_info_budget = n,
                Err(_) => {
                    diag.set(format!("env {key}: not a number '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::AnswerChars => match raw.parse::<usize>() {
                Ok(n) => cfg.default_max_tool_answer_chars = n,
                Err(_) => {
                    diag.set(format!("env {key}: not a number '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::LineEnding => match mcp_studio_core::editor::commit::LineEnding::parse(&raw) {
                Some(le) => cfg.line_ending = le,
                None => {
                    diag.set(format!("env {key}: expected native, lf, or crlf ('{raw}')"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::ReplayPolicy => match mcp_studio_core::queue::ReplayPolicy::parse(&raw) {
                Some(rp) => cfg.replay_policy = rp,
                None => {
                    diag.set(format!(
                        "env {key}: expected none or idempotent_only ('{raw}')"
                    ));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::TlsMode => match TlsMode::parse(&raw) {
                Some(m) => cfg.control_plane_tls_mode = m,
                None => {
                    diag.set(format!(
                        "env {key}: expected off, file, or behind_proxy ('{raw}')"
                    ));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::TlsCert => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    cfg.control_plane_tls_cert_file = Some(PathBuf::from(trimmed));
                }
            }
            Kind::TlsKey => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    cfg.control_plane_tls_key_file = Some(PathBuf::from(trimmed));
                }
            }
            Kind::PublicOrigin => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    match normalize_public_origin(trimmed) {
                        Ok(norm) => cfg.control_plane_public_origin = Some(norm),
                        Err(msg) => {
                            diag.set(format!("env {key}: {msg}"));
                            return Err(LoadError::Invalid);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn apply_cli(cfg: &mut Config, args: &[String], diag: &mut Diag) -> Result<(), LoadError> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut value = |i: &mut usize, flag: &str| -> Result<String, LoadError> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| {
                diag.set(format!("CLI {flag}: value required"));
                LoadError::Invalid
            })
        };
        match a {
            "--config" => {
                value(&mut i, "--config")?; // already handled at the file layer
            }
            "--host" => cfg.control_plane_host = value(&mut i, "--host")?,
            "--data-dir" => cfg.data_dir = Some(PathBuf::from(value(&mut i, "--data-dir")?)),
            "--trusted-dir" => {
                let d = value(&mut i, "--trusted-dir")?;
                cfg.trusted_dir_projects.push(PathBuf::from(d));
            }
            "--trusted-proxy-cidr" => {
                let c = value(&mut i, "--trusted-proxy-cidr")?;
                if !c.trim().is_empty() {
                    cfg.control_plane_trusted_proxy_cidrs
                        .push(c.trim().to_string());
                }
            }
            "--cloudflared-bin" => {
                let p = value(&mut i, "--cloudflared-bin")?;
                if !p.trim().is_empty() {
                    cfg.cloudflared_bin = Some(PathBuf::from(p.trim()));
                }
            }
            "--port" => {
                let v = value(&mut i, "--port")?;
                cfg.control_plane_port = v.parse().map_err(|_| {
                    diag.set(format!("CLI --port: not a port '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--tls-mode" => {
                let v = value(&mut i, "--tls-mode")?;
                cfg.control_plane_tls_mode = TlsMode::parse(&v).ok_or_else(|| {
                    diag.set(format!(
                        "CLI --tls-mode: expected off, file, or behind_proxy ('{v}')"
                    ));
                    LoadError::Invalid
                })?;
            }
            "--tls-cert" => {
                let v = value(&mut i, "--tls-cert")?;
                if !v.trim().is_empty() {
                    cfg.control_plane_tls_cert_file = Some(PathBuf::from(v.trim()));
                }
            }
            "--tls-key" => {
                let v = value(&mut i, "--tls-key")?;
                if !v.trim().is_empty() {
                    cfg.control_plane_tls_key_file = Some(PathBuf::from(v.trim()));
                }
            }
            "--public-origin" => {
                let v = value(&mut i, "--public-origin")?;
                if !v.trim().is_empty() {
                    cfg.control_plane_public_origin =
                        Some(normalize_public_origin(&v).map_err(|msg| {
                            diag.set(format!("CLI --public-origin: {msg}"));
                            LoadError::Invalid
                        })?);
                }
            }
            "--log-level" => {
                let v = value(&mut i, "--log-level")?;
                cfg.log_level = Level::parse(&v).ok_or_else(|| {
                    diag.set(format!("CLI --log-level: unknown level '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--symbol-info-budget" => {
                let v = value(&mut i, "--symbol-info-budget")?;
                cfg.symbol_info_budget = v.parse().map_err(|_| {
                    diag.set(format!("CLI --symbol-info-budget: not a number '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--max-tool-answer-chars" => {
                let v = value(&mut i, "--max-tool-answer-chars")?;
                cfg.default_max_tool_answer_chars = v.parse().map_err(|_| {
                    diag.set(format!("CLI --max-tool-answer-chars: not a number '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--line-ending" => {
                let v = value(&mut i, "--line-ending")?;
                cfg.line_ending = mcp_studio_core::editor::commit::LineEnding::parse(&v)
                    .ok_or_else(|| {
                        diag.set(format!(
                            "CLI --line-ending: expected native, lf, or crlf ('{v}')"
                        ));
                        LoadError::Invalid
                    })?;
            }
            "--replay-policy" => {
                let v = value(&mut i, "--replay-policy")?;
                cfg.replay_policy =
                    mcp_studio_core::queue::ReplayPolicy::parse(&v).ok_or_else(|| {
                        diag.set(format!(
                            "CLI --replay-policy: expected none or idempotent_only ('{v}')"
                        ));
                        LoadError::Invalid
                    })?;
            }
            "--install-service" => {
                cfg.command = CliCommand::InstallService;
            }
            "--uninstall-service" => {
                cfg.command = CliCommand::UninstallService;
            }
            "--reset-password" => {
                let u = value(&mut i, "--reset-password")?;
                cfg.command = CliCommand::ResetPassword { username: u };
            }
            "--reset-mfa" => {
                let u = value(&mut i, "--reset-mfa")?;
                cfg.command = CliCommand::ResetMfa { username: u };
            }
            "--rotate-master-key" => {
                cfg.command = CliCommand::RotateMasterKey;
            }
            "--status" => {
                cfg.command = CliCommand::StatusTui;
            }
            "--reset-secrets" => {
                cfg.command = CliCommand::ResetSecrets;
            }
            "--reset-dev-db" => {
                cfg.command = CliCommand::ResetDevDb;
            }
            "--backup" => {
                let p = value(&mut i, "--backup")?;
                cfg.command = CliCommand::Backup {
                    path: PathBuf::from(p),
                };
            }
            "--restore" => {
                let p = value(&mut i, "--restore")?;
                cfg.command = CliCommand::Restore {
                    path: PathBuf::from(p),
                };
            }
            "--workspace-sync-export" => {
                let slug = value(&mut i, "--workspace-sync-export")?;
                cfg.command = CliCommand::WorkspaceSyncExport { slug };
            }
            "--workspace-sync-apply" => {
                let slug = value(&mut i, "--workspace-sync-apply")?;
                cfg.command = CliCommand::WorkspaceSyncApply { slug };
            }
            "--replication-export" => {
                let p = value(&mut i, "--replication-export")?;
                cfg.command = CliCommand::ReplicationExport {
                    path: PathBuf::from(p),
                };
            }
            "--replication-apply" => {
                let p = value(&mut i, "--replication-apply")?;
                cfg.command = CliCommand::ReplicationApply {
                    path: PathBuf::from(p),
                };
            }
            "--strategy" => {
                let raw = value(&mut i, "--strategy")?;
                let parsed = mcp_studio_storage::replication::ConflictStrategy::parse(&raw)
                    .ok_or_else(|| {
                        diag.set(format!(
                            "CLI --strategy: expected preview|prefer_local|prefer_remote|abort_on_conflict, got '{raw}'"
                        ));
                        LoadError::Invalid
                    })?;
                cfg.replication_strategy = parsed.as_str().to_string();
            }
            "--replication-since" => {
                let raw = value(&mut i, "--replication-since")?;
                let ts: i64 = raw.trim().parse().map_err(|_| {
                    diag.set(format!("CLI --replication-since: not an integer '{raw}'"));
                    LoadError::Invalid
                })?;
                if ts < 0 {
                    diag.set(format!(
                        "CLI --replication-since: must be >= 0 (got '{raw}')"
                    ));
                    return Err(LoadError::Invalid);
                }
                cfg.replication_since_ts = ts;
            }
            "--replication-key" => {
                let k = value(&mut i, "--replication-key")?;
                cfg.replication_key = Some(k);
            }
            "--machine-id" => {
                let id = value(&mut i, "--machine-id")?;
                cfg.replication_machine_id = Some(id);
            }
            other => {
                diag.set(format!("CLI: unknown option '{other}'"));
                return Err(LoadError::Invalid);
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate(cfg: &Config, diag: &mut Diag) -> Result<(), LoadError> {
    if cfg
        .data_dir
        .as_ref()
        .is_some_and(|p| p.to_string_lossy().trim().is_empty())
    {
        diag.set("config: data_dir must not be empty");
        return Err(LoadError::Invalid);
    }
    if !valid_host(&cfg.control_plane_host) {
        diag.set(format!(
            "config: control_plane.host '{}' is not an IP/localhost",
            cfg.control_plane_host
        ));
        return Err(LoadError::Invalid);
    }
    if cfg.mcp_timeout_ms == 0 {
        diag.set("config: mcp_timeout_ms must be > 0");
        return Err(LoadError::Invalid);
    }
    if !(1024..=64 * 1024 * 1024).contains(&cfg.max_body_bytes) {
        diag.set("config: max_body_bytes must be 1024..64 MiB");
        return Err(LoadError::Invalid);
    }
    if !(256..=1_048_576).contains(&cfg.symbol_info_budget) {
        diag.set("config: symbol_info_budget must be 256..1048576");
        return Err(LoadError::Invalid);
    }
    if !(512..=4_194_304).contains(&cfg.default_max_tool_answer_chars) {
        diag.set("config: default_max_tool_answer_chars must be 512..4194304");
        return Err(LoadError::Invalid);
    }
    if let Err(e) = mcp_studio_core::cors::parse_cidrs(&cfg.control_plane_trusted_proxy_cidrs) {
        diag.set(format!("config: control_plane.trusted_proxy_cidrs: {e}"));
        return Err(LoadError::Invalid);
    }
    if cfg.control_plane_tls_mode == TlsMode::File {
        if cfg
            .control_plane_tls_cert_file
            .as_ref()
            .is_none_or(|p| p.as_os_str().is_empty())
        {
            diag.set("config: control_plane.tls.cert_file is required when tls.mode = 'file'");
            return Err(LoadError::Invalid);
        }
        if cfg
            .control_plane_tls_key_file
            .as_ref()
            .is_none_or(|p| p.as_os_str().is_empty())
        {
            diag.set("config: control_plane.tls.key_file is required when tls.mode = 'file'");
            return Err(LoadError::Invalid);
        }
    }
    if let Some(ref origin) = cfg.control_plane_public_origin
        && let Err(msg) = normalize_public_origin(origin)
    {
        diag.set(format!("config: control_plane.public_origin: {msg}"));
        return Err(LoadError::Invalid);
    }
    Ok(())
}

/// Normalize and validate an `http(s)://host[:port]` origin string (no path, query, or fragment).
pub fn normalize_public_origin(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("public_origin must not be empty");
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("public_origin must not contain whitespace");
    }
    if trimmed.contains('#') || trimmed.contains('?') {
        return Err("public_origin must not contain query or fragment");
    }
    let Some((scheme_raw, authority)) = trimmed.split_once("://") else {
        return Err("public_origin must use http:// or https://");
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("public_origin must use http:// or https://");
    }
    if authority.is_empty() || authority.contains('@') || authority.contains('/') {
        return Err("public_origin must be an origin without path or userinfo");
    }
    let (host, port_opt) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("public_origin has malformed IPv6 host");
        };
        let host = authority[..=end].to_ascii_lowercase();
        let after = &authority[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err("public_origin has invalid port");
        };
        (host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    if host.is_empty() || host == "[]" {
        return Err("public_origin must include a host");
    }
    let norm_authority = match port_opt {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
                return Err("public_origin has invalid port");
            }
            if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
                host
            } else {
                format!("{host}:{p}")
            }
        }
        None => host,
    };
    Ok(format!("{scheme}://{norm_authority}"))
}

/// "localhost" is mapped to 127.0.0.1 (loopback); everything else must be an IP literal —
/// DNS is not used (SSRF/rebinding denial, threat model T1).
pub fn valid_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    host.parse::<IpAddr>().is_ok()
}

/// Bind address: "localhost" → 127.0.0.1.
pub fn bind_address(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        host.parse().map_err(|e: std::net::AddrParseError| {
            format!("host '{host}' is not an IP literal: {e}")
        })?
    };
    Ok(std::net::SocketAddr::new(ip, port))
}

#[cfg(test)]
pub fn parse_bool(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn parse_duration_ms(text: &str) -> Option<u32> {
    if let Ok(ms) = text.parse::<u32>() {
        return Some(ms);
    }
    if let Some(num) = text.strip_suffix("ms") {
        return num.parse::<u32>().ok();
    }
    if let Some(num) = text.strip_suffix('s') {
        return num.parse::<u32>().ok().and_then(|s| s.checked_mul(1000));
    }
    None
}

pub fn default_data_dir(env: &EnvLookup) -> Option<PathBuf> {
    if let Some(xdg) = env.get("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
        return Some(Path::new(xdg).join("mcp-studio"));
    }
    let home = env.get("HOME")?;
    Some(Path::new(home).join(".local/share/mcp-studio"))
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn load_ok(args: &[&str], env: &EnvLookup, diag: &mut Diag) -> Config {
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        load(&owned, env, diag).unwrap_or_else(|_| panic!("{}", diag.msg()))
    }

    #[test]
    fn default_precedence() {
        let mut diag = Diag::default();
        let cfg = load_ok(&[], &EnvLookup::from_pairs(&[]), &mut diag);
        assert_eq!(cfg.control_plane_port, 8787);
        assert_eq!(cfg.log_level, Level::Info);
    }

    #[test]
    fn cli_overrides_default() {
        let mut diag = Diag::default();
        let cfg = load_ok(
            &["--port", "9999", "--log-level", "debug"],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert_eq!(cfg.control_plane_port, 9999);
        assert_eq!(cfg.log_level, Level::Debug);
    }

    #[test]
    fn env_overrides_default_cli_overrides_env() {
        let env = EnvLookup::from_pairs(&[
            ("MCP_STUDIO_CONTROL_PLANE_PORT", "9300"),
            ("MCP_STUDIO_LOG_LEVEL", "warn"),
            ("MCP_STUDIO_MCP_TIMEOUT_MS", "45s"),
        ]);
        let mut diag = Diag::default();
        let cfg = load_ok(&[], &env, &mut diag);
        assert_eq!(cfg.control_plane_port, 9300);
        assert_eq!(cfg.log_level, Level::Warn);
        assert_eq!(cfg.mcp_timeout_ms, 45_000);

        let cfg2 = load_ok(&["--port", "9400"], &env, &mut diag);
        assert_eq!(cfg2.control_plane_port, 9400);
        assert_eq!(cfg2.log_level, Level::Warn); // env still applies
    }

    #[test]
    fn unknown_option_rejected_with_message() {
        let mut diag = Diag::default();
        let err = load(
            &["--does-not-exist".to_string()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
        assert!(diag.msg().contains("--does-not-exist"));
    }

    #[test]
    fn removed_default_mcp_flags_rejected() {
        for flag in ["--mcp-port", "--mcp-host"] {
            let mut diag = Diag::default();
            let err = load(
                &[flag.into(), "9845".into()],
                &EnvLookup::from_pairs(&[]),
                &mut diag,
            )
            .unwrap_err();
            assert!(matches!(err, LoadError::Invalid));
            assert!(diag.msg().contains(flag));
        }
    }

    #[test]
    fn invalid_host_rejected() {
        let mut diag = Diag::default();
        let err = load(
            &["--host".into(), "not-an-ip!".into()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
    }

    #[test]
    fn file_config_applied_then_cli_overrides() {
        let dir = std::env::temp_dir().join(format!("mcp-studio-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("studio.json");
        std::fs::write(
            &path,
            r#"{
                "control_plane": { "host": "127.0.0.1", "port": 8100 },
                "log_level": "warn",
                "mcp_timeout_ms": "90s",
                "max_body_bytes": 2097152
            }"#,
        )
        .unwrap();

        let mut diag = Diag::default();
        let cfg = load_ok(
            &["--config", path.to_str().unwrap()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert_eq!(cfg.control_plane_port, 8100);
        assert_eq!(cfg.log_level, Level::Warn);
        assert_eq!(cfg.mcp_timeout_ms, 90_000);
        assert_eq!(cfg.max_body_bytes, 2_097_152);

        // CLI wins over the file.
        let cfg2 = load_ok(
            &["--config", path.to_str().unwrap(), "--port", "8111"],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert_eq!(cfg2.control_plane_port, 8111);
    }

    #[test]
    fn tls_mode_config_file_env_cli_and_validation() {
        let dir = std::env::temp_dir().join(format!("mcp-studio-tls-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tls.json");
        std::fs::write(
            &path,
            r#"{
                "control_plane": {
                    "tls": {
                        "mode": "file",
                        "cert_file": "/etc/mcp-studio/cert.pem",
                        "key_file": "/etc/mcp-studio/key.pem"
                    }
                }
            }"#,
        )
        .unwrap();

        let mut diag = Diag::default();
        let cfg = load_ok(
            &["--config", path.to_str().unwrap()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert_eq!(cfg.control_plane_tls_mode, TlsMode::File);
        assert_eq!(
            cfg.control_plane_tls_cert_file.as_deref(),
            Some(Path::new("/etc/mcp-studio/cert.pem"))
        );
        assert_eq!(
            cfg.control_plane_tls_key_file.as_deref(),
            Some(Path::new("/etc/mcp-studio/key.pem"))
        );

        // Missing cert_file / key_file in file mode is rejected.
        let mut diag2 = Diag::default();
        let err = load(
            &["--tls-mode".into(), "file".into()],
            &EnvLookup::from_pairs(&[]),
            &mut diag2,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
        assert!(diag2.msg().contains("cert_file"));

        // behind_proxy mode does not require cert_file/key_file.
        let cfg3 = load_ok(
            &["--tls-mode", "behind_proxy"],
            &EnvLookup::from_pairs(&[]),
            &mut diag2,
        );
        assert_eq!(cfg3.control_plane_tls_mode, TlsMode::BehindProxy);

        let cfg4 = load_ok(
            &["--install-service"],
            &EnvLookup::from_pairs(&[]),
            &mut diag2,
        );
        assert_eq!(cfg4.command, CliCommand::InstallService);

        let cfg5 = load_ok(
            &["--uninstall-service"],
            &EnvLookup::from_pairs(&[]),
            &mut diag2,
        );
        assert_eq!(cfg5.command, CliCommand::UninstallService);

        std::fs::remove_dir_all(&dir).ok();

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_config_file_rejected_with_message() {
        let dir = std::env::temp_dir().join(format!("mcp-studio-cfgbad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.json");
        std::fs::write(&path, "{ not json").unwrap();

        let mut diag = Diag::default();
        let err = load(
            &["--config".to_string(), path.to_string_lossy().into_owned()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::FileParse(..)));
        assert!(diag.msg().contains("valid JSON"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_duration() {
        assert_eq!(parse_duration_ms("90s"), Some(90_000));
        assert_eq!(parse_duration_ms("500ms"), Some(500));
        assert_eq!(parse_duration_ms("1234"), Some(1234));
        assert_eq!(parse_duration_ms("abc"), None);
    }

    #[test]
    fn host_validation() {
        assert!(valid_host("127.0.0.1"));
        assert!(valid_host("localhost"));
        assert!(valid_host("::1"));
        assert!(!valid_host("example.com"));
        assert!(!valid_host(""));
    }

    #[test]
    fn parse_bool_variants() {
        for t in ["1", "true", "TRUE", " yes ", "on"] {
            assert_eq!(parse_bool(t), Some(true), "input {t}");
        }
        for f in ["0", "false", "no", "off"] {
            assert_eq!(parse_bool(f), Some(false), "input {f}");
        }
        assert_eq!(parse_bool("maybe"), None);
    }

    #[test]
    fn unknown_no_control_plane_flag_is_rejected() {
        let mut diag = Diag::default();
        let err = load(
            &["--no-control-plane".to_string()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
    }

    #[test]
    fn localhost_bind_is_mapped() {
        let a = bind_address("localhost", 8787).unwrap();
        assert_eq!(a.port(), 8787);
        assert!(a.ip().is_loopback());
    }

    #[test]
    fn cli_maintenance_commands_parsed() {
        let env = EnvLookup::from_pairs(&[]);
        let mut diag = Diag::default();
        assert_eq!(load_ok(&[], &env, &mut diag).command, CliCommand::Serve);
        assert_eq!(
            load_ok(&["--reset-password", "admin"], &env, &mut diag).command,
            CliCommand::ResetPassword {
                username: "admin".into()
            }
        );
        assert_eq!(
            load_ok(&["--reset-mfa", "admin"], &env, &mut diag).command,
            CliCommand::ResetMfa {
                username: "admin".into()
            }
        );
        assert_eq!(
            load_ok(&["--rotate-master-key"], &env, &mut diag).command,
            CliCommand::RotateMasterKey
        );
        assert_eq!(
            load_ok(&["--reset-secrets"], &env, &mut diag).command,
            CliCommand::ResetSecrets
        );
        assert_eq!(
            load_ok(&["--reset-dev-db"], &env, &mut diag).command,
            CliCommand::ResetDevDb
        );
        assert_eq!(
            load_ok(&["--backup", "/tmp/b1"], &env, &mut diag).command,
            CliCommand::Backup {
                path: PathBuf::from("/tmp/b1")
            }
        );
        assert_eq!(
            load_ok(&["--restore", "/tmp/b1"], &env, &mut diag).command,
            CliCommand::Restore {
                path: PathBuf::from("/tmp/b1")
            }
        );
        assert_eq!(
            load_ok(&["--workspace-sync-export", "alpha"], &env, &mut diag).command,
            CliCommand::WorkspaceSyncExport {
                slug: "alpha".into()
            }
        );
        assert_eq!(
            load_ok(&["--workspace-sync-apply", "alpha"], &env, &mut diag).command,
            CliCommand::WorkspaceSyncApply {
                slug: "alpha".into()
            }
        );
        let repl_exp = load_ok(
            &[
                "--replication-export",
                "/tmp/delta.json",
                "--replication-since",
                "12345",
                "--machine-id",
                "laptop-1",
            ],
            &env,
            &mut diag,
        );
        assert_eq!(
            repl_exp.command,
            CliCommand::ReplicationExport {
                path: PathBuf::from("/tmp/delta.json")
            }
        );
        assert_eq!(repl_exp.replication_since_ts, 12345);
        assert_eq!(repl_exp.replication_machine_id.as_deref(), Some("laptop-1"));

        let repl_app = load_ok(
            &[
                "--replication-apply",
                "/tmp/delta.json",
                "--strategy",
                "prefer_remote",
            ],
            &env,
            &mut diag,
        );
        assert_eq!(
            repl_app.command,
            CliCommand::ReplicationApply {
                path: PathBuf::from("/tmp/delta.json")
            }
        );
        assert_eq!(repl_app.replication_strategy, "prefer_remote");
    }

    #[test]
    fn trusted_proxy_cidrs_and_cloudflared_bin_parsed_and_validated() {
        let env = EnvLookup::from_pairs(&[
            (
                "MCP_STUDIO_CONTROL_PLANE_TRUSTED_PROXY_CIDRS",
                "127.0.0.1/32, 10.0.0.0/8",
            ),
            ("MCP_STUDIO_CLOUDFLARED_BIN", "/opt/bin/cloudflared"),
        ]);
        let mut diag = Diag::default();
        let cfg = load_ok(&[], &env, &mut diag);
        assert_eq!(
            cfg.control_plane_trusted_proxy_cidrs,
            vec!["127.0.0.1/32".to_string(), "10.0.0.0/8".to_string()]
        );
        assert_eq!(
            cfg.cloudflared_bin,
            Some(PathBuf::from("/opt/bin/cloudflared"))
        );

        let bad_env = EnvLookup::from_pairs(&[(
            "MCP_STUDIO_CONTROL_PLANE_TRUSTED_PROXY_CIDRS",
            "not-a-cidr",
        )]);
        let mut bad_diag = Diag::default();
        assert!(load(&[], &bad_env, &mut bad_diag).is_err());
    }

    #[test]
    fn replay_policy_env_cli_and_invalid_rejected() {
        let env = EnvLookup::from_pairs(&[("MCP_STUDIO_REPLAY_POLICY", "idempotent_only")]);
        let mut diag = Diag::default();
        let cfg = load_ok(&[], &env, &mut diag);
        assert_eq!(
            cfg.replay_policy,
            mcp_studio_core::queue::ReplayPolicy::IdempotentOnly
        );

        let cfg2 = load_ok(&["--replay-policy", "none"], &env, &mut diag);
        assert_eq!(
            cfg2.replay_policy,
            mcp_studio_core::queue::ReplayPolicy::None
        );

        let mut bad_diag = Diag::default();
        assert!(
            load(
                &["--replay-policy".into(), "all_mutations".into()],
                &env,
                &mut bad_diag
            )
            .is_err()
        );
    }

    #[test]
    fn public_origin_file_env_cli_and_validation() {
        assert_eq!(
            normalize_public_origin("HTTPS://Studio.Example.COM:443/").unwrap(),
            "https://studio.example.com"
        );
        assert_eq!(
            normalize_public_origin("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        for bad in [
            "",
            "studio.example.com",
            "ftp://studio.example.com",
            "https://studio.example.com/path",
            "https://studio.example.com?q=1",
            "https://studio.example.com#frag",
            "https://user@studio.example.com",
        ] {
            assert!(
                normalize_public_origin(bad).is_err(),
                "expected err for {bad}"
            );
        }

        let env = EnvLookup::from_pairs(&[(
            "MCP_STUDIO_CONTROL_PLANE_PUBLIC_ORIGIN",
            "https://dash.example.com:8443/",
        )]);
        let mut diag = Diag::default();
        let cfg = load_ok(&[], &env, &mut diag);
        assert_eq!(
            cfg.control_plane_public_origin.as_deref(),
            Some("https://dash.example.com:8443")
        );

        let cli_cfg = load_ok(
            &["--public-origin", "https://cli.example.com/"],
            &env,
            &mut diag,
        );
        assert_eq!(
            cli_cfg.control_plane_public_origin.as_deref(),
            Some("https://cli.example.com")
        );

        let mut bad_diag = Diag::default();
        assert!(
            load(
                &[
                    "--public-origin".into(),
                    "https://bad.example.com/sub".into()
                ],
                &EnvLookup::from_pairs(&[]),
                &mut bad_diag
            )
            .is_err()
        );
    }

    #[test]
    fn fail_fast_rejects_malformed_sections_unknown_keys_empty_data_dir_and_negative_since() {
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-cfg-strict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        for (name, body) in [
            ("non_obj_cp.json", r#"{"control_plane": "127.0.0.1:8787"}"#),
            ("non_obj_tls.json", r#"{"control_plane": {"tls": true}}"#),
            ("non_obj_tunnel.json", r#"{"tunnel": "cloudflare"}"#),
            ("unknown_top.json", r#"{"log_leval": "debug"}"#),
            ("unknown_cp.json", r#"{"control_plane": {"prot": 9000}}"#),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            let mut diag = Diag::default();
            let res = load(
                &["--config".into(), p.to_string_lossy().into_owned()],
                &EnvLookup::from_pairs(&[]),
                &mut diag,
            );
            assert!(res.is_err(), "expected fail-fast error for {name}");
        }

        let mut diag_empty_dir = Diag::default();
        assert!(
            load(
                &[],
                &EnvLookup::from_pairs(&[("MCP_STUDIO_DATA_DIR", "   ")]),
                &mut diag_empty_dir
            )
            .is_err()
        );

        let mut diag_neg = Diag::default();
        assert!(
            load(
                &["--replication-since".into(), "-10".into()],
                &EnvLookup::from_pairs(&[]),
                &mut diag_neg
            )
            .is_err()
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
