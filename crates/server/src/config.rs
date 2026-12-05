//! Config loader (T-0.2), mengikuti .knowledges/docs/agent-interface-config.md:
//!
//!   Instance config : default → file → env → CLI
//!   Workspace config: default → file → DB (ditambahkan di Fase 3)
//!
//! env/CLI tidak pernah menimpa config workspace (keputusan D2).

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Serve,
    StatusTui,
    ResetPassword { username: String },
    RotateMasterKey,
    ResetSecrets,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub control_plane_host: String,
    pub control_plane_port: u16,
    /// Control plane dapat dimatikan (mode headless); listener MCP tetap jalan.
    pub control_plane_enabled: bool,
    pub mcp_host: String,
    pub mcp_port: u16,
    pub data_dir: Option<PathBuf>, // None → defaultDataDir()
    pub log_level: Level,
    pub mcp_timeout_ms: u32,
    pub max_body_bytes: usize,
    /// Direktori proyek yang dipercaya untuk operasi mutasi (T-3.8; deny by default).
    pub trusted_dir_projects: Vec<PathBuf>,
    pub command: CliCommand,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            control_plane_host: "127.0.0.1".into(),
            control_plane_port: 8787,
            control_plane_enabled: true,
            mcp_host: "127.0.0.1".into(),
            mcp_port: 9845, // dev listener Fase 0; port per workspace mulai F3/F7
            data_dir: None,
            log_level: Level::Info,
            mcp_timeout_ms: 60_000,
            max_body_bytes: 1_048_576, // 1 MiB, sesuai batas mcp-protocol.md
            trusted_dir_projects: Vec::new(),
            command: CliCommand::Serve,
        }
    }
}

impl Config {
    pub fn resolve_data_dir(&self, env: &EnvLookup) -> PathBuf {
        match &self.data_dir {
            Some(p) => p.clone(),
            None => default_data_dir(env).unwrap_or_else(|_| PathBuf::from(".mcp-studio-data")),
        }
    }
}

/// Lookup env injectable: runtime dari proses, test dari pasangan statis.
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

/// Diagnostik error config: pesan terakhir untuk operator.
#[derive(Default)]
pub struct Diag {
    msg: Option<String>,
}

impl Diag {
    pub fn set(&mut self, msg: impl Into<String>) {
        self.msg = Some(msg.into());
    }

    pub fn msg(&self) -> &str {
        self.msg.as_deref().unwrap_or("config tidak valid")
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
            LoadError::Invalid => write!(f, "config tidak valid"),
            LoadError::FileRead(p, e) => write!(f, "gagal membaca {}: {e}", p.display()),
            LoadError::FileParse(p, e) => write!(f, "{} bukan JSON valid: {e}", p.display()),
        }
    }
}

pub const USAGE: &str = "\
mcp-studio — MCP server native Rust (control plane + MCP listener)

Pemakaian: mcp-studio [opsi]

Opsi:
  --config <path>      file konfigurasi JSON (layer antara default dan env)
  --host <ip>          host control plane   (default 127.0.0.1)
  --port <n>           port control plane   (default 8787)
  --no-control-plane   matikan control plane (mode headless; listener MCP tetap)
  --mcp-host <ip>      host MCP listener    (default 127.0.0.1)
  --mcp-port <n>       port MCP listener    (default 9845)
  --data-dir <path>          direktori data (default ~/.local/share/mcp-studio)
  --trusted-dir <path>       tambah direktori proyek tepercaya (dapat diulang)
  --log-level <level>        debug|info|warn|err  (default info)
  --status                   tampilkan ringkasan status TUI headless/SSH
  --reset-password <user>    reset password akun dashboard lewat CLI lokal
  --rotate-master-key        rotasi master key + re-enkripsi seluruh secret
  --reset-secrets            hapus secret tak terbaca & buat master key baru
  -h, --help                 tampilkan bantuan

Env: MCP_STUDIO_CONTROL_PLANE_HOST/PORT, MCP_STUDIO_MCP_HOST/PORT,
     MCP_STUDIO_CONTROL_PLANE_ENABLED, MCP_STUDIO_DATA_DIR,
     MCP_STUDIO_LOG_LEVEL, MCP_STUDIO_MCP_TIMEOUT_MS,
     MCP_STUDIO_MAX_BODY_BYTES, MCP_STUDIO_MASTER_KEY
";

/// Load lengkap: default → file → env → CLI → validasi.
pub fn load(args: &[String], env: &EnvLookup, diag: &mut Diag) -> Result<Config, LoadError> {
    let mut cfg = Config::default();

    // 1. default (struct init) — data_dir default di-resolve saat pemakaian.

    // 2. file konfigurasi (--config)
    let config_path = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1).cloned());
    if let Some(p) = config_path {
        match apply_file(&mut cfg, Path::new(&p)) {
            Ok(()) => {}
            Err(LoadError::Invalid) => {
                diag.set(format!(
                    "config: {p} berisi kunci/nilai tidak valid (lihat log)"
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

    // 4. CLI (menang)
    apply_cli(&mut cfg, args, diag)?;

    // 5. validasi
    validate(&cfg, diag)?;

    Ok(cfg)
}

fn apply_file(cfg: &mut Config, path: &Path) -> Result<(), LoadError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| LoadError::FileRead(path.to_path_buf(), e))?;
    let root: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| LoadError::FileParse(path.to_path_buf(), e.to_string()))?;
    let obj = root
        .as_object()
        .ok_or_else(|| LoadError::FileParse(path.to_path_buf(), "root harus object".to_string()))?;

    let invalid =
        || LoadError::FileParse(path.to_path_buf(), "kunci/nilai tidak valid".to_string());

    if let Some(cp) = obj.get("control_plane").and_then(|v| v.as_object()) {
        if let Some(v) = cp.get("host") {
            cfg.control_plane_host = v.as_str().ok_or_else(invalid)?.to_string();
        }
        if let Some(v) = cp.get("port") {
            cfg.control_plane_port = v.as_u64().filter(|p| *p <= 65535).ok_or_else(invalid)? as u16;
        }
        if let Some(v) = cp.get("enabled") {
            cfg.control_plane_enabled = v.as_bool().ok_or_else(invalid)?;
        }
    }
    if let Some(m) = obj.get("mcp").and_then(|v| v.as_object()) {
        if let Some(v) = m.get("host") {
            cfg.mcp_host = v.as_str().ok_or_else(invalid)?.to_string();
        }
        if let Some(v) = m.get("port") {
            cfg.mcp_port = v.as_u64().filter(|p| *p <= 65535).ok_or_else(invalid)? as u16;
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
        cfg.max_body_bytes = v.as_u64().ok_or_else(invalid)? as usize;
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
        ("MCP_STUDIO_CONTROL_PLANE_ENABLED", Kind::CpEnabled),
        ("MCP_STUDIO_MCP_HOST", Kind::HostMcp),
        ("MCP_STUDIO_MCP_PORT", Kind::PortMcp),
        ("MCP_STUDIO_DATA_DIR", Kind::DataDir),
        ("MCP_STUDIO_LOG_LEVEL", Kind::LogLevel),
        ("MCP_STUDIO_MCP_TIMEOUT_MS", Kind::Timeout),
        ("MCP_STUDIO_MAX_BODY_BYTES", Kind::BodyMax),
        ("MCP_STUDIO_TRUSTED_DIRS", Kind::TrustedDirs),
    ];
    #[derive(Clone, Copy)]
    enum Kind {
        HostCp,
        PortCp,
        CpEnabled,
        HostMcp,
        PortMcp,
        DataDir,
        LogLevel,
        Timeout,
        BodyMax,
        TrustedDirs,
    }

    for (key, kind) in kind_env {
        let Some(raw) = env.get(key) else { continue };
        let raw = raw.to_string();
        match kind {
            Kind::HostCp => cfg.control_plane_host = raw,
            Kind::CpEnabled => match parse_bool(&raw) {
                Some(b) => cfg.control_plane_enabled = b,
                None => {
                    diag.set(format!("env {key}: bukan boolean '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::HostMcp => cfg.mcp_host = raw,
            Kind::DataDir => cfg.data_dir = Some(PathBuf::from(raw)),
            Kind::PortCp => match raw.parse::<u16>() {
                Ok(p) => cfg.control_plane_port = p,
                Err(_) => {
                    diag.set(format!("env {key}: bukan port '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::PortMcp => match raw.parse::<u16>() {
                Ok(p) => cfg.mcp_port = p,
                Err(_) => {
                    diag.set(format!("env {key}: bukan port '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::LogLevel => match Level::parse(&raw) {
                Some(l) => cfg.log_level = l,
                None => {
                    diag.set(format!("env {key}: level tidak dikenal '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::Timeout => match parse_duration_ms(&raw) {
                Some(ms) => cfg.mcp_timeout_ms = ms,
                None => {
                    diag.set(format!("env {key}: bukan durasi '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::BodyMax => match raw.parse::<usize>() {
                Ok(n) => cfg.max_body_bytes = n,
                Err(_) => {
                    diag.set(format!("env {key}: bukan angka '{raw}'"));
                    return Err(LoadError::Invalid);
                }
            },
            Kind::TrustedDirs => {
                cfg.trusted_dir_projects = std::env::split_paths(&raw)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect();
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
                diag.set(format!("CLI {flag}: butuh nilai"));
                LoadError::Invalid
            })
        };
        match a {
            "--config" => {
                value(&mut i, "--config")?; // sudah diproses di layer file
            }
            "--host" => cfg.control_plane_host = value(&mut i, "--host")?,
            "--no-control-plane" => cfg.control_plane_enabled = false,
            "--mcp-host" => cfg.mcp_host = value(&mut i, "--mcp-host")?,
            "--data-dir" => cfg.data_dir = Some(PathBuf::from(value(&mut i, "--data-dir")?)),
            "--trusted-dir" => {
                let d = value(&mut i, "--trusted-dir")?;
                cfg.trusted_dir_projects.push(PathBuf::from(d));
            }
            "--port" => {
                let v = value(&mut i, "--port")?;
                cfg.control_plane_port = v.parse().map_err(|_| {
                    diag.set(format!("CLI --port: bukan port '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--mcp-port" => {
                let v = value(&mut i, "--mcp-port")?;
                cfg.mcp_port = v.parse().map_err(|_| {
                    diag.set(format!("CLI --mcp-port: bukan port '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--log-level" => {
                let v = value(&mut i, "--log-level")?;
                cfg.log_level = Level::parse(&v).ok_or_else(|| {
                    diag.set(format!("CLI --log-level: level tidak dikenal '{v}'"));
                    LoadError::Invalid
                })?;
            }
            "--reset-password" => {
                let u = value(&mut i, "--reset-password")?;
                cfg.command = CliCommand::ResetPassword { username: u };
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
            other => {
                diag.set(format!("CLI: opsi tidak dikenal '{other}'"));
                return Err(LoadError::Invalid);
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate(cfg: &Config, diag: &mut Diag) -> Result<(), LoadError> {
    if !valid_host(&cfg.control_plane_host) {
        diag.set(format!(
            "config: control_plane.host '{}' bukan IP/localhost",
            cfg.control_plane_host
        ));
        return Err(LoadError::Invalid);
    }
    if !valid_host(&cfg.mcp_host) {
        diag.set(format!(
            "config: mcp.host '{}' bukan IP/localhost",
            cfg.mcp_host
        ));
        return Err(LoadError::Invalid);
    }
    if cfg.control_plane_port == cfg.mcp_port && cfg.control_plane_port != 0 {
        // Data plane dan control plane tidak boleh menyatu (keputusan terkunci).
        diag.set(format!(
            "config: port control plane ({}) tidak boleh sama dengan port MCP ({})",
            cfg.control_plane_port, cfg.mcp_port
        ));
        return Err(LoadError::Invalid);
    }
    if cfg.mcp_timeout_ms == 0 {
        diag.set("config: mcp_timeout_ms harus > 0");
        return Err(LoadError::Invalid);
    }
    if !(1024..=64 * 1024 * 1024).contains(&cfg.max_body_bytes) {
        diag.set("config: max_body_bytes harus 1024..64 MiB");
        return Err(LoadError::Invalid);
    }
    Ok(())
}

/// "localhost" dipetakan ke 127.0.0.1 (loopback); sisanya harus IP literal —
/// DNS tidak dipakai (denial SSRF/rebinding, threat model T1).
pub fn valid_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    host.parse::<IpAddr>().is_ok()
}

/// Bind address: "localhost" → 127.0.0.1.
pub fn bind_address(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    let ip: IpAddr = if host == "localhost" {
        "127.0.0.1".parse::<IpAddr>().map_err(|e| e.to_string())?
    } else {
        host.parse()
            .map_err(|e: std::net::AddrParseError| format!("host '{host}' bukan IP literal: {e}"))?
    };
    Ok(std::net::SocketAddr::new(ip, port))
}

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

pub fn default_data_dir(env: &EnvLookup) -> Result<PathBuf, ()> {
    if let Some(xdg) = env.get("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
        return Ok(Path::new(xdg).join("mcp-studio"));
    }
    let home = env.get("HOME").ok_or(())?;
    Ok(Path::new(home).join(".local/share/mcp-studio"))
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
        assert_eq!(cfg.mcp_port, 9845);
        assert_eq!(cfg.log_level, Level::Info);
    }

    #[test]
    fn cli_menimpa_default() {
        let mut diag = Diag::default();
        let cfg = load_ok(
            &[
                "--port",
                "9999",
                "--mcp-port",
                "7777",
                "--log-level",
                "debug",
            ],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert_eq!(cfg.control_plane_port, 9999);
        assert_eq!(cfg.mcp_port, 7777);
        assert_eq!(cfg.log_level, Level::Debug);
    }

    #[test]
    fn env_menimpa_default_cli_menimpa_env() {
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
        assert_eq!(cfg2.log_level, Level::Warn); // env tetap berlaku
    }

    #[test]
    fn opsi_tidak_dikenal_ditolak_dengan_pesan() {
        let mut diag = Diag::default();
        let err = load(
            &["--tidak-ada".to_string()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
        assert!(diag.msg().contains("--tidak-ada"));
    }

    #[test]
    fn port_ganda_ditolak() {
        let mut diag = Diag::default();
        let err = load(
            &[
                "--port".into(),
                "9000".into(),
                "--mcp-port".into(),
                "9000".into(),
            ],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
        assert!(diag.msg().contains("tidak boleh sama"));
    }

    #[test]
    fn host_tidak_valid_ditolak() {
        let mut diag = Diag::default();
        let err = load(
            &["--host".into(), "bukan-ip!".into()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
    }

    #[test]
    fn file_config_diterapkan_lalu_cli_menimpa() {
        let dir = std::env::temp_dir().join(format!("mcp-studio-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("studio.json");
        std::fs::write(
            &path,
            r#"{
                "control_plane": { "host": "127.0.0.1", "port": 8100 },
                "mcp": { "port": 8200 },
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
        assert_eq!(cfg.mcp_port, 8200);
        assert_eq!(cfg.log_level, Level::Warn);
        assert_eq!(cfg.mcp_timeout_ms, 90_000);
        assert_eq!(cfg.max_body_bytes, 2_097_152);

        // CLI menang di atas file.
        let cfg2 = load_ok(
            &["--config", path.to_str().unwrap(), "--port", "8111"],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert_eq!(cfg2.control_plane_port, 8111);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_config_rusak_ditolak_dengan_pesan() {
        let dir = std::env::temp_dir().join(format!("mcp-studio-cfgbad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.json");
        std::fs::write(&path, "{ bukan json").unwrap();

        let mut diag = Diag::default();
        let err = load(
            &["--config".to_string(), path.to_string_lossy().into_owned()],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        )
        .unwrap_err();
        assert!(matches!(err, LoadError::FileParse(..)));
        assert!(diag.msg().contains("JSON valid"));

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
    fn parse_bool_varian() {
        for t in ["1", "true", "TRUE", " yes ", "on"] {
            assert_eq!(parse_bool(t), Some(true), "input {t}");
        }
        for f in ["0", "false", "no", "off"] {
            assert_eq!(parse_bool(f), Some(false), "input {f}");
        }
        assert_eq!(parse_bool("mungkin"), None);
    }

    #[test]
    fn control_plane_enabled_lewat_cli_dan_env() {
        let mut diag = Diag::default();
        let cfg = load_ok(
            &["--no-control-plane"],
            &EnvLookup::from_pairs(&[]),
            &mut diag,
        );
        assert!(!cfg.control_plane_enabled);

        // env mematikan
        let env_off = EnvLookup::from_pairs(&[("MCP_STUDIO_CONTROL_PLANE_ENABLED", "false")]);
        let mut diag = Diag::default();
        assert!(!load_ok(&[], &env_off, &mut diag).control_plane_enabled);

        // env menyalakan
        let env_on = EnvLookup::from_pairs(&[("MCP_STUDIO_CONTROL_PLANE_ENABLED", "on")]);
        let mut diag = Diag::default();
        assert!(load_ok(&[], &env_on, &mut diag).control_plane_enabled);

        // CLI menang atas env
        let mut diag = Diag::default();
        assert!(!load_ok(&["--no-control-plane"], &env_on, &mut diag).control_plane_enabled);

        // env bukan boolean ditolak
        let env_bad = EnvLookup::from_pairs(&[("MCP_STUDIO_CONTROL_PLANE_ENABLED", "mungkin")]);
        let mut diag = Diag::default();
        let err = load(&[], &env_bad, &mut diag).unwrap_err();
        assert!(matches!(err, LoadError::Invalid));
    }

    #[test]
    fn bind_localhost_dipetakan() {
        let a = bind_address("localhost", 8787).unwrap();
        assert_eq!(a.port(), 8787);
        assert!(a.ip().is_loopback());
    }

    #[test]
    fn cli_maintenance_commands_terparsing() {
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
            load_ok(&["--rotate-master-key"], &env, &mut diag).command,
            CliCommand::RotateMasterKey
        );
        assert_eq!(
            load_ok(&["--reset-secrets"], &env, &mut diag).command,
            CliCommand::ResetSecrets
        );
    }
}
