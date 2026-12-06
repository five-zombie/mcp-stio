//! Tunnel and domain storage per workspace (F5: T-5.1; docs/data-model.md §5.6).
//!
//! Rules:
//! - Valid providers: `none`, `cloudflare`, `generic`, `external`, `ngrok`, `tailscale`, `bore`.
//! - `provider = 'none'` clears `hostname` and `public_url`.
//! - One active domain per workspace; `hostname` and `public_url` are globally unique.
//! - Tunnel tokens are stored in the `secrets` table (`owner_type = 'tunnel'`, `name = 'token'`).

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub workspace_id: String,
    pub provider: String,
    pub hostname: Option<String>,
    pub public_url: Option<String>,
    pub command: Option<String>,
    pub auto_start: bool,
    pub health_path: String,
    pub trusted_proxy_cidrs_json: String,
    pub verify_public_url: bool,
    pub cf_access_team_domain: Option<String>,
    pub cf_access_aud: Option<String>,
    pub cf_access_jwks_url: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRuntime {
    pub workspace_id: String,
    pub runtime_status: String,
    pub dns_status: String,
    pub last_checked_at: Option<i64>,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TunnelError {
    InvalidProvider,
    InvalidHostname,
    InvalidPublicUrl,
    InvalidCfAccessConfig,
    DuplicateDomain,
    Db(String),
}

impl std::fmt::Display for TunnelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TunnelError::InvalidProvider => {
                write!(
                    f,
                    "provider must be none, cloudflare, generic, external, ngrok, tailscale, or bore"
                )
            }
            TunnelError::InvalidHostname => write!(f, "public hostname is not valid"),
            TunnelError::InvalidPublicUrl => write!(f, "public_url must be a valid http/https URL"),
            TunnelError::InvalidCfAccessConfig => write!(
                f,
                "Cloudflare Access configuration (team_domain, aud, or jwks_url) is not valid"
            ),
            TunnelError::DuplicateDomain => {
                write!(
                    f,
                    "hostname or public_url is already used by another workspace"
                )
            }
            TunnelError::Db(m) => write!(f, "tunnel database failed: {m}"),
        }
    }
}

fn map_err(e: rusqlite::Error) -> TunnelError {
    match crate::db::map_sql_err(e, "tunnel") {
        DbError::Constraint => TunnelError::DuplicateDomain,
        other => TunnelError::Db(other.to_string()),
    }
}

pub fn valid_provider(p: &str) -> bool {
    matches!(
        p,
        "none" | "cloudflare" | "generic" | "external" | "ngrok" | "tailscale" | "bore"
    )
}

pub fn valid_hostname(h: &str) -> bool {
    let h = h.trim();
    if h.is_empty() || h.len() > 253 || h.starts_with('.') || h.ends_with('.') {
        return false;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn valid_public_url(u: &str) -> bool {
    let u = u.trim();
    (u.starts_with("https://") || u.starts_with("http://"))
        && u.len() > 8
        && !u.chars().any(char::is_whitespace)
}

pub fn get_config(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<TunnelConfig>, TunnelError> {
    conn.query_row(
        "SELECT workspace_id, provider, hostname, public_url, command, auto_start,
                health_path, trusted_proxy_cidrs_json, verify_public_url,
                cf_access_team_domain, cf_access_aud, cf_access_jwks_url, updated_at
           FROM tunnel_config WHERE workspace_id = ?1",
        params![workspace_id],
        |r| {
            Ok(TunnelConfig {
                workspace_id: r.get(0)?,
                provider: r.get(1)?,
                hostname: r.get(2)?,
                public_url: r.get(3)?,
                command: r.get(4)?,
                auto_start: r.get::<_, i64>(5)? != 0,
                health_path: r.get(6)?,
                trusted_proxy_cidrs_json: r.get(7)?,
                verify_public_url: r.get::<_, i64>(8)? != 0,
                cf_access_team_domain: r.get(9)?,
                cf_access_aud: r.get(10)?,
                cf_access_jwks_url: r.get(11)?,
                updated_at: r.get(12)?,
            })
        },
    )
    .optional()
    .map_err(map_err)
}

fn normalize_cf_team_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_ascii_lowercase();
    Some(stripped)
}

pub fn upsert_config(conn: &Connection, cfg: &TunnelConfig, now: i64) -> Result<(), TunnelError> {
    if !valid_provider(&cfg.provider) {
        return Err(TunnelError::InvalidProvider);
    }

    let (hostname, public_url) = if cfg.provider == "none" {
        (None, None)
    } else {
        let host = cfg
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        if let Some(h) = &host
            && !valid_hostname(h)
        {
            return Err(TunnelError::InvalidHostname);
        }
        let pub_url = cfg
            .public_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .or_else(|| host.as_ref().map(|h| format!("https://{h}")));
        if let Some(u) = &pub_url
            && !valid_public_url(u)
        {
            return Err(TunnelError::InvalidPublicUrl);
        }
        (host, pub_url)
    };

    let cf_team = cfg
        .cf_access_team_domain
        .as_deref()
        .and_then(normalize_cf_team_domain);
    if let Some(ref domain) = cf_team
        && !valid_hostname(domain)
    {
        return Err(TunnelError::InvalidCfAccessConfig);
    }
    let cf_aud = cfg
        .cf_access_aud
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref aud) = cf_aud
        && (aud.len() > 256 || aud.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(TunnelError::InvalidCfAccessConfig);
    }
    let cf_jwks = cfg
        .cf_access_jwks_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref jwks) = cf_jwks
        && !valid_public_url(jwks)
    {
        return Err(TunnelError::InvalidCfAccessConfig);
    }

    let health_path = if cfg.health_path.trim().is_empty() {
        "/health"
    } else {
        cfg.health_path.trim()
    };

    conn.execute(
        "INSERT INTO tunnel_config (
            workspace_id, provider, hostname, public_url, command, auto_start,
            health_path, trusted_proxy_cidrs_json, verify_public_url,
            cf_access_team_domain, cf_access_aud, cf_access_jwks_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(workspace_id) DO UPDATE SET
            provider                 = excluded.provider,
            hostname                 = excluded.hostname,
            public_url               = excluded.public_url,
            command                  = excluded.command,
            auto_start               = excluded.auto_start,
            health_path              = excluded.health_path,
            trusted_proxy_cidrs_json = excluded.trusted_proxy_cidrs_json,
            verify_public_url        = excluded.verify_public_url,
            cf_access_team_domain    = excluded.cf_access_team_domain,
            cf_access_aud            = excluded.cf_access_aud,
            cf_access_jwks_url       = excluded.cf_access_jwks_url,
            updated_at               = excluded.updated_at",
        params![
            cfg.workspace_id,
            cfg.provider,
            hostname,
            public_url,
            cfg.command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            i64::from(cfg.auto_start),
            health_path,
            cfg.trusted_proxy_cidrs_json,
            i64::from(cfg.verify_public_url),
            cf_team,
            cf_aud,
            cf_jwks,
            now,
        ],
    )
    .map_err(map_err)?;
    Ok(())
}

pub fn get_runtime(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<TunnelRuntime>, TunnelError> {
    conn.query_row(
        "SELECT workspace_id, runtime_status, dns_status, last_checked_at, last_error, updated_at
           FROM tunnel_runtime WHERE workspace_id = ?1",
        params![workspace_id],
        |r| {
            Ok(TunnelRuntime {
                workspace_id: r.get(0)?,
                runtime_status: r.get(1)?,
                dns_status: r.get(2)?,
                last_checked_at: r.get(3)?,
                last_error: r.get(4)?,
                updated_at: r.get(5)?,
            })
        },
    )
    .optional()
    .map_err(map_err)
}

pub fn upsert_runtime(conn: &Connection, rt: &TunnelRuntime) -> Result<(), TunnelError> {
    conn.execute(
        "INSERT INTO tunnel_runtime (
            workspace_id, runtime_status, dns_status, last_checked_at, last_error, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(workspace_id) DO UPDATE SET
            runtime_status  = excluded.runtime_status,
            dns_status      = excluded.dns_status,
            last_checked_at = excluded.last_checked_at,
            last_error      = excluded.last_error,
            updated_at      = excluded.updated_at",
        params![
            rt.workspace_id,
            rt.runtime_status,
            rt.dns_status,
            rt.last_checked_at,
            rt.last_error,
            rt.updated_at,
        ],
    )
    .map_err(map_err)?;
    Ok(())
}

/// Reconcile tunnel runtime on boot: active statuses from a previous session are marked `stopped`.
pub fn reconcile_runtime_on_boot(conn: &Connection, now: i64) -> Result<usize, TunnelError> {
    conn.execute(
        "UPDATE tunnel_runtime
            SET runtime_status = 'stopped', updated_at = ?1
          WHERE runtime_status <> 'stopped'",
        params![now],
    )
    .map_err(map_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (std::path::PathBuf, crate::db::Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-tunnel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = crate::db::Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();
        (dir, db)
    }

    #[test]
    fn tunnel_config_validation_unique_and_runtime() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let ws1 = crate::tickets::DEFAULT_WORKSPACE;

        // Create a second workspace to test domain uniqueness
        let ws2 = crate::workspaces::create(
            c,
            &crate::workspaces::NewWorkspace {
                slug: "ws-two".into(),
                title: "WS Two".into(),
                description: String::new(),
                project_dir: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-2".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap();

        let cfg1 = TunnelConfig {
            workspace_id: ws1.into(),
            provider: "cloudflare".into(),
            hostname: Some("mcp.example.com".into()),
            public_url: None, // automatically derived to https://mcp.example.com
            command: None,
            auto_start: false,
            health_path: "/health".into(),
            trusted_proxy_cidrs_json: r#"["127.0.0.1/32"]"#.into(),
            verify_public_url: false,
            cf_access_team_domain: None,
            cf_access_aud: None,
            cf_access_jwks_url: None,
            updated_at: 100,
        };
        upsert_config(c, &cfg1, 100).unwrap();
        let loaded = get_config(c, ws1).unwrap().unwrap();
        assert_eq!(
            loaded.public_url.as_deref(),
            Some("https://mcp.example.com")
        );

        // Same domain in another workspace is rejected (UNIQUE)
        let mut dup = cfg1.clone();
        dup.workspace_id = ws2.id.clone();
        assert_eq!(
            upsert_config(c, &dup, 101).unwrap_err(),
            TunnelError::DuplicateDomain
        );

        // provider='none' clears hostname & public_url
        let mut off = cfg1.clone();
        off.provider = "none".into();
        upsert_config(c, &off, 102).unwrap();
        let loaded_off = get_config(c, ws1).unwrap().unwrap();
        assert_eq!(loaded_off.hostname, None);
        assert_eq!(loaded_off.public_url, None);

        // Runtime & rekonsiliasi boot
        upsert_runtime(
            c,
            &TunnelRuntime {
                workspace_id: ws1.into(),
                runtime_status: "running".into(),
                dns_status: "active".into(),
                last_checked_at: Some(105),
                last_error: None,
                updated_at: 105,
            },
        )
        .unwrap();
        assert_eq!(reconcile_runtime_on_boot(c, 200).unwrap(), 1);
        assert_eq!(
            get_runtime(c, ws1).unwrap().unwrap().runtime_status,
            "stopped"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
