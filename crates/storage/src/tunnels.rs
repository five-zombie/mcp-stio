//! Tunnel and domain storage per workspace (F5: T-5.1; docs/data-model.md §5.6).
//!
//! Rules:
//! - Valid providers: `none`, `cloudflare`, `generic`, `external`, `ngrok`, `tailscale`, `bore`.
//! - `provider = 'none'` clears `hostname` and `public_url`.
//! - One active domain per workspace; `hostname` and `public_url` are globally unique.
//! - Tunnel tokens are stored in the `secrets` table (`owner_type = 'tunnel'`, `name = 'token'`).

use rusqlite::{Connection, OptionalExtension, params};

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
    InvalidCloudflareRemoteConfig(String),
    DuplicateDomain,
    NotFound,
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
            TunnelError::InvalidCloudflareRemoteConfig(msg) => write!(f, "{msg}"),
            TunnelError::DuplicateDomain => {
                write!(
                    f,
                    "hostname or public_url is already used by another workspace"
                )
            }
            TunnelError::NotFound => write!(f, "workspace domain not found"),
            TunnelError::Db(m) => write!(f, "tunnel database failed: {m}"),
        }
    }
}

fn map_err(e: rusqlite::Error) -> TunnelError {
    // Only UNIQUE failures on hostname/public_url are DuplicateDomain; PK/FK/CHECK/primary-index errors stay Db.
    if let rusqlite::Error::SqliteFailure(ref err, ref msg) = e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && err.extended_code == 2067
        && msg.as_deref().is_some_and(|m| {
            m.contains("tunnel_config.hostname")
                || m.contains("tunnel_config.public_url")
                || m.contains("workspace_domains.hostname")
                || m.contains("workspace_domains.public_url")
        })
    {
        return TunnelError::DuplicateDomain;
    }
    TunnelError::Db(crate::db::map_sql_err(e, "tunnel").to_string())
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

fn hostname_used_by_proxy(conn: &Connection, hostname_lower: &str) -> Result<bool, TunnelError> {
    let hit: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM proxy_tunnels
              WHERE provider != 'none' AND LOWER(hostname) = ?1
              LIMIT 1",
            params![hostname_lower],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_err)?;
    Ok(hit.is_some())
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

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_err)?;
    let step: Result<(), TunnelError> = (|| {
        if let Some(ref h) = hostname
            && hostname_used_by_proxy(conn, h)?
        {
            return Err(TunnelError::DuplicateDomain);
        }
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
    })();
    match step {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(map_err)?;
            Ok(())
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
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

// ---------------------------------------------------------------------------
// Multi-Domain & Domain History per Workspace (F19: T-19.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WorkspaceDomain {
    pub id: String,
    pub workspace_id: String,
    pub hostname: String,
    pub public_url: String,
    pub is_primary: bool,
    pub dns_status: String,
    pub last_verified_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DomainHistoryEntry {
    pub id: String,
    pub workspace_id: String,
    pub hostname: String,
    pub action: String,
    pub dns_status: Option<String>,
    pub detail: String,
    pub created_at: i64,
}

fn new_id(prefix: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}-{}", hex::encode(bytes))
}

fn row_to_domain(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceDomain> {
    Ok(WorkspaceDomain {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        hostname: r.get(2)?,
        public_url: r.get(3)?,
        is_primary: r.get::<_, i64>(4)? != 0,
        dns_status: r.get(5)?,
        last_verified_at: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn insert_domain_history(
    conn: &Connection,
    workspace_id: &str,
    hostname: &str,
    action: &str,
    dns_status: Option<&str>,
    detail: &str,
    now: i64,
) -> Result<(), TunnelError> {
    let id = new_id("dh");
    conn.execute(
        "INSERT INTO domain_history (id, workspace_id, hostname, action, dns_status, detail, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, workspace_id, hostname, action, dns_status, detail, now],
    )
    .map_err(map_err)?;
    Ok(())
}

fn sync_tunnel_config_primary(
    conn: &Connection,
    workspace_id: &str,
    hostname: Option<&str>,
    public_url: Option<&str>,
    now: i64,
) -> Result<(), TunnelError> {
    conn.execute(
        "UPDATE tunnel_config
            SET hostname = ?2, public_url = ?3, updated_at = ?4
          WHERE workspace_id = ?1",
        params![workspace_id, hostname, public_url, now],
    )
    .map_err(map_err)?;
    Ok(())
}

pub fn list_domains(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<WorkspaceDomain>, TunnelError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, hostname, public_url, is_primary, dns_status,
                    last_verified_at, created_at, updated_at
               FROM workspace_domains
              WHERE workspace_id = ?1
              ORDER BY is_primary DESC, created_at ASC, id ASC",
        )
        .map_err(map_err)?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_domain)
        .map_err(map_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_err)?);
    }
    Ok(out)
}

pub fn get_domain(
    conn: &Connection,
    workspace_id: &str,
    domain_id: &str,
) -> Result<Option<WorkspaceDomain>, TunnelError> {
    conn.query_row(
        "SELECT id, workspace_id, hostname, public_url, is_primary, dns_status,
                last_verified_at, created_at, updated_at
           FROM workspace_domains
          WHERE workspace_id = ?1 AND id = ?2",
        params![workspace_id, domain_id],
        row_to_domain,
    )
    .optional()
    .map_err(map_err)
}

/// Return all active public URLs for `workspace_id` (from `workspace_domains` plus `tunnel_config`).
pub fn list_active_public_urls(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<String>, TunnelError> {
    let mut urls: Vec<String> = list_domains(conn, workspace_id)?
        .into_iter()
        .map(|d| d.public_url)
        .collect();
    if let Some(cfg) = get_config(conn, workspace_id)?
        && let Some(pub_u) = cfg.public_url
        && !urls.iter().any(|u| u.eq_ignore_ascii_case(&pub_u))
    {
        urls.push(pub_u);
    }
    Ok(urls)
}

/// Add a domain (primary or alias) to a workspace and append to `domain_history`.
pub fn add_domain(
    conn: &Connection,
    workspace_id: &str,
    raw_hostname: &str,
    raw_public_url: Option<&str>,
    make_primary: bool,
    now: i64,
) -> Result<WorkspaceDomain, TunnelError> {
    let hostname = raw_hostname.trim().to_ascii_lowercase();
    if !valid_hostname(&hostname) {
        return Err(TunnelError::InvalidHostname);
    }
    let public_url = raw_public_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://{hostname}"));
    if !valid_public_url(&public_url) {
        return Err(TunnelError::InvalidPublicUrl);
    }

    conn.execute("BEGIN IMMEDIATE;", []).map_err(map_err)?;
    let step = (|| -> Result<WorkspaceDomain, TunnelError> {
        if hostname_used_by_proxy(conn, &hostname)? {
            return Err(TunnelError::DuplicateDomain);
        }
        let existing_primary: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_domains WHERE workspace_id = ?1 AND is_primary = 1",
                params![workspace_id],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        let is_primary = make_primary || existing_primary == 0;
        if is_primary && existing_primary > 0 {
            conn.execute(
                "UPDATE workspace_domains SET is_primary = 0, updated_at = ?2 WHERE workspace_id = ?1 AND is_primary = 1",
                params![workspace_id, now],
            )
            .map_err(map_err)?;
        }
        let id = new_id("dom");
        conn.execute(
            "INSERT INTO workspace_domains (
                id, workspace_id, hostname, public_url, is_primary, dns_status, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
            params![id, workspace_id, hostname, public_url, i64::from(is_primary), now, now],
        )
        .map_err(map_err)?;

        if is_primary {
            sync_tunnel_config_primary(
                conn,
                workspace_id,
                Some(&hostname),
                Some(&public_url),
                now,
            )?;
        }
        insert_domain_history(
            conn,
            workspace_id,
            &hostname,
            "added",
            Some("pending"),
            if is_primary {
                "added as primary"
            } else {
                "added as alias"
            },
            now,
        )?;
        Ok(WorkspaceDomain {
            id,
            workspace_id: workspace_id.to_string(),
            hostname,
            public_url,
            is_primary,
            dns_status: "pending".to_string(),
            last_verified_at: None,
            created_at: now,
            updated_at: now,
        })
    })();

    match step {
        Ok(dom) => {
            conn.execute("COMMIT;", []).map_err(map_err)?;
            Ok(dom)
        }
        Err(e) => {
            // Best-effort rollback on already-failed transaction.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Promote an existing alias domain to primary atomically and sync `tunnel_config`.
pub fn promote_primary_domain(
    conn: &Connection,
    workspace_id: &str,
    domain_id: &str,
    now: i64,
) -> Result<WorkspaceDomain, TunnelError> {
    conn.execute("BEGIN IMMEDIATE;", []).map_err(map_err)?;
    let step = (|| -> Result<WorkspaceDomain, TunnelError> {
        let mut dom = get_domain(conn, workspace_id, domain_id)?.ok_or(TunnelError::NotFound)?;
        if !dom.is_primary {
            conn.execute(
                "UPDATE workspace_domains SET is_primary = 0, updated_at = ?2 WHERE workspace_id = ?1 AND is_primary = 1",
                params![workspace_id, now],
            )
            .map_err(map_err)?;
            conn.execute(
                "UPDATE workspace_domains SET is_primary = 1, updated_at = ?3 WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, domain_id, now],
            )
            .map_err(map_err)?;
            dom.is_primary = true;
            dom.updated_at = now;
            sync_tunnel_config_primary(
                conn,
                workspace_id,
                Some(&dom.hostname),
                Some(&dom.public_url),
                now,
            )?;
            insert_domain_history(
                conn,
                workspace_id,
                &dom.hostname,
                "promoted_primary",
                Some(&dom.dns_status),
                "promoted to primary domain",
                now,
            )?;
        }
        Ok(dom)
    })();

    match step {
        Ok(dom) => {
            conn.execute("COMMIT;", []).map_err(map_err)?;
            Ok(dom)
        }
        Err(e) => {
            // Best-effort rollback on already-failed transaction.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Update DNS verification status for a domain and append to `domain_history`.
pub fn update_domain_verification(
    conn: &Connection,
    workspace_id: &str,
    domain_id: &str,
    dns_status: &str,
    detail: &str,
    now: i64,
) -> Result<WorkspaceDomain, TunnelError> {
    let mut dom = get_domain(conn, workspace_id, domain_id)?.ok_or(TunnelError::NotFound)?;
    conn.execute(
        "UPDATE workspace_domains
            SET dns_status = ?3, last_verified_at = ?4, updated_at = ?4
          WHERE workspace_id = ?1 AND id = ?2",
        params![workspace_id, domain_id, dns_status, now],
    )
    .map_err(map_err)?;
    dom.dns_status = dns_status.to_string();
    dom.last_verified_at = Some(now);
    dom.updated_at = now;
    insert_domain_history(
        conn,
        workspace_id,
        &dom.hostname,
        "verified",
        Some(dns_status),
        detail,
        now,
    )?;
    Ok(dom)
}

/// Remove a domain; if it was primary, automatically promote the oldest remaining alias.
pub fn remove_domain(
    conn: &Connection,
    workspace_id: &str,
    domain_id: &str,
    now: i64,
) -> Result<bool, TunnelError> {
    conn.execute("BEGIN IMMEDIATE;", []).map_err(map_err)?;
    let step = (|| -> Result<bool, TunnelError> {
        let Some(dom) = get_domain(conn, workspace_id, domain_id)? else {
            return Ok(false);
        };
        conn.execute(
            "DELETE FROM workspace_domains WHERE workspace_id = ?1 AND id = ?2",
            params![workspace_id, domain_id],
        )
        .map_err(map_err)?;
        insert_domain_history(
            conn,
            workspace_id,
            &dom.hostname,
            "removed",
            Some(&dom.dns_status),
            if dom.is_primary {
                "primary domain removed"
            } else {
                "alias domain removed"
            },
            now,
        )?;
        if dom.is_primary {
            let next: Option<WorkspaceDomain> = conn
                .query_row(
                    "SELECT id, workspace_id, hostname, public_url, is_primary, dns_status,
                            last_verified_at, created_at, updated_at
                       FROM workspace_domains
                      WHERE workspace_id = ?1
                      ORDER BY created_at ASC, id ASC
                      LIMIT 1",
                    params![workspace_id],
                    row_to_domain,
                )
                .optional()
                .map_err(map_err)?;
            if let Some(promoted) = next {
                conn.execute(
                    "UPDATE workspace_domains SET is_primary = 1, updated_at = ?3 WHERE workspace_id = ?1 AND id = ?2",
                    params![workspace_id, promoted.id, now],
                )
                .map_err(map_err)?;
                sync_tunnel_config_primary(
                    conn,
                    workspace_id,
                    Some(&promoted.hostname),
                    Some(&promoted.public_url),
                    now,
                )?;
                insert_domain_history(
                    conn,
                    workspace_id,
                    &promoted.hostname,
                    "promoted_primary",
                    Some(&promoted.dns_status),
                    "auto-promoted after previous primary was removed",
                    now,
                )?;
            } else {
                sync_tunnel_config_primary(conn, workspace_id, None, None, now)?;
            }
        }
        Ok(true)
    })();

    match step {
        Ok(deleted) => {
            conn.execute("COMMIT;", []).map_err(map_err)?;
            Ok(deleted)
        }
        Err(e) => {
            // Best-effort rollback on already-failed transaction.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn list_domain_history(
    conn: &Connection,
    workspace_id: &str,
    limit: usize,
) -> Result<Vec<DomainHistoryEntry>, TunnelError> {
    let cap = limit.clamp(1, 200) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, hostname, action, dns_status, detail, created_at
               FROM domain_history
              WHERE workspace_id = ?1
              ORDER BY created_at DESC, rowid DESC
              LIMIT ?2",
        )
        .map_err(map_err)?;
    let rows = stmt
        .query_map(params![workspace_id, cap], |r| {
            Ok(DomainHistoryEntry {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                hostname: r.get(2)?,
                action: r.get(3)?,
                dns_status: r.get(4)?,
                detail: r.get(5)?,
                created_at: r.get(6)?,
            })
        })
        .map_err(map_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_err)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Cloudflare Remote Tunnel Control Plane Sync (F36: T-36.1)
// ---------------------------------------------------------------------------

pub const CF_REMOTE_OWNER_WORKSPACE: &str = "workspace";
pub const CF_REMOTE_OWNER_PROXY: &str = "proxy";
pub const CF_REMOTE_OWNER_TUNNEL_HOST: &str = "tunnel_host";
pub const CF_API_TOKEN_SECRET_NAME: &str = "cloudflare_api_token";
pub const CF_GLOBAL_SECRET_OWNER_ID: &str = "__global__";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CloudflareRemoteTunnelConfig {
    pub owner_type: String,
    pub owner_id: String,
    pub account_id: Option<String>,
    pub tunnel_id: Option<String>,
    pub zone_id: Option<String>,
    pub subdomain: Option<String>,
    pub zone_name: Option<String>,
    pub origin_scheme: String,
    pub origin_host: String,
    pub origin_port_override: Option<u16>,
    pub auto_sync_port: bool,
    pub manage_dns: bool,
    pub dns_proxied: bool,
    pub dns_ttl: u32,
    pub connect_timeout_secs: Option<u32>,
    pub tls_timeout_secs: Option<u32>,
    pub tcp_keep_alive_secs: Option<u32>,
    pub keep_alive_timeout_secs: Option<u32>,
    pub keep_alive_connections: Option<u32>,
    pub http_host_header: Option<String>,
    pub no_tls_verify: bool,
    pub no_happy_eyeballs: bool,
    pub last_synced_at: Option<i64>,
    pub last_synced_service: Option<String>,
    pub last_synced_hostname: Option<String>,
    pub last_sync_status: String,
    pub last_sync_error: Option<String>,
    pub updated_at: i64,
}

impl CloudflareRemoteTunnelConfig {
    pub fn default_for(owner_type: &str, owner_id: &str) -> Self {
        Self {
            owner_type: owner_type.to_string(),
            owner_id: owner_id.to_string(),
            account_id: None,
            tunnel_id: None,
            zone_id: None,
            subdomain: None,
            zone_name: None,
            origin_scheme: "http".to_string(),
            origin_host: mcp_studio_core::DEFAULT_BIND_HOST.to_string(),
            origin_port_override: None,
            auto_sync_port: owner_type != CF_REMOTE_OWNER_TUNNEL_HOST,
            manage_dns: true,
            dns_proxied: true,
            dns_ttl: 1,
            connect_timeout_secs: None,
            tls_timeout_secs: None,
            tcp_keep_alive_secs: None,
            keep_alive_timeout_secs: None,
            keep_alive_connections: None,
            http_host_header: None,
            no_tls_verify: false,
            no_happy_eyeballs: false,
            last_synced_at: None,
            last_synced_service: None,
            last_synced_hostname: None,
            last_sync_status: "never".to_string(),
            last_sync_error: None,
            updated_at: 0,
        }
    }

    pub fn composed_hostname(&self) -> Option<String> {
        format_composed_hostname(self.subdomain.as_deref(), self.zone_name.as_deref())
    }
}

/// Strict allowlist check for Cloudflare Account, Tunnel, Zone, and DNS Record IDs
/// before interpolating into outbound API URLs.
pub fn valid_cf_identifier(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

const RESERVED_CF_SUBDOMAINS: &[&str] = &[
    "www",
    "mail",
    "smtp",
    "imap",
    "pop",
    "pop3",
    "ftp",
    "sftp",
    "ns",
    "ns1",
    "ns2",
    "ns3",
    "ns4",
    "mx",
    "autodiscover",
    "autoconfig",
    "cpanel",
    "whm",
    "webmail",
    "localhost",
    "_dmarc",
    "_domainkey",
];

/// Validate a dedicated single-label Cloudflare Tunnel subdomain:
/// - Forbids root apex (`@` or empty)
/// - Forbids wildcards (`*`) and dots (`.`)
/// - Forbids underscores (`_`), leading/trailing hyphens, and non-`[a-z0-9-]`
/// - Forbids sensitive infrastructure labels (`www`, `mail`, `smtp`, `ns1`, etc.)
pub fn validate_cf_subdomain(raw: &str) -> Result<String, TunnelError> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "@" {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "root apex (@) is forbidden; enter a dedicated single-label subdomain (e.g. mcp)"
                .into(),
        ));
    }
    if s.contains('*') {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "wildcard subdomains (*) are forbidden".into(),
        ));
    }
    if s.contains('.') {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "subdomain must be a single DNS label without dots; select the parent domain from the zone list".into(),
        ));
    }
    if s.starts_with('_') {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "service/TXT record prefixes starting with '_' are forbidden".into(),
        ));
    }
    if s.len() > 63
        || s.starts_with('-')
        || s.ends_with('-')
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "subdomain must be 1..63 ASCII letters, digits, or hyphens (no leading or trailing hyphen)".into(),
        ));
    }
    if RESERVED_CF_SUBDOMAINS.contains(&s.as_str()) {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(format!(
            "subdomain '{s}' is reserved to protect web, mail, or DNS infrastructure; choose a dedicated subdomain"
        )));
    }
    Ok(s)
}

/// Validate a Cloudflare DNS zone name (at least 2 valid DNS labels, e.g. `example.com`).
pub fn validate_cf_zone_name(raw: &str) -> Result<String, TunnelError> {
    let s = raw.trim().trim_matches('.').to_ascii_lowercase();
    if !valid_hostname(&s) || !s.contains('.') {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "zone_name must be a valid domain name (e.g. example.com)".into(),
        ));
    }
    Ok(s)
}

/// Restrict local tunnel origin strictly to loopback addresses so MCP Studio can never be
/// used to relay external traffic to LAN hosts or third-party servers.
pub fn normalize_loopback_origin_host(raw: &str) -> Result<String, TunnelError> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(mcp_studio_core::DEFAULT_BIND_HOST.to_string());
    }
    if s == "[::1]" || mcp_studio_core::is_loopback_host(&s) {
        Ok(s)
    } else {
        Err(TunnelError::InvalidCloudflareRemoteConfig(
            "origin_host is locked to loopback only (127.0.0.1, localhost, or ::1)".into(),
        ))
    }
}

fn clean_opt_cf_id(raw: Option<&str>, field_name: &str) -> Result<Option<String>, TunnelError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !valid_cf_identifier(val) {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(format!(
            "{field_name} must be 1..64 ASCII letters, digits, hyphens, or underscores"
        )));
    }
    Ok(Some(val.to_string()))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct CloudflareGlobalSettings {
    pub account_id: Option<String>,
    pub tunnel_id: Option<String>,
    pub updated_at: i64,
}

pub fn get_cf_global_settings(conn: &Connection) -> Result<CloudflareGlobalSettings, TunnelError> {
    conn.query_row(
        "SELECT account_id, tunnel_id, updated_at FROM cloudflare_global_settings WHERE id = 1",
        [],
        |r| {
            Ok(CloudflareGlobalSettings {
                account_id: r.get(0)?,
                tunnel_id: r.get(1)?,
                updated_at: r.get(2)?,
            })
        },
    )
    .optional()
    .map(|opt| opt.unwrap_or_default())
    .map_err(map_err)
}

pub fn upsert_cf_global_settings(
    conn: &Connection,
    account_id: Option<&str>,
    tunnel_id: Option<&str>,
    now: i64,
) -> Result<CloudflareGlobalSettings, TunnelError> {
    let clean_acc = clean_opt_cf_id(account_id, "account_id")?;
    let clean_tun = clean_opt_cf_id(tunnel_id, "tunnel_id")?;
    conn.execute(
        "INSERT INTO cloudflare_global_settings (id, account_id, tunnel_id, updated_at)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
            account_id = excluded.account_id,
            tunnel_id  = excluded.tunnel_id,
            updated_at = excluded.updated_at",
        params![clean_acc, clean_tun, now],
    )
    .map_err(map_err)?;
    get_cf_global_settings(conn)
}

pub fn get_cf_remote_config(
    conn: &Connection,
    owner_type: &str,
    owner_id: &str,
) -> Result<Option<CloudflareRemoteTunnelConfig>, TunnelError> {
    conn.query_row(
        "SELECT owner_type, owner_id, account_id, tunnel_id, zone_id, subdomain, zone_name,
                origin_scheme, origin_host, origin_port_override, auto_sync_port,
                manage_dns, dns_proxied, dns_ttl,
                connect_timeout_secs, tls_timeout_secs, tcp_keep_alive_secs,
                keep_alive_timeout_secs, keep_alive_connections,
                http_host_header, no_tls_verify, no_happy_eyeballs,
                last_synced_at, last_synced_service, last_synced_hostname,
                last_sync_status, last_sync_error, updated_at
           FROM cloudflare_remote_tunnel_config
          WHERE owner_type = ?1 AND owner_id = ?2",
        params![owner_type, owner_id],
        |r| {
            Ok(CloudflareRemoteTunnelConfig {
                owner_type: r.get(0)?,
                owner_id: r.get(1)?,
                account_id: r.get(2)?,
                tunnel_id: r.get(3)?,
                zone_id: r.get(4)?,
                subdomain: r.get(5)?,
                zone_name: r.get(6)?,
                origin_scheme: r.get(7)?,
                origin_host: r.get(8)?,
                origin_port_override: r
                    .get::<_, Option<i64>>(9)?
                    .and_then(|v| u16::try_from(v).ok()),
                auto_sync_port: r.get::<_, i64>(10)? != 0,
                manage_dns: r.get::<_, i64>(11)? != 0,
                dns_proxied: true,
                dns_ttl: 1,
                connect_timeout_secs: r
                    .get::<_, Option<i64>>(14)?
                    .and_then(|v| u32::try_from(v).ok()),
                tls_timeout_secs: r
                    .get::<_, Option<i64>>(15)?
                    .and_then(|v| u32::try_from(v).ok()),
                tcp_keep_alive_secs: r
                    .get::<_, Option<i64>>(16)?
                    .and_then(|v| u32::try_from(v).ok()),
                keep_alive_timeout_secs: r
                    .get::<_, Option<i64>>(17)?
                    .and_then(|v| u32::try_from(v).ok()),
                keep_alive_connections: r
                    .get::<_, Option<i64>>(18)?
                    .and_then(|v| u32::try_from(v).ok()),
                http_host_header: r.get(19)?,
                no_tls_verify: r.get::<_, i64>(20)? != 0,
                no_happy_eyeballs: r.get::<_, i64>(21)? != 0,
                last_synced_at: r.get(22)?,
                last_synced_service: r.get(23)?,
                last_synced_hostname: r.get(24)?,
                last_sync_status: r.get(25)?,
                last_sync_error: r.get(26)?,
                updated_at: r.get(27)?,
            })
        },
    )
    .optional()
    .map_err(map_err)
}

fn format_composed_hostname(subdomain: Option<&str>, zone_name: Option<&str>) -> Option<String> {
    let sub = subdomain?.trim();
    let zone = zone_name?.trim();
    if sub.is_empty() || zone.is_empty() {
        None
    } else {
        Some(format!(
            "{}.{}",
            sub.to_ascii_lowercase(),
            zone.to_ascii_lowercase()
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareRemoteSyncTarget {
    pub owner_type: String,
    pub owner_id: String,
    pub owner_name: String,
    pub provider: String,
    pub hostname: Option<String>,
    pub last_sync_status: String,
    pub last_synced_service: Option<String>,
    pub last_synced_hostname: Option<String>,
    pub last_sync_error: Option<String>,
    pub last_synced_at: Option<i64>,
}

/// Single-query listing of Cloudflare remote tunnel sync targets joined with owner metadata
/// (avoids N+1 lookups across workspaces, proxies, and tunnel hosts).
pub fn list_cf_remote_sync_targets(
    conn: &Connection,
) -> Result<Vec<CloudflareRemoteSyncTarget>, TunnelError> {
    let mut stmt = conn
        .prepare(
            "SELECT c.owner_type,
                    c.owner_id,
                    c.subdomain,
                    c.zone_name,
                    c.last_sync_status,
                    c.last_synced_service,
                    c.last_synced_hostname,
                    c.last_sync_error,
                    c.last_synced_at,
                    w.title,
                    tc.provider,
                    p.slug,
                    pt.provider,
                    th.label,
                    th.enabled
               FROM cloudflare_remote_tunnel_config c
               LEFT JOIN workspaces w
                 ON c.owner_type = 'workspace' AND w.id = c.owner_id
               LEFT JOIN tunnel_config tc
                 ON c.owner_type = 'workspace' AND tc.workspace_id = c.owner_id
               LEFT JOIN proxy_instances p
                 ON c.owner_type = 'proxy' AND p.id = c.owner_id
               LEFT JOIN proxy_tunnels pt
                 ON c.owner_type = 'proxy' AND pt.proxy_id = c.owner_id
               LEFT JOIN tunnel_hosts th
                 ON c.owner_type = 'tunnel_host' AND th.id = c.owner_id
              ORDER BY c.owner_type ASC, c.updated_at DESC",
        )
        .map_err(map_err)?;
    let rows = stmt
        .query_map([], |r| {
            let owner_type: String = r.get(0)?;
            let owner_id: String = r.get(1)?;
            let subdomain: Option<String> = r.get(2)?;
            let zone_name: Option<String> = r.get(3)?;
            let last_sync_status: String = r.get(4)?;
            let last_synced_service: Option<String> = r.get(5)?;
            let last_synced_hostname: Option<String> = r.get(6)?;
            let last_sync_error: Option<String> = r.get(7)?;
            let last_synced_at: Option<i64> = r.get(8)?;
            let ws_title: Option<String> = r.get(9)?;
            let ws_provider: Option<String> = r.get(10)?;
            let proxy_slug: Option<String> = r.get(11)?;
            let proxy_provider: Option<String> = r.get(12)?;
            let th_label: Option<String> = r.get(13)?;
            let th_enabled: Option<i64> = r.get(14)?;

            let (owner_name, provider) = match owner_type.as_str() {
                CF_REMOTE_OWNER_WORKSPACE => (
                    ws_title.unwrap_or_else(|| owner_id.clone()),
                    ws_provider.unwrap_or_else(|| "none".into()),
                ),
                CF_REMOTE_OWNER_PROXY => (
                    proxy_slug.unwrap_or_else(|| owner_id.clone()),
                    proxy_provider.unwrap_or_else(|| "none".into()),
                ),
                CF_REMOTE_OWNER_TUNNEL_HOST => match th_label {
                    Some(label) => (
                        format!("Tunnel Host: {label}"),
                        if th_enabled == Some(1) {
                            "cloudflare".into()
                        } else {
                            "none".into()
                        },
                    ),
                    None => (format!("Tunnel Host: {owner_id}"), "none".into()),
                },
                _ => (owner_id.clone(), "none".into()),
            };
            let hostname = format_composed_hostname(subdomain.as_deref(), zone_name.as_deref())
                .or_else(|| last_synced_hostname.clone());

            Ok(CloudflareRemoteSyncTarget {
                owner_type,
                owner_id,
                owner_name,
                provider,
                hostname,
                last_sync_status,
                last_synced_service,
                last_synced_hostname,
                last_sync_error,
                last_synced_at,
            })
        })
        .map_err(map_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_err)?);
    }
    Ok(out)
}

pub fn list_cf_remote_configs(
    conn: &Connection,
) -> Result<Vec<CloudflareRemoteTunnelConfig>, TunnelError> {
    let mut stmt = conn
        .prepare(
            "SELECT owner_type, owner_id, account_id, tunnel_id, zone_id, subdomain, zone_name,
                    origin_scheme, origin_host, origin_port_override, auto_sync_port,
                    manage_dns, dns_proxied, dns_ttl,
                    connect_timeout_secs, tls_timeout_secs, tcp_keep_alive_secs,
                    keep_alive_timeout_secs, keep_alive_connections,
                    http_host_header, no_tls_verify, no_happy_eyeballs,
                    last_synced_at, last_synced_service, last_synced_hostname,
                    last_sync_status, last_sync_error, updated_at
               FROM cloudflare_remote_tunnel_config
              ORDER BY owner_type ASC, updated_at DESC",
        )
        .map_err(map_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(CloudflareRemoteTunnelConfig {
                owner_type: r.get(0)?,
                owner_id: r.get(1)?,
                account_id: r.get(2)?,
                tunnel_id: r.get(3)?,
                zone_id: r.get(4)?,
                subdomain: r.get(5)?,
                zone_name: r.get(6)?,
                origin_scheme: r.get(7)?,
                origin_host: r.get(8)?,
                origin_port_override: r
                    .get::<_, Option<i64>>(9)?
                    .and_then(|v| u16::try_from(v).ok()),
                auto_sync_port: r.get::<_, i64>(10)? != 0,
                manage_dns: r.get::<_, i64>(11)? != 0,
                dns_proxied: true,
                dns_ttl: 1,
                connect_timeout_secs: r
                    .get::<_, Option<i64>>(14)?
                    .and_then(|v| u32::try_from(v).ok()),
                tls_timeout_secs: r
                    .get::<_, Option<i64>>(15)?
                    .and_then(|v| u32::try_from(v).ok()),
                tcp_keep_alive_secs: r
                    .get::<_, Option<i64>>(16)?
                    .and_then(|v| u32::try_from(v).ok()),
                keep_alive_timeout_secs: r
                    .get::<_, Option<i64>>(17)?
                    .and_then(|v| u32::try_from(v).ok()),
                keep_alive_connections: r
                    .get::<_, Option<i64>>(18)?
                    .and_then(|v| u32::try_from(v).ok()),
                http_host_header: r.get(19)?,
                no_tls_verify: r.get::<_, i64>(20)? != 0,
                no_happy_eyeballs: r.get::<_, i64>(21)? != 0,
                last_synced_at: r.get(22)?,
                last_synced_service: r.get(23)?,
                last_synced_hostname: r.get(24)?,
                last_sync_status: r.get(25)?,
                last_sync_error: r.get(26)?,
                updated_at: r.get(27)?,
            })
        })
        .map_err(map_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_err)?);
    }
    Ok(out)
}

pub fn upsert_cf_remote_config(
    conn: &Connection,
    cfg: &CloudflareRemoteTunnelConfig,
    now: i64,
) -> Result<CloudflareRemoteTunnelConfig, TunnelError> {
    if !matches!(
        cfg.owner_type.as_str(),
        CF_REMOTE_OWNER_WORKSPACE | CF_REMOTE_OWNER_PROXY | CF_REMOTE_OWNER_TUNNEL_HOST
    ) {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "owner_type must be workspace, proxy, or tunnel_host".into(),
        ));
    }
    let is_tunnel_host = cfg.owner_type == CF_REMOTE_OWNER_TUNNEL_HOST;
    let account_id = clean_opt_cf_id(cfg.account_id.as_deref(), "account_id")?;
    let tunnel_id = clean_opt_cf_id(cfg.tunnel_id.as_deref(), "tunnel_id")?;
    let zone_id = clean_opt_cf_id(cfg.zone_id.as_deref(), "zone_id")?;
    let subdomain = match cfg.subdomain.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(validate_cf_subdomain(raw)?),
    };
    let zone_name = match cfg.zone_name.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(validate_cf_zone_name(raw)?),
    };

    let scheme = cfg.origin_scheme.trim().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "origin_scheme must be http or https".into(),
        ));
    }
    let origin_host = normalize_loopback_origin_host(&cfg.origin_host)?;
    if is_tunnel_host && cfg.origin_port_override.is_none() {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "origin_port_override is required for tunnel_host (1..=65535)".into(),
        ));
    }
    if let Some(port) = cfg.origin_port_override
        && port == 0
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "origin_port_override must be between 1 and 65535".into(),
        ));
    }
    let effective_auto_sync_port = if is_tunnel_host {
        false
    } else {
        cfg.auto_sync_port
    };

    if !cfg.dns_proxied {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "Cloudflare Tunnel DNS CNAME records must be Proxied (Orange Cloud); DNS Only mode is not supported".into(),
        ));
    }
    let effective_ttl: u32 = 1;
    if let Some(v) = cfg.connect_timeout_secs
        && !(1..=300).contains(&v)
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "connect_timeout_secs must be between 1 and 300".into(),
        ));
    }
    if let Some(v) = cfg.tls_timeout_secs
        && !(1..=300).contains(&v)
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "tls_timeout_secs must be between 1 and 300".into(),
        ));
    }
    if let Some(v) = cfg.tcp_keep_alive_secs
        && !(5..=600).contains(&v)
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "tcp_keep_alive_secs must be between 5 and 600".into(),
        ));
    }
    if let Some(v) = cfg.keep_alive_timeout_secs
        && !(5..=3600).contains(&v)
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "keep_alive_timeout_secs must be between 5 and 3600".into(),
        ));
    }
    if let Some(v) = cfg.keep_alive_connections
        && !(1..=1000).contains(&v)
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "keep_alive_connections must be between 1 and 1000".into(),
        ));
    }
    let http_host_header = cfg
        .http_host_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref hh) = http_host_header
        && (hh.len() > 253 || hh.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err(TunnelError::InvalidCloudflareRemoteConfig(
            "http_host_header must not contain whitespace or control characters".into(),
        ));
    }

    conn.execute(
        "INSERT INTO cloudflare_remote_tunnel_config (
            owner_type, owner_id, account_id, tunnel_id, zone_id, subdomain, zone_name,
            origin_scheme, origin_host, origin_port_override, auto_sync_port,
            manage_dns, dns_proxied, dns_ttl,
            connect_timeout_secs, tls_timeout_secs, tcp_keep_alive_secs,
            keep_alive_timeout_secs, keep_alive_connections,
            http_host_header, no_tls_verify, no_happy_eyeballs, updated_at
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11,
            ?12, ?13, ?14,
            ?15, ?16, ?17,
            ?18, ?19,
            ?20, ?21, ?22, ?23
         )
         ON CONFLICT(owner_type, owner_id) DO UPDATE SET
            account_id              = excluded.account_id,
            tunnel_id               = excluded.tunnel_id,
            zone_id                 = excluded.zone_id,
            subdomain               = excluded.subdomain,
            zone_name               = excluded.zone_name,
            origin_scheme           = excluded.origin_scheme,
            origin_host             = excluded.origin_host,
            origin_port_override    = excluded.origin_port_override,
            auto_sync_port          = excluded.auto_sync_port,
            manage_dns              = excluded.manage_dns,
            dns_proxied             = excluded.dns_proxied,
            dns_ttl                 = excluded.dns_ttl,
            connect_timeout_secs    = excluded.connect_timeout_secs,
            tls_timeout_secs        = excluded.tls_timeout_secs,
            tcp_keep_alive_secs     = excluded.tcp_keep_alive_secs,
            keep_alive_timeout_secs = excluded.keep_alive_timeout_secs,
            keep_alive_connections  = excluded.keep_alive_connections,
            http_host_header        = excluded.http_host_header,
            no_tls_verify           = excluded.no_tls_verify,
            no_happy_eyeballs       = excluded.no_happy_eyeballs,
            updated_at              = excluded.updated_at",
        params![
            cfg.owner_type,
            cfg.owner_id,
            account_id,
            tunnel_id,
            zone_id,
            subdomain,
            zone_name,
            scheme,
            origin_host,
            cfg.origin_port_override.map(i64::from),
            i64::from(effective_auto_sync_port),
            i64::from(cfg.manage_dns),
            1_i64,
            i64::from(effective_ttl),
            cfg.connect_timeout_secs.map(i64::from),
            cfg.tls_timeout_secs.map(i64::from),
            cfg.tcp_keep_alive_secs.map(i64::from),
            cfg.keep_alive_timeout_secs.map(i64::from),
            cfg.keep_alive_connections.map(i64::from),
            http_host_header,
            i64::from(cfg.no_tls_verify),
            i64::from(cfg.no_happy_eyeballs),
            now,
        ],
    )
    .map_err(map_err)?;

    get_cf_remote_config(conn, &cfg.owner_type, &cfg.owner_id)?.ok_or(TunnelError::NotFound)
}

#[allow(clippy::too_many_arguments)] // maps 1:1 to cloudflare_remote_tunnel_config sync outcome columns; struct adds boilerplate
pub fn record_cf_remote_sync_outcome(
    conn: &Connection,
    owner_type: &str,
    owner_id: &str,
    discovered_zone_id: Option<&str>,
    status: &str,
    synced_service: Option<&str>,
    synced_hostname: Option<&str>,
    error_message: Option<&str>,
    now: i64,
) -> Result<(), TunnelError> {
    if get_cf_remote_config(conn, owner_type, owner_id)?.is_none() {
        let def = CloudflareRemoteTunnelConfig::default_for(owner_type, owner_id);
        upsert_cf_remote_config(conn, &def, now)?;
    }
    if status == "synced" {
        conn.execute(
            "UPDATE cloudflare_remote_tunnel_config
                SET zone_id              = COALESCE(zone_id, ?3),
                    last_synced_at       = ?4,
                    last_synced_service  = ?5,
                    last_synced_hostname = ?6,
                    last_sync_status     = 'synced',
                    last_sync_error      = NULL,
                    updated_at           = ?4
              WHERE owner_type = ?1 AND owner_id = ?2",
            params![
                owner_type,
                owner_id,
                discovered_zone_id,
                now,
                synced_service,
                synced_hostname,
            ],
        )
        .map_err(map_err)?;
    } else {
        conn.execute(
            "UPDATE cloudflare_remote_tunnel_config
                SET last_sync_status = 'error',
                    last_sync_error  = ?3,
                    updated_at       = ?4
              WHERE owner_type = ?1 AND owner_id = ?2",
            params![owner_type, owner_id, error_message, now],
        )
        .map_err(map_err)?;
    }
    Ok(())
}

/// Delete the Cloudflare remote tunnel configuration for a specific owner.
pub fn delete_cf_remote_config(
    conn: &Connection,
    owner_type: &str,
    owner_id: &str,
) -> Result<bool, TunnelError> {
    let n = conn
        .execute(
            "DELETE FROM cloudflare_remote_tunnel_config
              WHERE owner_type = ?1 AND owner_id = ?2",
            params![owner_type, owner_id],
        )
        .map_err(map_err)?;
    Ok(n > 0)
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

    #[test]
    fn f19_multi_domain_uniqueness_promote_remove_and_history() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let ws1 = crate::tickets::DEFAULT_WORKSPACE;

        let ws2 = crate::workspaces::create(
            c,
            &crate::workspaces::NewWorkspace {
                slug: "ws-multi".into(),
                title: "WS Multi".into(),
                description: String::new(),
                project_dir: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "mcp-m".into(),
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

        // First domain auto-becomes primary
        let d1 = add_domain(c, ws1, "primary.test.invalid", None, false, 100).unwrap();
        assert!(d1.is_primary);
        assert_eq!(d1.public_url, "https://primary.test.invalid");

        // Second domain added as alias
        let d2 = add_domain(c, ws1, "alias.test.invalid", None, false, 101).unwrap();
        assert!(!d2.is_primary);

        // Global uniqueness across workspaces enforced
        assert_eq!(
            add_domain(c, &ws2.id, "alias.test.invalid", None, false, 102).unwrap_err(),
            TunnelError::DuplicateDomain
        );

        // Promote alias to primary atomically
        let d2p = promote_primary_domain(c, ws1, &d2.id, 103).unwrap();
        assert!(d2p.is_primary);
        let list = list_domains(c, ws1).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, d2.id);
        assert!(list[0].is_primary);
        assert!(!list[1].is_primary);

        // Remove primary -> remaining domain auto-promoted to primary
        assert!(remove_domain(c, ws1, &d2.id, 104).unwrap());
        let after = list_domains(c, ws1).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, d1.id);
        assert!(after[0].is_primary);

        // Domain history records add, promote, remove, auto-promote
        let hist = list_domain_history(c, ws1, 20).unwrap();
        assert!(hist.len() >= 4);
        assert!(hist.iter().any(|h| h.action == "added"));
        assert!(hist.iter().any(|h| h.action == "promoted_primary"));
        assert!(hist.iter().any(|h| h.action == "removed"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn aud_t3_04_workspace_tunnel_and_domain_reject_hostname_used_by_proxy() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let ws = crate::workspaces::create(
            c,
            &crate::workspaces::NewWorkspace {
                slug: "ws-host-clash".into(),
                title: "Host Clash".into(),
                description: String::new(),
                project_dir: "/tmp/ws-host-clash".into(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19221),
                mcp_name: "mcp-clash".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();

        let px = crate::proxy_hub::create_proxy(
            c,
            &crate::proxy_hub::NewProxyInstance {
                slug: Some("px-host-clash".into()),
                title: "Proxy Host Clash".into(),
                description: String::new(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19222),
                target_url: "https://upstream.example/mcp".into(),
                transport: "streamable".into(),
                timeout_ms: crate::proxy_hub::DEFAULT_TIMEOUT_MS,
                allow_localhost_target: false,
                auto_start: false,
            },
            100,
        )
        .unwrap();
        crate::proxy_hub::upsert_tunnel(
            c,
            &px.id,
            "cloudflare",
            Some("shared.example.test"),
            None,
            101,
        )
        .unwrap();

        let cfg = TunnelConfig {
            workspace_id: ws.id.clone(),
            provider: "cloudflare".into(),
            hostname: Some("shared.example.test".into()),
            public_url: None,
            command: None,
            auto_start: false,
            health_path: "/health".into(),
            trusted_proxy_cidrs_json: "[]".into(),
            verify_public_url: false,
            cf_access_team_domain: None,
            cf_access_aud: None,
            cf_access_jwks_url: None,
            updated_at: 102,
        };
        assert_eq!(
            upsert_config(c, &cfg, 102).unwrap_err(),
            TunnelError::DuplicateDomain
        );
        assert_eq!(
            add_domain(c, &ws.id, "SHARED.EXAMPLE.TEST", None, true, 103).unwrap_err(),
            TunnelError::DuplicateDomain
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn f36_cf_remote_tunnel_config_roundtrip_validation_and_cascade_cleanup() {
        let (dir, db) = temp_db();
        let c = db.conn();

        let mut cfg =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-dev-0001");
        cfg.account_id = Some("acc_1234567890abcdef".into());
        cfg.tunnel_id = Some("tun-aaaa-bbbb-cccc".into());
        cfg.subdomain = Some("MCP-Dev".into());
        cfg.zone_name = Some("AgentDev.web.id".into());
        cfg.origin_host = "localhost".into();
        cfg.dns_proxied = true;
        cfg.dns_ttl = 300;
        cfg.connect_timeout_secs = Some(45);
        cfg.keep_alive_timeout_secs = Some(180);
        let saved = upsert_cf_remote_config(c, &cfg, 500).unwrap();
        assert_eq!(saved.subdomain.as_deref(), Some("mcp-dev"));
        assert_eq!(saved.zone_name.as_deref(), Some("agentdev.web.id"));
        assert_eq!(
            saved.composed_hostname().as_deref(),
            Some("mcp-dev.agentdev.web.id")
        );
        assert_eq!(saved.origin_host, "localhost");
        assert!(saved.dns_proxied);
        assert_eq!(saved.dns_ttl, 1);
        assert_eq!(saved.connect_timeout_secs, Some(45));
        assert_eq!(saved.keep_alive_timeout_secs, Some(180));
        assert_eq!(saved.tls_timeout_secs, None);
        assert_eq!(saved.tcp_keep_alive_secs, None);
        assert_eq!(saved.keep_alive_connections, None);

        // Subdomain guards: reject apex (@), wildcards (*), dots, underscores, and reserved infra labels
        for forbidden_sub in [
            "@", "*", "*.mcp", "a.b", "_dmarc", "-bad", "bad-", "www", "mail", "smtp", "ns1",
        ] {
            assert!(
                validate_cf_subdomain(forbidden_sub).is_err(),
                "expected subdomain '{forbidden_sub}' to be rejected"
            );
        }

        // Loopback origin_host guard: reject LAN, 0.0.0.0, and external hosts
        for forbidden_origin in ["192.168.1.10", "10.0.0.2", "0.0.0.0", "evil.example.com"] {
            let mut non_loopback = saved.clone();
            non_loopback.origin_host = forbidden_origin.into();
            assert!(
                matches!(
                    upsert_cf_remote_config(c, &non_loopback, 505),
                    Err(TunnelError::InvalidCloudflareRemoteConfig(_))
                ),
                "expected non-loopback origin '{forbidden_origin}' to be rejected"
            );
        }

        // Reject DNS Only (unproxied) mode since Cloudflare Tunnel CNAMEs require Orange Cloud proxy
        let mut unproxied_cfg = saved.clone();
        unproxied_cfg.dns_proxied = false;
        assert!(matches!(
            upsert_cf_remote_config(c, &unproxied_cfg, 508),
            Err(TunnelError::InvalidCloudflareRemoteConfig(_))
        ));

        // Proxied forces TTL = 1 (Automatic)
        let mut proxied_cfg = saved.clone();
        proxied_cfg.dns_proxied = true;
        proxied_cfg.dns_ttl = 600;
        let saved2 = upsert_cf_remote_config(c, &proxied_cfg, 510).unwrap();
        assert!(saved2.dns_proxied);
        assert_eq!(saved2.dns_ttl, 1);

        // Reject path-traversal characters in account_id / tunnel_id
        let mut bad = saved2.clone();
        bad.account_id = Some("../bad".into());
        assert!(matches!(
            upsert_cf_remote_config(c, &bad, 520),
            Err(TunnelError::InvalidCloudflareRemoteConfig(_))
        ));

        record_cf_remote_sync_outcome(
            c,
            CF_REMOTE_OWNER_WORKSPACE,
            "ws-dev-0001",
            Some("zone_999"),
            "synced",
            Some("http://127.0.0.1:9101"),
            Some("mcp.example.com"),
            None,
            600,
        )
        .unwrap();
        let after_sync = get_cf_remote_config(c, CF_REMOTE_OWNER_WORKSPACE, "ws-dev-0001")
            .unwrap()
            .unwrap();
        assert_eq!(after_sync.zone_id.as_deref(), Some("zone_999"));
        assert_eq!(after_sync.last_sync_status, "synced");
        assert_eq!(
            after_sync.last_synced_service.as_deref(),
            Some("http://127.0.0.1:9101")
        );

        // Deleting workspace removes its cloudflare_remote_tunnel_config row
        crate::workspaces::delete(c, "ws-dev-0001").unwrap();
        assert!(
            get_cf_remote_config(c, CF_REMOTE_OWNER_WORKSPACE, "ws-dev-0001")
                .unwrap()
                .is_none()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn map_err_distinguishes_duplicate_domain_from_other_constraints() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let ws1 = crate::workspaces::create(
            c,
            &crate::workspaces::NewWorkspace {
                slug: "tun-map-1".into(),
                title: "Tunnel Map 1".into(),
                description: String::new(),
                project_dir: "/tmp/tun-map-1".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "tun-map-1".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        let ws2 = crate::workspaces::create(
            c,
            &crate::workspaces::NewWorkspace {
                slug: "tun-map-2".into(),
                title: "Tunnel Map 2".into(),
                description: String::new(),
                project_dir: "/tmp/tun-map-2".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "tun-map-2".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            101,
        )
        .unwrap();

        upsert_config(
            c,
            &TunnelConfig {
                workspace_id: ws1.id.clone(),
                provider: "cloudflare".into(),
                hostname: Some("one.map.invalid".into()),
                public_url: Some("https://one.map.invalid".into()),
                command: None,
                auto_start: false,
                health_path: "/health".into(),
                trusted_proxy_cidrs_json: "[]".into(),
                verify_public_url: false,
                cf_access_team_domain: None,
                cf_access_aud: None,
                cf_access_jwks_url: None,
                updated_at: 102,
            },
            102,
        )
        .unwrap();

        let dup_url_err = upsert_config(
            c,
            &TunnelConfig {
                workspace_id: ws2.id.clone(),
                provider: "cloudflare".into(),
                hostname: Some("two.map.invalid".into()),
                public_url: Some("https://one.map.invalid".into()),
                command: None,
                auto_start: false,
                health_path: "/health".into(),
                trusted_proxy_cidrs_json: "[]".into(),
                verify_public_url: false,
                cf_access_team_domain: None,
                cf_access_aud: None,
                cf_access_jwks_url: None,
                updated_at: 103,
            },
            103,
        )
        .unwrap_err();
        assert_eq!(dup_url_err, TunnelError::DuplicateDomain);

        // Foreign key violation (missing workspace) must stay Db error.
        let fk_err = upsert_config(
            c,
            &TunnelConfig {
                workspace_id: "ws-missing".into(),
                provider: "cloudflare".into(),
                hostname: Some("fk.map.invalid".into()),
                public_url: Some("https://fk.map.invalid".into()),
                command: None,
                auto_start: false,
                health_path: "/health".into(),
                trusted_proxy_cidrs_json: "[]".into(),
                verify_public_url: false,
                cf_access_team_domain: None,
                cf_access_aud: None,
                cf_access_jwks_url: None,
                updated_at: 104,
            },
            104,
        )
        .unwrap_err();
        assert_eq!(fk_err, TunnelError::Db("constraint violation".into()));

        // CHECK violation on tunnel_runtime must stay Db error.
        let check_err = c
            .execute(
                "INSERT INTO tunnel_runtime (workspace_id, runtime_status, dns_status, updated_at)
                 VALUES (?1, 'pending', 'pending', 105)",
                params![ws1.id],
            )
            .map_err(map_err)
            .unwrap_err();
        assert_eq!(check_err, TunnelError::Db("constraint violation".into()));

        // Partial UNIQUE index on primary domain (workspace_id) is not DuplicateDomain.
        add_domain(c, &ws1.id, "p1.map.invalid", None, true, 106).unwrap();
        let primary_idx_err = c
            .execute(
                "INSERT INTO workspace_domains (id, workspace_id, hostname, public_url, is_primary, dns_status, created_at, updated_at)
                 VALUES ('dom-dup-prim', ?1, 'p2.map.invalid', 'https://p2.map.invalid', 1, 'pending', 107, 107)",
                params![ws1.id],
            )
            .map_err(map_err)
            .unwrap_err();
        assert_eq!(
            primary_idx_err,
            TunnelError::Db("constraint violation".into())
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn aud_perf_01_list_cf_remote_sync_targets_joins_all_owners() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let ws = crate::workspaces::create(
            c,
            &crate::workspaces::NewWorkspace {
                slug: "ws-join".into(),
                title: "Joined WS".into(),
                description: String::new(),
                project_dir: "/tmp/ws-join".into(),
                host: "127.0.0.1".into(),
                preferred_port: Some(19201),
                mcp_name: "ws-join".into(),
                mcp_version: "1.0.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        upsert_config(
            c,
            &TunnelConfig {
                workspace_id: ws.id.clone(),
                provider: "cloudflare".into(),
                hostname: Some("ws.example.com".into()),
                public_url: Some("https://ws.example.com".into()),
                command: None,
                auto_start: false,
                health_path: "/health".into(),
                trusted_proxy_cidrs_json: "[]".into(),
                verify_public_url: false,
                cf_access_team_domain: None,
                cf_access_aud: None,
                cf_access_jwks_url: None,
                updated_at: 101,
            },
            101,
        )
        .unwrap();
        let mut ws_cf =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, &ws.id);
        ws_cf.subdomain = Some("API".into());
        ws_cf.zone_name = Some("Example.COM".into());
        ws_cf.last_sync_status = "synced".into();
        upsert_cf_remote_config(c, &ws_cf, 102).unwrap();

        c.execute(
            "INSERT INTO proxy_instances (id, slug, title, created_at, updated_at)
             VALUES ('px-1', 'serena-px', 'Serena', 100, 100)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO proxy_tunnels (proxy_id, provider, updated_at)
             VALUES ('px-1', 'cloudflare', 101)",
            [],
        )
        .unwrap();
        let px_cf = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_PROXY, "px-1");
        upsert_cf_remote_config(c, &px_cf, 103).unwrap();
        c.execute(
            "UPDATE cloudflare_remote_tunnel_config
                SET last_synced_hostname = 'px.example.com', last_sync_status = 'synced'
              WHERE owner_type = 'proxy' AND owner_id = 'px-1'",
            [],
        )
        .unwrap();

        c.execute(
            "INSERT INTO tunnel_hosts (id, slug, label, enabled, created_at, updated_at)
             VALUES ('th-on', 'th-on', 'Docs App', 1, 100, 100),
                    ('th-off', 'th-off', 'Old App', 0, 100, 100)",
            [],
        )
        .unwrap();
        let mut th_on_cf =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, "th-on");
        th_on_cf.origin_port_override = Some(19202);
        upsert_cf_remote_config(c, &th_on_cf, 104).unwrap();
        let mut th_off_cf =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, "th-off");
        th_off_cf.origin_port_override = Some(19203);
        upsert_cf_remote_config(c, &th_off_cf, 105).unwrap();
        let mut th_missing_cf =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, "th-missing");
        th_missing_cf.origin_port_override = Some(19204);
        upsert_cf_remote_config(c, &th_missing_cf, 106).unwrap();

        let targets = list_cf_remote_sync_targets(c).unwrap();
        assert_eq!(targets.len(), 5);

        let tws = targets.iter().find(|t| t.owner_id == ws.id).unwrap();
        assert_eq!(tws.owner_name, "Joined WS");
        assert_eq!(tws.provider, "cloudflare");
        assert_eq!(tws.hostname.as_deref(), Some("api.example.com"));
        assert_eq!(tws.last_sync_status, "never");

        let tpx = targets.iter().find(|t| t.owner_id == "px-1").unwrap();
        assert_eq!(tpx.owner_name, "serena-px");
        assert_eq!(tpx.provider, "cloudflare");
        assert_eq!(tpx.hostname.as_deref(), Some("px.example.com"));

        let ton = targets.iter().find(|t| t.owner_id == "th-on").unwrap();
        assert_eq!(ton.owner_name, "Tunnel Host: Docs App");
        assert_eq!(ton.provider, "cloudflare");

        let toff = targets.iter().find(|t| t.owner_id == "th-off").unwrap();
        assert_eq!(toff.owner_name, "Tunnel Host: Old App");
        assert_eq!(toff.provider, "none");

        let tmiss = targets.iter().find(|t| t.owner_id == "th-missing").unwrap();
        assert_eq!(tmiss.owner_name, "Tunnel Host: th-missing");
        assert_eq!(tmiss.provider, "none");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn t_debt_5_normalize_loopback_origin_host_stays_strict_three_aliases() {
        assert_eq!(normalize_loopback_origin_host("").unwrap(), "127.0.0.1");
        assert_eq!(
            normalize_loopback_origin_host("127.0.0.1").unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            normalize_loopback_origin_host("LOCALHOST").unwrap(),
            "localhost"
        );
        assert_eq!(normalize_loopback_origin_host("::1").unwrap(), "::1");
        assert_eq!(normalize_loopback_origin_host("[::1]").unwrap(), "[::1]");
        for bad in ["127.0.0.2", "0.0.0.0", "192.168.1.50", "example.com"] {
            assert!(
                normalize_loopback_origin_host(bad).is_err(),
                "expected reject for {bad}"
            );
        }
    }
}
