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
}
