//! SQLite repository for standalone Cloudflare Remote Tunnel host entries (`#tunnel-hosts`, F41 / FR-16).
//!
//! Stores lightweight host metadata decoupled from `workspaces` and `proxy_instances`,
//! while delegating all Cloudflare DNS/origin/timeout configuration to `tunnels`
//! (`cloudflare_remote_tunnel_config` with `owner_type = 'tunnel_host'`).

use std::collections::HashMap;

use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::db::{DbError, map_sql_err, rollback_tx};
use crate::tunnels::{
    self, CF_REMOTE_OWNER_TUNNEL_HOST, CloudflareRemoteTunnelConfig, TunnelError,
};
use crate::workspaces::valid_slug;

pub const TUNNEL_HOST_ID_PREFIX: &str = "th";
const MAX_LABEL_LEN: usize = 120;
const MAX_DESCRIPTION_LEN: usize = 500;
const MAX_SLUG_LEN: usize = 64;

#[derive(Debug)]
pub enum TunnelHostError {
    Invalid(String),
    DuplicateSlug,
    NotFound,
    Tunnel(TunnelError),
    Db(DbError),
}

impl std::fmt::Display for TunnelHostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TunnelHostError::Invalid(m) => write!(f, "{m}"),
            TunnelHostError::DuplicateSlug => write!(f, "tunnel host slug already exists"),
            TunnelHostError::NotFound => write!(f, "tunnel host not found"),
            TunnelHostError::Tunnel(e) => write!(f, "{e}"),
            TunnelHostError::Db(e) => write!(f, "tunnel host database error: {e}"),
        }
    }
}

impl std::error::Error for TunnelHostError {}

impl From<TunnelError> for TunnelHostError {
    fn from(value: TunnelError) -> Self {
        Self::Tunnel(value)
    }
}

fn map_db(e: rusqlite::Error) -> TunnelHostError {
    // Only UNIQUE failures on `tunnel_hosts.slug` are DuplicateSlug; CHECK/FK/PK constraints stay Db errors.
    if let rusqlite::Error::SqliteFailure(ref err, ref msg) = e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && err.extended_code == 2067
        && msg
            .as_deref()
            .is_some_and(|m| m.contains("tunnel_hosts.slug"))
    {
        return TunnelHostError::DuplicateSlug;
    }
    TunnelHostError::Db(map_sql_err(e, "tunnel_hosts"))
}

fn new_id() -> String {
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    format!("{TUNNEL_HOST_ID_PREFIX}-{}", hex::encode(b))
}

fn validate_label(raw: &str) -> Result<String, TunnelHostError> {
    let label = raw.trim();
    if label.is_empty() || label.chars().count() > MAX_LABEL_LEN {
        return Err(TunnelHostError::Invalid(format!(
            "label must be between 1 and {MAX_LABEL_LEN} characters"
        )));
    }
    if label.chars().any(char::is_control) {
        return Err(TunnelHostError::Invalid(
            "label must not contain control characters".to_string(),
        ));
    }
    Ok(label.to_string())
}

fn validate_description(raw: &str) -> Result<String, TunnelHostError> {
    let desc = raw.trim();
    if desc.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(TunnelHostError::Invalid(format!(
            "description must be at most {MAX_DESCRIPTION_LEN} characters"
        )));
    }
    Ok(desc.to_string())
}

/// Derive a URL-safe lowercase ASCII kebab-case slug from a human-readable label.
pub fn derive_slug(label: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_dash = true;
    for ch in label.trim().chars() {
        if out.len() >= MAX_SLUG_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && out.len() < MAX_SLUG_LEN {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { None } else { Some(out) }
}

fn resolve_slug(explicit: Option<&str>, label: &str) -> Result<String, TunnelHostError> {
    match explicit.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let norm = raw.to_ascii_lowercase();
            if !valid_slug(&norm) {
                return Err(TunnelHostError::Invalid(
                    "slug must be 1..64 lowercase ASCII letters, digits, or hyphens".to_string(),
                ));
            }
            Ok(norm)
        }
        None => derive_slug(label).ok_or_else(|| {
            TunnelHostError::Invalid(
                "label must contain at least one ASCII letter or digit to derive a slug"
                    .to_string(),
            )
        }),
    }
}

fn normalize_tunnel_host_cf_config(
    owner_id: &str,
    mut cfg: CloudflareRemoteTunnelConfig,
) -> Result<CloudflareRemoteTunnelConfig, TunnelHostError> {
    let Some(port) = cfg.origin_port_override else {
        return Err(TunnelHostError::Invalid(
            "origin_port_override is required for tunnel_host (1..=65535)".to_string(),
        ));
    };
    if port == 0 {
        return Err(TunnelHostError::Invalid(
            "origin_port_override must be between 1 and 65535".to_string(),
        ));
    }
    cfg.owner_type = CF_REMOTE_OWNER_TUNNEL_HOST.to_string();
    cfg.owner_id = owner_id.to_string();
    cfg.auto_sync_port = false;
    Ok(cfg)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelHost {
    pub id: String,
    pub slug: String,
    pub label: String,
    pub description: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelHostWithConfig {
    pub host: TunnelHost,
    pub cloudflare: CloudflareRemoteTunnelConfig,
}

#[derive(Debug, Clone)]
pub struct NewTunnelHost {
    pub slug: Option<String>,
    pub label: String,
    pub description: String,
    pub enabled: bool,
    pub cloudflare: CloudflareRemoteTunnelConfig,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateTunnelHost {
    pub slug: Option<String>,
    pub label: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    pub cloudflare: Option<CloudflareRemoteTunnelConfig>,
}

fn map_host_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TunnelHost> {
    Ok(TunnelHost {
        id: r.get(0)?,
        slug: r.get(1)?,
        label: r.get(2)?,
        description: r.get(3)?,
        enabled: r.get::<_, i64>(4)? != 0,
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

const SELECT_HOST_COLS: &str = "id, slug, label, description, enabled, created_at, updated_at";

/// Create a standalone tunnel host and its Cloudflare remote config atomically.
pub fn create_tunnel_host(
    conn: &Connection,
    spec: &NewTunnelHost,
    now: i64,
) -> Result<TunnelHostWithConfig, TunnelHostError> {
    let label = validate_label(&spec.label)?;
    let slug = resolve_slug(spec.slug.as_deref(), &label)?;
    let description = validate_description(&spec.description)?;
    let id = new_id();
    let cf_input = normalize_tunnel_host_cf_config(&id, spec.cloudflare.clone())?;

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res = (|| -> Result<TunnelHostWithConfig, TunnelHostError> {
        conn.execute(
            "INSERT INTO tunnel_hosts (id, slug, label, description, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![id, slug, label, description, i64::from(spec.enabled), now],
        )
        .map_err(map_db)?;

        let cloudflare = tunnels::upsert_cf_remote_config(conn, &cf_input, now)?;
        let host = TunnelHost {
            id,
            slug,
            label,
            description,
            enabled: spec.enabled,
            created_at: now,
            updated_at: now,
        };
        Ok(TunnelHostWithConfig { host, cloudflare })
    })();

    match res {
        Ok(created) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(created)
        }
        Err(e) => {
            rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn get_tunnel_host(conn: &Connection, id: &str) -> Result<Option<TunnelHost>, TunnelHostError> {
    let sql = format!("SELECT {SELECT_HOST_COLS} FROM tunnel_hosts WHERE id = ?1");
    conn.query_row(&sql, params![id], map_host_row)
        .optional()
        .map_err(map_db)
}

pub fn get_tunnel_host_by_slug(
    conn: &Connection,
    slug: &str,
) -> Result<Option<TunnelHost>, TunnelHostError> {
    let sql = format!("SELECT {SELECT_HOST_COLS} FROM tunnel_hosts WHERE slug = ?1");
    conn.query_row(
        &sql,
        params![slug.trim().to_ascii_lowercase()],
        map_host_row,
    )
    .optional()
    .map_err(map_db)
}

pub fn get_tunnel_host_with_config(
    conn: &Connection,
    id: &str,
) -> Result<Option<TunnelHostWithConfig>, TunnelHostError> {
    let Some(host) = get_tunnel_host(conn, id)? else {
        return Ok(None);
    };
    let cloudflare = tunnels::get_cf_remote_config(conn, CF_REMOTE_OWNER_TUNNEL_HOST, &host.id)?
        .unwrap_or_else(|| {
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, &host.id)
        });
    Ok(Some(TunnelHostWithConfig { host, cloudflare }))
}

pub fn list_tunnel_hosts(conn: &Connection) -> Result<Vec<TunnelHost>, TunnelHostError> {
    let sql = format!(
        "SELECT {SELECT_HOST_COLS}
           FROM tunnel_hosts
          ORDER BY enabled DESC, label ASC, id ASC"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_db)?;
    let rows = stmt.query_map([], map_host_row).map_err(map_db)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_db)?);
    }
    Ok(out)
}

pub fn list_tunnel_hosts_with_configs(
    conn: &Connection,
) -> Result<Vec<TunnelHostWithConfig>, TunnelHostError> {
    let hosts = list_tunnel_hosts(conn)?;
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let mut cf_by_id: HashMap<String, CloudflareRemoteTunnelConfig> =
        tunnels::list_cf_remote_configs(conn)?
            .into_iter()
            .filter(|c| c.owner_type == CF_REMOTE_OWNER_TUNNEL_HOST)
            .map(|c| (c.owner_id.clone(), c))
            .collect();

    let mut out = Vec::with_capacity(hosts.len());
    for host in hosts {
        let cloudflare = cf_by_id.remove(&host.id).unwrap_or_else(|| {
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, &host.id)
        });
        out.push(TunnelHostWithConfig { host, cloudflare });
    }
    Ok(out)
}

pub fn count_enabled_tunnel_hosts(conn: &Connection) -> Result<i64, TunnelHostError> {
    conn.query_row(
        "SELECT COUNT(*) FROM tunnel_hosts WHERE enabled = 1",
        [],
        |r| r.get(0),
    )
    .map_err(map_db)
}

/// Update tunnel host metadata and/or its Cloudflare remote config atomically.
pub fn update_tunnel_host(
    conn: &Connection,
    id: &str,
    patch: &UpdateTunnelHost,
    now: i64,
) -> Result<TunnelHostWithConfig, TunnelHostError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res = (|| -> Result<TunnelHostWithConfig, TunnelHostError> {
        let existing = get_tunnel_host(conn, id)?.ok_or(TunnelHostError::NotFound)?;

        let label = match patch.label.as_deref() {
            Some(raw) => validate_label(raw)?,
            None => existing.label,
        };
        let slug = match patch.slug.as_deref() {
            Some(raw) => {
                let norm = raw.trim().to_ascii_lowercase();
                if !valid_slug(&norm) {
                    return Err(TunnelHostError::Invalid(
                        "slug must be 1..64 lowercase ASCII letters, digits, or hyphens"
                            .to_string(),
                    ));
                }
                norm
            }
            None => existing.slug,
        };
        let description = match patch.description.as_deref() {
            Some(raw) => validate_description(raw)?,
            None => existing.description,
        };
        let enabled = patch.enabled.unwrap_or(existing.enabled);

        conn.execute(
            "UPDATE tunnel_hosts
                SET slug = ?2,
                    label = ?3,
                    description = ?4,
                    enabled = ?5,
                    updated_at = ?6
              WHERE id = ?1",
            params![id, slug, label, description, i64::from(enabled), now],
        )
        .map_err(map_db)?;

        let cloudflare = match &patch.cloudflare {
            Some(cf_raw) => {
                let cf_input = normalize_tunnel_host_cf_config(id, cf_raw.clone())?;
                tunnels::upsert_cf_remote_config(conn, &cf_input, now)?
            }
            None => tunnels::get_cf_remote_config(conn, CF_REMOTE_OWNER_TUNNEL_HOST, id)?
                .unwrap_or_else(|| {
                    CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, id)
                }),
        };

        Ok(TunnelHostWithConfig {
            host: TunnelHost {
                id: existing.id,
                slug,
                label,
                description,
                enabled,
                created_at: existing.created_at,
                updated_at: now,
            },
            cloudflare,
        })
    })();

    match res {
        Ok(updated) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(updated)
        }
        Err(e) => {
            rollback_tx(conn);
            Err(e)
        }
    }
}

/// Delete a standalone tunnel host and its polymorphic Cloudflare config row atomically.
pub fn delete_tunnel_host(conn: &Connection, id: &str) -> Result<bool, TunnelHostError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res = (|| -> Result<bool, TunnelHostError> {
        let deleted = conn
            .execute("DELETE FROM tunnel_hosts WHERE id = ?1", params![id])
            .map_err(map_db)?;
        if deleted > 0 {
            tunnels::delete_cf_remote_config(conn, CF_REMOTE_OWNER_TUNNEL_HOST, id)?;
            Ok(true)
        } else {
            Ok(false)
        }
    })();

    match res {
        Ok(ok) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(ok)
        }
        Err(e) => {
            rollback_tx(conn);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (std::path::PathBuf, crate::db::Db) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-tunnel-hosts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("th.db");
        let db = crate::db::Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();
        (dir, db)
    }

    fn sample_cf(port: Option<u16>, host: &str) -> CloudflareRemoteTunnelConfig {
        let mut cf = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_TUNNEL_HOST, "tmp");
        cf.account_id = Some("acc_001".into());
        cf.tunnel_id = Some("tun_001".into());
        cf.zone_id = Some("zone_001".into());
        cf.subdomain = Some("Grafana".into());
        cf.zone_name = Some("Example.DEV".into());
        cf.origin_host = host.into();
        cf.origin_port_override = port;
        cf.auto_sync_port = true; // must be forced to false for tunnel_host
        cf
    }

    #[test]
    fn tunnel_hosts_crud_validation_atomicity_and_isolation() {
        let (dir, db) = temp_db();
        let c = db.conn();

        // Seed a workspace Cloudflare config to ensure delete does not touch other owners.
        let mut ws_cf = CloudflareRemoteTunnelConfig::default_for(
            tunnels::CF_REMOTE_OWNER_WORKSPACE,
            "ws-dev-0001",
        );
        ws_cf.subdomain = Some("ws".into());
        ws_cf.zone_name = Some("example.dev".into());
        tunnels::upsert_cf_remote_config(c, &ws_cf, 10).unwrap();

        // Reject missing port, port 0, non-loopback origin_host, and invalid label/slug.
        assert!(matches!(
            create_tunnel_host(
                c,
                &NewTunnelHost {
                    slug: None,
                    label: "No Port".into(),
                    description: String::new(),
                    enabled: true,
                    cloudflare: sample_cf(None, "127.0.0.1"),
                },
                100,
            ),
            Err(TunnelHostError::Invalid(_))
        ));
        assert!(matches!(
            create_tunnel_host(
                c,
                &NewTunnelHost {
                    slug: None,
                    label: "Zero Port".into(),
                    description: String::new(),
                    enabled: true,
                    cloudflare: sample_cf(Some(0), "127.0.0.1"),
                },
                100,
            ),
            Err(TunnelHostError::Invalid(_))
        ));
        for forbidden in ["192.168.1.50", "10.0.0.2", "0.0.0.0", "evil.example.com"] {
            assert!(
                matches!(
                    create_tunnel_host(
                        c,
                        &NewTunnelHost {
                            slug: None,
                            label: "LAN Blocked".into(),
                            description: String::new(),
                            enabled: true,
                            cloudflare: sample_cf(Some(3000), forbidden),
                        },
                        100,
                    ),
                    Err(TunnelHostError::Tunnel(
                        TunnelError::InvalidCloudflareRemoteConfig(_)
                    ))
                ),
                "expected non-loopback host '{forbidden}' to be rejected"
            );
        }
        assert!(matches!(
            create_tunnel_host(
                c,
                &NewTunnelHost {
                    slug: None,
                    label: "!!!".into(),
                    description: String::new(),
                    enabled: true,
                    cloudflare: sample_cf(Some(3000), "127.0.0.1"),
                },
                100,
            ),
            Err(TunnelHostError::Invalid(_))
        ));
        assert!(matches!(
            create_tunnel_host(
                c,
                &NewTunnelHost {
                    slug: Some("-bad-slug".into()),
                    label: "Bad Slug".into(),
                    description: String::new(),
                    enabled: true,
                    cloudflare: sample_cf(Some(3000), "127.0.0.1"),
                },
                100,
            ),
            Err(TunnelHostError::Invalid(_))
        ));

        // Create with auto-derived slug and loopback origin; auto_sync_port forced false.
        let created = create_tunnel_host(
            c,
            &NewTunnelHost {
                slug: None,
                label: "Local Grafana UI".into(),
                description: "Metrics dashboard".into(),
                enabled: true,
                cloudflare: sample_cf(Some(3000), "localhost"),
            },
            200,
        )
        .unwrap();
        assert!(created.host.id.starts_with("th-"));
        assert_eq!(created.host.slug, "local-grafana-ui");
        assert_eq!(created.cloudflare.owner_type, CF_REMOTE_OWNER_TUNNEL_HOST);
        assert_eq!(created.cloudflare.owner_id, created.host.id);
        assert!(!created.cloudflare.auto_sync_port);
        assert_eq!(created.cloudflare.origin_host, "localhost");
        assert_eq!(created.cloudflare.origin_port_override, Some(3000));
        assert_eq!(
            created.cloudflare.composed_hostname().as_deref(),
            Some("grafana.example.dev")
        );

        // Duplicate slug rejected.
        assert!(matches!(
            create_tunnel_host(
                c,
                &NewTunnelHost {
                    slug: Some("local-grafana-ui".into()),
                    label: "Duplicate".into(),
                    description: String::new(),
                    enabled: true,
                    cloudflare: sample_cf(Some(3001), "127.0.0.1"),
                },
                205,
            ),
            Err(TunnelHostError::DuplicateSlug)
        ));

        // Create disabled second host with explicit slug and IPv6 loopback.
        let created2 = create_tunnel_host(
            c,
            &NewTunnelHost {
                slug: Some("prom-local".into()),
                label: "Prometheus".into(),
                description: String::new(),
                enabled: false,
                cloudflare: sample_cf(Some(9090), "[::1]"),
            },
            210,
        )
        .unwrap();
        assert_eq!(created2.host.slug, "prom-local");
        assert_eq!(created2.cloudflare.origin_host, "[::1]");
        assert_eq!(count_enabled_tunnel_hosts(c).unwrap(), 1);
        assert_eq!(list_tunnel_hosts_with_configs(c).unwrap().len(), 2);
        assert!(get_tunnel_host_by_slug(c, "PROM-LOCAL").unwrap().is_some());

        // Failed update rolls back metadata atomically (label stays unchanged).
        assert!(matches!(
            update_tunnel_host(
                c,
                &created.host.id,
                &UpdateTunnelHost {
                    label: Some("Should Roll Back".into()),
                    cloudflare: Some(sample_cf(Some(3000), "192.168.10.5")),
                    ..Default::default()
                },
                220,
            ),
            Err(TunnelHostError::Tunnel(
                TunnelError::InvalidCloudflareRemoteConfig(_)
            ))
        ));
        let unchanged = get_tunnel_host_with_config(c, &created.host.id)
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.host.label, "Local Grafana UI");

        // Successful update preserves slug when omitted and forces auto_sync_port = false.
        let mut new_cf = sample_cf(Some(3030), "::1");
        new_cf.subdomain = Some("metrics".into());
        let updated = update_tunnel_host(
            c,
            &created.host.id,
            &UpdateTunnelHost {
                label: Some("Grafana Primary".into()),
                enabled: Some(true),
                cloudflare: Some(new_cf),
                ..Default::default()
            },
            250,
        )
        .unwrap();
        assert_eq!(updated.host.slug, "local-grafana-ui");
        assert_eq!(updated.host.label, "Grafana Primary");
        assert_eq!(updated.cloudflare.origin_port_override, Some(3030));
        assert_eq!(updated.cloudflare.origin_host, "::1");
        assert!(!updated.cloudflare.auto_sync_port);

        // Missing ID returns NotFound on update and false on delete.
        assert!(matches!(
            update_tunnel_host(
                c,
                "th-missing",
                &UpdateTunnelHost {
                    label: Some("Ghost".into()),
                    ..Default::default()
                },
                260,
            ),
            Err(TunnelHostError::NotFound)
        ));
        assert!(!delete_tunnel_host(c, "th-missing").unwrap());

        // Delete removes both tunnel_hosts and its cloudflare_remote_tunnel_config row
        // without touching workspace configs.
        assert!(delete_tunnel_host(c, &created.host.id).unwrap());
        assert!(get_tunnel_host(c, &created.host.id).unwrap().is_none());
        assert!(
            tunnels::get_cf_remote_config(c, CF_REMOTE_OWNER_TUNNEL_HOST, &created.host.id)
                .unwrap()
                .is_none()
        );
        assert!(
            tunnels::get_cf_remote_config(c, tunnels::CF_REMOTE_OWNER_WORKSPACE, "ws-dev-0001")
                .unwrap()
                .is_some()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn derive_slug_normalizes_and_bounds_length() {
        assert_eq!(
            derive_slug("  Local Grafana & Metrics! "),
            Some("local-grafana-metrics".into())
        );
        assert_eq!(derive_slug("---"), None);
        let long = "a".repeat(80);
        assert_eq!(derive_slug(&long).map(|s| s.len()), Some(MAX_SLUG_LEN));
    }

    #[test]
    fn map_db_distinguishes_duplicate_slug_from_other_constraints() {
        let (dir, db) = temp_db();
        let c = db.conn();
        let created = create_tunnel_host(
            c,
            &NewTunnelHost {
                slug: Some("dup-host".into()),
                label: "Dup Host".into(),
                description: String::new(),
                enabled: true,
                cloudflare: sample_cf(Some(3000), "127.0.0.1"),
            },
            100,
        )
        .unwrap();

        let dup_err = c
            .execute(
                "INSERT INTO tunnel_hosts (id, slug, label, description, enabled, created_at, updated_at)
                 VALUES ('th-other', 'dup-host', 'Other', '', 1, 101, 101)",
                [],
            )
            .map_err(map_db)
            .unwrap_err();
        assert!(
            matches!(dup_err, TunnelHostError::DuplicateSlug),
            "{dup_err}"
        );

        let pk_err = c
            .execute(
                "INSERT INTO tunnel_hosts (id, slug, label, description, enabled, created_at, updated_at)
                 VALUES (?1, 'unique-slug', 'PK Clash', '', 1, 102, 102)",
                params![created.host.id],
            )
            .map_err(map_db)
            .unwrap_err();
        assert!(
            matches!(pk_err, TunnelHostError::Db(DbError::Constraint)),
            "expected Db(Constraint) for PK clash, got {pk_err:?}"
        );

        let check_err = c
            .execute(
                "INSERT INTO tunnel_hosts (id, slug, label, description, enabled, created_at, updated_at)
                 VALUES ('th-check', 'bad-enabled', 'Bad', '', 2, 103, 103)",
                [],
            )
            .map_err(map_db)
            .unwrap_err();
        assert!(
            matches!(check_err, TunnelHostError::Db(DbError::Constraint)),
            "expected Db(Constraint) for CHECK failure, got {check_err:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
