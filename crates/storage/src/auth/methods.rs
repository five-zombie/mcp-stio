//! Workspace auth mode, multi-auth methods (`F24` / `D42`), and OAuth resource-server config.

use rusqlite::{Connection, OptionalExtension, params};

use super::{AuthError, from_db, scopes_json, scopes_parse};

/// Workspace auth mode (`bearer`/`oauth`/`none`); None if the workspace does not exist.
pub fn workspace_auth_mode(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<String>, AuthError> {
    conn.query_row(
        "SELECT auth_mode FROM workspaces WHERE id = ?1",
        params![workspace_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(from_db)
}

/// Multi-Auth method entry for a workspace (F24 / D42).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthMethodConfig {
    pub method: String,
    pub applies_to: String,
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: i64,
}

impl AuthMethodConfig {
    pub fn matches_context(&self, is_public: bool) -> bool {
        if !self.enabled {
            return false;
        }
        match self.applies_to.as_str() {
            "all" => self.method != "none",
            "local_only" => !is_public,
            "public_only" => is_public,
            _ => false,
        }
    }
}

pub fn validate_auth_method(method: &str, applies_to: &str) -> Result<(), AuthError> {
    if !matches!(method, "bearer" | "oauth" | "none") {
        return Err(AuthError::Invalid(
            "method must be one of bearer, oauth, or none".to_string(),
        ));
    }
    if !matches!(applies_to, "all" | "local_only" | "public_only") {
        return Err(AuthError::Invalid(
            "applies_to must be one of all, local_only, or public_only".to_string(),
        ));
    }
    if method == "none" && applies_to != "local_only" {
        return Err(AuthError::Invalid(
            "auth method 'none' must use applies_to='local_only'".to_string(),
        ));
    }
    Ok(())
}

/// List configured auth methods for a workspace.
/// Falls back to `workspaces.auth_mode` when `workspace_auth_methods` has no rows yet.
pub fn list_auth_methods(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<AuthMethodConfig>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT method, applies_to, enabled, updated_at
             FROM workspace_auth_methods
             WHERE workspace_id = ?1
             ORDER BY CASE method WHEN 'bearer' THEN 1 WHEN 'oauth' THEN 2 ELSE 3 END",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(AuthMethodConfig {
                method: r.get(0)?,
                applies_to: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                updated_at: r.get(3)?,
            })
        })
        .map_err(from_db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(from_db)?;

    if !rows.is_empty() {
        return Ok(rows);
    }

    let Some(legacy_mode) = workspace_auth_mode(conn, workspace_id)? else {
        return Ok(Vec::new());
    };
    let applies_to = if legacy_mode == "none" {
        "local_only"
    } else {
        "all"
    };
    Ok(vec![AuthMethodConfig {
        method: legacy_mode,
        applies_to: applies_to.to_string(),
        enabled: true,
        updated_at: 0,
    }])
}

/// Compute legacy `workspaces.auth_mode` summary from a multi-auth list.
pub fn summarize_auth_mode(methods: &[AuthMethodConfig]) -> &'static str {
    let has_bearer = methods.iter().any(|m| m.enabled && m.method == "bearer");
    let has_oauth = methods.iter().any(|m| m.enabled && m.method == "oauth");
    let has_none = methods.iter().any(|m| m.enabled && m.method == "none");
    if has_oauth && !has_bearer {
        "oauth"
    } else if has_bearer {
        "bearer"
    } else if has_none {
        "none"
    } else {
        "bearer"
    }
}

/// Atomically replace all auth methods for a workspace and sync `workspaces.auth_mode`.
pub fn set_workspace_auth_methods(
    conn: &Connection,
    workspace_id: &str,
    methods: &[AuthMethodConfig],
    now: i64,
) -> Result<Vec<AuthMethodConfig>, AuthError> {
    if methods.is_empty() {
        return Err(AuthError::Invalid(
            "at least one authentication method is required".to_string(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut normalized = Vec::with_capacity(methods.len());
    for m in methods {
        let method = m.method.trim().to_ascii_lowercase();
        let applies_to = m.applies_to.trim().to_ascii_lowercase();
        validate_auth_method(&method, &applies_to)?;
        if !seen.insert(method.clone()) {
            return Err(AuthError::Invalid(format!(
                "duplicate auth method '{method}'"
            )));
        }
        normalized.push(AuthMethodConfig {
            method,
            applies_to,
            enabled: m.enabled,
            updated_at: now,
        });
    }

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let res: Result<(), AuthError> = (|| {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = ?1)",
                params![workspace_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .map_err(from_db)?;
        if !exists {
            return Err(AuthError::NotFound);
        }
        conn.execute(
            "DELETE FROM workspace_auth_methods WHERE workspace_id = ?1",
            params![workspace_id],
        )
        .map_err(from_db)?;
        for m in &normalized {
            conn.execute(
                "INSERT INTO workspace_auth_methods (workspace_id, method, applies_to, enabled, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![workspace_id, m.method, m.applies_to, i64::from(m.enabled), now],
            )
            .map_err(from_db)?;
        }
        let summary = summarize_auth_mode(&normalized);
        conn.execute(
            "UPDATE workspaces SET auth_mode = ?2, updated_at = ?3 WHERE id = ?1",
            params![workspace_id, summary, now],
        )
        .map_err(from_db)?;
        Ok(())
    })();

    match res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(from_db)?,
        Err(e) => {
            // Best-effort rollback on a transaction that has already failed.
            crate::db::rollback_tx(conn);
            return Err(e);
        }
    }
    list_auth_methods(conn, workspace_id)
}

/// Returns true when the workspace has at least one enabled public-capable auth method
/// (`bearer` or `oauth` with `applies_to` in `('all', 'public_only')`).
pub fn workspace_allows_public_auth(
    conn: &Connection,
    workspace_id: &str,
) -> Result<bool, AuthError> {
    let methods = list_auth_methods(conn, workspace_id)?;
    Ok(methods
        .iter()
        .any(|m| m.matches_context(true) && matches!(m.method.as_str(), "bearer" | "oauth")))
}

/// Returns true when `oauth` is enabled for the workspace (in any context or specifically `is_public`).
pub fn workspace_has_oauth_enabled(
    conn: &Connection,
    workspace_id: &str,
    is_public: Option<bool>,
) -> Result<bool, AuthError> {
    let methods = list_auth_methods(conn, workspace_id)?;
    Ok(methods.iter().any(|m| {
        m.enabled
            && m.method == "oauth"
            && match is_public {
                Some(pub_ctx) => m.matches_context(pub_ctx),
                None => true,
            }
    }))
}

// ---------------------------------------------------------------- oauth config

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub workspace_id: String,
    pub issuer: String,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    pub pkce_required: bool,
    pub jwks_cache_ttl_ms: i64,
    pub introspection: bool,
    pub access_token_ttl_secs: Option<i64>,
    pub updated_at: i64,
}

pub fn upsert_oauth_config(
    conn: &Connection,
    cfg: &OAuthConfig,
    now: i64,
) -> Result<(), AuthError> {
    conn.execute(
        "INSERT INTO workspace_oauth_config
           (workspace_id, issuer, client_id, scopes_json, audience, resource,
            pkce_required, jwks_cache_ttl_ms, introspection, access_token_ttl_secs, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(workspace_id) DO UPDATE SET
            issuer = excluded.issuer,
            client_id = excluded.client_id,
            scopes_json = excluded.scopes_json,
            audience = excluded.audience,
            resource = excluded.resource,
            pkce_required = excluded.pkce_required,
            jwks_cache_ttl_ms = excluded.jwks_cache_ttl_ms,
            introspection = excluded.introspection,
            access_token_ttl_secs = excluded.access_token_ttl_secs,
            updated_at = excluded.updated_at",
        params![
            cfg.workspace_id,
            cfg.issuer,
            cfg.client_id,
            scopes_json(&cfg.scopes),
            cfg.audience,
            cfg.resource,
            i64::from(cfg.pkce_required),
            cfg.jwks_cache_ttl_ms,
            i64::from(cfg.introspection),
            cfg.access_token_ttl_secs,
            now
        ],
    )
    .map_err(from_db)?;
    Ok(())
}

pub fn get_oauth_config(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Option<OAuthConfig>, AuthError> {
    conn.query_row(
        "SELECT workspace_id, issuer, client_id, scopes_json, audience, resource,
                pkce_required, jwks_cache_ttl_ms, introspection, access_token_ttl_secs, updated_at
           FROM workspace_oauth_config WHERE workspace_id = ?1",
        params![workspace_id],
        |r| {
            Ok(OAuthConfig {
                workspace_id: r.get(0)?,
                issuer: r.get(1)?,
                client_id: r.get(2)?,
                scopes: scopes_parse(&r.get::<_, String>(3)?),
                audience: r.get(4)?,
                resource: r.get(5)?,
                pkce_required: r.get::<_, i64>(6)? != 0,
                jwks_cache_ttl_ms: r.get(7)?,
                introspection: r.get::<_, i64>(8)? != 0,
                access_token_ttl_secs: r.get(9)?,
                updated_at: r.get(10)?,
            })
        },
    )
    .optional()
    .map_err(from_db)
}

pub fn delete_oauth_config(conn: &Connection, workspace_id: &str) -> Result<bool, AuthError> {
    let n = conn
        .execute(
            "DELETE FROM workspace_oauth_config WHERE workspace_id = ?1",
            params![workspace_id],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}
