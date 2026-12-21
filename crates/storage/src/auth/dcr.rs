//! OAuth 2.1 Dynamic Client Registration (`DCR`) store.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::{AuthError, from_db, hash_token, scopes_json, scopes_parse};

#[derive(Debug, Clone, Serialize)]
pub struct DynamicOAuthClient {
    pub client_id: String,
    pub workspace_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

pub struct NewDynamicOAuthClient<'a> {
    pub workspace_id: &'a str,
    pub client_name: &'a str,
    pub redirect_uris: &'a [String],
    pub grant_types: &'a [String],
    pub response_types: &'a [String],
    pub token_endpoint_auth_method: &'a str,
    pub client_secret_hash: Option<&'a [u8]>,
    pub scopes: &'a [String],
    pub now: i64,
}

pub fn generate_dcr_client_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("dcr_{}", hex::encode(bytes))
}

pub fn create_dynamic_client(
    conn: &Connection,
    spec: &NewDynamicOAuthClient<'_>,
) -> Result<DynamicOAuthClient, AuthError> {
    let client_id = generate_dcr_client_id();
    conn.execute(
        "INSERT INTO oauth_dynamic_clients
           (client_id, workspace_id, client_name, redirect_uris_json, grant_types_json,
            response_types_json, token_endpoint_auth_method, client_secret_hash, scopes_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            client_id,
            spec.workspace_id,
            spec.client_name,
            scopes_json(spec.redirect_uris),
            scopes_json(spec.grant_types),
            scopes_json(spec.response_types),
            spec.token_endpoint_auth_method,
            spec.client_secret_hash,
            scopes_json(spec.scopes),
            spec.now,
        ],
    )
    .map_err(from_db)?;

    Ok(DynamicOAuthClient {
        client_id,
        workspace_id: spec.workspace_id.to_string(),
        client_name: spec.client_name.to_string(),
        redirect_uris: spec.redirect_uris.to_vec(),
        grant_types: spec.grant_types.to_vec(),
        response_types: spec.response_types.to_vec(),
        token_endpoint_auth_method: spec.token_endpoint_auth_method.to_string(),
        scopes: spec.scopes.to_vec(),
        created_at: spec.now,
        last_used_at: None,
    })
}

pub fn get_dynamic_client(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
) -> Result<Option<DynamicOAuthClient>, AuthError> {
    conn.query_row(
        "SELECT client_id, workspace_id, client_name, redirect_uris_json, grant_types_json,
                response_types_json, token_endpoint_auth_method, scopes_json, created_at, last_used_at
           FROM oauth_dynamic_clients
          WHERE workspace_id = ?1 AND client_id = ?2",
        params![workspace_id, client_id],
        |r| {
            Ok(DynamicOAuthClient {
                client_id: r.get(0)?,
                workspace_id: r.get(1)?,
                client_name: r.get(2)?,
                redirect_uris: scopes_parse(&r.get::<_, String>(3)?),
                grant_types: scopes_parse(&r.get::<_, String>(4)?),
                response_types: scopes_parse(&r.get::<_, String>(5)?),
                token_endpoint_auth_method: r.get(6)?,
                scopes: scopes_parse(&r.get::<_, String>(7)?),
                created_at: r.get(8)?,
                last_used_at: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(from_db)
}

pub fn list_dynamic_clients(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<DynamicOAuthClient>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT client_id, workspace_id, client_name, redirect_uris_json, grant_types_json,
                    response_types_json, token_endpoint_auth_method, scopes_json, created_at, last_used_at
               FROM oauth_dynamic_clients
              WHERE workspace_id = ?1
              ORDER BY created_at DESC",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(DynamicOAuthClient {
                client_id: r.get(0)?,
                workspace_id: r.get(1)?,
                client_name: r.get(2)?,
                redirect_uris: scopes_parse(&r.get::<_, String>(3)?),
                grant_types: scopes_parse(&r.get::<_, String>(4)?),
                response_types: scopes_parse(&r.get::<_, String>(5)?),
                token_endpoint_auth_method: r.get(6)?,
                scopes: scopes_parse(&r.get::<_, String>(7)?),
                created_at: r.get(8)?,
                last_used_at: r.get(9)?,
            })
        })
        .map_err(from_db)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(from_db)?);
    }
    Ok(out)
}

pub fn delete_dynamic_client(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
) -> Result<bool, AuthError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let res: Result<bool, AuthError> = (|| {
        conn.execute(
            "UPDATE oauth_refresh_tokens
                SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000
              WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![workspace_id, client_id],
        )
        .map_err(from_db)?;
        conn.execute(
            "UPDATE oauth_remembered_consents
                SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000,
                    updated_at = CAST(strftime('%s','now') AS INTEGER) * 1000
              WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![workspace_id, client_id],
        )
        .map_err(from_db)?;
        conn.execute(
            "DELETE FROM oauth_single_session_grants
              WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2",
            params![workspace_id, client_id],
        )
        .map_err(from_db)?;
        let n = conn
            .execute(
                "DELETE FROM oauth_dynamic_clients WHERE workspace_id = ?1 AND client_id = ?2",
                params![workspace_id, client_id],
            )
            .map_err(from_db)?;
        Ok(n > 0)
    })();
    match res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT;").map_err(from_db)?;
            Ok(deleted)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Prune up to `max_delete` idle dynamic OAuth clients that hold no active refresh token.
pub fn prune_dynamic_clients(
    conn: &Connection,
    workspace_id: &str,
    now: i64,
    idle_ms: i64,
    max_delete: usize,
) -> Result<usize, AuthError> {
    if max_delete == 0 {
        return Ok(0);
    }
    let cutoff = now.saturating_sub(idle_ms);
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let res: Result<usize, AuthError> = (|| {
        let mut stale_ids: Vec<String> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT c.client_id
                       FROM oauth_dynamic_clients c
                      WHERE c.workspace_id = ?1
                        AND COALESCE(c.last_used_at, c.created_at) <= ?2
                        AND NOT EXISTS (
                            SELECT 1 FROM oauth_refresh_tokens r
                             WHERE r.workspace_id = c.workspace_id
                               AND r.client_id = c.client_id
                               AND r.revoked_at IS NULL
                               AND r.expires_at > ?3
                        )
                      ORDER BY COALESCE(c.last_used_at, c.created_at) ASC
                      LIMIT ?4",
                )
                .map_err(from_db)?;
            let rows = stmt
                .query_map(params![workspace_id, cutoff, now, max_delete as i64], |r| {
                    r.get(0)
                })
                .map_err(from_db)?;
            for r in rows {
                stale_ids.push(r.map_err(from_db)?);
            }
        }
        let mut deleted = 0usize;
        for cid in &stale_ids {
            conn.execute(
                "DELETE FROM oauth_remembered_consents
                  WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2",
                params![workspace_id, cid],
            )
            .map_err(from_db)?;
            conn.execute(
                "DELETE FROM oauth_single_session_grants
                  WHERE target_kind = 'workspace' AND target_id = ?1 AND client_id = ?2",
                params![workspace_id, cid],
            )
            .map_err(from_db)?;
            deleted += conn
                .execute(
                    "DELETE FROM oauth_dynamic_clients WHERE workspace_id = ?1 AND client_id = ?2",
                    params![workspace_id, cid],
                )
                .map_err(from_db)?;
        }
        Ok(deleted)
    })();
    match res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(from_db)?;
            Ok(n)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn touch_dynamic_client(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
    now: i64,
) -> Result<(), AuthError> {
    conn.execute(
        "UPDATE oauth_dynamic_clients SET last_used_at = ?3
          WHERE workspace_id = ?1 AND client_id = ?2",
        params![workspace_id, client_id, now],
    )
    .map_err(from_db)?;
    Ok(())
}

pub fn verify_dynamic_client_secret(
    conn: &Connection,
    workspace_id: &str,
    client_id: &str,
    secret: Option<&str>,
    pepper: &[u8],
) -> Result<bool, AuthError> {
    let stored: Option<Option<Vec<u8>>> = conn
        .query_row(
            "SELECT client_secret_hash FROM oauth_dynamic_clients
              WHERE workspace_id = ?1 AND client_id = ?2",
            params![workspace_id, client_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(from_db)?;
    let Some(maybe_hash) = stored else {
        return Ok(false);
    };
    match maybe_hash {
        None => Ok(true),
        Some(expected) => {
            let Some(raw) = secret else {
                return Ok(false);
            };
            let actual = hash_token(raw, pepper);
            if actual.len() != expected.len() {
                return Ok(false);
            }
            let mut diff = 0u8;
            for (a, b) in actual.iter().zip(expected.iter()) {
                diff |= a ^ b;
            }
            Ok(diff == 0)
        }
    }
}
