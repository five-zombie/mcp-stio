//! Workspace bearer API token storage (`T-3.4`).

use rusqlite::{Connection, OptionalExtension, params};

use crate::tickets::new_id;

use super::{
    AuthError, from_db, generate_token, hash_token, normalize_scopes, scopes_json, scopes_parse,
};

#[derive(Debug, Clone)]
pub struct ApiToken {
    pub id: String,
    pub workspace_id: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug)]
pub struct CreatedToken {
    pub token: ApiToken,
    /// Plaintext; may only appear in the create/rotate response.
    pub plaintext: String,
}

#[derive(Debug, Clone)]
pub struct TokenPrincipal {
    pub token_id: String,
    pub workspace_id: String,
    pub prefix: String,
    pub scopes: Vec<String>,
}

pub fn create_token(
    conn: &Connection,
    workspace_id: &str,
    scopes: &[String],
    expires_at: Option<i64>,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedToken, AuthError> {
    let scopes = normalize_scopes(scopes)?;
    let (plaintext, prefix) = generate_token();
    let id = new_id("tok");
    conn.execute(
        "INSERT INTO api_tokens
           (id, workspace_id, token_hash, prefix, scopes_json, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            workspace_id,
            hash_token(&plaintext, pepper),
            prefix,
            scopes_json(&scopes),
            expires_at,
            now
        ],
    )
    .map_err(from_db)?;
    Ok(CreatedToken {
        token: ApiToken {
            id,
            workspace_id: workspace_id.to_string(),
            prefix,
            scopes,
            expires_at,
            last_used_at: None,
            revoked_at: None,
            created_at: now,
        },
        plaintext,
    })
}

pub fn list_tokens(conn: &Connection, workspace_id: &str) -> Result<Vec<ApiToken>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, prefix, scopes_json, expires_at, last_used_at,
                    revoked_at, created_at
               FROM api_tokens WHERE workspace_id = ?1
              ORDER BY created_at DESC",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(ApiToken {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                prefix: r.get(2)?,
                scopes: scopes_parse(&r.get::<_, String>(3)?),
                expires_at: r.get(4)?,
                last_used_at: r.get(5)?,
                revoked_at: r.get(6)?,
                created_at: r.get(7)?,
            })
        })
        .map_err(from_db)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(from_db)?);
    }
    Ok(out)
}

pub fn verify_token(
    conn: &Connection,
    raw: &str,
    now: i64,
    pepper: &[u8],
) -> Result<TokenPrincipal, AuthError> {
    let hash = hash_token(raw, pepper);
    let found = conn
        .query_row(
            "SELECT id, workspace_id, prefix, scopes_json, expires_at, revoked_at
               FROM api_tokens WHERE token_hash = ?1",
            params![hash],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((id, workspace_id, prefix, scopes, expires_at, revoked_at)) = found else {
        return Err(AuthError::TokenNotFound);
    };
    if revoked_at.is_some() {
        return Err(AuthError::TokenRevoked);
    }
    if expires_at.is_some_and(|e| e <= now) {
        return Err(AuthError::TokenExpired);
    }
    conn.execute(
        "UPDATE api_tokens SET last_used_at = ?2 WHERE id = ?1",
        params![id, now],
    )
    .map_err(from_db)?;
    Ok(TokenPrincipal {
        token_id: id,
        workspace_id,
        prefix,
        scopes: scopes_parse(&scopes),
    })
}

pub fn revoke_token(conn: &Connection, id: &str, now: i64) -> Result<bool, AuthError> {
    let n = conn
        .execute(
            "UPDATE api_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
            params![id, now],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}

/// Rotation: revoke the old token + create a new token with the same scope/expiry, in
/// a single transaction so no token is lost in between.
pub fn rotate_token(
    conn: &Connection,
    id: &str,
    now: i64,
    pepper: &[u8],
) -> Result<CreatedToken, AuthError> {
    let found = conn
        .query_row(
            "SELECT workspace_id, scopes_json, expires_at FROM api_tokens
              WHERE id = ?1 AND revoked_at IS NULL",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;
    let Some((workspace_id, scopes, expires_at)) = found else {
        return Err(AuthError::TokenNotFound);
    };

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(from_db)?;
    let result = (|| -> Result<CreatedToken, AuthError> {
        if !revoke_token(conn, id, now)? {
            return Err(AuthError::TokenRevoked);
        }
        create_token(
            conn,
            &workspace_id,
            &scopes_parse(&scopes),
            expires_at,
            now,
            pepper,
        )
    })();
    match result {
        Ok(t) => {
            conn.execute_batch("COMMIT;").map_err(from_db)?;
            Ok(t)
        }
        Err(e) => {
            // Best-effort rollback: the transaction auto-aborts if a statement fails;
            // a second rollback failure adds no information.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn purge_expired_tokens(conn: &Connection, now: i64) -> Result<usize, AuthError> {
    let n = conn
        .execute(
            "DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now],
        )
        .map_err(from_db)?;
    Ok(n)
}
