//! OAuth 2.1 refresh token rotation, family revocation, and listing store (`AUD-21`).

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::{AuthError, REFRESH_GRACE_WINDOW_MS, from_db, hash_token, scopes_json, scopes_parse};

#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub workspace_id: String,
    pub client_id: String,
    pub user_id: i64,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub single_session: bool,
}

pub struct NewRefreshToken<'a> {
    pub raw_token: &'a str,
    pub workspace_id: &'a str,
    pub client_id: &'a str,
    pub user_id: i64,
    pub scopes: &'a [String],
    pub resource: Option<&'a str>,
    pub single_session: bool,
    pub expires_at: i64,
    pub now: i64,
    pub pepper: &'a [u8],
}

pub fn store_refresh_token(conn: &Connection, tok: &NewRefreshToken<'_>) -> Result<(), AuthError> {
    let hash = hash_token(tok.raw_token, tok.pepper);
    conn.execute(
        "INSERT INTO oauth_refresh_tokens
           (token_hash, workspace_id, client_id, user_id, scopes_json, resource, single_session, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            hash,
            tok.workspace_id,
            tok.client_id,
            tok.user_id,
            scopes_json(tok.scopes),
            tok.resource,
            i64::from(tok.single_session),
            tok.expires_at,
            tok.now,
        ],
    )
    .map_err(from_db)?;
    Ok(())
}

/// Rotate an active refresh token (single-use; replay revokes all tokens for the client).
pub fn consume_refresh_token(
    conn: &Connection,
    workspace_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<Option<RefreshTokenRecord>, AuthError> {
    let hash = hash_token(raw_token, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, scopes_json, resource, single_session, expires_at, revoked_at
               FROM oauth_refresh_tokens
              WHERE token_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        revoked_at,
    )) = row
    else {
        return Ok(None);
    };

    if revoked_at.is_some() {
        conn.execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
            params![ws_id, client_id, now],
        )
        .map_err(from_db)?;
        return Ok(None);
    }

    if expires_at <= now {
        return Ok(None);
    }

    let updated = conn
        .execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?2 WHERE token_hash = ?1 AND revoked_at IS NULL",
            params![hash, now],
        )
        .map_err(from_db)?;
    if updated == 0 {
        return Ok(None);
    }

    Ok(Some(RefreshTokenRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct RefreshTokenSummary {
    pub token_id: String,
    pub client_id: String,
    pub user_id: i64,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub single_session: bool,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub rotated_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub enum RefreshTokenLookup {
    Active(RefreshTokenRecord),
    /// Concurrent refresh hit an already-rotated token within `REFRESH_GRACE_WINDOW_MS`;
    /// caller rejects without revoking the newly issued token family.
    GraceConflict,
    /// Token was previously revoked or replayed outside the grace window; family revoked.
    ReplayRevoked,
    InvalidOrExpired,
}

/// Read-only inspection of a refresh token BEFORE validating resource & client authentication
/// so failed auth/resource checks never burn an active refresh token (AUD-21).
pub fn peek_refresh_token(
    conn: &Connection,
    workspace_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<RefreshTokenLookup, AuthError> {
    let hash = hash_token(raw_token, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, scopes_json, resource, single_session,
                    expires_at, revoked_at, rotated_at
               FROM oauth_refresh_tokens
              WHERE token_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        revoked_at,
        rotated_at,
    )) = row
    else {
        return Ok(RefreshTokenLookup::InvalidOrExpired);
    };

    if let Some(rot) = rotated_at {
        if now.saturating_sub(rot) <= REFRESH_GRACE_WINDOW_MS {
            return Ok(RefreshTokenLookup::GraceConflict);
        }
        return Ok(RefreshTokenLookup::ReplayRevoked);
    }
    if revoked_at.is_some() {
        return Ok(RefreshTokenLookup::ReplayRevoked);
    }
    if expires_at <= now {
        return Ok(RefreshTokenLookup::InvalidOrExpired);
    }
    Ok(RefreshTokenLookup::Active(RefreshTokenRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

/// Atomically rotate `old_raw_token` -> `new_tok` inside a single `BEGIN IMMEDIATE` transaction
/// with a `REFRESH_GRACE_WINDOW_MS` grace window for concurrent refreshes (AUD-21).
pub fn rotate_refresh_token_atomic(
    conn: &Connection,
    workspace_id: &str,
    old_raw_token: &str,
    new_tok: &NewRefreshToken<'_>,
) -> Result<RefreshTokenLookup, AuthError> {
    let old_hash = hash_token(old_raw_token, new_tok.pepper);
    let new_hash = hash_token(new_tok.raw_token, new_tok.pepper);
    conn.execute_batch("BEGIN IMMEDIATE").map_err(from_db)?;

    let res: Result<RefreshTokenLookup, AuthError> = (|| {
        let row = conn
            .query_row(
                "SELECT workspace_id, client_id, user_id, scopes_json, resource, single_session,
                        expires_at, revoked_at, rotated_at
                   FROM oauth_refresh_tokens
                  WHERE token_hash = ?1 AND workspace_id = ?2",
                params![old_hash, workspace_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)? != 0,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(from_db)?;

        let Some((
            ws_id,
            client_id,
            user_id,
            scopes_raw,
            resource,
            single_session,
            expires_at,
            revoked_at,
            rotated_at,
        )) = row
        else {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        };

        if let Some(rot) = rotated_at {
            if new_tok.now.saturating_sub(rot) <= REFRESH_GRACE_WINDOW_MS {
                return Ok(RefreshTokenLookup::GraceConflict);
            }
            conn.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ?3
                  WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
                params![ws_id, client_id, new_tok.now],
            )
            .map_err(from_db)?;
            return Ok(RefreshTokenLookup::ReplayRevoked);
        }

        if revoked_at.is_some() {
            conn.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ?3
                  WHERE workspace_id = ?1 AND client_id = ?2 AND revoked_at IS NULL",
                params![ws_id, client_id, new_tok.now],
            )
            .map_err(from_db)?;
            return Ok(RefreshTokenLookup::ReplayRevoked);
        }

        if expires_at <= new_tok.now {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        }

        let updated = conn
            .execute(
                "UPDATE oauth_refresh_tokens
                    SET revoked_at = ?2, rotated_at = ?2
                  WHERE token_hash = ?1 AND revoked_at IS NULL",
                params![old_hash, new_tok.now],
            )
            .map_err(from_db)?;
        if updated == 0 {
            return Ok(RefreshTokenLookup::InvalidOrExpired);
        }

        conn.execute(
            "INSERT INTO oauth_refresh_tokens
               (token_hash, workspace_id, client_id, user_id, scopes_json, resource, single_session, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                new_hash,
                new_tok.workspace_id,
                new_tok.client_id,
                new_tok.user_id,
                scopes_json(new_tok.scopes),
                new_tok.resource,
                i64::from(new_tok.single_session),
                new_tok.expires_at,
                new_tok.now,
            ],
        )
        .map_err(from_db)?;

        Ok(RefreshTokenLookup::Active(RefreshTokenRecord {
            workspace_id: ws_id,
            client_id,
            user_id,
            scopes: scopes_parse(&scopes_raw),
            resource,
            single_session,
        }))
    })();

    match res {
        Ok(outcome) => {
            conn.execute_batch("COMMIT").map_err(from_db)?;
            Ok(outcome)
        }
        Err(e) => {
            // Best-effort rollback on already-failed transaction.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

pub fn list_refresh_tokens(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<RefreshTokenSummary>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT lower(hex(token_hash)), client_id, user_id, scopes_json, resource, single_session,
                    expires_at, revoked_at, rotated_at, created_at
               FROM oauth_refresh_tokens
              WHERE workspace_id = ?1 AND revoked_at IS NULL
              ORDER BY created_at DESC
              LIMIT 100",
        )
        .map_err(from_db)?;
    let rows = stmt
        .query_map(params![workspace_id], |r| {
            Ok(RefreshTokenSummary {
                token_id: r.get(0)?,
                client_id: r.get(1)?,
                user_id: r.get(2)?,
                scopes: scopes_parse(&r.get::<_, String>(3)?),
                resource: r.get(4)?,
                single_session: r.get::<_, i64>(5)? != 0,
                expires_at: r.get(6)?,
                revoked_at: r.get(7)?,
                rotated_at: r.get(8)?,
                created_at: r.get(9)?,
            })
        })
        .map_err(from_db)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(from_db)?);
    }
    Ok(out)
}

pub fn revoke_refresh_token_by_id(
    conn: &Connection,
    workspace_id: &str,
    token_id_hex: &str,
    now: i64,
) -> Result<bool, AuthError> {
    let trimmed = token_id_hex.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let n = conn
        .execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE lower(hex(token_hash)) = lower(?1) AND workspace_id = ?2 AND revoked_at IS NULL",
            params![trimmed, workspace_id, now],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}

pub fn revoke_refresh_token(
    conn: &Connection,
    workspace_id: &str,
    raw_token: &str,
    now: i64,
    pepper: &[u8],
) -> Result<bool, AuthError> {
    let hash = hash_token(raw_token, pepper);
    let n = conn
        .execute(
            "UPDATE oauth_refresh_tokens SET revoked_at = ?3
              WHERE token_hash = ?1 AND workspace_id = ?2 AND revoked_at IS NULL",
            params![hash, workspace_id, now],
        )
        .map_err(from_db)?;
    Ok(n > 0)
}
