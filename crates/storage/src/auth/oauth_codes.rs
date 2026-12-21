//! OAuth 2.1 single-use authorization code store.

use rusqlite::{Connection, OptionalExtension, params};

use super::{AuthError, REFRESH_GRACE_WINDOW_MS, from_db, hash_token, scopes_json, scopes_parse};

#[derive(Debug, Clone)]
pub struct AuthCodeRecord {
    pub workspace_id: String,
    pub client_id: String,
    pub user_id: i64,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub single_session: bool,
}

pub struct NewAuthCode<'a> {
    pub raw_code: &'a str,
    pub workspace_id: &'a str,
    pub client_id: &'a str,
    pub user_id: i64,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub code_challenge_method: &'a str,
    pub scopes: &'a [String],
    pub resource: Option<&'a str>,
    pub single_session: bool,
    pub expires_at: i64,
    pub now: i64,
    pub pepper: &'a [u8],
}

#[derive(Debug, Clone)]
pub enum AuthCodeLookup {
    Active(AuthCodeRecord),
    /// Concurrent/retried token exchange hit a recently used code within `REFRESH_GRACE_WINDOW_MS`;
    /// caller rejects without revoking the client's active refresh tokens.
    GraceConflict,
    /// Replayed outside the grace window; family should be revoked.
    ReplayRevoked,
    InvalidOrExpired,
}

pub fn store_auth_code(conn: &Connection, spec: &NewAuthCode<'_>) -> Result<(), AuthError> {
    conn.execute(
        "DELETE FROM oauth_auth_codes WHERE expires_at <= ?1",
        params![spec.now],
    )
    .map_err(from_db)?;
    let hash = hash_token(spec.raw_code, spec.pepper);
    conn.execute(
        "INSERT INTO oauth_auth_codes
           (code_hash, workspace_id, client_id, user_id, redirect_uri, code_challenge,
            code_challenge_method, scopes_json, resource, single_session, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            hash,
            spec.workspace_id,
            spec.client_id,
            spec.user_id,
            spec.redirect_uri,
            spec.code_challenge,
            spec.code_challenge_method,
            scopes_json(spec.scopes),
            spec.resource,
            i64::from(spec.single_session),
            spec.expires_at,
            spec.now,
        ],
    )
    .map_err(from_db)?;
    Ok(())
}

/// Read-only inspection of an authorization code BEFORE validating resource, client
/// authentication, redirect_uri, and PKCE so validation failures never burn a valid code.
pub fn peek_auth_code(
    conn: &Connection,
    workspace_id: &str,
    raw_code: &str,
    now: i64,
    pepper: &[u8],
) -> Result<AuthCodeLookup, AuthError> {
    let hash = hash_token(raw_code, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, redirect_uri, code_challenge,
                    code_challenge_method, scopes_json, resource, single_session, expires_at, used_at
               FROM oauth_auth_codes
              WHERE code_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        used_at,
    )) = row
    else {
        return Ok(AuthCodeLookup::InvalidOrExpired);
    };

    if let Some(used) = used_at {
        if now.saturating_sub(used) <= REFRESH_GRACE_WINDOW_MS {
            return Ok(AuthCodeLookup::GraceConflict);
        }
        return Ok(AuthCodeLookup::ReplayRevoked);
    }

    if expires_at <= now {
        return Ok(AuthCodeLookup::InvalidOrExpired);
    }

    Ok(AuthCodeLookup::Active(AuthCodeRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}

/// Atomically consume a single-use authorization code. If replayed outside
/// `REFRESH_GRACE_WINDOW_MS`, revokes refresh tokens issued for that `(workspace_id, client_id)`
/// per OAuth 2.1 while avoiding false revocations on fast network retries.
pub fn consume_auth_code(
    conn: &Connection,
    workspace_id: &str,
    raw_code: &str,
    now: i64,
    pepper: &[u8],
) -> Result<Option<AuthCodeRecord>, AuthError> {
    let hash = hash_token(raw_code, pepper);
    let row = conn
        .query_row(
            "SELECT workspace_id, client_id, user_id, redirect_uri, code_challenge,
                    code_challenge_method, scopes_json, resource, single_session, expires_at, used_at
               FROM oauth_auth_codes
              WHERE code_hash = ?1 AND workspace_id = ?2",
            params![hash, workspace_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(from_db)?;

    let Some((
        ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes_raw,
        resource,
        single_session,
        expires_at,
        used_at,
    )) = row
    else {
        return Ok(None);
    };

    if let Some(used) = used_at {
        if now.saturating_sub(used) <= REFRESH_GRACE_WINDOW_MS {
            return Ok(None);
        }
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
            "UPDATE oauth_auth_codes SET used_at = ?2 WHERE code_hash = ?1 AND used_at IS NULL",
            params![hash, now],
        )
        .map_err(from_db)?;
    if updated == 0 {
        return Ok(None);
    }

    Ok(Some(AuthCodeRecord {
        workspace_id: ws_id,
        client_id,
        user_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        scopes: scopes_parse(&scopes_raw),
        resource,
        single_session,
    }))
}
