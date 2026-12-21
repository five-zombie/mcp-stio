//! OAuth remembered consent records and single-session grant metadata (`T-28.1`, `D45`).

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::{AuthError, from_db, scopes_json, scopes_parse};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RememberedConsent {
    pub target_kind: String,
    pub target_id: String,
    pub user_id: i64,
    pub client_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub single_session: bool,
    pub pinned_session_id: Option<String>,
    pub session_refreshed_at: Option<i64>,
    pub session_expires_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub revoked_at: Option<i64>,
}

pub struct UpsertRememberedConsent<'a> {
    pub target_kind: &'a str,
    pub target_id: &'a str,
    pub user_id: i64,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub scopes: &'a [String],
    pub single_session: bool,
    pub now: i64,
}

fn validate_remembered_target_kind(target_kind: &str) -> Result<(), AuthError> {
    if !matches!(target_kind, "workspace" | "proxy") {
        return Err(AuthError::Invalid(
            "target_kind must be 'workspace' or 'proxy'".to_string(),
        ));
    }
    Ok(())
}

fn map_remembered_consent(r: &rusqlite::Row<'_>) -> rusqlite::Result<RememberedConsent> {
    Ok(RememberedConsent {
        target_kind: r.get(0)?,
        target_id: r.get(1)?,
        user_id: r.get(2)?,
        client_id: r.get(3)?,
        redirect_uri: r.get(4)?,
        resource: r.get(5)?,
        scopes: scopes_parse(&r.get::<_, String>(6)?),
        single_session: r.get::<_, i64>(7)? != 0,
        pinned_session_id: r.get(8)?,
        session_refreshed_at: r.get(9)?,
        session_expires_at: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
        revoked_at: r.get(13)?,
    })
}

pub fn upsert_remembered_consent(
    conn: &Connection,
    spec: &UpsertRememberedConsent<'_>,
) -> Result<RememberedConsent, AuthError> {
    validate_remembered_target_kind(spec.target_kind)?;
    let scopes_str = scopes_json(spec.scopes);
    let single_session_int = i64::from(spec.single_session);
    conn.execute(
        "INSERT INTO oauth_remembered_consents
           (target_kind, target_id, user_id, client_id, redirect_uri, resource,
            scopes_json, single_session, created_at, updated_at, revoked_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, NULL)
         ON CONFLICT(target_kind, target_id, client_id, redirect_uri, resource) DO UPDATE SET
           user_id = excluded.user_id,
           scopes_json = excluded.scopes_json,
           single_session = excluded.single_session,
           pinned_session_id = CASE
             WHEN oauth_remembered_consents.single_session != excluded.single_session
               OR oauth_remembered_consents.revoked_at IS NOT NULL
             THEN NULL
             ELSE oauth_remembered_consents.pinned_session_id
           END,
           session_refreshed_at = CASE
             WHEN oauth_remembered_consents.single_session != excluded.single_session
               OR oauth_remembered_consents.revoked_at IS NOT NULL
             THEN NULL
             ELSE oauth_remembered_consents.session_refreshed_at
           END,
           session_expires_at = CASE
             WHEN oauth_remembered_consents.single_session != excluded.single_session
               OR oauth_remembered_consents.revoked_at IS NOT NULL
             THEN NULL
             ELSE oauth_remembered_consents.session_expires_at
           END,
           updated_at = excluded.updated_at,
           revoked_at = NULL",
        params![
            spec.target_kind,
            spec.target_id,
            spec.user_id,
            spec.client_id,
            spec.redirect_uri,
            spec.resource,
            scopes_str,
            single_session_int,
            spec.now,
        ],
    )
    .map_err(from_db)?;

    conn.query_row(
        "SELECT target_kind, target_id, user_id, client_id, redirect_uri, resource,
                scopes_json, single_session, pinned_session_id, session_refreshed_at,
                session_expires_at, created_at, updated_at, revoked_at
           FROM oauth_remembered_consents
          WHERE target_kind = ?1 AND target_id = ?2 AND client_id = ?3
            AND redirect_uri = ?4 AND resource = ?5",
        params![
            spec.target_kind,
            spec.target_id,
            spec.client_id,
            spec.redirect_uri,
            spec.resource,
        ],
        map_remembered_consent,
    )
    .map_err(from_db)
}

pub fn find_remembered_consent(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    client_id: &str,
    redirect_uri: &str,
    resource: &str,
) -> Result<Option<RememberedConsent>, AuthError> {
    validate_remembered_target_kind(target_kind)?;
    conn.query_row(
        "SELECT target_kind, target_id, user_id, client_id, redirect_uri, resource,
                scopes_json, single_session, pinned_session_id, session_refreshed_at,
                session_expires_at, created_at, updated_at, revoked_at
           FROM oauth_remembered_consents
          WHERE target_kind = ?1 AND target_id = ?2 AND client_id = ?3
            AND redirect_uri = ?4 AND resource = ?5 AND revoked_at IS NULL",
        params![target_kind, target_id, client_id, redirect_uri, resource],
        map_remembered_consent,
    )
    .optional()
    .map_err(from_db)
}

pub fn revoke_remembered_consent(
    conn: &Connection,
    target_kind: &str,
    target_id: &str,
    client_id: &str,
    now: i64,
) -> Result<usize, AuthError> {
    validate_remembered_target_kind(target_kind)?;
    conn.execute(
        "UPDATE oauth_remembered_consents
            SET revoked_at = ?4, updated_at = ?4
          WHERE target_kind = ?1 AND target_id = ?2 AND client_id = ?3 AND revoked_at IS NULL",
        params![target_kind, target_id, client_id, now],
    )
    .map_err(from_db)
}
