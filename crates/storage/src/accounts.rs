//! Dashboard account & control-plane sessions (F4a: T-4.1, T-4.2).
//!
//! Key rules (docs/data-model.md §5.2, docs/control-plane-api.md §3–§4):
//! - `users` has only one row (single-user); setup closes permanently afterward.
//! - Passwords are stored as a full Argon2id hash (parameters are embedded in the hash).
//! - Dashboard sessions use an **opaque** token; the DB stores only a hash
//!   (SHA-256). The raw token exists only in the cookie.
//! - Per-session CSRF token; the DB stores the hash, the raw value is sent once.
//! - Mutation audit entries are written to `audit_log` without secrets.

use argon2::Argon2;
use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::secrets::{self, SecretOwnerType};

/// Random token length (bytes) before hex encoding; 32 bytes = 256 bits.
pub const TOKEN_BYTES: usize = 32;

/// Owner ID and secret names for single-account TOTP MFA (`0004_mfa_recovery_codes.sql`, `0011_secrets.sql`).
pub const MFA_OWNER_ID: &str = "1";
pub const MFA_SECRET_NAME: &str = "totp_secret";
pub const MFA_PENDING_SECRET_NAME: &str = "totp_pending";
pub const MFA_RECOVERY_CODE_COUNT: usize = 8;
pub const TOTP_PERIOD_SECS: i64 = 30;
pub const TOTP_SECRET_BYTES: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub mfa_enabled: bool,
}

/// Valid session context returned by `lookup_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuth {
    pub user_id: i64,
    /// Per-session CSRF hash (compared against the hash of the `X-CSRF-Token` header).
    pub csrf_hash: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id_hash_hex: String,
    pub created_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AccountError {
    SetupClosed,
    UserExists,
    InvalidUsername,
    WeakPassword,
    InvalidCredentials,
    MfaAlreadyEnabled,
    MfaNotEnabled,
    MfaNotPending,
    InvalidMfaCode,
    NotFound,
    Hash,
    SecretStore(String),
    Db(String),
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountError::SetupClosed => write!(f, "setup is already complete"),
            AccountError::UserExists => write!(f, "account already exists"),
            AccountError::InvalidUsername => write!(f, "username is not valid"),
            AccountError::WeakPassword => write!(f, "password is too weak"),
            AccountError::InvalidCredentials => write!(f, "invalid credentials"),
            AccountError::MfaAlreadyEnabled => write!(f, "MFA is already enabled"),
            AccountError::MfaNotEnabled => write!(f, "MFA is not enabled"),
            AccountError::MfaNotPending => write!(f, "no pending MFA enrollment"),
            AccountError::InvalidMfaCode => write!(f, "invalid MFA code"),
            AccountError::NotFound => write!(f, "not found"),
            AccountError::Hash => write!(f, "password hashing failed"),
            AccountError::SecretStore(m) => write!(f, "secret store failed: {m}"),
            AccountError::Db(m) => write!(f, "database failed: {m}"),
        }
    }
}

fn sql(e: rusqlite::Error) -> AccountError {
    AccountError::Db(crate::db::map_sql_err(e, "").to_string())
}

fn sql_owned(e: rusqlite::Error) -> AccountError {
    // Map only singleton `users.id` (PK 1555) and `users.username` (UNIQUE 2067) collisions to UserExists.
    if let rusqlite::Error::SqliteFailure(ref err, ref msg) = e
        && err.code == rusqlite::ErrorCode::ConstraintViolation
        && let Some(m) = msg.as_deref()
        && ((err.extended_code == 2067 && m.contains("users.username"))
            || (err.extended_code == 1555 && m.contains("users.id")))
    {
        return AccountError::UserExists;
    }
    AccountError::Db(crate::db::map_sql_err(e, "").to_string())
}

/// Username: 3–32 characters, alphanumeric/`_`/`-`.
pub fn valid_username(username: &str) -> bool {
    let n = username.len();
    (3..=32).contains(&n)
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Minimum password length 12 (`features/accounts-auth.md`) + reject common/weak
/// passwords (F3a: T-3.1/T-3.3).
pub fn valid_password(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    if !(12..=1024).contains(&chars.len()) {
        return false;
    }
    // Reject all-identical characters (e.g. "aaaaaaaaaaaa")
    if chars.iter().all(|&c| c == chars[0]) {
        return false;
    }
    let lower = password.to_ascii_lowercase();
    const COMMON: &[&str] = &[
        "password1234",
        "password12345",
        "password123456",
        "123456789012",
        "1234567890123",
        "qwertyuiopas",
        "qwerty123456",
        "admin1234567",
        "admin12345678",
        "letmein12345",
        "welcome12345",
        "changeme1234",
    ];
    !COMMON.contains(&lower.as_str())
}

/// Hash a password with Argon2id. Call from `spawn_blocking` on async paths.
pub fn hash_password(password: &str) -> Result<String, AccountError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| AccountError::Hash)
}

/// Verify a password against a stored Argon2id hash.
pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Dummy Argon2id hash to equalize verification cost when the username is not
/// found — prevents account enumeration via login-path timing.
pub fn dummy_password_hash() -> &'static str {
    use std::sync::OnceLock;
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("mcp-studio-timing-equalizer").unwrap_or_else(|_| String::new())
    })
}

/// Random token (hex). Store only its hash (see `token_hash`).
pub fn new_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    hex::encode(bytes)
}

/// Short random ID for audit/identity.
pub fn new_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    hex::encode(bytes)
}

/// Hash a session/CSRF token (SHA-256) for DB storage.
pub fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub fn count_users(conn: &Connection) -> Result<i64, AccountError> {
    conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .map_err(sql)
}

/// Create the single account. Fails if an account already exists (setup is permanently closed).
pub fn create_user(
    conn: &Connection,
    username: &str,
    display_name: &str,
    password_hash: &str,
    now: i64,
) -> Result<User, AccountError> {
    if count_users(conn)? >= 1 {
        return Err(AccountError::SetupClosed);
    }
    let username = username.trim();
    if !valid_username(username) {
        return Err(AccountError::InvalidUsername);
    }
    let display = display_name.trim();
    let display = if display.is_empty() {
        username
    } else {
        display
    };

    conn.execute(
        "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
         VALUES (1, ?1, ?2, ?3, ?4, ?4)",
        params![username, display, password_hash, now],
    )
    .map_err(sql_owned)?;

    Ok(User {
        id: 1,
        username: username.to_string(),
        display_name: display.to_string(),
        mfa_enabled: false,
    })
}

pub fn get_user(conn: &Connection) -> Result<Option<User>, AccountError> {
    conn.query_row(
        "SELECT id, username, display_name, mfa_enabled FROM users WHERE id = 1",
        [],
        |r| {
            let mfa: i64 = r.get(3)?;
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                display_name: r.get(2)?,
                mfa_enabled: mfa != 0,
            })
        },
    )
    .optional()
    .map_err(sql)
}

/// Password hash for the account (id=1) if present — for login verification.
pub fn password_hash_for_username(
    conn: &Connection,
    username: &str,
) -> Result<Option<(i64, String)>, AccountError> {
    conn.query_row(
        "SELECT id, password_hash FROM users WHERE username = ?1",
        params![username],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql)
}

pub fn update_display_name(
    conn: &Connection,
    display_name: &str,
    now: i64,
) -> Result<(), AccountError> {
    let n = conn
        .execute(
            "UPDATE users SET display_name = ?1, updated_at = ?2 WHERE id = 1",
            params![display_name.trim(), now],
        )
        .map_err(sql)?;
    if n == 0 {
        return Err(AccountError::NotFound);
    }
    Ok(())
}

pub fn update_password(
    conn: &Connection,
    password_hash: &str,
    now: i64,
) -> Result<(), AccountError> {
    let n = conn
        .execute(
            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = 1",
            params![password_hash, now],
        )
        .map_err(sql)?;
    if n == 0 {
        return Err(AccountError::NotFound);
    }
    Ok(())
}

/// Reset a password via local CLI (T-3.3): update the hash, revoke all active sessions,
/// and record it in audit_log atomically.
pub fn reset_password_cli(
    conn: &Connection,
    username: &str,
    new_password_hash: &str,
    now: i64,
) -> Result<usize, AccountError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(sql)?;
    let res = (|| -> Result<usize, AccountError> {
        let n = conn
            .execute(
                "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = 1 AND username = ?3",
                params![new_password_hash, now, username.trim()],
            )
            .map_err(sql)?;
        if n == 0 {
            return Err(AccountError::NotFound);
        }
        let revoked = conn
            .execute("DELETE FROM sessions WHERE user_id = 1", [])
            .map_err(sql)?;
        insert_audit(
            conn,
            "cli",
            Some(username.trim()),
            "account.password_reset_cli",
            Some("user"),
            Some("1"),
            None,
            "{}",
            now,
        )?;
        Ok(revoked)
    })();
    match res {
        Ok(revoked) => {
            conn.execute_batch("COMMIT;").map_err(sql)?;
            Ok(revoked)
        }
        Err(e) => {
            // Best-effort rollback on a transaction that already failed.
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Parameters for a new session (bundled to keep the signature compact).
pub struct NewSession<'a> {
    pub token_hash: &'a [u8],
    pub csrf_hash: &'a [u8],
    pub user_id: i64,
    pub now: i64,
    pub expires_at: i64,
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// Store a new session (token hash + CSRF hash).
pub fn insert_session(conn: &Connection, s: &NewSession<'_>) -> Result<(), AccountError> {
    conn.execute(
        "INSERT INTO sessions (id_hash, user_id, csrf_hash, created_at, last_seen, expires_at, ip, user_agent)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7)",
        params![
            s.token_hash,
            s.user_id,
            s.csrf_hash,
            s.now,
            s.expires_at,
            s.ip,
            s.user_agent
        ],
    )
    .map_err(sql)?;
    Ok(())
}

/// Validate a session: reject when past idle (`idle_ms`) or absolute
/// (`absolute_ms` from `created_at`); an active session extends `last_seen`.
/// Rejected sessions are deleted immediately. None when missing/expired.
pub fn lookup_session(
    conn: &Connection,
    token_hash: &[u8],
    now: i64,
    idle_ms: i64,
    absolute_ms: i64,
) -> Result<Option<SessionAuth>, AccountError> {
    let found: Option<(i64, Vec<u8>, i64, i64)> = conn
        .query_row(
            "SELECT user_id, csrf_hash, created_at, last_seen FROM sessions WHERE id_hash = ?1",
            params![token_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(sql)?;

    let Some((user_id, csrf_hash, created_at, last_seen)) = found else {
        return Ok(None);
    };

    let absolute_exp = created_at.saturating_add(absolute_ms);
    if now >= absolute_exp || now.saturating_sub(last_seen) > idle_ms {
        conn.execute(
            "DELETE FROM sessions WHERE id_hash = ?1",
            params![token_hash],
        )
        .map_err(sql)?;
        return Ok(None);
    }

    let new_exp = absolute_exp.min(now.saturating_add(idle_ms));
    conn.execute(
        "UPDATE sessions SET last_seen = ?1, expires_at = ?2 WHERE id_hash = ?3",
        params![now, new_exp, token_hash],
    )
    .map_err(sql)?;

    Ok(Some(SessionAuth { user_id, csrf_hash }))
}

/// Read-only dashboard session lookup (`T-PERF.3.2`).
///
/// Returns `Ok(Some((auth, last_seen, expired)))` without performing `DELETE` or `UPDATE`
/// so callers can run it on a `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only=ON` connection.
pub fn lookup_session_readonly(
    conn: &Connection,
    token_hash: &[u8],
    now: i64,
    idle_ms: i64,
    absolute_ms: i64,
) -> Result<Option<(SessionAuth, i64, bool)>, AccountError> {
    let found: Option<(i64, Vec<u8>, i64, i64)> = conn
        .query_row(
            "SELECT user_id, csrf_hash, created_at, last_seen FROM sessions WHERE id_hash = ?1",
            params![token_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(sql)?;

    let Some((user_id, csrf_hash, created_at, last_seen)) = found else {
        return Ok(None);
    };

    let absolute_exp = created_at.saturating_add(absolute_ms);
    let expired = now >= absolute_exp || now.saturating_sub(last_seen) > idle_ms;
    Ok(Some((
        SessionAuth { user_id, csrf_hash },
        last_seen,
        expired,
    )))
}

/// Replace the session CSRF hash (rotation) — used by `/auth/me` and login.
pub fn rotate_csrf(
    conn: &Connection,
    token_hash: &[u8],
    csrf_hash: &[u8],
) -> Result<(), AccountError> {
    conn.execute(
        "UPDATE sessions SET csrf_hash = ?1 WHERE id_hash = ?2",
        params![csrf_hash, token_hash],
    )
    .map_err(sql)?;
    Ok(())
}

pub fn list_sessions(conn: &Connection, user_id: i64) -> Result<Vec<SessionInfo>, AccountError> {
    let mut stmt = conn
        .prepare(
            "SELECT id_hash, created_at, last_seen, expires_at, ip, user_agent
             FROM sessions WHERE user_id = ?1 ORDER BY created_at DESC",
        )
        .map_err(sql)?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            let id: Vec<u8> = r.get(0)?;
            Ok(SessionInfo {
                id_hash_hex: hex::encode(id),
                created_at: r.get(1)?,
                last_seen: r.get(2)?,
                expires_at: r.get(3)?,
                ip: r.get(4)?,
                user_agent: r.get(5)?,
            })
        })
        .map_err(sql)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(sql)?);
    }
    Ok(out)
}

/// Revoke one session owned by the user. true if one was deleted.
pub fn delete_session(
    conn: &Connection,
    user_id: i64,
    id_hash_hex: &str,
) -> Result<bool, AccountError> {
    let Ok(id_hash) = hex::decode(id_hash_hex) else {
        return Err(AccountError::NotFound);
    };
    let n = conn
        .execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND id_hash = ?2",
            params![user_id, id_hash],
        )
        .map_err(sql)?;
    Ok(n > 0)
}

/// Revoke all user sessions, except (optionally) the current session.
pub fn delete_all_sessions(
    conn: &Connection,
    user_id: i64,
    keep: Option<&[u8]>,
) -> Result<usize, AccountError> {
    let n = match keep {
        Some(k) => conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND id_hash <> ?2",
            params![user_id, k],
        ),
        None => conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id]),
    }
    .map_err(sql)?;
    Ok(n)
}

/// Delete expired sessions.
pub fn purge_expired(conn: &Connection, now: i64) -> Result<usize, AccountError> {
    let n = conn
        .execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])
        .map_err(sql)?;
    Ok(n)
}

// Many arguments because this maps 1:1 to `audit_log` columns; wrapping them in
// a struct would only add indirection without benefit.
#[allow(clippy::too_many_arguments)]
pub fn insert_audit(
    conn: &Connection,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    ip: Option<&str>,
    metadata_json: &str,
    now: i64,
) -> Result<(), AccountError> {
    conn.execute(
        "INSERT INTO audit_log
           (id, actor_type, actor_id, action, workspace_id, target_type, target_id, ip, metadata_json, created_at)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8, ?9)",
        params![
            new_id(),
            actor_type,
            actor_id,
            action,
            target_type,
            target_id,
            ip,
            metadata_json,
            now
        ],
    )
    .map_err(sql)?;
    Ok(())
}

// ---------------------------------------------------------------- Audit query & redaction (F4d: T-4.11)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: String,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub workspace_id: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub ip: Option<String>,
    pub metadata_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter<'a> {
    pub action: Option<&'a str>,
    pub workspace_id: Option<&'a str>,
    /// Opaque cursor in the form `<created_at>:<id>` for stable pagination.
    pub cursor: Option<&'a str>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    pub items: Vec<AuditEntry>,
    pub next_cursor: Option<String>,
}

fn parse_cursor(c: &str) -> Option<(i64, String)> {
    let (ts, id) = c.split_once(':')?;
    let ts = ts.parse::<i64>().ok()?;
    if id.is_empty() {
        return None;
    }
    Some((ts, id.to_string()))
}

/// Read the audit log with optional filters (`action`, `workspace_id`) and cursor
/// pagination (newest first).
pub fn list_audit(conn: &Connection, filter: &AuditFilter<'_>) -> Result<AuditPage, AccountError> {
    let limit = filter.limit.clamp(1, 200);
    let fetch_limit = (limit + 1) as i64;
    let cursor = filter.cursor.and_then(parse_cursor);
    let (cur_ts, cur_id) = match cursor {
        Some((ts, id)) => (Some(ts), Some(id)),
        None => (None, None),
    };

    let mut stmt = conn
        .prepare(
            "SELECT id, actor_type, actor_id, action, workspace_id, target_type,
                    target_id, ip, metadata_json, created_at
               FROM audit_log
              WHERE (?1 IS NULL OR action = ?1)
                AND (?2 IS NULL OR workspace_id = ?2)
                AND (?3 IS NULL OR (created_at < ?3 OR (created_at = ?3 AND id < ?4)))
              ORDER BY created_at DESC, id DESC
              LIMIT ?5",
        )
        .map_err(sql)?;
    let rows = stmt
        .query_map(
            params![
                filter.action,
                filter.workspace_id,
                cur_ts,
                cur_id,
                fetch_limit,
            ],
            |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    actor_type: r.get(1)?,
                    actor_id: r.get(2)?,
                    action: r.get(3)?,
                    workspace_id: r.get(4)?,
                    target_type: r.get(5)?,
                    target_id: r.get(6)?,
                    ip: r.get(7)?,
                    metadata_json: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
        .map_err(sql)?;

    let mut items = Vec::new();
    for r in rows {
        items.push(r.map_err(sql)?);
    }

    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items
            .last()
            .map(|last| format!("{}:{}", last.created_at, last.id))
    } else {
        None
    };

    Ok(AuditPage { items, next_cursor })
}

// ---------------------------------------------------------------- Dashboard OAuth (F3d: T-3.10)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardOauthConfig {
    pub enabled: bool,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub scopes_json: String,
    pub redirect_uri: Option<String>,
    pub allow_email_link: bool,
    pub allowed_domains_json: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OauthIdentity {
    pub id: String,
    pub user_id: i64,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub linked_at: i64,
    pub last_login_at: Option<i64>,
}

pub fn get_dashboard_oauth_config(
    conn: &Connection,
) -> Result<Option<DashboardOauthConfig>, AccountError> {
    conn.query_row(
        "SELECT enabled, issuer, client_id, scopes_json, redirect_uri,
                allow_email_link, allowed_domains_json, updated_at
           FROM dashboard_oauth_config WHERE id = 1",
        [],
        |r| {
            Ok(DashboardOauthConfig {
                enabled: r.get::<_, i64>(0)? != 0,
                issuer: r.get(1)?,
                client_id: r.get(2)?,
                scopes_json: r.get(3)?,
                redirect_uri: r.get(4)?,
                allow_email_link: r.get::<_, i64>(5)? != 0,
                allowed_domains_json: r.get(6)?,
                updated_at: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(sql)
}

pub fn upsert_dashboard_oauth_config(
    conn: &Connection,
    cfg: &DashboardOauthConfig,
    now: i64,
) -> Result<(), AccountError> {
    conn.execute(
        "INSERT INTO dashboard_oauth_config (
            id, enabled, issuer, client_id, scopes_json, redirect_uri,
            allow_email_link, allowed_domains_json, updated_at
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
            enabled              = excluded.enabled,
            issuer               = excluded.issuer,
            client_id            = excluded.client_id,
            scopes_json          = excluded.scopes_json,
            redirect_uri         = excluded.redirect_uri,
            allow_email_link     = excluded.allow_email_link,
            allowed_domains_json = excluded.allowed_domains_json,
            updated_at           = excluded.updated_at",
        params![
            i64::from(cfg.enabled),
            cfg.issuer,
            cfg.client_id,
            cfg.scopes_json,
            cfg.redirect_uri,
            i64::from(cfg.allow_email_link),
            cfg.allowed_domains_json,
            now,
        ],
    )
    .map_err(sql)?;
    Ok(())
}

/// Link `(issuer, subject)` to the existing single account (id=1).
/// Never creates a new account; rejects if the account does not exist yet.
pub fn link_oauth_identity(
    conn: &Connection,
    user_id: i64,
    issuer: &str,
    subject: &str,
    email: Option<&str>,
    now: i64,
) -> Result<OauthIdentity, AccountError> {
    if count_users(conn)? == 0 {
        return Err(AccountError::NotFound);
    }
    let id = format!("oid-{}", new_id());
    conn.execute(
        "INSERT INTO oauth_identities (id, user_id, issuer, subject, email, linked_at, last_login_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)
         ON CONFLICT(issuer, subject) DO UPDATE SET
           email = COALESCE(excluded.email, oauth_identities.email)",
        params![id, user_id, issuer, subject, email, now],
    )
    .map_err(sql)?;

    find_oauth_identity(conn, issuer, subject)?.ok_or(AccountError::NotFound)
}

pub fn find_oauth_identity(
    conn: &Connection,
    issuer: &str,
    subject: &str,
) -> Result<Option<OauthIdentity>, AccountError> {
    conn.query_row(
        "SELECT id, user_id, issuer, subject, email, linked_at, last_login_at
           FROM oauth_identities WHERE issuer = ?1 AND subject = ?2",
        params![issuer, subject],
        |r| {
            Ok(OauthIdentity {
                id: r.get(0)?,
                user_id: r.get(1)?,
                issuer: r.get(2)?,
                subject: r.get(3)?,
                email: r.get(4)?,
                linked_at: r.get(5)?,
                last_login_at: r.get(6)?,
            })
        },
    )
    .optional()
    .map_err(sql)
}

pub fn list_oauth_identities(
    conn: &Connection,
    user_id: i64,
) -> Result<Vec<OauthIdentity>, AccountError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, user_id, issuer, subject, email, linked_at, last_login_at
               FROM oauth_identities WHERE user_id = ?1 ORDER BY linked_at ASC",
        )
        .map_err(sql)?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            Ok(OauthIdentity {
                id: r.get(0)?,
                user_id: r.get(1)?,
                issuer: r.get(2)?,
                subject: r.get(3)?,
                email: r.get(4)?,
                linked_at: r.get(5)?,
                last_login_at: r.get(6)?,
            })
        })
        .map_err(sql)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(sql)?);
    }
    Ok(out)
}

pub fn touch_oauth_login(conn: &Connection, id: &str, now: i64) -> Result<(), AccountError> {
    conn.execute(
        "UPDATE oauth_identities SET last_login_at = ?1 WHERE id = ?2",
        params![now, id],
    )
    .map_err(sql)?;
    Ok(())
}

pub fn unlink_oauth_identities(conn: &Connection, user_id: i64) -> Result<usize, AccountError> {
    conn.execute(
        "DELETE FROM oauth_identities WHERE user_id = ?1",
        params![user_id],
    )
    .map_err(sql)
}

// ---------------------------------------------------------------- TOTP MFA (F17: T-17.1)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfaStatus {
    pub enabled: bool,
    pub enrolled_at: Option<i64>,
    pub pending: bool,
    pub recovery_codes_remaining: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfaEnrollStart {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaVerifyOutcome {
    Totp,
    RecoveryCode,
}

/// Pure-Rust SHA-1 (FIPS 180-4) strictly for RFC 6238 / RFC 4226 TOTP HMAC-SHA1.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA1 (RFC 2104) for RFC 6238 TOTP.
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5Cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&i_pad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&o_pad);
    outer[64..].copy_from_slice(&inner_hash);
    let res = sha1_digest(&outer);
    k_block.zeroize();
    i_pad.zeroize();
    o_pad.zeroize();
    inner.zeroize();
    res
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 Base32 encode (uppercase, no padding).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// RFC 4648 Base32 decode (case-insensitive, ignores spaces/hyphens/padding).
pub fn base32_decode(encoded: &str) -> Result<Vec<u8>, AccountError> {
    let mut out = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in encoded.chars() {
        if ch == '=' || ch == ' ' || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return Err(AccountError::InvalidMfaCode),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Generate a fresh 160-bit random TOTP secret.
pub fn generate_totp_secret() -> Vec<u8> {
    let mut bytes = vec![0u8; TOTP_SECRET_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    bytes
}

fn percent_encode_uri_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Build an `otpauth://totp/...` URI compatible with standard authenticator apps.
pub fn build_otpauth_uri(issuer: &str, account_name: &str, secret_base32: &str) -> String {
    let iss = percent_encode_uri_component(issuer);
    let acct = percent_encode_uri_component(account_name);
    format!(
        "otpauth://totp/{iss}:{acct}?secret={secret_base32}&issuer={iss}&algorithm=SHA1&digits=6&period={TOTP_PERIOD_SECS}"
    )
}

/// Compute the 6-digit RFC 6238 TOTP code for a given time step (`unix_secs / 30`).
pub fn totp_code_for_step(secret: &[u8], step: u64) -> String {
    let hash = hmac_sha1(secret, &step.to_be_bytes());
    let offset = (hash[19] & 0x0F) as usize;
    let bin_code = ((u32::from(hash[offset]) & 0x7F) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    format!("{:06}", bin_code % 1_000_000)
}

/// Compute the 6-digit RFC 6238 TOTP code for a timestamp in milliseconds.
pub fn totp_code_at_ms(secret: &[u8], now_ms: i64) -> String {
    let step = (now_ms.div_euclid(1000)).div_euclid(TOTP_PERIOD_SECS);
    totp_code_for_step(secret, step.max(0) as u64)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a 6-digit TOTP code with ±1 step window and anti-replay (`step > last_step`).
/// Returns the matched step on success.
pub fn verify_totp_code(
    secret: &[u8],
    raw_code: &str,
    now_ms: i64,
    last_step: Option<i64>,
) -> Option<i64> {
    let normalized: String = raw_code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if normalized.len() != 6 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = (now_ms.div_euclid(1000)).div_euclid(TOTP_PERIOD_SECS);
    for delta in [-1i64, 0, 1] {
        let step = current_step + delta;
        if step < 0 {
            continue;
        }
        if last_step.is_some_and(|last| step <= last) {
            continue;
        }
        let expected = totp_code_for_step(secret, step as u64);
        if ct_eq_bytes(expected.as_bytes(), normalized.as_bytes()) {
            return Some(step);
        }
    }
    None
}

const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Generate `MFA_RECOVERY_CODE_COUNT` human-readable one-time recovery codes (`XXXX-XXXX`).
pub fn generate_recovery_codes() -> Vec<String> {
    let mut rng = rand::rng();
    let mut out = Vec::with_capacity(MFA_RECOVERY_CODE_COUNT);
    for _ in 0..MFA_RECOVERY_CODE_COUNT {
        let mut raw = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rng, &mut raw);
        let mut code = String::with_capacity(9);
        for (i, b) in raw.iter().enumerate() {
            if i == 4 {
                code.push('-');
            }
            code.push(RECOVERY_ALPHABET[(b & 0x1F) as usize] as char);
        }
        out.push(code);
    }
    out
}

fn recovery_code_hash(raw_code: &str) -> Option<Vec<u8>> {
    let normalized: String = raw_code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if normalized.len() != 8 || !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"mfa-recovery-v1:");
    hasher.update(normalized.as_bytes());
    Some(hasher.finalize().to_vec())
}

fn replace_recovery_codes_tx(
    conn: &Connection,
    user_id: i64,
    codes: &[String],
    now: i64,
) -> Result<(), AccountError> {
    conn.execute(
        "DELETE FROM mfa_recovery_codes WHERE user_id = ?1",
        params![user_id],
    )
    .map_err(sql)?;
    for code in codes {
        let Some(hash) = recovery_code_hash(code) else {
            return Err(AccountError::InvalidMfaCode);
        };
        conn.execute(
            "INSERT INTO mfa_recovery_codes (id, user_id, code_hash, used_at, created_at)
             VALUES (?1, ?2, ?3, NULL, ?4)",
            params![new_id(), user_id, hash, now],
        )
        .map_err(sql)?;
    }
    Ok(())
}

/// Atomically consume a single-use recovery code. Returns `Ok(true)` if matched & consumed.
pub fn consume_recovery_code(
    conn: &Connection,
    user_id: i64,
    raw_code: &str,
    now: i64,
) -> Result<bool, AccountError> {
    let Some(hash) = recovery_code_hash(raw_code) else {
        return Ok(false);
    };
    let n = conn
        .execute(
            "UPDATE mfa_recovery_codes SET used_at = ?1
             WHERE user_id = ?2 AND code_hash = ?3 AND used_at IS NULL",
            params![now, user_id, hash],
        )
        .map_err(sql)?;
    Ok(n == 1)
}

/// Read current MFA status for the single dashboard account.
pub fn get_mfa_status(conn: &Connection) -> Result<MfaStatus, AccountError> {
    let row = conn
        .query_row(
            "SELECT mfa_enabled, mfa_enrolled_at FROM users WHERE id = 1",
            [],
            |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, Option<i64>>(1)?)),
        )
        .optional()
        .map_err(sql)?;
    let Some((enabled, enrolled_at)) = row else {
        return Err(AccountError::NotFound);
    };
    let pending = secrets::has_secret(
        conn,
        SecretOwnerType::AccountMfa,
        MFA_OWNER_ID,
        MFA_PENDING_SECRET_NAME,
    )
    .map_err(|e| AccountError::SecretStore(e.to_string()))?;
    let remaining: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = 1 AND used_at IS NULL",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    Ok(MfaStatus {
        enabled,
        enrolled_at,
        pending,
        recovery_codes_remaining: remaining.max(0) as usize,
    })
}

/// Start TOTP enrollment: generate secret, store encrypted under `totp_pending`,
/// and return base32 secret + `otpauth://` URI (shown once to the operator).
pub fn start_mfa_enrollment(
    conn: &Connection,
    master_key: &[u8; secrets::KEY_LEN],
    issuer: &str,
    now: i64,
) -> Result<MfaEnrollStart, AccountError> {
    let user = get_user(conn)?.ok_or(AccountError::NotFound)?;
    if user.mfa_enabled {
        return Err(AccountError::MfaAlreadyEnabled);
    }
    let kv =
        secrets::current_key_version(conn).map_err(|e| AccountError::SecretStore(e.to_string()))?;
    let mut secret = generate_totp_secret();
    let secret_base32 = base32_encode(&secret);
    let otpauth_uri = build_otpauth_uri(issuer, &user.username, &secret_base32);
    let put_res = secrets::put_secret(
        conn,
        master_key,
        kv,
        SecretOwnerType::AccountMfa,
        MFA_OWNER_ID,
        MFA_PENDING_SECRET_NAME,
        &secret,
        now,
    );
    secret.zeroize();
    put_res.map_err(|e| AccountError::SecretStore(e.to_string()))?;
    Ok(MfaEnrollStart {
        secret_base32,
        otpauth_uri,
    })
}

/// Confirm pending TOTP enrollment with a valid 6-digit code.
/// Promotes secret from `totp_pending` to `totp_secret`, enables MFA, generates
/// single-use recovery codes (only hashes stored), and writes an audit entry.
pub fn confirm_mfa_enrollment(
    conn: &Connection,
    master_key: &[u8; secrets::KEY_LEN],
    code: &str,
    now: i64,
) -> Result<Vec<String>, AccountError> {
    let user = get_user(conn)?.ok_or(AccountError::NotFound)?;
    if user.mfa_enabled {
        return Err(AccountError::MfaAlreadyEnabled);
    }
    let mut secret = secrets::get_secret(
        conn,
        master_key,
        SecretOwnerType::AccountMfa,
        MFA_OWNER_ID,
        MFA_PENDING_SECRET_NAME,
    )
    .map_err(|e| AccountError::SecretStore(e.to_string()))?
    .ok_or(AccountError::MfaNotPending)?;

    let matched_step = verify_totp_code(&secret, code, now, None);
    let Some(step) = matched_step else {
        secret.zeroize();
        return Err(AccountError::InvalidMfaCode);
    };

    let kv = match secrets::current_key_version(conn) {
        Ok(v) => v,
        Err(e) => {
            secret.zeroize();
            return Err(AccountError::SecretStore(e.to_string()));
        }
    };
    let recovery_codes = generate_recovery_codes();
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(sql)?;
    let res = (|| -> Result<(), AccountError> {
        secrets::put_secret(
            conn,
            master_key,
            kv,
            SecretOwnerType::AccountMfa,
            MFA_OWNER_ID,
            MFA_SECRET_NAME,
            &secret,
            now,
        )
        .map_err(|e| AccountError::SecretStore(e.to_string()))?;
        secrets::delete_secret(
            conn,
            SecretOwnerType::AccountMfa,
            MFA_OWNER_ID,
            MFA_PENDING_SECRET_NAME,
        )
        .map_err(|e| AccountError::SecretStore(e.to_string()))?;
        conn.execute(
            "UPDATE users
             SET mfa_enabled = 1, mfa_enrolled_at = ?1, mfa_last_step = ?2, updated_at = ?1
             WHERE id = 1",
            params![now, step],
        )
        .map_err(sql)?;
        replace_recovery_codes_tx(conn, 1, &recovery_codes, now)?;
        insert_audit(
            conn,
            "user",
            Some("1"),
            "account.mfa_enabled",
            Some("user"),
            Some("1"),
            None,
            "{}",
            now,
        )?;
        Ok(())
    })();
    secret.zeroize();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(sql)?;
            Ok(recovery_codes)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Verify TOTP code or one-time recovery code for an MFA-enabled account.
/// Updates `mfa_last_step` atomically to prevent TOTP replay within the same step.
pub fn verify_login_mfa(
    conn: &Connection,
    master_key: &[u8; secrets::KEY_LEN],
    user_id: i64,
    otp: Option<&str>,
    recovery_code: Option<&str>,
    now: i64,
) -> Result<MfaVerifyOutcome, AccountError> {
    let row = conn
        .query_row(
            "SELECT mfa_enabled, mfa_last_step FROM users WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, Option<i64>>(1)?)),
        )
        .optional()
        .map_err(sql)?;
    let Some((enabled, last_step)) = row else {
        return Err(AccountError::NotFound);
    };
    if !enabled {
        return Err(AccountError::MfaNotEnabled);
    }

    if let Some(code) = otp.map(str::trim).filter(|s| !s.is_empty()) {
        let mut secret = secrets::get_secret(
            conn,
            master_key,
            SecretOwnerType::AccountMfa,
            MFA_OWNER_ID,
            MFA_SECRET_NAME,
        )
        .map_err(|e| AccountError::SecretStore(e.to_string()))?
        .ok_or(AccountError::MfaNotEnabled)?;
        let matched = verify_totp_code(&secret, code, now, last_step);
        secret.zeroize();
        if let Some(step) = matched {
            let updated = conn
                .execute(
                    "UPDATE users SET mfa_last_step = ?1
                     WHERE id = ?2 AND (mfa_last_step IS NULL OR mfa_last_step < ?1)",
                    params![step, user_id],
                )
                .map_err(sql)?;
            if updated == 1 {
                return Ok(MfaVerifyOutcome::Totp);
            }
        }
        return Err(AccountError::InvalidMfaCode);
    }

    if let Some(rc) = recovery_code.map(str::trim).filter(|s| !s.is_empty()) {
        if consume_recovery_code(conn, user_id, rc, now)? {
            return Ok(MfaVerifyOutcome::RecoveryCode);
        }
        return Err(AccountError::InvalidMfaCode);
    }

    Err(AccountError::InvalidMfaCode)
}

/// Regenerate single-use recovery codes (requires a valid TOTP code).
pub fn regenerate_recovery_codes(
    conn: &Connection,
    master_key: &[u8; secrets::KEY_LEN],
    otp: &str,
    now: i64,
) -> Result<Vec<String>, AccountError> {
    verify_login_mfa(conn, master_key, 1, Some(otp), None, now)?;
    let codes = generate_recovery_codes();
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(sql)?;
    let res = (|| -> Result<(), AccountError> {
        replace_recovery_codes_tx(conn, 1, &codes, now)?;
        insert_audit(
            conn,
            "user",
            Some("1"),
            "account.mfa_recovery_regenerated",
            Some("user"),
            Some("1"),
            None,
            "{}",
            now,
        )?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(sql)?;
            Ok(codes)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Disable TOTP MFA for the account (requires valid OTP or recovery code).
pub fn disable_mfa(
    conn: &Connection,
    master_key: &[u8; secrets::KEY_LEN],
    otp: Option<&str>,
    recovery_code: Option<&str>,
    now: i64,
) -> Result<(), AccountError> {
    verify_login_mfa(conn, master_key, 1, otp, recovery_code, now)?;
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(sql)?;
    let res = (|| -> Result<(), AccountError> {
        secrets::delete_owner_secrets(conn, SecretOwnerType::AccountMfa, MFA_OWNER_ID)
            .map_err(|e| AccountError::SecretStore(e.to_string()))?;
        conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id = 1", [])
            .map_err(sql)?;
        conn.execute(
            "UPDATE users
             SET mfa_enabled = 0, mfa_enrolled_at = NULL, mfa_last_step = NULL, updated_at = ?1
             WHERE id = 1",
            params![now],
        )
        .map_err(sql)?;
        insert_audit(
            conn,
            "user",
            Some("1"),
            "account.mfa_disabled",
            Some("user"),
            Some("1"),
            None,
            "{}",
            now,
        )?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(sql)?;
            Ok(())
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

/// Reset TOTP MFA via local CLI (`--reset-mfa <user>`): disable MFA, delete
/// encrypted TOTP secrets, recovery codes, WebAuthn credentials, and trusted
/// MFA devices, revoke all active sessions, and record an audit entry atomically.
pub fn reset_mfa_cli(conn: &Connection, username: &str, now: i64) -> Result<usize, AccountError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(sql)?;
    let res = (|| -> Result<usize, AccountError> {
        let n = conn
            .execute(
                "UPDATE users
                 SET mfa_enabled = 0, mfa_enrolled_at = NULL, mfa_last_step = NULL, updated_at = ?1
                 WHERE id = 1 AND username = ?2",
                params![now, username.trim()],
            )
            .map_err(sql)?;
        if n == 0 {
            return Err(AccountError::NotFound);
        }
        secrets::delete_owner_secrets(conn, SecretOwnerType::AccountMfa, MFA_OWNER_ID)
            .map_err(|e| AccountError::SecretStore(e.to_string()))?;
        conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id = 1", [])
            .map_err(sql)?;
        conn.execute("DELETE FROM webauthn_credentials WHERE user_id = 1", [])
            .map_err(sql)?;
        delete_mfa_trusted_devices_for_user(conn, 1)?;
        let revoked = conn
            .execute("DELETE FROM sessions WHERE user_id = 1", [])
            .map_err(sql)?;
        insert_audit(
            conn,
            "cli",
            Some(username.trim()),
            "account.mfa_reset_cli",
            Some("user"),
            Some("1"),
            None,
            "{}",
            now,
        )?;
        Ok(revoked)
    })();
    match res {
        Ok(revoked) => {
            conn.execute_batch("COMMIT;").map_err(sql)?;
            Ok(revoked)
        }
        Err(e) => {
            crate::db::rollback_tx(conn);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- WebAuthn / Passkeys

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebauthnCredentialRecord {
    pub id: String,
    pub user_id: i64,
    pub credential_id: String,
    pub label: String,
    pub passkey_json: String,
    pub rp_id: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

pub fn insert_webauthn_credential(
    conn: &Connection,
    user_id: i64,
    credential_id: &str,
    label: &str,
    passkey_json: &str,
    rp_id: &str,
    now: i64,
) -> Result<WebauthnCredentialRecord, AccountError> {
    let trimmed_label = label.trim();
    let final_label = if trimmed_label.is_empty() {
        "Passkey"
    } else {
        trimmed_label
    };
    if final_label.chars().count() > 80 {
        return Err(AccountError::Db(
            "passkey label must be at most 80 characters".into(),
        ));
    }
    let id = new_token();
    conn.execute(
        "INSERT INTO webauthn_credentials (id, user_id, credential_id, label, passkey_json, rp_id, created_at, last_used_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
        params![id, user_id, credential_id, final_label, passkey_json, rp_id, now],
    )
    .map_err(sql)?;
    Ok(WebauthnCredentialRecord {
        id,
        user_id,
        credential_id: credential_id.to_string(),
        label: final_label.to_string(),
        passkey_json: passkey_json.to_string(),
        rp_id: rp_id.to_string(),
        created_at: now,
        last_used_at: None,
    })
}

pub fn list_webauthn_credentials(
    conn: &Connection,
    user_id: i64,
) -> Result<Vec<WebauthnCredentialRecord>, AccountError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, user_id, credential_id, label, passkey_json, rp_id, created_at, last_used_at
             FROM webauthn_credentials
             WHERE user_id = ?1
             ORDER BY created_at DESC",
        )
        .map_err(sql)?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            Ok(WebauthnCredentialRecord {
                id: r.get(0)?,
                user_id: r.get(1)?,
                credential_id: r.get(2)?,
                label: r.get(3)?,
                passkey_json: r.get(4)?,
                rp_id: r.get(5)?,
                created_at: r.get(6)?,
                last_used_at: r.get(7)?,
            })
        })
        .map_err(sql)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(sql)?);
    }
    Ok(out)
}

pub fn update_webauthn_credential_after_auth(
    conn: &Connection,
    credential_id: &str,
    passkey_json: &str,
    now: i64,
) -> Result<(), AccountError> {
    let affected = conn
        .execute(
            "UPDATE webauthn_credentials SET passkey_json = ?1, last_used_at = ?2
             WHERE credential_id = ?3",
            params![passkey_json, now, credential_id],
        )
        .map_err(sql)?;
    if affected == 0 {
        return Err(AccountError::NotFound);
    }
    Ok(())
}

pub fn delete_webauthn_credential(
    conn: &Connection,
    user_id: i64,
    id: &str,
) -> Result<bool, AccountError> {
    let affected = conn
        .execute(
            "DELETE FROM webauthn_credentials WHERE user_id = ?1 AND id = ?2",
            params![user_id, id],
        )
        .map_err(sql)?;
    Ok(affected > 0)
}

pub fn has_webauthn_credentials(conn: &Connection, user_id: i64) -> Result<bool, AccountError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .map_err(sql)?;
    Ok(count > 0)
}

/// Fixed lifetime of a trusted-device MFA bypass cookie (24 hours).
pub const MFA_REMEMBER_MS: i64 = 24 * 60 * 60 * 1000;

/// Store a hashed opaque trusted-device token after MFA verification succeeds.
pub fn insert_mfa_trusted_device(
    conn: &Connection,
    user_id: i64,
    token_hash: &[u8],
    now: i64,
    ttl_ms: i64,
) -> Result<(), AccountError> {
    conn.execute(
        "DELETE FROM mfa_trusted_devices WHERE expires_at <= ?1",
        params![now],
    )
    .map_err(sql)?;
    conn.execute(
        "INSERT INTO mfa_trusted_devices (token_hash, user_id, created_at, expires_at, last_used_at)
         VALUES (?1, ?2, ?3, ?4, ?3)",
        params![token_hash, user_id, now, now.saturating_add(ttl_ms)],
    )
    .map_err(sql)?;
    Ok(())
}

/// Atomically verify an unexpired trusted-device token and update `last_used_at`
/// without extending its fixed `expires_at` deadline.
pub fn verify_mfa_trusted_device(
    conn: &Connection,
    user_id: i64,
    token_hash: &[u8],
    now: i64,
) -> Result<bool, AccountError> {
    conn.execute(
        "DELETE FROM mfa_trusted_devices WHERE expires_at <= ?1",
        params![now],
    )
    .map_err(sql)?;
    let affected = conn
        .execute(
            "UPDATE mfa_trusted_devices
                SET last_used_at = ?3
              WHERE token_hash = ?1 AND user_id = ?2 AND expires_at > ?3",
            params![token_hash, user_id, now],
        )
        .map_err(sql)?;
    Ok(affected > 0)
}

/// Revoke all trusted-device MFA bypass tokens for a user.
pub fn delete_mfa_trusted_devices_for_user(
    conn: &Connection,
    user_id: i64,
) -> Result<usize, AccountError> {
    conn.execute(
        "DELETE FROM mfa_trusted_devices WHERE user_id = ?1",
        params![user_id],
    )
    .map_err(sql)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};

    fn temp_db(tag: &str) -> Db {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-accounts-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("test.db")).unwrap();
        migrate(&db, std::path::Path::new(""), std::path::Path::new(""), 1).unwrap();
        db
    }

    const NOW: i64 = 1_796_342_400_000;

    #[allow(clippy::too_many_arguments)]
    fn ins(
        conn: &Connection,
        th: &[u8],
        ch: &[u8],
        user_id: i64,
        now: i64,
        exp: i64,
        ip: Option<&str>,
        ua: Option<&str>,
    ) {
        insert_session(
            conn,
            &NewSession {
                token_hash: th,
                csrf_hash: ch,
                user_id,
                now,
                expires_at: exp,
                ip,
                user_agent: ua,
            },
        )
        .unwrap();
    }

    #[test]
    fn setup_once_then_closed() {
        let db = temp_db("setup");
        let conn = db.conn();
        assert_eq!(count_users(conn).unwrap(), 0);

        let hash = hash_password("strong-secret-123").unwrap();
        let u = create_user(conn, "operator", "Operator", &hash, NOW).unwrap();
        assert_eq!(u.id, 1);
        assert_eq!(u.username, "operator");
        assert_eq!(count_users(conn).unwrap(), 1);

        // second account is rejected
        let hash2 = hash_password("strong-secret-456").unwrap();
        let err = create_user(conn, "second", "Two", &hash2, NOW).unwrap_err();
        assert_eq!(err, AccountError::SetupClosed);
        assert_eq!(count_users(conn).unwrap(), 1);
    }

    #[test]
    fn username_and_password_policy() {
        assert!(valid_username("operator"));
        assert!(valid_username("a_b-c1"));
        assert!(!valid_username("ab")); // too short
        assert!(!valid_username("has space"));
        assert!(!valid_username("punct!"));
        assert!(valid_password("kobar-123456"));
        assert!(!valid_password("123456789012")); // common password rejected (F3a)
        assert!(!valid_password("12345678901"));
    }

    #[test]
    fn password_hash_verify() {
        let hash = hash_password("long-passphrase-123").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "long-passphrase-123"));
        assert!(!verify_password(&hash, "wrong"));
        assert!(!verify_password("not-a-hash", "anything"));
    }

    #[test]
    fn session_lookup_expiry_and_csrf() {
        let db = temp_db("session");
        let conn = db.conn();
        let hash = hash_password("strong-password-1").unwrap();
        let u = create_user(conn, "operator", "Op", &hash, NOW).unwrap();

        const IDLE: i64 = 1000;
        const ABS: i64 = 10_000_000;

        let token = new_token();
        let th = token_hash(&token);
        let csrf = new_token();
        let ch = token_hash(&csrf);
        insert_session(
            conn,
            &NewSession {
                token_hash: &th,
                csrf_hash: &ch,
                user_id: u.id,
                now: NOW,
                expires_at: NOW + IDLE,
                ip: Some("127.0.0.1"),
                user_agent: Some("ua"),
            },
        )
        .unwrap();

        // valid
        let auth = lookup_session(conn, &th, NOW + 500, IDLE, ABS)
            .unwrap()
            .unwrap();
        assert_eq!(auth.user_id, 1);
        assert_eq!(auth.csrf_hash, ch);

        // wrong token
        assert!(
            lookup_session(conn, &token_hash("wrong-token"), NOW + 500, IDLE, ABS)
                .unwrap()
                .is_none()
        );

        // list sessions
        let list = list_sessions(conn, 1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id_hash_hex, hex::encode(&th));

        // idle expired (last_seen = NOW+500; 2000ms > IDLE)
        assert!(
            lookup_session(conn, &th, NOW + 2500, IDLE, ABS)
                .unwrap()
                .is_none()
        );
        // rejected sessions are removed
        assert!(list_sessions(conn, 1).unwrap().is_empty());
    }

    #[test]
    fn session_absolute_expiry_rejected() {
        let db = temp_db("session-abs");
        let conn = db.conn();
        let hash = hash_password("strong-password-1").unwrap();
        let u = create_user(conn, "operator", "Op", &hash, NOW).unwrap();

        let th = token_hash(&new_token());
        ins(
            conn,
            &th,
            &token_hash("c"),
            u.id,
            NOW,
            NOW + 100,
            None,
            None,
        );

        // stays active but exceeds the absolute limit → rejected
        assert!(
            lookup_session(conn, &th, NOW + 1000, 10_000, 1000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn revoke_single_and_all_sessions() {
        let db = temp_db("cabut");
        let conn = db.conn();
        let hash = hash_password("strong-password-1").unwrap();
        let u = create_user(conn, "operator", "Op", &hash, NOW).unwrap();

        let mut ids = Vec::new();
        for i in 0..3 {
            let th = token_hash(&new_token());
            ins(
                conn,
                &th,
                &token_hash("c"),
                u.id,
                NOW + i,
                NOW + 10_000,
                None,
                None,
            );
            ids.push(hex::encode(&th));
        }
        assert_eq!(list_sessions(conn, 1).unwrap().len(), 3);

        assert!(delete_session(conn, 1, &ids[0]).unwrap());
        assert!(!delete_session(conn, 1, &ids[0]).unwrap());
        assert_eq!(list_sessions(conn, 1).unwrap().len(), 2);

        let keep = hex::decode(&ids[1]).unwrap();
        let removed = delete_all_sessions(conn, 1, Some(&keep)).unwrap();
        assert_eq!(removed, 1); // only ids[2]
        let remaining = list_sessions(conn, 1).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id_hash_hex, ids[1]);
    }

    #[test]
    fn rotate_csrf_and_purge_expired() {
        let db = temp_db("csrf");
        let conn = db.conn();
        let hash = hash_password("strong-password-1").unwrap();
        let u = create_user(conn, "operator", "Op", &hash, NOW).unwrap();

        let token = new_token();
        let th = token_hash(&token);
        ins(
            conn,
            &th,
            &token_hash("c1"),
            u.id,
            NOW,
            NOW + 100,
            None,
            None,
        );

        rotate_csrf(conn, &th, &token_hash("c2")).unwrap();
        let auth = lookup_session(conn, &th, NOW + 1, 600_000, 10_000_000)
            .unwrap()
            .unwrap();
        assert_eq!(auth.csrf_hash, token_hash("c2"));

        assert_eq!(purge_expired(conn, NOW + 700_000).unwrap(), 1);
        assert!(list_sessions(conn, 1).unwrap().is_empty());
    }

    #[test]
    fn audit_written() {
        let db = temp_db("audit");
        let conn = db.conn();
        insert_audit(
            conn,
            "system",
            None,
            "setup.complete",
            Some("user"),
            Some("1"),
            Some("127.0.0.1"),
            "{}",
            NOW,
        )
        .unwrap();
        let n = conn
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get::<_, i64>(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn valid_password_rejects_weak_and_common() {
        assert!(!valid_password("short123456")); // 11 char
        assert!(!valid_password("aaaaaaaaaaaa")); // identical characters
        assert!(!valid_password("Password1234")); // common (case-insensitive)
        assert!(!valid_password("123456789012")); // common
        assert!(valid_password("kobar-aspal-merah-2026"));
    }

    #[test]
    fn reset_password_cli_changes_hash_revokes_sessions_and_audits() {
        let db = temp_db("reset-cli");
        let conn = db.conn();
        let h1 = hash_password("old-strong-password").unwrap();
        let u = create_user(conn, "admin", "Admin", &h1, NOW).unwrap();
        let th = token_hash("session-1");
        let ch = token_hash("csrf-1");
        insert_session(
            conn,
            &NewSession {
                token_hash: &th,
                csrf_hash: &ch,
                user_id: u.id,
                now: NOW,
                expires_at: NOW + 1000,
                ip: None,
                user_agent: None,
            },
        )
        .unwrap();

        let h2 = hash_password("new-strong-password").unwrap();
        // wrong username → NotFound, sessions remain
        assert_eq!(
            reset_password_cli(conn, "not-admin", &h2, NOW + 10).unwrap_err(),
            AccountError::NotFound
        );
        assert_eq!(list_sessions(conn, u.id).unwrap().len(), 1);

        // correct username → sessions revoked, password changed, audit written
        let revoked = reset_password_cli(conn, "admin", &h2, NOW + 20).unwrap();
        assert_eq!(revoked, 1);
        assert!(list_sessions(conn, u.id).unwrap().is_empty());

        let (_, stored) = password_hash_for_username(conn, "admin").unwrap().unwrap();
        assert!(verify_password(&stored, "new-strong-password"));
        assert!(!verify_password(&stored, "old-strong-password"));

        let audit_n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE actor_type = 'cli' AND action = 'account.password_reset_cli'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_n, 1);
    }

    #[test]
    fn dashboard_oauth_config_and_identity_without_auto_provision() {
        let db = temp_db("dash-oauth");
        let conn = db.conn();

        // Without a local account → link rejected (no auto-provision)
        assert_eq!(
            link_oauth_identity(conn, 1, "https://idp.example", "sub-1", None, NOW).unwrap_err(),
            AccountError::NotFound
        );

        // Dashboard OAuth configuration
        let cfg = DashboardOauthConfig {
            enabled: true,
            issuer: Some("https://idp.example".into()),
            client_id: Some("studio-client".into()),
            scopes_json: r#"["openid","profile","email"]"#.into(),
            redirect_uri: Some("https://control.example/api/v1/auth/oauth/callback".into()),
            allow_email_link: false,
            allowed_domains_json: "[]".into(),
            updated_at: NOW,
        };
        upsert_dashboard_oauth_config(conn, &cfg, NOW).unwrap();
        let loaded = get_dashboard_oauth_config(conn).unwrap().unwrap();
        assert!(loaded.enabled);
        assert_eq!(loaded.issuer.as_deref(), Some("https://idp.example"));

        // Create a single account then link the identity
        let h = hash_password("kobar-secret-2026").unwrap();
        let u = create_user(conn, "admin", "Admin", &h, NOW).unwrap();
        let linked = link_oauth_identity(
            conn,
            u.id,
            "https://idp.example",
            "sub-1",
            Some("admin@example.com"),
            NOW + 5,
        )
        .unwrap();
        assert_eq!(linked.user_id, 1);
        assert_eq!(linked.subject, "sub-1");

        touch_oauth_login(conn, &linked.id, NOW + 20).unwrap();
        let found = find_oauth_identity(conn, "https://idp.example", "sub-1")
            .unwrap()
            .unwrap();
        assert_eq!(found.last_login_at, Some(NOW + 20));
        assert_eq!(list_oauth_identities(conn, 1).unwrap().len(), 1);

        // Unlink
        assert_eq!(unlink_oauth_identities(conn, 1).unwrap(), 1);
        assert!(
            find_oauth_identity(conn, "https://idp.example", "sub-1")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn totp_rfc6238_vectors_and_base32_roundtrip() {
        // RFC 6238 Appendix B SHA-1 test vectors (6 least-significant digits)
        let secret = b"12345678901234567890";
        assert_eq!(totp_code_at_ms(secret, 59_000), "287082");
        assert_eq!(totp_code_at_ms(secret, 1_111_111_109_000), "081804");
        assert_eq!(totp_code_at_ms(secret, 1_111_111_111_000), "050471");
        assert_eq!(totp_code_at_ms(secret, 1_234_567_890_000), "005924");
        assert_eq!(totp_code_at_ms(secret, 2_000_000_000_000), "279037");

        let encoded = base32_encode(secret);
        assert_eq!(encoded, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&encoded).unwrap(), secret);

        let uri = build_otpauth_uri("MCP Studio", "admin", &encoded);
        assert!(uri.starts_with("otpauth://totp/MCP%20Studio:admin?secret="));
        assert!(uri.contains("&issuer=MCP%20Studio&algorithm=SHA1&digits=6&period=30"));
    }

    #[test]
    fn mfa_enrollment_verify_anti_replay_recovery_and_reset_cli() {
        let db = temp_db("totp-mfa");
        let conn = db.conn();
        let master_key = secrets::generate_key();
        let h = hash_password("kobar-secret-2026").unwrap();
        let u = create_user(conn, "admin", "Admin", &h, NOW).unwrap();
        assert!(!u.mfa_enabled);

        // Start enrollment
        let start = start_mfa_enrollment(conn, &master_key, "MCP Studio", NOW).unwrap();
        let st = get_mfa_status(conn).unwrap();
        assert!(!st.enabled);
        assert!(st.pending);
        assert_eq!(st.recovery_codes_remaining, 0);

        // Invalid code fails enrollment
        assert_eq!(
            confirm_mfa_enrollment(conn, &master_key, "000000", NOW).unwrap_err(),
            AccountError::InvalidMfaCode
        );

        // Valid code confirms enrollment & issues 8 recovery codes
        let raw_secret = base32_decode(&start.secret_base32).unwrap();
        let step0_code = totp_code_at_ms(&raw_secret, NOW);
        let codes = confirm_mfa_enrollment(conn, &master_key, &step0_code, NOW).unwrap();
        assert_eq!(codes.len(), MFA_RECOVERY_CODE_COUNT);
        assert!(get_user(conn).unwrap().unwrap().mfa_enabled);

        // Secret is stored encrypted (no plaintext base32 or raw secret in DB)
        let raw_ct: Vec<u8> = conn
            .query_row(
                "SELECT ciphertext FROM secrets WHERE owner_type = 'account_mfa' AND name = 'totp_secret'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(raw_ct, raw_secret);

        // Replay of the same step code is rejected
        assert_eq!(
            verify_login_mfa(conn, &master_key, 1, Some(&step0_code), None, NOW).unwrap_err(),
            AccountError::InvalidMfaCode
        );

        // Next step (+30s) succeeds
        let next_ms = NOW + 30_000;
        let step1_code = totp_code_at_ms(&raw_secret, next_ms);
        assert_eq!(
            verify_login_mfa(conn, &master_key, 1, Some(&step1_code), None, next_ms).unwrap(),
            MfaVerifyOutcome::Totp
        );

        // Recovery code works once, second attempt fails
        assert_eq!(
            verify_login_mfa(conn, &master_key, 1, None, Some(&codes[0]), next_ms).unwrap(),
            MfaVerifyOutcome::RecoveryCode
        );
        assert_eq!(
            verify_login_mfa(conn, &master_key, 1, None, Some(&codes[0]), next_ms).unwrap_err(),
            AccountError::InvalidMfaCode
        );
        assert_eq!(
            get_mfa_status(conn).unwrap().recovery_codes_remaining,
            MFA_RECOVERY_CODE_COUNT - 1
        );

        // Create active session, passkey, and trusted device, then reset MFA via CLI
        ins(
            conn,
            &token_hash("s1"),
            &token_hash("c1"),
            1,
            next_ms,
            next_ms + 60_000,
            None,
            None,
        );
        insert_webauthn_credential(
            conn,
            1,
            "cred-reset-1",
            "Security Key",
            "{}",
            "localhost",
            next_ms,
        )
        .unwrap();
        let td_hash = token_hash("trusted-device-1");
        insert_mfa_trusted_device(conn, 1, &td_hash, next_ms, MFA_REMEMBER_MS).unwrap();
        assert!(has_webauthn_credentials(conn, 1).unwrap());
        assert!(verify_mfa_trusted_device(conn, 1, &td_hash, next_ms + 5).unwrap());
        assert_eq!(
            reset_mfa_cli(conn, "wrong-user", next_ms).unwrap_err(),
            AccountError::NotFound
        );
        let revoked = reset_mfa_cli(conn, "admin", next_ms + 10).unwrap();
        assert_eq!(revoked, 1);
        assert!(!get_user(conn).unwrap().unwrap().mfa_enabled);
        assert_eq!(get_mfa_status(conn).unwrap().recovery_codes_remaining, 0);
        assert!(
            !secrets::has_secret(
                conn,
                SecretOwnerType::AccountMfa,
                MFA_OWNER_ID,
                MFA_SECRET_NAME
            )
            .unwrap()
        );
        assert!(!has_webauthn_credentials(conn, 1).unwrap());
        assert!(!verify_mfa_trusted_device(conn, 1, &td_hash, next_ms + 15).unwrap());
        assert!(list_sessions(conn, 1).unwrap().is_empty());
    }

    #[test]
    fn sql_owned_distinguishes_user_exists_from_other_constraints() {
        let db = temp_db("sql_owned_constraints");
        let conn = db.conn();
        create_user(conn, "admin", "Admin", "hash-1", 100).unwrap();

        let pk_err = conn
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
                 VALUES (1, 'other', 'Other', 'hash-2', 101, 101)",
                [],
            )
            .map_err(sql_owned)
            .unwrap_err();
        assert_eq!(pk_err, AccountError::UserExists);

        let uniq_username_err = sql_owned(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(2067),
            Some("UNIQUE constraint failed: users.username".into()),
        ));
        assert_eq!(uniq_username_err, AccountError::UserExists);

        let check_err = conn
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
                 VALUES (2, 'second', 'Second', 'hash-3', 102, 102)",
                [],
            )
            .map_err(sql_owned)
            .unwrap_err();
        assert_eq!(check_err, AccountError::Db("constraint violation".into()));

        let not_null_err = conn
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
                 VALUES (1, 'nullname', NULL, 'hash-4', 103, 103)",
                [],
            )
            .map_err(sql_owned)
            .unwrap_err();
        assert_eq!(
            not_null_err,
            AccountError::Db("constraint violation".into())
        );
    }

    #[test]
    fn mfa_enrollment_fails_closed_on_corrupt_key_version() {
        let db = temp_db("mfa-corrupt-kv");
        let conn = db.conn();
        let master_key = secrets::generate_key();
        let h = hash_password("kobar-secret-2026").unwrap();
        create_user(conn, "admin", "Admin", &h, NOW).unwrap();

        // 1. Corrupt key_version rejects start_mfa_enrollment without storing a pending secret.
        conn.execute(
            "UPDATE app_meta SET value = 'corrupt' WHERE key = 'key_version'",
            [],
        )
        .unwrap();
        match start_mfa_enrollment(conn, &master_key, "MCP Studio", NOW) {
            Err(AccountError::SecretStore(msg)) => assert!(
                msg.contains("invalid app_meta.key_version value"),
                "unexpected error: {msg}"
            ),
            other => panic!("expected SecretStore error, got {other:?}"),
        }
        let st = get_mfa_status(conn).unwrap();
        assert!(!st.enabled);
        assert!(!st.pending);

        // 2. Restore valid key_version so start succeeds, then corrupt before confirm.
        conn.execute(
            "UPDATE app_meta SET value = '1' WHERE key = 'key_version'",
            [],
        )
        .unwrap();
        let start = start_mfa_enrollment(conn, &master_key, "MCP Studio", NOW).unwrap();
        let raw_secret = base32_decode(&start.secret_base32).unwrap();
        let valid_code = totp_code_at_ms(&raw_secret, NOW);

        conn.execute(
            "UPDATE app_meta SET value = '0' WHERE key = 'key_version'",
            [],
        )
        .unwrap();
        match confirm_mfa_enrollment(conn, &master_key, &valid_code, NOW) {
            Err(AccountError::SecretStore(msg)) => assert!(
                msg.contains("invalid app_meta.key_version value"),
                "unexpected error: {msg}"
            ),
            other => panic!("expected SecretStore error, got {other:?}"),
        }
        assert!(!get_user(conn).unwrap().unwrap().mfa_enabled);
        let st_after = get_mfa_status(conn).unwrap();
        assert!(!st_after.enabled);
        assert!(st_after.pending);
        assert_eq!(st_after.recovery_codes_remaining, 0);
    }
}

#[cfg(test)]
#[test]
fn webauthn_credential_crud_roundtrip() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-webauthn-cred-{}-{}",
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
    let conn = db.conn();
    let h = hash_password("strong-pass-2026").unwrap();
    create_user(conn, "admin", "Admin", &h, 1).unwrap();
    let uid = get_user(conn).unwrap().unwrap().id;

    assert!(!has_webauthn_credentials(conn, uid).unwrap());
    let rec = insert_webauthn_credential(conn, uid, "aabbcc", "My YubiKey", "{}", "localhost", 100)
        .unwrap();
    assert_eq!(rec.label, "My YubiKey");
    assert!(has_webauthn_credentials(conn, uid).unwrap());
    update_webauthn_credential_after_auth(conn, "aabbcc", "{\"c\":1}", 200).unwrap();
    let listed = list_webauthn_credentials(conn, uid).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].last_used_at, Some(200));
    assert_eq!(listed[0].passkey_json, "{\"c\":1}");
    assert!(delete_webauthn_credential(conn, uid, &rec.id).unwrap());
    assert_eq!(
        update_webauthn_credential_after_auth(conn, "aabbcc", "{\"c\":2}", 300).unwrap_err(),
        AccountError::NotFound
    );
    assert!(!has_webauthn_credentials(conn, uid).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
#[test]
fn mfa_trusted_device_roundtrip_and_expiry() {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-mfa-trusted-{}-{}",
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
    let conn = db.conn();
    let h = hash_password("strong-pass-2026").unwrap();
    create_user(conn, "admin", "Admin", &h, 1).unwrap();
    let uid = get_user(conn).unwrap().unwrap().id;

    let raw = new_token();
    let th = token_hash(&raw);
    let t0 = 1_000_000;
    insert_mfa_trusted_device(conn, uid, &th, t0, MFA_REMEMBER_MS).unwrap();
    assert!(verify_mfa_trusted_device(conn, uid, &th, t0 + 1_000).unwrap());
    assert!(!verify_mfa_trusted_device(conn, uid + 1, &th, t0 + 1_000).unwrap());
    // Fixed 24h expiry does not slide forward on reuse.
    assert!(!verify_mfa_trusted_device(conn, uid, &th, t0 + MFA_REMEMBER_MS).unwrap());

    let raw2 = new_token();
    let th2 = token_hash(&raw2);
    insert_mfa_trusted_device(conn, uid, &th2, t0, MFA_REMEMBER_MS).unwrap();
    assert_eq!(delete_mfa_trusted_devices_for_user(conn, uid).unwrap(), 1);
    assert!(!verify_mfa_trusted_device(conn, uid, &th2, t0 + 1_000).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}
