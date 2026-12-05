//! Akun dashboard & sesi control plane (F4a: T-4.1, T-4.2).
//!
//! Aturan kunci (docs/data-model.md §5.2, docs/control-plane-api.md §3–§4):
//! - `users` hanya satu baris (single-user); setup menutup permanen setelahnya.
//! - Password disimpan sebagai Argon2id lengkap (parameter ikut di hash).
//! - Sesi dashboard memakai token **opaque**; DB hanya menyimpan hash
//!   (SHA-256). Token mentah hanya ada di cookie.
//! - Token CSRF per-sesi; DB menyimpan hash, nilai mentah dikirim sekali.
//! - Audit mutasi ditulis ke `audit_log` tanpa secret.

use argon2::Argon2;
use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

/// Panjang token acak (byte) sebelum di-hex; 32 byte = 256 bit.
pub const TOKEN_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: String,
}

/// Konteks sesi valid hasil `lookup_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuth {
    pub user_id: i64,
    /// Hash CSRF per-sesi (dibandingkan dengan hash header `X-CSRF-Token`).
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
    NotFound,
    Hash,
    Db(String),
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountError::SetupClosed => write!(f, "setup sudah selesai"),
            AccountError::UserExists => write!(f, "akun sudah ada"),
            AccountError::InvalidUsername => write!(f, "username tidak valid"),
            AccountError::WeakPassword => write!(f, "password terlalu lemah"),
            AccountError::InvalidCredentials => write!(f, "kredensial tidak valid"),
            AccountError::NotFound => write!(f, "tidak ditemukan"),
            AccountError::Hash => write!(f, "hash password gagal"),
            AccountError::Db(m) => write!(f, "database gagal: {m}"),
        }
    }
}

fn sql(e: rusqlite::Error) -> AccountError {
    AccountError::Db(crate::db::map_sql_err(e, "").to_string())
}

fn sql_owned(e: rusqlite::Error) -> AccountError {
    match crate::db::map_sql_err(e, "") {
        crate::db::DbError::Constraint => AccountError::UserExists,
        other => AccountError::Db(other.to_string()),
    }
}

/// Username: 3–32 karakter, alfanumerik/`_`/`-`.
pub fn valid_username(username: &str) -> bool {
    let n = username.len();
    (3..=32).contains(&n)
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Panjang password minimum 12 (`features/accounts-auth.md`) + tolak password
/// umum/lemah (F3a: T-3.1/T-3.3).
pub fn valid_password(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    if !(12..=1024).contains(&chars.len()) {
        return false;
    }
    // Tolak seluruh karakter identik (mis. "aaaaaaaaaaaa")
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

/// Hash password Argon2id. Panggil dari `spawn_blocking` di jalur async.
pub fn hash_password(password: &str) -> Result<String, AccountError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| AccountError::Hash)
}

/// Verifikasi password terhadap hash Argon2id tersimpan.
pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Hash dummy (Argon2id) untuk menyamakan biaya verifikasi saat username tidak
/// ditemukan — mencegah enumerasi akun lewat timing pada jalur login.
pub fn dummy_password_hash() -> &'static str {
    use std::sync::OnceLock;
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("mcp-studio-timing-equalizer").unwrap_or_else(|_| String::new())
    })
}

/// Token acak (hex). Simpan hanya hash-nya (lihat `token_hash`).
pub fn new_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    hex::encode(bytes)
}

/// ID acak pendek untuk audit/identitas.
pub fn new_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    hex::encode(bytes)
}

/// Hash token sesi/CSRF (SHA-256) untuk disimpan di DB.
pub fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub fn count_users(conn: &Connection) -> Result<i64, AccountError> {
    conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .map_err(sql)
}

/// Buat akun tunggal. Gagal bila akun sudah ada (setup tertutup permanen).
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
    })
}

pub fn get_user(conn: &Connection) -> Result<Option<User>, AccountError> {
    conn.query_row(
        "SELECT id, username, display_name FROM users WHERE id = 1",
        [],
        |r| {
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                display_name: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(sql)
}

/// Hash password akun (id=1) bila ada — untuk verifikasi login.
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

/// Reset password lewat CLI lokal (T-3.3): ubah hash, cabut seluruh sesi aktif,
/// dan catat di audit_log secara atomik.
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
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Parameter sesi baru (dibundel agar signature tetap ringkas).
pub struct NewSession<'a> {
    pub token_hash: &'a [u8],
    pub csrf_hash: &'a [u8],
    pub user_id: i64,
    pub now: i64,
    pub expires_at: i64,
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// Simpan sesi baru (hash token + hash CSRF).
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

/// Validasi sesi: tolak bila lewat idle (`idle_ms`) atau absolute
/// (`absolute_ms` dari `created_at`); sesi aktif memperpanjang `last_seen`.
/// Sesi yang ditolak langsung dihapus. None bila tidak ada/kedaluwarsa.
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

/// Ganti hash CSRF sesi (rotasi) — dipakai `/auth/me` dan login.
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

/// Cabut satu sesi milik user. true bila ada yang dihapus.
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

/// Cabut semua sesi user, kecuali (opsional) sesi saat ini.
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

/// Hapus sesi kedaluwarsa.
pub fn purge_expired(conn: &Connection, now: i64) -> Result<usize, AccountError> {
    let n = conn
        .execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])
        .map_err(sql)?;
    Ok(n)
}

// Argumen banyak karena pemetaan 1:1 ke kolom `audit_log`; membungkusnya jadi
// struct hanya menambah indirection tanpa manfaat.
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
    /// Cursor opaque berbentuk `<created_at>:<id>` untuk paginasi stabil.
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

/// Baca log audit dengan filter opsional (`action`, `workspace_id`) dan paginasi
/// cursor (terbaru dulu).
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

/// Tautkan `(issuer, subject)` ke akun tunggal yang sudah ada (id=1).
/// Tidak pernah membuat akun baru; menolak bila akun belum ada.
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
    fn setup_sekali_lalu_tertutup() {
        let db = temp_db("setup");
        let conn = db.conn();
        assert_eq!(count_users(conn).unwrap(), 0);

        let hash = hash_password("rahasia-kuat-123").unwrap();
        let u = create_user(conn, "operator", "Operator", &hash, NOW).unwrap();
        assert_eq!(u.id, 1);
        assert_eq!(u.username, "operator");
        assert_eq!(count_users(conn).unwrap(), 1);

        // akun kedua ditolak
        let hash2 = hash_password("rahasia-kuat-456").unwrap();
        let err = create_user(conn, "kedua", "Dua", &hash2, NOW).unwrap_err();
        assert_eq!(err, AccountError::SetupClosed);
        assert_eq!(count_users(conn).unwrap(), 1);
    }

    #[test]
    fn username_dan_password_policy() {
        assert!(valid_username("operator"));
        assert!(valid_username("a_b-c1"));
        assert!(!valid_username("ab")); // terlalu pendek
        assert!(!valid_username("spasi ada"));
        assert!(!valid_username("tanda!"));
        assert!(valid_password("kobar-123456"));
        assert!(!valid_password("123456789012")); // sandi umum ditolak (F3a)
        assert!(!valid_password("12345678901"));
    }

    #[test]
    fn password_hash_verify() {
        let hash = hash_password("kata-sandi-panjang").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "kata-sandi-panjang"));
        assert!(!verify_password(&hash, "salah"));
        assert!(!verify_password("bukan-hash", "apa-pun"));
    }

    #[test]
    fn sesi_lookup_expiry_dan_csrf() {
        let db = temp_db("sesi");
        let conn = db.conn();
        let hash = hash_password("password-kuat-1").unwrap();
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

        // token salah
        assert!(
            lookup_session(conn, &token_hash("token-salah"), NOW + 500, IDLE, ABS)
                .unwrap()
                .is_none()
        );

        // daftar sesi
        let list = list_sessions(conn, 1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id_hash_hex, hex::encode(&th));

        // idle kedaluwarsa (last_seen = NOW+500; 2000ms > IDLE)
        assert!(
            lookup_session(conn, &th, NOW + 2500, IDLE, ABS)
                .unwrap()
                .is_none()
        );
        // sesi yang ditolak dihapus
        assert!(list_sessions(conn, 1).unwrap().is_empty());
    }

    #[test]
    fn sesi_absolute_expiry_ditolak() {
        let db = temp_db("sesi-abs");
        let conn = db.conn();
        let hash = hash_password("password-kuat-1").unwrap();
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

        // aktif terus tapi melewati batas absolute → ditolak
        assert!(
            lookup_session(conn, &th, NOW + 1000, 10_000, 1000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn cabut_sesi_satu_dan_semua() {
        let db = temp_db("cabut");
        let conn = db.conn();
        let hash = hash_password("password-kuat-1").unwrap();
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
        assert_eq!(removed, 1); // hanya ids[2]
        let remaining = list_sessions(conn, 1).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id_hash_hex, ids[1]);
    }

    #[test]
    fn rotate_csrf_dan_purge_expired() {
        let db = temp_db("csrf");
        let conn = db.conn();
        let hash = hash_password("password-kuat-1").unwrap();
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
    fn audit_tertulis() {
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
    fn valid_password_menolak_lemah_dan_umum() {
        assert!(!valid_password("short123456")); // 11 char
        assert!(!valid_password("aaaaaaaaaaaa")); // karakter identik
        assert!(!valid_password("Password1234")); // umum (case-insensitive)
        assert!(!valid_password("123456789012")); // umum
        assert!(valid_password("kobar-aspal-merah-2026"));
    }

    #[test]
    fn reset_password_cli_ubah_hash_cabut_sesi_dan_audit() {
        let db = temp_db("reset-cli");
        let conn = db.conn();
        let h1 = hash_password("sandi-lama-yang-kuat").unwrap();
        let u = create_user(conn, "admin", "Admin", &h1, NOW).unwrap();
        let th = token_hash("sesi-1");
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

        let h2 = hash_password("sandi-baru-yang-kuat").unwrap();
        // username salah → NotFound, sesi tetap
        assert_eq!(
            reset_password_cli(conn, "bukan-admin", &h2, NOW + 10).unwrap_err(),
            AccountError::NotFound
        );
        assert_eq!(list_sessions(conn, u.id).unwrap().len(), 1);

        // username benar → sesi tercabut, password berubah, audit tertulis
        let revoked = reset_password_cli(conn, "admin", &h2, NOW + 20).unwrap();
        assert_eq!(revoked, 1);
        assert!(list_sessions(conn, u.id).unwrap().is_empty());

        let (_, stored) = password_hash_for_username(conn, "admin").unwrap().unwrap();
        assert!(verify_password(&stored, "sandi-baru-yang-kuat"));
        assert!(!verify_password(&stored, "sandi-lama-yang-kuat"));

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
    fn dashboard_oauth_config_dan_identitas_tanpa_auto_provision() {
        let db = temp_db("dash-oauth");
        let conn = db.conn();

        // Tanpa akun lokal → link ditolak (tidak ada auto-provision)
        assert_eq!(
            link_oauth_identity(conn, 1, "https://idp.example", "sub-1", None, NOW).unwrap_err(),
            AccountError::NotFound
        );

        // Konfigurasi OAuth dashboard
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

        // Buat akun tunggal lalu tautkan identitas
        let h = hash_password("kobar-rahasia-2026").unwrap();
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

        // Lepas tautan
        assert_eq!(unlink_oauth_identities(conn, 1).unwrap(), 1);
        assert!(
            find_oauth_identity(conn, "https://idp.example", "sub-1")
                .unwrap()
                .is_none()
        );
    }
}
