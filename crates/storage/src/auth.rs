//! Auth workspace (F3c): bearer token (T-3.4) + konfigurasi OAuth resource
//! server (T-3.5/T-3.11).
//!
//! Token disimpan sebagai `SHA-256(token + pepper)` + `prefix`; token mentah
//! tidak pernah tersimpan. Scope divalidasi terhadap allowlist tetap — tidak
//! ada wildcard tersembunyi dan tidak ada scope admin untuk token workspace.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;
use crate::tickets::new_id;

/// Scope yang sah untuk token workspace (accounts-auth.md §Bearer).
pub const ALLOWED_SCOPES: &[&str] = &[
    "tools:read",
    "tools:write",
    "tickets:read",
    "tickets:write",
    "queue:read",
    "metrics:read",
];

#[derive(Debug)]
pub enum AuthError {
    Db(DbError),
    InvalidScope(String),
    TokenNotFound,
    TokenExpired,
    TokenRevoked,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Db(e) => write!(f, "{e}"),
            AuthError::InvalidScope(s) => write!(f, "scope tidak dikenal: {s}"),
            AuthError::TokenNotFound => write!(f, "token tidak ditemukan"),
            AuthError::TokenExpired => write!(f, "token kedaluwarsa"),
            AuthError::TokenRevoked => write!(f, "token sudah dicabut"),
        }
    }
}

impl From<DbError> for AuthError {
    fn from(e: DbError) -> Self {
        AuthError::Db(e)
    }
}

fn from_db(e: rusqlite::Error) -> AuthError {
    AuthError::Db(crate::db::map_sql_err(e, "auth"))
}

/// `SHA-256(token + pepper)` — pepper mencegah precomputation terhadap token
/// acak dan tidak disimpan bersama token.
pub fn hash_token(raw: &str, pepper: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    h.update(pepper);
    h.finalize().to_vec()
}

/// Turunkan pepper khusus token dari master key (domain separation; master key
/// tidak pernah dipakai langsung untuk hashing token).
pub fn derive_pepper(master_key: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(master_key);
    h.update(b"mcp-studio:token-pepper:v1");
    h.finalize().to_vec()
}

/// Buat (plaintext, prefix). Plaintext hanya dikembalikan sekali.
pub fn generate_token() -> (String, String) {
    use rand::RngCore;
    let mut bytes = [0u8; 20];
    rand::rng().fill_bytes(&mut bytes);
    let body = hex::encode(bytes);
    let prefix = format!("mcs_{}", &body[..8]);
    let plaintext = format!("{prefix}_{}", &body[8..]);
    (plaintext, prefix)
}

/// Validasi + dedupe scope; error bila ada scope tidak dikenal.
pub fn normalize_scopes(scopes: &[String]) -> Result<Vec<String>, AuthError> {
    let mut out: Vec<String> = Vec::new();
    for s in scopes {
        let s = s.trim();
        if !ALLOWED_SCOPES.contains(&s) {
            return Err(AuthError::InvalidScope(s.to_string()));
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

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
    /// Plaintext; hanya boleh muncul di response pembuatan/rotasi.
    pub plaintext: String,
}

#[derive(Debug, Clone)]
pub struct TokenPrincipal {
    pub token_id: String,
    pub workspace_id: String,
    pub prefix: String,
    pub scopes: Vec<String>,
}

fn scopes_json(scopes: &[String]) -> String {
    serde_json::to_string(scopes).unwrap_or_else(|_| "[]".to_string())
}

fn scopes_parse(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

/// True bila `scope` dimiliki principal (`tools:write` tidak otomatis
/// menyiratkan `tools:read`; scope dinyatakan eksplisit).
pub fn has_scope(scopes: &[String], scope: &str) -> bool {
    scopes.iter().any(|s| s == scope)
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

/// Rotasi: cabut token lama + buat token baru dengan scope/expiry sama, dalam
/// satu transaksi agar tidak ada token hilang di antaranya.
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
            // Rollback best-effort: transaksi auto-abort bila pernyataan gagal;
            // kegagalan rollback kedua tidak menambah informasi.
            let _ = conn.execute_batch("ROLLBACK;");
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

/// Mode auth workspace (`bearer`/`oauth`/`none`); None bila workspace tidak ada.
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
            pkce_required, jwks_cache_ttl_ms, introspection, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(workspace_id) DO UPDATE SET
            issuer = excluded.issuer,
            client_id = excluded.client_id,
            scopes_json = excluded.scopes_json,
            audience = excluded.audience,
            resource = excluded.resource,
            pkce_required = excluded.pkce_required,
            jwks_cache_ttl_ms = excluded.jwks_cache_ttl_ms,
            introspection = excluded.introspection,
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
                pkce_required, jwks_cache_ttl_ms, introspection, updated_at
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
                updated_at: r.get(9)?,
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

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const PEPPER: &[u8] = b"test-pepper";

    fn conn() -> (std::path::PathBuf, Connection) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-auth-{}-{}",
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
        (dir, rusqlite::Connection::open(&db_path).unwrap())
    }

    fn dev_ws() -> &'static str {
        crate::tickets::DEFAULT_WORKSPACE
    }

    #[test]
    fn token_buat_pakai_cabut() {
        let (dir, c) = conn();
        let scopes = vec!["tools:read".to_string(), "tickets:write".to_string()];
        let created = create_token(&c, dev_ws(), &scopes, None, 100, PEPPER).unwrap();
        assert!(created.plaintext.starts_with("mcs_"));
        assert!(created.token.prefix.starts_with("mcs_"));

        let p = verify_token(&c, &created.plaintext, 200, PEPPER).unwrap();
        assert_eq!(p.token_id, created.token.id);
        assert_eq!(p.scopes, scopes);

        // token palsu ditolak
        assert!(matches!(
            verify_token(&c, "mcs_palsu_tidak-ada", 200, PEPPER),
            Err(AuthError::TokenNotFound)
        ));

        assert!(revoke_token(&c, &created.token.id, 300).unwrap());
        assert!(matches!(
            verify_token(&c, &created.plaintext, 400, PEPPER),
            Err(AuthError::TokenRevoked)
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn token_kedaluwarsa_ditolak() {
        let (dir, c) = conn();
        let created = create_token(
            &c,
            dev_ws(),
            &["tools:read".to_string()],
            Some(500),
            100,
            PEPPER,
        )
        .unwrap();
        assert!(matches!(
            verify_token(&c, &created.plaintext, 600, PEPPER),
            Err(AuthError::TokenExpired)
        ));
        assert!(verify_token(&c, &created.plaintext, 400, PEPPER).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scope_tidak_dikenal_ditolak() {
        let (dir, c) = conn();
        let err = create_token(&c, dev_ws(), &["admin".to_string()], None, 1, PEPPER).unwrap_err();
        assert!(matches!(err, AuthError::InvalidScope(_)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotasi_mencabut_lama_membuat_baru() {
        let (dir, c) = conn();
        let created =
            create_token(&c, dev_ws(), &["tools:read".to_string()], None, 100, PEPPER).unwrap();
        let rotated = rotate_token(&c, &created.token.id, 200, PEPPER).unwrap();
        assert_ne!(rotated.plaintext, created.plaintext);
        assert!(verify_token(&c, &created.plaintext, 200, PEPPER).is_err());
        assert!(verify_token(&c, &rotated.plaintext, 200, PEPPER).is_ok());
        // scope ikut terbawa
        assert_eq!(rotated.token.scopes, vec!["tools:read".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn list_dan_purge() {
        let (dir, c) = conn();
        create_token(&c, dev_ws(), &[], Some(10), 1, PEPPER).unwrap();
        create_token(&c, dev_ws(), &[], None, 2, PEPPER).unwrap();
        assert_eq!(list_tokens(&c, dev_ws()).unwrap().len(), 2);
        assert_eq!(purge_expired_tokens(&c, 100).unwrap(), 1);
        assert_eq!(list_tokens(&c, dev_ws()).unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn oauth_config_upsert_get_delete() {
        let (dir, c) = conn();
        let cfg = OAuthConfig {
            workspace_id: dev_ws().to_string(),
            issuer: "https://idp.example".to_string(),
            client_id: Some("client-1".to_string()),
            scopes: vec!["tools:read".to_string()],
            audience: Some("mcp-studio".to_string()),
            resource: Some("http://127.0.0.1:9845".to_string()),
            pkce_required: true,
            jwks_cache_ttl_ms: 600_000,
            introspection: false,
            updated_at: 0,
        };
        upsert_oauth_config(&c, &cfg, 5).unwrap();
        let got = get_oauth_config(&c, dev_ws()).unwrap().unwrap();
        assert_eq!(got.issuer, "https://idp.example");
        assert!(got.pkce_required);
        assert_eq!(got.scopes, vec!["tools:read".to_string()]);

        // upsert menimpa
        let mut cfg2 = cfg.clone();
        cfg2.issuer = "https://idp2.example".to_string();
        upsert_oauth_config(&c, &cfg2, 6).unwrap();
        assert_eq!(
            get_oauth_config(&c, dev_ws()).unwrap().unwrap().issuer,
            "https://idp2.example"
        );

        assert!(delete_oauth_config(&c, dev_ws()).unwrap());
        assert!(get_oauth_config(&c, dev_ws()).unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn workspace_auth_mode_dibaca() {
        let (dir, c) = conn();
        assert_eq!(
            workspace_auth_mode(&c, dev_ws()).unwrap().as_deref(),
            Some("none")
        );
        assert!(workspace_auth_mode(&c, "tidak-ada").unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
