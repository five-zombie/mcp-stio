//! Secret service (T-0.6): master key di luar SQLite + AEAD XChaCha20-Poly1305.
//!
//! Urutan resolusi master key (docs/data-model.md, D15):
//!   1. env MCP_STUDIO_MASTER_KEY  (hex 64 = 32 byte; dibaca pemanggil dan
//!      diteruskan sebagai parameter agar mudah dites)
//!   2. file `<data_dir>/master.key` (hex 64; wajib mode 0600; dibuat bila belum ada)
//!
//!   (OS keyring: backlog, ditambahkan tanpa mengubah API modul ini)
//!
//! Format blob terenkripsi: "v1" || nonce(24) || ciphertext||tag(16)
//! AAD: "owner_type:owner_id:name" — disusun pemanggil, bukan di sini.

use std::fs::OpenOptions;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const BLOB_HEADER: &[u8] = b"v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Env,
    File,
    Created,
}

impl KeySource {
    pub fn label(self) -> &'static str {
        match self {
            KeySource::Env => "env",
            KeySource::File => "file",
            KeySource::Created => "file(created)",
        }
    }
}

pub struct MasterKey {
    /// Key di-nolkan saat drop (tidak menghapus swap/copy lain — batas compiler).
    pub key: Zeroizing<[u8; KEY_LEN]>,
    pub source: KeySource,
    /// Versi format enkripsi; naik saat rotasi format/kunci (docs: key_version).
    pub version: u32,
    pub path: Option<std::path::PathBuf>,
}

#[derive(Debug)]
pub enum ResolveError {
    KeyFileInvalid,
    KeyFileMode,
    Io(std::io::Error),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::KeyFileInvalid => write!(f, "master key tidak valid"),
            ResolveError::KeyFileMode => write!(f, "permission file master key terlalu longgar"),
            ResolveError::Io(e) => write!(f, "I/O gagal: {e}"),
        }
    }
}

/// Debug manual: key material TIDAK PERNAH tampil (threat model T3).
impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey")
            .field("source", &self.source)
            .field("version", &self.version)
            .field("path", &self.path)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Resolusi master key; membuat file 0600 bila belum ada.
pub fn resolve_master_key(
    data_dir: &Path,
    env_master_key: Option<&str>,
) -> Result<MasterKey, ResolveError> {
    // 1. env
    if let Some(hex_key) = env_master_key
        && !hex_key.is_empty()
    {
        let key = parse_hex_key(hex_key)?;
        return Ok(MasterKey {
            key: Zeroizing::new(key),
            source: KeySource::Env,
            version: 1,
            path: None,
        });
    }

    // 2. file
    let path = data_dir.join("master.key");
    if path.exists() {
        let mode = file_mode(&path)?;
        if mode != 0o600 {
            return Err(ResolveError::KeyFileMode);
        }
        let raw = std::fs::read(&path).map_err(ResolveError::Io)?;
        let trimmed = String::from_utf8_lossy(&raw);
        let key = parse_hex_key(trimmed.trim())?;
        return Ok(MasterKey {
            key: Zeroizing::new(key),
            source: KeySource::File,
            version: 1,
            path: Some(path),
        });
    }

    // 3. buat baru
    let mut key = [0u8; KEY_LEN];
    rand::rng().fill_bytes(&mut key);
    let hex_key = hex::encode(key);
    let content = format!("{hex_key}\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()))
            .map_err(ResolveError::Io)?;
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()))
            .map_err(ResolveError::Io)?;
    }

    Ok(MasterKey {
        key: Zeroizing::new(key),
        source: KeySource::Created,
        version: 1,
        path: Some(path),
    })
}

fn file_mode(path: &Path) -> Result<u32, ResolveError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let md = std::fs::metadata(path).map_err(ResolveError::Io)?;
        Ok(md.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(0o600) // Windows: ACL, bukan mode posix — cek penuh di F3
    }
}

fn parse_hex_key(s: &str) -> Result<[u8; KEY_LEN], ResolveError> {
    if s.len() != KEY_LEN * 2 {
        return Err(ResolveError::KeyFileInvalid);
    }
    let bytes = hex::decode(s).map_err(|_| ResolveError::KeyFileInvalid)?;
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Enkripsi: keluaran = "v1" || nonce || ct||tag. AAD mengikat blob ke owner.
pub fn encrypt(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let cipher = XChaCha20Poly1305::new(key.into());
    // Aead::encrypt untuk backend in-memory tidak punya jalur gagal selain bug
    // internal; tetap kembalikan Result agar kode produksi bebas `expect`.
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError)?;

    let mut out = Vec::with_capacity(BLOB_HEADER.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(BLOB_HEADER);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Dekripsi balik; error bila header/nonce/tag/AAD tidak cocok.
pub fn decrypt(key: &[u8; KEY_LEN], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < BLOB_HEADER.len() + NONCE_LEN + TAG_LEN {
        return Err(CryptoError);
    }
    if &blob[0..BLOB_HEADER.len()] != BLOB_HEADER {
        return Err(CryptoError);
    }

    let nonce = XNonce::from_slice(&blob[BLOB_HEADER.len()..BLOB_HEADER.len() + NONCE_LEN]);
    let ct_off = BLOB_HEADER.len() + NONCE_LEN;

    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob[ct_off..],
                aad,
            },
        )
        .map_err(|_| CryptoError)
}

#[derive(Debug, PartialEq, Eq)]
pub struct CryptoError;

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "operasi kripto secret gagal")
    }
}

/// Susun AAD standar: "owner_type:owner_id:name".
pub fn build_aad(owner_type: &str, owner_id: &str, name: &str) -> String {
    format!("{owner_type}:{owner_id}:{name}")
}

/// Generate random 32-byte master key.
pub fn generate_key() -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    rand::rng().fill_bytes(&mut key);
    Zeroizing::new(key)
}

impl MasterKey {
    /// Master key in-memory untuk pengujian.
    pub fn ephemeral(key: [u8; KEY_LEN], version: u32) -> Self {
        MasterKey {
            key: Zeroizing::new(key),
            source: KeySource::Env,
            version,
            path: None,
        }
    }
}

/// Tulis master key baru secara atomik ke `<data_dir>/master.key` (mode 0600).
pub fn write_master_key_file(
    data_dir: &Path,
    key: &[u8; KEY_LEN],
) -> Result<std::path::PathBuf, ResolveError> {
    let path = data_dir.join("master.key");
    let tmp = data_dir.join(format!("master.key.tmp.{}", std::process::id()));
    let content = format!("{}\n", hex::encode(key));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, content.as_bytes())?;
                f.sync_all()
            })
            .map_err(ResolveError::Io)?;
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, content.as_bytes())?;
                f.sync_all()
            })
            .map_err(ResolveError::Io)?;
    }

    std::fs::rename(&tmp, &path).map_err(ResolveError::Io)?;
    Ok(path)
}

// ---------------------------------------------------------------- SQLite secrets store (T-3.12)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretOwnerType {
    DashboardOauth,
    WorkspaceOauth,
    UpstreamConnection,
    Tunnel,
}

impl SecretOwnerType {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretOwnerType::DashboardOauth => "dashboard_oauth",
            SecretOwnerType::WorkspaceOauth => "workspace_oauth",
            SecretOwnerType::UpstreamConnection => "upstream_connection",
            SecretOwnerType::Tunnel => "tunnel",
        }
    }
}

/// Metadata secret — tidak pernah memuat plaintext atau ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMeta {
    pub id: String,
    pub owner_type: String,
    pub owner_id: String,
    pub name: String,
    pub key_version: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SecretStoreError {
    Crypto,
    Db(String),
}

impl std::fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretStoreError::Crypto => write!(f, "enkripsi/dekripsi secret gagal"),
            SecretStoreError::Db(m) => write!(f, "database secret gagal: {m}"),
        }
    }
}

fn map_db(e: rusqlite::Error) -> SecretStoreError {
    SecretStoreError::Db(crate::db::map_sql_err(e, "secrets").to_string())
}

fn encrypt_split(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), SecretStoreError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SecretStoreError::Crypto)?;
    Ok((nonce.to_vec(), ct))
}

fn decrypt_split(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
    if nonce.len() != NONCE_LEN || ciphertext.len() < TAG_LEN {
        return Err(SecretStoreError::Crypto);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| SecretStoreError::Crypto)?;
    Ok(Zeroizing::new(pt))
}

pub fn current_key_version(conn: &rusqlite::Connection) -> Result<u32, SecretStoreError> {
    use rusqlite::OptionalExtension;
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM app_meta WHERE key = 'key_version'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_db)?;
    Ok(raw.and_then(|s| s.parse::<u32>().ok()).unwrap_or(1))
}

/// Simpan / timpa secret terenkripsi (AAD = `owner_type:owner_id:name`).
#[allow(clippy::too_many_arguments)]
pub fn put_secret(
    conn: &rusqlite::Connection,
    key: &[u8; KEY_LEN],
    key_version: u32,
    owner_type: SecretOwnerType,
    owner_id: &str,
    name: &str,
    plaintext: &[u8],
    now: i64,
) -> Result<String, SecretStoreError> {
    let aad = build_aad(owner_type.as_str(), owner_id, name);
    let (nonce, ciphertext) = encrypt_split(key, aad.as_bytes(), plaintext)?;
    let id = crate::accounts::new_id();
    conn.execute(
        "INSERT INTO secrets (id, owner_type, owner_id, name, nonce, ciphertext, key_version, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
         ON CONFLICT(owner_type, owner_id, name) DO UPDATE SET
           nonce       = excluded.nonce,
           ciphertext  = excluded.ciphertext,
           key_version = excluded.key_version,
           updated_at  = excluded.updated_at",
        rusqlite::params![
            id,
            owner_type.as_str(),
            owner_id,
            name,
            nonce,
            ciphertext,
            i64::from(key_version),
            now,
        ],
    )
    .map_err(map_db)?;
    Ok(id)
}

/// Baca & dekripsi secret. Mengembalikan None bila tidak ada.
pub fn get_secret(
    conn: &rusqlite::Connection,
    key: &[u8; KEY_LEN],
    owner_type: SecretOwnerType,
    owner_id: &str,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
    use rusqlite::OptionalExtension;
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT nonce, ciphertext FROM secrets
              WHERE owner_type = ?1 AND owner_id = ?2 AND name = ?3",
            rusqlite::params![owner_type.as_str(), owner_id, name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_db)?;
    let Some((nonce, ciphertext)) = row else {
        return Ok(None);
    };
    let aad = build_aad(owner_type.as_str(), owner_id, name);
    decrypt_split(key, aad.as_bytes(), &nonce, &ciphertext).map(Some)
}

pub fn has_secret(
    conn: &rusqlite::Connection,
    owner_type: SecretOwnerType,
    owner_id: &str,
    name: &str,
) -> Result<bool, SecretStoreError> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM secrets WHERE owner_type = ?1 AND owner_id = ?2 AND name = ?3",
            rusqlite::params![owner_type.as_str(), owner_id, name],
            |r| r.get(0),
        )
        .map_err(map_db)?;
    Ok(n > 0)
}

pub fn list_secret_meta(
    conn: &rusqlite::Connection,
    owner_type: SecretOwnerType,
    owner_id: &str,
) -> Result<Vec<SecretMeta>, SecretStoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, owner_type, owner_id, name, key_version, created_at, updated_at
               FROM secrets
              WHERE owner_type = ?1 AND owner_id = ?2
              ORDER BY name ASC",
        )
        .map_err(map_db)?;
    let rows = stmt
        .query_map(rusqlite::params![owner_type.as_str(), owner_id], |r| {
            let kv: i64 = r.get(4)?;
            Ok(SecretMeta {
                id: r.get(0)?,
                owner_type: r.get(1)?,
                owner_id: r.get(2)?,
                name: r.get(3)?,
                key_version: kv as u32,
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })
        .map_err(map_db)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_db)?);
    }
    Ok(out)
}

pub fn delete_secret(
    conn: &rusqlite::Connection,
    owner_type: SecretOwnerType,
    owner_id: &str,
    name: &str,
) -> Result<bool, SecretStoreError> {
    let n = conn
        .execute(
            "DELETE FROM secrets WHERE owner_type = ?1 AND owner_id = ?2 AND name = ?3",
            rusqlite::params![owner_type.as_str(), owner_id, name],
        )
        .map_err(map_db)?;
    Ok(n > 0)
}

pub fn delete_owner_secrets(
    conn: &rusqlite::Connection,
    owner_type: SecretOwnerType,
    owner_id: &str,
) -> Result<usize, SecretStoreError> {
    conn.execute(
        "DELETE FROM secrets WHERE owner_type = ?1 AND owner_id = ?2",
        rusqlite::params![owner_type.as_str(), owner_id],
    )
    .map_err(map_db)
}

/// Rotasi master key: dekripsi seluruh baris dengan `old_key`, enkripsi ulang
/// dengan `new_key` & `new_version`, dan perbarui `app_meta.key_version` secara
/// atomik dalam satu transaksi. Gagal satu baris → rollback seluruh rotasi.
pub fn rotate_all_secrets(
    conn: &rusqlite::Connection,
    old_key: &[u8; KEY_LEN],
    new_key: &[u8; KEY_LEN],
    new_version: u32,
    now: i64,
) -> Result<usize, SecretStoreError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res = (|| -> Result<usize, SecretStoreError> {
        let mut stmt = conn
            .prepare("SELECT id, owner_type, owner_id, name, nonce, ciphertext FROM secrets")
            .map_err(map_db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(map_db)?;
        let mut items = Vec::new();
        for r in rows {
            items.push(r.map_err(map_db)?);
        }
        drop(stmt);

        for (id, owner_type, owner_id, name, nonce, ct) in &items {
            let aad = build_aad(owner_type, owner_id, name);
            let pt = decrypt_split(old_key, aad.as_bytes(), nonce, ct)?;
            let (new_nonce, new_ct) = encrypt_split(new_key, aad.as_bytes(), &pt)?;
            conn.execute(
                "UPDATE secrets SET nonce = ?1, ciphertext = ?2, key_version = ?3, updated_at = ?4
                  WHERE id = ?5",
                rusqlite::params![new_nonce, new_ct, i64::from(new_version), now, id],
            )
            .map_err(map_db)?;
        }

        conn.execute(
            "INSERT INTO app_meta (key, value) VALUES ('key_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![new_version.to_string()],
        )
        .map_err(map_db)?;

        Ok(items.len())
    })();

    match res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(n)
        }
        Err(e) => {
            // Best-effort rollback: koneksi akan membatalkan transaksi bila gagal.
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Recovery saat master key hilang: hapus seluruh secret yang tak terbaca dan
/// perbarui `key_version`.
pub fn reset_all_secrets(
    conn: &rusqlite::Connection,
    new_version: u32,
    _now: i64,
) -> Result<usize, SecretStoreError> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(map_db)?;
    let res = (|| -> Result<usize, SecretStoreError> {
        let deleted = conn.execute("DELETE FROM secrets", []).map_err(map_db)?;
        conn.execute(
            "INSERT INTO app_meta (key, value) VALUES ('key_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![new_version.to_string()],
        )
        .map_err(map_db)?;
        Ok(deleted)
    })();
    match res {
        Ok(n) => {
            conn.execute_batch("COMMIT;").map_err(map_db)?;
            Ok(n)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-secret-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolve_env_hex_valid_dipakai() {
        let mk = resolve_master_key(
            Path::new("/tmp/opencode/nonexistent-dir-test"),
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        )
        .unwrap();
        assert_eq!(mk.source, KeySource::Env);
        assert_eq!(mk.key[0], 0x00);
        assert_eq!(mk.key[31], 0x1f);
    }

    #[test]
    fn resolve_env_kosong_jatuh_ke_file() {
        let dir = temp_dir("empty-env");
        let mk = resolve_master_key(&dir, Some("")).unwrap();
        assert_eq!(mk.source, KeySource::Created);
    }

    #[test]
    fn resolve_file_dibuat_0600_lalu_dipakai_ulang() {
        let dir = temp_dir("file");

        let first = resolve_master_key(&dir, None).unwrap();
        assert_eq!(first.source, KeySource::Created);

        // mode 0600 (unix)
        let md = std::fs::metadata(first.path.as_ref().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(md.permissions().mode() & 0o777, 0o600);
        }

        // resolusi kedua memakai file yang sama → key identik
        let second = resolve_master_key(&dir, None).unwrap();
        assert_eq!(second.source, KeySource::File);
        assert_eq!(first.key.as_ref(), second.key.as_ref());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_file_mode_longgar_ditolak() {
        let dir = temp_dir("loose");
        let path = dir.join("master.key");
        std::fs::write(
            &path,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = resolve_master_key(&dir, None).unwrap_err();
            assert!(matches!(err, ResolveError::KeyFileMode));
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_hex_tidak_valid_ditolak() {
        let err = resolve_master_key(Path::new("/tmp/opencode/x"), Some("bukan-hex")).unwrap_err();
        assert!(matches!(err, ResolveError::KeyFileInvalid));
    }

    #[test]
    fn encrypt_decrypt_roundtrip_aad_tamper() {
        let mut key = [0u8; KEY_LEN];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }

        let aad = build_aad("upstream", "ws-1", "authorization");
        let blob = encrypt(&key, aad.as_bytes(), b"Bearer rahasia").unwrap();

        // header + nonce + tag: panjang minimal tepat
        assert_eq!(
            blob.len(),
            BLOB_HEADER.len() + NONCE_LEN + "Bearer rahasia".len() + TAG_LEN
        );

        let pt = decrypt(&key, aad.as_bytes(), &blob).unwrap();
        assert_eq!(pt, b"Bearer rahasia");

        // AAD salah → gagal
        let wrong_aad = build_aad("upstream", "ws-2", "authorization");
        assert_eq!(
            decrypt(&key, wrong_aad.as_bytes(), &blob).unwrap_err(),
            CryptoError
        );

        // tamper 1 byte ciphertext → gagal
        let mut tampered = blob.clone();
        tampered[BLOB_HEADER.len() + NONCE_LEN] ^= 1;
        assert_eq!(
            decrypt(&key, aad.as_bytes(), &tampered).unwrap_err(),
            CryptoError
        );
    }

    #[test]
    fn secret_store_crud_rotasi_dan_reset() {
        let dir = temp_dir("store");
        let db_path = dir.join("s.db");
        let db = crate::db::Db::open(&db_path).unwrap();
        crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let conn = db.conn();

        let k1 = generate_key();
        let k2 = generate_key();
        let wrong = generate_key();

        assert_eq!(current_key_version(conn).unwrap(), 1);
        assert!(!has_secret(conn, SecretOwnerType::Tunnel, "ws-1", "token").unwrap());

        put_secret(
            conn,
            &k1,
            1,
            SecretOwnerType::Tunnel,
            "ws-1",
            "token",
            b"cf-secret-xyz",
            100,
        )
        .unwrap();
        put_secret(
            conn,
            &k1,
            1,
            SecretOwnerType::DashboardOauth,
            "1",
            "client_secret",
            b"oauth-sec-999",
            101,
        )
        .unwrap();

        assert!(has_secret(conn, SecretOwnerType::Tunnel, "ws-1", "token").unwrap());
        let got = get_secret(conn, &k1, SecretOwnerType::Tunnel, "ws-1", "token")
            .unwrap()
            .unwrap();
        assert_eq!(&got[..], b"cf-secret-xyz");

        // key salah → gagal dekripsi
        assert_eq!(
            get_secret(conn, &wrong, SecretOwnerType::Tunnel, "ws-1", "token").unwrap_err(),
            SecretStoreError::Crypto
        );

        let meta = list_secret_meta(conn, SecretOwnerType::Tunnel, "ws-1").unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].name, "token");
        assert_eq!(meta[0].key_version, 1);

        // rotasi dengan old_key salah → rollback, data lama tetap terbaca dgn k1
        assert_eq!(
            rotate_all_secrets(conn, &wrong, &k2, 2, 200).unwrap_err(),
            SecretStoreError::Crypto
        );
        assert_eq!(current_key_version(conn).unwrap(), 1);
        assert_eq!(
            &get_secret(conn, &k1, SecretOwnerType::Tunnel, "ws-1", "token")
                .unwrap()
                .unwrap()[..],
            b"cf-secret-xyz"
        );

        // rotasi sah k1 -> k2
        let rotated = rotate_all_secrets(conn, &k1, &k2, 2, 201).unwrap();
        assert_eq!(rotated, 2);
        assert_eq!(current_key_version(conn).unwrap(), 2);
        assert_eq!(
            &get_secret(conn, &k2, SecretOwnerType::Tunnel, "ws-1", "token")
                .unwrap()
                .unwrap()[..],
            b"cf-secret-xyz"
        );
        assert_eq!(
            &get_secret(
                conn,
                &k2,
                SecretOwnerType::DashboardOauth,
                "1",
                "client_secret"
            )
            .unwrap()
            .unwrap()[..],
            b"oauth-sec-999"
        );
        // k1 tidak lagi bisa mendekripsi
        assert_eq!(
            get_secret(conn, &k1, SecretOwnerType::Tunnel, "ws-1", "token").unwrap_err(),
            SecretStoreError::Crypto
        );

        // hapus satu secret + reset seluruh secret
        assert!(delete_secret(conn, SecretOwnerType::Tunnel, "ws-1", "token").unwrap());
        assert!(!has_secret(conn, SecretOwnerType::Tunnel, "ws-1", "token").unwrap());

        let cleared = reset_all_secrets(conn, 3, 300).unwrap();
        assert_eq!(cleared, 1);
        assert_eq!(current_key_version(conn).unwrap(), 3);
        assert!(
            get_secret(
                conn,
                &k2,
                SecretOwnerType::DashboardOauth,
                "1",
                "client_secret"
            )
            .unwrap()
            .is_none()
        );

        // tulis file master key atomik (0600)
        let key_path = write_master_key_file(&dir, &k2).unwrap();
        let resolved = resolve_master_key(&dir, None).unwrap();
        assert_eq!(resolved.key.as_ref(), k2.as_ref());
        assert_eq!(resolved.path.as_deref(), Some(key_path.as_path()));

        std::fs::remove_dir_all(&dir).ok();
    }
}
