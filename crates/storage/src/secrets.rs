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
}
