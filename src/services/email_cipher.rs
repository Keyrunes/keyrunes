//! Authenticated encryption for e-mail SMTP passwords.
//!
//! The key lives outside the database and outside the SMTP environment: it is
//! read from a protected file whose path comes from
//! `KEYRUNES_EMAIL_KEY_FILE`. The file contains one `version:hex-key` line per
//! key, which allows rotating the encryption key without re-reading the old
//! one from anywhere but the file.
//!
//! Ciphertexts are bound to the owning organization and to the key version
//! through the AEAD associated data, so a row copied to another organization
//! (or decrypted with another key version) fails authentication.

use std::collections::BTreeMap;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::SecretString;

/// XChaCha20-Poly1305 nonce length in bytes.
pub const NONCE_LEN: usize = 24;
/// Key length in bytes.
pub const KEY_LEN: usize = 32;

/// Errors produced while loading keys or sealing/opening a secret.
///
/// Variants never carry key material, plaintext or ciphertext.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EmailCipherError {
    /// No key file was configured.
    #[error("email encryption key is not configured")]
    NotConfigured,
    /// The key file is missing, unreadable, has insecure permissions or bad contents.
    #[error("email encryption key file is invalid")]
    InvalidKeyFile,
    /// The secret could not be encrypted.
    #[error("email secret could not be encrypted")]
    Encrypt,
    /// The secret could not be decrypted (wrong key, tampered data or wrong profile).
    #[error("email secret could not be decrypted")]
    Decrypt,
}

/// A sealed secret together with the metadata needed to open it.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedSecret {
    /// AEAD ciphertext.
    pub ciphertext: Vec<u8>,
    /// Random nonce used once for this ciphertext.
    pub nonce: Vec<u8>,
    /// Version of the key that sealed the ciphertext.
    pub key_version: i32,
}

impl std::fmt::Debug for EncryptedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedSecret")
            .field("ciphertext", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Versioned AEAD keyring.
pub struct EmailCipher {
    keys: BTreeMap<i32, [u8; KEY_LEN]>,
    active_version: i32,
}

impl std::fmt::Debug for EmailCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailCipher")
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .field("active_version", &self.active_version)
            .finish()
    }
}

impl EmailCipher {
    /// Load the keyring from `KEYRUNES_EMAIL_KEY_FILE`.
    ///
    /// Returns `Ok(None)` when the variable is absent: e-mail sending stays
    /// disabled, but the server still starts and users can log in.
    pub fn from_env() -> Result<Option<Self>, EmailCipherError> {
        match std::env::var("KEYRUNES_EMAIL_KEY_FILE") {
            Ok(path) if !path.trim().is_empty() => Self::from_key_file(Path::new(&path)).map(Some),
            _ => Ok(None),
        }
    }

    /// Load and validate a keyring from a protected key file.
    pub fn from_key_file(path: &Path) -> Result<Self, EmailCipherError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(path).map_err(|_| EmailCipherError::InvalidKeyFile)?;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(EmailCipherError::InvalidKeyFile);
            }
        }

        let contents =
            std::fs::read_to_string(path).map_err(|_| EmailCipherError::InvalidKeyFile)?;
        let mut keys = BTreeMap::new();
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (version, key_hex) = match line.split_once(':') {
                Some((version, key)) => (
                    version
                        .trim()
                        .parse::<i32>()
                        .map_err(|_| EmailCipherError::InvalidKeyFile)?,
                    key.trim(),
                ),
                None => (1, line),
            };
            if version <= 0 {
                return Err(EmailCipherError::InvalidKeyFile);
            }
            let bytes = hex::decode(key_hex).map_err(|_| EmailCipherError::InvalidKeyFile)?;
            let key: [u8; KEY_LEN] = bytes
                .try_into()
                .map_err(|_| EmailCipherError::InvalidKeyFile)?;
            if keys.insert(version, key).is_some() {
                return Err(EmailCipherError::InvalidKeyFile);
            }
        }
        Self::from_keys(keys)
    }

    /// Build a keyring from already-decoded keys (used by tests and tooling).
    pub fn from_keys(keys: BTreeMap<i32, [u8; KEY_LEN]>) -> Result<Self, EmailCipherError> {
        let active_version = *keys
            .keys()
            .next_back()
            .ok_or(EmailCipherError::InvalidKeyFile)?;
        Ok(Self {
            keys,
            active_version,
        })
    }

    /// Version used for new ciphertexts.
    pub fn active_version(&self) -> i32 {
        self.active_version
    }

    /// Encrypt `plaintext` for `organization_id` with the active key.
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        organization_id: i64,
    ) -> Result<EncryptedSecret, EmailCipherError> {
        self.encrypt_with_version(plaintext, organization_id, self.active_version)
    }

    fn encrypt_with_version(
        &self,
        plaintext: &[u8],
        organization_id: i64,
        key_version: i32,
    ) -> Result<EncryptedSecret, EmailCipherError> {
        let key = self
            .keys
            .get(&key_version)
            .ok_or(EmailCipherError::Encrypt)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(key).map_err(|_| EmailCipherError::Encrypt)?;
        let nonce_bytes: [u8; NONCE_LEN] = rand::random();
        let aad = associated_data(organization_id, key_version);
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| EmailCipherError::Encrypt)?;
        Ok(EncryptedSecret {
            ciphertext,
            nonce: nonce_bytes.to_vec(),
            key_version,
        })
    }

    /// Decrypt a secret, authenticating it against the owning organization.
    pub fn decrypt(
        &self,
        secret: &EncryptedSecret,
        organization_id: i64,
    ) -> Result<SecretString, EmailCipherError> {
        let plaintext = self.decrypt_bytes(secret, organization_id)?;
        String::from_utf8(plaintext)
            .map(SecretString::from)
            .map_err(|_| EmailCipherError::Decrypt)
    }

    fn decrypt_bytes(
        &self,
        secret: &EncryptedSecret,
        organization_id: i64,
    ) -> Result<Vec<u8>, EmailCipherError> {
        if secret.nonce.len() != NONCE_LEN {
            return Err(EmailCipherError::Decrypt);
        }
        let nonce: [u8; NONCE_LEN] = secret
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| EmailCipherError::Decrypt)?;
        let key = self
            .keys
            .get(&secret.key_version)
            .ok_or(EmailCipherError::Decrypt)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(key).map_err(|_| EmailCipherError::Decrypt)?;
        let aad = associated_data(organization_id, secret.key_version);
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &secret.ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| EmailCipherError::Decrypt)
    }

    /// Re-seal an existing secret with the active key version.
    pub fn rotate(
        &self,
        secret: &EncryptedSecret,
        organization_id: i64,
    ) -> Result<EncryptedSecret, EmailCipherError> {
        let plaintext = self.decrypt_bytes(secret, organization_id)?;
        self.encrypt(&plaintext, organization_id)
    }
}

fn associated_data(organization_id: i64, key_version: i32) -> String {
    format!("email_config:v{key_version}:org{organization_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn cipher_with_versions(versions: &[i32]) -> EmailCipher {
        let keys = versions
            .iter()
            .map(|version| (*version, [(*version as u8); KEY_LEN]))
            .collect();
        EmailCipher::from_keys(keys).unwrap()
    }

    #[test]
    fn round_trips_a_secret() {
        let cipher = cipher_with_versions(&[1]);
        let secret = cipher.encrypt(b"smtp-password", 7).unwrap();
        let opened = cipher.decrypt(&secret, 7).unwrap();
        assert_eq!(opened.expose_secret(), "smtp-password");
        assert_eq!(secret.key_version, 1);
        assert_eq!(secret.nonce.len(), NONCE_LEN);
    }

    #[test]
    fn nonces_are_unique() {
        let cipher = cipher_with_versions(&[1]);
        let a = cipher.encrypt(b"same", 1).unwrap();
        let b = cipher.encrypt(b"same", 1).unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let cipher = cipher_with_versions(&[1]);
        let mut secret = cipher.encrypt(b"smtp-password", 1).unwrap();
        secret.ciphertext[0] ^= 0xff;
        assert_eq!(
            cipher.decrypt(&secret, 1).unwrap_err(),
            EmailCipherError::Decrypt
        );
    }

    #[test]
    fn rejects_tampered_nonce() {
        let cipher = cipher_with_versions(&[1]);
        let mut secret = cipher.encrypt(b"smtp-password", 1).unwrap();
        secret.nonce[0] ^= 0xff;
        assert_eq!(
            cipher.decrypt(&secret, 1).unwrap_err(),
            EmailCipherError::Decrypt
        );
    }

    #[test]
    fn binds_ciphertext_to_organization() {
        let cipher = cipher_with_versions(&[1]);
        let secret = cipher.encrypt(b"smtp-password", 1).unwrap();
        assert_eq!(
            cipher.decrypt(&secret, 2).unwrap_err(),
            EmailCipherError::Decrypt
        );
    }

    #[test]
    fn rejects_unknown_key_version() {
        let cipher = cipher_with_versions(&[1]);
        let mut secret = cipher.encrypt(b"smtp-password", 1).unwrap();
        secret.key_version = 9;
        assert_eq!(
            cipher.decrypt(&secret, 1).unwrap_err(),
            EmailCipherError::Decrypt
        );
    }

    #[test]
    fn rotates_to_the_active_version() {
        let old = cipher_with_versions(&[1]);
        let secret = old.encrypt(b"smtp-password", 3).unwrap();
        let rotated_keys = cipher_with_versions(&[1, 2]);
        let rotated = rotated_keys.rotate(&secret, 3).unwrap();
        assert_eq!(rotated.key_version, 2);
        assert_eq!(
            rotated_keys.decrypt(&rotated, 3).unwrap().expose_secret(),
            "smtp-password"
        );
        // The old ciphertext is still readable while its key stays in the ring.
        assert_eq!(
            rotated_keys.decrypt(&secret, 3).unwrap().expose_secret(),
            "smtp-password"
        );
    }

    #[test]
    fn rejects_empty_keyring() {
        assert!(EmailCipher::from_keys(BTreeMap::new()).is_err());
    }

    #[cfg(unix)]
    fn key_file(contents: &str, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "keyrunes-email-key-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn loads_every_version_and_uses_the_highest_as_active() {
        let contents = format!(
            "# keyring\n1:{}\n2:{}\n",
            "01".repeat(KEY_LEN),
            "02".repeat(KEY_LEN)
        );
        let path = key_file(&contents, 0o600);
        let cipher = EmailCipher::from_key_file(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(cipher.active_version(), 2);
        let secret = cipher.encrypt(b"secret", 1).unwrap();
        assert_eq!(secret.key_version, 2);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_key_file_accessible_by_group_or_others() {
        let path = key_file(&format!("1:{}\n", "01".repeat(KEY_LEN)), 0o644);
        let result = EmailCipher::from_key_file(&path);
        std::fs::remove_file(&path).ok();

        assert_eq!(result.unwrap_err(), EmailCipherError::InvalidKeyFile);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_duplicate_key_versions() {
        let contents = format!("1:{}\n1:{}\n", "01".repeat(KEY_LEN), "02".repeat(KEY_LEN));
        let path = key_file(&contents, 0o600);
        let result = EmailCipher::from_key_file(&path);
        std::fs::remove_file(&path).ok();

        assert_eq!(result.unwrap_err(), EmailCipherError::InvalidKeyFile);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_positive_key_versions() {
        for version in ["0", "-1"] {
            let path = key_file(&format!("{version}:{}\n", "01".repeat(KEY_LEN)), 0o600);
            let result = EmailCipher::from_key_file(&path);
            std::fs::remove_file(&path).ok();
            assert_eq!(result.unwrap_err(), EmailCipherError::InvalidKeyFile);
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_malformed_key_material() {
        for contents in [
            "1:abcd\n".to_string(),
            "1:zz\n".to_string(),
            "not-a-key\n".to_string(),
        ] {
            let path = key_file(&contents, 0o600);
            let result = EmailCipher::from_key_file(&path);
            std::fs::remove_file(&path).ok();
            assert_eq!(result.unwrap_err(), EmailCipherError::InvalidKeyFile);
        }
    }

    #[test]
    fn debug_output_never_shows_key_material_or_plaintext() {
        let cipher = cipher_with_versions(&[1]);
        let secret = cipher.encrypt(b"super-secret", 1).unwrap();

        let secret_debug = format!("{secret:?}");
        assert!(secret_debug.contains("EncryptedSecret"));
        assert!(secret_debug.contains("<redacted>"));
        assert!(!secret_debug.contains("super-secret"));
        assert!(!secret_debug.contains(&hex::encode(&secret.ciphertext)));

        let cipher_debug = format!("{cipher:?}");
        assert!(cipher_debug.contains("EmailCipher"));
        assert!(cipher_debug.contains("active_version"));
        assert!(!cipher_debug.contains(&hex::encode([1u8; KEY_LEN])));
    }
}
