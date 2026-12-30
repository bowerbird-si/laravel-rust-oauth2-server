//! Pure-Rust implementation of the `defuse/php-encryption` 2.4 v2 wire format.
//!
//! Used by `league/oauth2-server` 9.5.0 (`CryptTrait`) to encrypt and authenticate
//! authorization code and refresh token payloads.
//!
//! Wire format (v2.0):
//! `hex(VERSION(4) || SALT(32) || IV(16) || AES-256-CTR(plaintext) || HMAC-SHA256(32))`
//!
//! - `VERSION` = `0xDE 0xF5 0x02 0x00`
//! - `HKDF-SHA256` with `info = "DefusePHP|V2|KeyForEncryption"` / `"DefusePHP|V2|KeyForAuthentication"`
//! - Password mode: `prehash = SHA256(password)`, `prekey = PBKDF2-HMAC-SHA256(prehash, salt, 100_000, 32)`

use std::fmt;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const CIPHERTEXT_VERSION: [u8; 4] = [0xDE, 0xF5, 0x02, 0x00];
const KEY_HEADER: [u8; 4] = [0xDE, 0xF0, 0x00, 0x00];
const SALT_LEN: usize = 32;
const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;
const KEY_LEN: usize = 32;
const MIN_CIPHERTEXT_BYTES: usize = 4 + SALT_LEN + IV_LEN + MAC_LEN; // 84 bytes
const PBKDF2_ITERATIONS: u32 = 100_000;

/// Maximum accepted hex ciphertext length (32 KiB hex = 16 KiB raw) to prevent DoS.
pub const MAX_CIPHERTEXT_HEX_LEN: usize = 32 * 1024;

const ENCRYPTION_INFO: &[u8] = b"DefusePHP|V2|KeyForEncryption";
const AUTHENTICATION_INFO: &[u8] = b"DefusePHP|V2|KeyForAuthentication";

/// A 256-bit Defuse encryption key compatible with `Defuse\Crypto\Key`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DefuseKey {
    bytes: [u8; KEY_LEN],
}

impl fmt::Debug for DefuseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DefuseKey([REDACTED])")
    }
}

impl DefuseKey {
    /// Generates a new random 256-bit key using the OS CSPRNG.
    ///
    /// Mirrors PHP `Defuse\Crypto\Key::createNewRandomKey()`.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::RandomnessFailed)?;
        Ok(Self { bytes })
    }

    /// Constructs a key directly from 32 raw key bytes.
    #[must_use]
    pub const fn from_raw_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Loads a key from a `Defuse\Crypto\Key::saveToAsciiSafeString()` hex string.
    ///
    /// Trims trailing whitespace (SPACE, TAB, CR, LF, NUL) by default, verifies the
    /// `0xDE 0xF0 0x00 0x00` header and constant-time SHA-256 checksum.
    pub fn from_ascii_safe_string(encoded: &str) -> Result<Self, CryptoError> {
        let trimmed = encoded.trim_end_matches([' ', '\t', '\r', '\n', '\0']);
        let raw = hex_decode(trimmed).map_err(|_| CryptoError::InvalidKey)?;
        if raw.len() != 4 + KEY_LEN + 32 {
            return Err(CryptoError::InvalidKey);
        }
        if !bool::from(raw[..4].ct_eq(&KEY_HEADER)) {
            return Err(CryptoError::InvalidKey);
        }
        let checked = &raw[..4 + KEY_LEN];
        let checksum = &raw[4 + KEY_LEN..];
        let expected = Sha256::digest(checked);
        if !bool::from(checksum.ct_eq(expected.as_slice())) {
            return Err(CryptoError::InvalidKey);
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&raw[4..4 + KEY_LEN]);
        Ok(Self { bytes })
    }

    /// Serializes the key in `Defuse\Crypto\Key::saveToAsciiSafeString()` hex format.
    #[must_use]
    pub fn to_ascii_safe_string(&self) -> String {
        let mut buf = Vec::with_capacity(4 + KEY_LEN + 32);
        buf.extend_from_slice(&KEY_HEADER);
        buf.extend_from_slice(&self.bytes);
        let checksum = Sha256::digest(&buf);
        buf.extend_from_slice(checksum.as_slice());
        let encoded = hex_encode(&buf);
        buf.zeroize();
        encoded
    }

    /// Returns the raw 32-byte key material.
    #[must_use]
    pub const fn raw_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

/// Encryption key configuration matching PHP `AuthorizationServer`'s `Key|string $encryptionKey`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[non_exhaustive]
pub enum EncryptionKey {
    /// A 256-bit Defuse key (`Defuse\Crypto\Key`).
    Key(DefuseKey),
    /// A password string encrypted with Defuse's PBKDF2-HMAC-SHA256 mode (`encryptWithPassword`).
    Password(String),
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(_) => f.write_str("EncryptionKey::Key([REDACTED])"),
            Self::Password(_) => f.write_str("EncryptionKey::Password([REDACTED])"),
        }
    }
}

impl EncryptionKey {
    /// Constructs a key-based encryption key from a Defuse ASCII-safe key string.
    pub fn from_defuse_ascii(encoded: &str) -> Result<Self, CryptoError> {
        DefuseKey::from_ascii_safe_string(encoded).map(Self::Key)
    }

    /// Constructs a password-based encryption key (matching PHP string `$encryptionKey`).
    pub fn from_password(password: impl Into<String>) -> Result<Self, CryptoError> {
        let pw = password.into();
        if pw.is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self::Password(pw))
    }

    /// Generates a fresh random 256-bit Defuse key.
    pub fn generate() -> Result<Self, CryptoError> {
        DefuseKey::generate().map(Self::Key)
    }

    /// Encrypts `plaintext` into a `defuse/php-encryption` v2 hex ciphertext string.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, CryptoError> {
        let mut salt = [0u8; SALT_LEN];
        let mut iv = [0u8; IV_LEN];
        getrandom::fill(&mut salt).map_err(|_| CryptoError::RandomnessFailed)?;
        getrandom::fill(&mut iv).map_err(|_| CryptoError::RandomnessFailed)?;

        let (mut akey, mut ekey) = self.derive_keys(&salt)?;

        let mut ciphertext = plaintext.to_vec();
        let mut cipher = Aes256Ctr::new((&ekey).into(), (&iv).into());
        cipher.apply_keystream(&mut ciphertext);

        let mut payload = Vec::with_capacity(4 + SALT_LEN + IV_LEN + ciphertext.len() + MAC_LEN);
        payload.extend_from_slice(&CIPHERTEXT_VERSION);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ciphertext);

        let mut mac = HmacSha256::new_from_slice(&akey).map_err(|_| CryptoError::OperationFailed)?;
        mac.update(&payload);
        let tag = mac.finalize().into_bytes();
        payload.extend_from_slice(&tag);

        akey.zeroize();
        ekey.zeroize();

        Ok(hex_encode(&payload))
    }

    /// Decrypts and authenticates a `defuse/php-encryption` v2 hex ciphertext string.
    pub fn decrypt(&self, ciphertext_hex: &str) -> Result<Vec<u8>, CryptoError> {
        if ciphertext_hex.len() > MAX_CIPHERTEXT_HEX_LEN {
            return Err(CryptoError::DecryptionFailed);
        }
        let raw = hex_decode(ciphertext_hex).map_err(|_| CryptoError::DecryptionFailed)?;
        if raw.len() < MIN_CIPHERTEXT_BYTES {
            return Err(CryptoError::DecryptionFailed);
        }

        let header = &raw[..4];
        if !bool::from(header.ct_eq(&CIPHERTEXT_VERSION)) {
            return Err(CryptoError::DecryptionFailed);
        }

        let salt = &raw[4..4 + SALT_LEN];
        let iv_slice = &raw[4 + SALT_LEN..4 + SALT_LEN + IV_LEN];
        let mac_start = raw.len() - MAC_LEN;
        let authenticated = &raw[..mac_start];
        let expected_mac = &raw[mac_start..];
        let encrypted = &raw[4 + SALT_LEN + IV_LEN..mac_start];

        let (mut akey, mut ekey) = self.derive_keys(salt)?;

        let mut mac = HmacSha256::new_from_slice(&akey).map_err(|_| CryptoError::DecryptionFailed)?;
        mac.update(authenticated);
        let verify_res = mac.verify_slice(expected_mac);
        akey.zeroize();
        if verify_res.is_err() {
            ekey.zeroize();
            return Err(CryptoError::DecryptionFailed);
        }

        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(iv_slice);

        let mut plaintext = encrypted.to_vec();
        let mut cipher = Aes256Ctr::new((&ekey).into(), (&iv).into());
        cipher.apply_keystream(&mut plaintext);
        ekey.zeroize();

        Ok(plaintext)
    }

    fn derive_keys(&self, salt: &[u8]) -> Result<([u8; KEY_LEN], [u8; KEY_LEN]), CryptoError> {
        let mut ikm = [0u8; KEY_LEN];
        match self {
            Self::Key(k) => {
                ikm.copy_from_slice(&k.bytes);
            }
            Self::Password(password) => {
                let mut prehash = Sha256::digest(password.as_bytes());
                pbkdf2_hmac_sha256_32(prehash.as_slice(), salt, PBKDF2_ITERATIONS, &mut ikm)?;
                prehash.zeroize();
            }
        }

        let akey = hkdf_sha256_32(&ikm, salt, AUTHENTICATION_INFO)?;
        let ekey = hkdf_sha256_32(&ikm, salt, ENCRYPTION_INFO)?;
        ikm.zeroize();
        Ok((akey, ekey))
    }
}

/// RFC 5869 HKDF-SHA256 deriving a single 32-byte key block.
fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], CryptoError> {
    // Extract: PRK = HMAC-SHA256(salt, IKM)
    let mut extract = HmacSha256::new_from_slice(salt).map_err(|_| CryptoError::OperationFailed)?;
    extract.update(ikm);
    let mut prk = extract.finalize().into_bytes();

    // Expand (1 block = 32 bytes): T(1) = HMAC-SHA256(PRK, info || 0x01)
    let mut expand = HmacSha256::new_from_slice(prk.as_slice()).map_err(|_| CryptoError::OperationFailed)?;
    expand.update(info);
    expand.update(&[1u8]);
    let okm = expand.finalize().into_bytes();
    prk.zeroize();

    let mut out = [0u8; 32];
    out.copy_from_slice(okm.as_slice());
    Ok(out)
}

/// RFC 2898 PBKDF2-HMAC-SHA256 deriving a single 32-byte key block (block index = 1).
fn pbkdf2_hmac_sha256_32(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8; 32],
) -> Result<(), CryptoError> {
    let keyed = HmacSha256::new_from_slice(password).map_err(|_| CryptoError::OperationFailed)?;
    let mut mac = keyed.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = [0u8; 32];
    u.copy_from_slice(mac.finalize().into_bytes().as_slice());
    out.copy_from_slice(&u);

    for _ in 1..iterations {
        let mut next = keyed.clone();
        next.update(&u);
        u.copy_from_slice(next.finalize().into_bytes().as_slice());
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    u.zeroize();
    Ok(())
}

/// Constant-time lowercase hexadecimal encoder matching `Defuse\Crypto\Encoding::binToHex`.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict even-length hexadecimal decoder rejecting invalid hex digits.
pub(crate) fn hex_decode(hex: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err(CryptoError::DecryptionFailed);
    }
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let hi = decode_nibble(chunk[0])?;
        let lo = decode_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn decode_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::DecryptionFailed),
    }
}

impl EncryptionKey {
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Self) -> Result<T, CryptoError> + Send + 'static,
    ) -> Result<T, CryptoError> {
        if matches!(self, Self::Password(_)) {
            let key = self.clone();
            return blocking::unblock(move || op(&key)).await;
        }
        op(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn password_worker() -> Result<(), CryptoError> {
        let caller = std::thread::current().id();
        let key = EncryptionKey::from_password("fixture")?;
        assert!(
            key.run(move |_| Ok(std::thread::current().id() != caller))
                .await?
        );
        Ok(())
    }
}
