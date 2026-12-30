//! RSA cryptographic key loading matching PHP's `League\OAuth2\Server\CryptKey`.

use std::fmt;
use std::path::Path;

use pkcs8::{DecodePrivateKey, DecodePublicKey, SecretDocument};
use rsa::{
    Pkcs1v15Sign, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;

/// Minimum allowed RSA key modulus size in bits.
pub const MIN_RSA_BITS: usize = 2048;

/// Maximum allowed RSA key modulus size in bits.
pub const MAX_RSA_BITS: usize = 8192;

/// Parsed RSA private signing key corresponding to PHP's `CryptKey` for `AuthorizationServer`.
///
/// Key material is redacted in [`fmt::Debug`] and zeroized on drop.
#[derive(Clone)]
pub struct PrivateKey {
    inner: Box<RsaPrivateKey>,
}

impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

impl PrivateKey {
    /// Parses an RSA private key from a PEM string (PKCS#8, encrypted PKCS#8, or PKCS#1).
    ///
    /// Mirrors PHP `new CryptKey($pem, $passPhrase, false)`.
    pub fn from_pem(pem: &str, passphrase: Option<&str>) -> Result<Self, CryptoError> {
        let (label, document) = SecretDocument::from_pem(pem.trim()).map_err(|_| CryptoError::InvalidKey)?;
        let document = if label == "ENCRYPTED PRIVATE KEY" {
            let password = passphrase.ok_or(CryptoError::InvalidKey)?;
            let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(document.as_bytes())
                .map_err(|_| CryptoError::InvalidKey)?;
            info.decrypt(password).map_err(|_| CryptoError::InvalidKey)?
        } else {
            document
        };

        let der = document.as_bytes();
        let key = if matches!(label, "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY") {
            RsaPrivateKey::from_pkcs8_der(der).map_err(|_| CryptoError::InvalidKey)?
        } else if label == "RSA PRIVATE KEY" {
            RsaPrivateKey::from_pkcs1_der(der).map_err(|_| CryptoError::InvalidKey)?
        } else {
            return Err(CryptoError::InvalidKey);
        };

        validate_rsa_bits(key.n().bit_width() as usize)?;
        Ok(Self { inner: Box::new(key) })
    }

    /// Loads an RSA private key from a file path (with optional `file://` prefix).
    ///
    /// When `check_permissions` is `true` on Unix, rejects files whose mode is not one of
    /// `0400`, `0440`, `0600`, `0640`, or `0660`, matching PHP `CryptKey`'s permission check.
    pub fn from_file(
        path: impl AsRef<Path>,
        passphrase: Option<&str>,
        check_permissions: bool,
    ) -> Result<Self, CryptoError> {
        let raw_path = strip_file_scheme(path.as_ref());
        if check_permissions {
            verify_key_file_permissions(raw_path)?;
        }
        let pem = std::fs::read_to_string(raw_path).map_err(|_| CryptoError::Io)?;
        Self::from_pem(&pem, passphrase)
    }

    /// Derives the matching RSA public key for resource server verification.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            inner: self.inner.to_public_key(),
        }
    }

    /// Signs `message` with RS256 (RSASSA-PKCS1-v1_5 using SHA-256).
    pub(crate) fn sign_rs256(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let digest = Sha256::digest(message);
        self.inner
            .sign_with_rng(&mut getrandom::SysRng, Pkcs1v15Sign::new::<Sha256>(), &digest)
            .map_err(|_| CryptoError::OperationFailed)
    }
}

/// Parsed RSA public verification key corresponding to PHP's `CryptKey` for `ResourceServer`.
#[derive(Clone)]
pub struct PublicKey {
    inner: RsaPublicKey,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey([REDACTED])")
    }
}

impl PublicKey {
    /// Parses an RSA public key from a PEM string (SPKI `PUBLIC KEY` or PKCS#1 `RSA PUBLIC KEY`).
    pub fn from_pem(pem: &str) -> Result<Self, CryptoError> {
        let pem = pem.trim();
        let key = if pem.starts_with("-----BEGIN RSA PUBLIC KEY-----") {
            RsaPublicKey::from_pkcs1_pem(pem).map_err(|_| CryptoError::InvalidKey)?
        } else {
            RsaPublicKey::from_public_key_pem(pem).map_err(|_| CryptoError::InvalidKey)?
        };
        validate_rsa_bits(key.n().bit_width() as usize)?;
        Ok(Self { inner: key })
    }

    /// Loads an RSA public key from a file path (with optional `file://` prefix).
    pub fn from_file(path: impl AsRef<Path>, check_permissions: bool) -> Result<Self, CryptoError> {
        let raw_path = strip_file_scheme(path.as_ref());
        if check_permissions {
            verify_key_file_permissions(raw_path)?;
        }
        let pem = std::fs::read_to_string(raw_path).map_err(|_| CryptoError::Io)?;
        Self::from_pem(&pem)
    }

    /// Verifies an RS256 (RSASSA-PKCS1-v1_5 using SHA-256) signature over `message`.
    pub(crate) fn verify_rs256(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let digest = Sha256::digest(message);
        self.inner
            .verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature)
            .map_err(|_| CryptoError::InvalidKey)
    }
}

fn validate_rsa_bits(bits: usize) -> Result<(), CryptoError> {
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(CryptoError::WeakOrOversizedRsaKey);
    }
    Ok(())
}

fn strip_file_scheme(path: &Path) -> &Path {
    path.to_str()
        .and_then(|s| s.strip_prefix("file://"))
        .map_or(path, Path::new)
}

#[cfg(unix)]
fn verify_key_file_permissions(path: &Path) -> Result<(), CryptoError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path).map_err(|_| CryptoError::Io)?;
    let mode = meta.permissions().mode() & 0o777;
    if matches!(mode, 0o400 | 0o440 | 0o600 | 0o640 | 0o660) {
        Ok(())
    } else {
        Err(CryptoError::InsecurePermissions)
    }
}

#[cfg(not(unix))]
fn verify_key_file_permissions(_path: &Path) -> Result<(), CryptoError> {
    Ok(())
}
