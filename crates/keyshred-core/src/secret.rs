// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Secret keys and authenticated sealing, used for the key hierarchy.
//!
//! [`SecretKey`] holds 256-bit keys above the DEK level: shard keys and the
//! development KMS master key. [`seal`] and [`open`] are AES-256-GCM with a
//! random 96-bit nonce. The output is `nonce (12) || ciphertext || tag (16)`.
//! Callers put a domain-separation label at the start of the AAD, as the
//! key-store spec requires.

use crate::{NONCE_LEN, TAG_LEN};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of a [`SecretKey`] in bytes.
pub const SECRET_KEY_LEN: usize = 32;

/// Bytes added by [`seal`]: the nonce and the tag.
pub const SEAL_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// Errors from sealing and opening.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    /// The input was too short, the key was wrong, the AAD was wrong or a byte
    /// was changed. Deliberately one error, with no detail.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed")]
    Rng,
}

/// A 256-bit secret key (a shard key or a development master key). Zeroed in
/// memory when dropped. Deliberately has no `Debug` implementation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl SecretKey {
    /// Wrap existing key bytes, for example after a KMS unwrap.
    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Self {
        SecretKey(bytes)
    }

    /// Generate a new random key from the operating system's RNG.
    pub fn generate() -> Result<Self, SealError> {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| SealError::Rng)?;
        Ok(SecretKey(bytes))
    }

    /// The raw key bytes. Handle with care.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }
}

/// Encrypt and authenticate `plaintext` under `key`, binding `aad`.
pub fn seal(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| SealError::Rng)?;
    Ok(seal_with_nonce(key, aad, plaintext, &nonce))
}

/// Seal with a caller-supplied nonce.
///
/// For producing test vectors only. Reusing a nonce with the same key breaks
/// AES-GCM completely: use [`seal`] everywhere else.
#[doc(hidden)]
pub fn seal_with_nonce(
    key: &SecretKey,
    aad: &[u8],
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).expect("secret key is 32 bytes");
    let sealed = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-GCM encryption does not fail for in-memory buffers");
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    out
}

/// Verify and decrypt the output of [`seal`]. The plaintext is zeroed when
/// dropped, because it usually contains keys.
pub fn open(key: &SecretKey, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(SealError::AuthenticationFailed);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_from(nonce).map_err(|_| SealError::AuthenticationFailed)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).expect("secret key is 32 bytes");
    cipher
        .decrypt(&nonce, Payload { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| SealError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let key = SecretKey::generate().unwrap();
        let mut sealed = seal(&key, b"aad", b"secret").unwrap();
        assert_eq!(sealed.len(), 6 + SEAL_OVERHEAD);
        assert_eq!(open(&key, b"aad", &sealed).unwrap().as_slice(), b"secret");
        assert_eq!(
            open(&key, b"other", &sealed),
            Err(SealError::AuthenticationFailed)
        );
        assert_eq!(
            open(&SecretKey::generate().unwrap(), b"aad", &sealed),
            Err(SealError::AuthenticationFailed)
        );
        sealed[0] ^= 1;
        assert_eq!(
            open(&key, b"aad", &sealed),
            Err(SealError::AuthenticationFailed)
        );
        assert_eq!(
            open(&key, b"aad", &[0u8; 5]),
            Err(SealError::AuthenticationFailed)
        );
    }
}
