//! KeyShred encryption format, version 1.
//!
//! Each data subject (for example a customer) has its own 256-bit data
//! encryption key (DEK). Sensitive fields are encrypted with AES-256-GCM under
//! that key. Destroying the DEK makes every copy of the subject's encrypted
//! fields permanently unreadable: this is crypto-shredding.
//!
//! The byte layout is specified in `docs/spec/encryption-format.md`. Any change
//! to the layout must bump [`FORMAT_VERSION`] and add new test vectors.
//!
//! The key hierarchy above the DEK lives here too: [`secret`] (shard keys and
//! sealing) and [`shard`] (the key-store shard format, specified in
//! `docs/spec/key-store-format.md`).
//!
//! This crate does no I/O and contains no `unsafe` code. The C interface lives
//! in `keyshred-ffi`.

#![forbid(unsafe_code)]

pub mod secret;
pub mod shard;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Version byte at the start of every ciphertext.
pub const FORMAT_VERSION: u8 = 0x01;
/// Randomised mode: a fresh random nonce per value (the default).
pub const MODE_RANDOMIZED: u8 = 0x01;
/// Length of a DEK in bytes (AES-256).
pub const DEK_LEN: usize = 32;
/// Length of a key identifier in bytes.
pub const KEY_ID_LEN: usize = 16;
/// Length of the GCM nonce in bytes.
pub const NONCE_LEN: usize = 12;
/// Length of the GCM authentication tag in bytes.
pub const TAG_LEN: usize = 16;
/// version (1) + mode (1) + key id (16) + nonce (12).
pub const HEADER_LEN: usize = 2 + KEY_ID_LEN + NONCE_LEN;
/// Domain-separation label that starts the additional authenticated data.
pub const AAD_LABEL: &[u8] = b"keyshred/v1";

/// Errors returned by encryption and decryption.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("ciphertext is shorter than the minimum length")]
    TooShort,
    #[error("unsupported format version {0:#04x}")]
    UnsupportedVersion(u8),
    #[error("unsupported encryption mode {0:#04x}")]
    UnsupportedMode(u8),
    #[error("authentication failed: wrong key, wrong context, or tampered data")]
    AuthenticationFailed,
    #[error("the system random number generator failed")]
    Rng,
}

/// A subject's data encryption key. Zeroed in memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Dek([u8; DEK_LEN]);

impl Dek {
    /// Wrap existing key bytes, for example after unwrapping them with a KMS.
    pub fn from_bytes(bytes: [u8; DEK_LEN]) -> Self {
        Dek(bytes)
    }

    /// Generate a new random key from the operating system's RNG.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; DEK_LEN];
        OsRng.try_fill_bytes(&mut bytes).map_err(|_| Error::Rng)?;
        Ok(Dek(bytes))
    }

    /// The raw key bytes. Handle with care.
    pub fn as_bytes(&self) -> &[u8; DEK_LEN] {
        &self.0
    }
}

/// Identifies which DEK encrypted a value, so the key can be looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; KEY_ID_LEN]);

/// Where a value lives. Bound into the ciphertext as additional authenticated
/// data, so a value copied to another row, column or table fails to decrypt.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub table: &'a [u8],
    pub column: &'a [u8],
    pub subject_id: &'a [u8],
}

fn push_field(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
    buf.extend_from_slice(field);
}

/// Additional authenticated data: label, length-prefixed context fields, and
/// the header bytes that precede the nonce (version, mode, key id).
fn build_aad(ctx: &Context<'_>, version: u8, mode: u8, key_id: &KeyId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        AAD_LABEL.len()
            + 12
            + ctx.table.len()
            + ctx.column.len()
            + ctx.subject_id.len()
            + 2
            + KEY_ID_LEN,
    );
    aad.extend_from_slice(AAD_LABEL);
    push_field(&mut aad, ctx.table);
    push_field(&mut aad, ctx.column);
    push_field(&mut aad, ctx.subject_id);
    aad.push(version);
    aad.push(mode);
    aad.extend_from_slice(&key_id.0);
    aad
}

/// Total ciphertext length for a plaintext of `plaintext_len` bytes.
pub const fn ciphertext_len(plaintext_len: usize) -> usize {
    HEADER_LEN + plaintext_len + TAG_LEN
}

/// Encrypt one value in randomised mode with a fresh random nonce.
pub fn encrypt(
    dek: &Dek,
    key_id: &KeyId,
    ctx: &Context<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut nonce).map_err(|_| Error::Rng)?;
    Ok(encrypt_with_nonce(dek, key_id, ctx, plaintext, &nonce))
}

/// Encrypt with a caller-supplied nonce.
///
/// For producing test vectors only. Reusing a nonce with the same key breaks
/// AES-GCM completely: use [`encrypt`] everywhere else.
#[doc(hidden)]
pub fn encrypt_with_nonce(
    dek: &Dek,
    key_id: &KeyId,
    ctx: &Context<'_>,
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(dek.as_bytes()).expect("DEK is 32 bytes");
    let aad = build_aad(ctx, FORMAT_VERSION, MODE_RANDOMIZED, key_id);
    let sealed = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .expect("AES-GCM encryption does not fail for in-memory buffers");

    let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
    out.push(FORMAT_VERSION);
    out.push(MODE_RANDOMIZED);
    out.extend_from_slice(&key_id.0);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed); // ciphertext followed by the 16-byte tag
    out
}

/// Read the key id from a ciphertext without decrypting it.
pub fn key_id(ciphertext: &[u8]) -> Result<KeyId, Error> {
    check_header(ciphertext)?;
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&ciphertext[2..2 + KEY_ID_LEN]);
    Ok(KeyId(id))
}

fn check_header(ciphertext: &[u8]) -> Result<(), Error> {
    if ciphertext.len() < HEADER_LEN + TAG_LEN {
        return Err(Error::TooShort);
    }
    if ciphertext[0] != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(ciphertext[0]));
    }
    if ciphertext[1] != MODE_RANDOMIZED {
        return Err(Error::UnsupportedMode(ciphertext[1]));
    }
    Ok(())
}

/// Decrypt one value. Fails if the key, the context or any byte is wrong.
pub fn decrypt(dek: &Dek, ctx: &Context<'_>, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let id = key_id(ciphertext)?;
    // check_header guarantees the length; a mismatch is still only the
    // generic authentication error.
    let nonce = Nonce::try_from(&ciphertext[2 + KEY_ID_LEN..HEADER_LEN])
        .map_err(|_| Error::AuthenticationFailed)?;
    let aad = build_aad(ctx, ciphertext[0], ciphertext[1], &id);
    let cipher = Aes256Gcm::new_from_slice(dek.as_bytes()).expect("DEK is 32 bytes");
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext[HEADER_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(subject: &'a [u8]) -> Context<'a> {
        Context {
            table: b"customers",
            column: b"email",
            subject_id: subject,
        }
    }

    #[test]
    fn round_trip() {
        let dek = Dek::generate().unwrap();
        let id = KeyId([7; KEY_ID_LEN]);
        let ct = encrypt(&dek, &id, &ctx(b"4711"), b"ada@example.com").unwrap();
        assert_eq!(ct.len(), ciphertext_len(15));
        assert_eq!(key_id(&ct).unwrap(), id);
        assert_eq!(
            decrypt(&dek, &ctx(b"4711"), &ct).unwrap(),
            b"ada@example.com"
        );
    }

    #[test]
    fn randomised_mode_gives_different_ciphertexts() {
        let dek = Dek::generate().unwrap();
        let id = KeyId([1; KEY_ID_LEN]);
        let a = encrypt(&dek, &id, &ctx(b"1"), b"same").unwrap();
        let b = encrypt(&dek, &id, &ctx(b"1"), b"same").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn value_moved_to_another_subject_fails() {
        let dek = Dek::generate().unwrap();
        let id = KeyId([1; KEY_ID_LEN]);
        let ct = encrypt(&dek, &id, &ctx(b"4711"), b"secret").unwrap();
        assert_eq!(
            decrypt(&dek, &ctx(b"4712"), &ct),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn wrong_key_fails() {
        let id = KeyId([1; KEY_ID_LEN]);
        let ct = encrypt(&Dek::generate().unwrap(), &id, &ctx(b"1"), b"secret").unwrap();
        assert_eq!(
            decrypt(&Dek::generate().unwrap(), &ctx(b"1"), &ct),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn tampering_fails() {
        let dek = Dek::generate().unwrap();
        let id = KeyId([1; KEY_ID_LEN]);
        let mut ct = encrypt(&dek, &id, &ctx(b"1"), b"secret").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert_eq!(
            decrypt(&dek, &ctx(b"1"), &ct),
            Err(Error::AuthenticationFailed)
        );
        ct[2] ^= 0x01; // key id is authenticated too
        assert_eq!(
            decrypt(&dek, &ctx(b"1"), &ct),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_short_and_unknown_versions() {
        let dek = Dek::generate().unwrap();
        assert_eq!(decrypt(&dek, &ctx(b"1"), &[0x01; 10]), Err(Error::TooShort));
        let mut ct = encrypt(&dek, &KeyId([0; KEY_ID_LEN]), &ctx(b"1"), b"x").unwrap();
        ct[0] = 0x02;
        assert_eq!(
            decrypt(&dek, &ctx(b"1"), &ct),
            Err(Error::UnsupportedVersion(0x02))
        );
    }
}
