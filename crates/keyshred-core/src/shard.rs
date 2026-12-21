// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Key-store shard format, version 1.
//!
//! Subjects are spread over a fixed number of shards by [`shard_index`]. Each
//! shard file holds its own shard key, wrapped by the KMS, and a body sealed
//! with that shard key. The body lists every subject in the shard with its key
//! id and DEK. Subject ids and DEKs are never stored in the clear.
//!
//! This module only encodes and decodes bytes; it does no I/O and never calls
//! a KMS. The layout is specified in `docs/spec/key-store-format.md`. Any change
//! to it needs a new [`SHARD_FORMAT_VERSION`], new test vectors and a spec
//! update.

use crate::secret::{open, seal, seal_with_nonce, SealError, SecretKey, SEAL_OVERHEAD};
use crate::{Dek, KeyId, DEK_LEN, KEY_ID_LEN, NONCE_LEN};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// First four bytes of every shard file.
pub const SHARD_MAGIC: &[u8; 4] = b"KSSH";
/// Shard format version byte.
pub const SHARD_FORMAT_VERSION: u8 = 0x01;
/// Length of a store id in bytes.
pub const STORE_ID_LEN: usize = 16;
/// Largest supported number of shards.
pub const MAX_SHARD_COUNT: u32 = 1 << 20;
/// AAD label for the sealed shard body.
pub const BODY_AAD_LABEL: &[u8] = b"keyshred/shard/v1";
/// Label that starts the KMS context for wrapping a shard key.
pub const SHARD_KEY_CONTEXT_LABEL: &[u8] = b"keyshred/shard-key/v1";
/// Label hashed in front of the subject id by [`shard_index`].
pub const SHARD_INDEX_LABEL: &[u8] = b"keyshred/shard-index/v1";

/// Errors from encoding and decoding shard files.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShardError {
    /// The header is malformed or has an unsupported magic or version.
    #[error("shard file is malformed or has an unsupported version")]
    Malformed,
    /// The body failed authentication: wrong shard key, changed header or
    /// changed bytes. Deliberately one error, with no detail.
    #[error("shard file failed authentication")]
    AuthenticationFailed,
    /// A value does not fit the format (for example an over-long field or a
    /// shard id outside the shard count).
    #[error("value out of range for the shard format")]
    OutOfRange,
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed")]
    Rng,
}

impl From<SealError> for ShardError {
    fn from(e: SealError) -> Self {
        match e {
            SealError::AuthenticationFailed => ShardError::AuthenticationFailed,
            SealError::Rng => ShardError::Rng,
        }
    }
}

/// The shard a subject belongs to: the first 8 bytes of
/// `SHA-256(SHARD_INDEX_LABEL || subject_id)`, read as a big-endian integer,
/// modulo `shard_count`.
///
/// Returns [`ShardError::OutOfRange`] if `shard_count` is 0 or larger than
/// [`MAX_SHARD_COUNT`].
pub fn shard_index(subject_id: &[u8], shard_count: u32) -> Result<u32, ShardError> {
    check_count(shard_count)?;
    let digest = Sha256::new()
        .chain_update(SHARD_INDEX_LABEL)
        .chain_update(subject_id)
        .finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    Ok((u64::from_be_bytes(first) % u64::from(shard_count)) as u32)
}

fn check_count(shard_count: u32) -> Result<(), ShardError> {
    if shard_count == 0 || shard_count > MAX_SHARD_COUNT {
        return Err(ShardError::OutOfRange);
    }
    Ok(())
}

/// The KMS context (additional authenticated data) used when wrapping and
/// unwrapping a shard key. Binds the wrapped key to one shard of one store.
pub fn shard_key_context(
    store_id: &[u8; STORE_ID_LEN],
    shard_count: u32,
    shard_id: u32,
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(SHARD_KEY_CONTEXT_LABEL.len() + STORE_ID_LEN + 8);
    ctx.extend_from_slice(SHARD_KEY_CONTEXT_LABEL);
    ctx.extend_from_slice(store_id);
    ctx.extend_from_slice(&shard_count.to_be_bytes());
    ctx.extend_from_slice(&shard_id.to_be_bytes());
    ctx
}

/// The unencrypted header of a shard file. It is authenticated as part of the
/// body's AAD, so it cannot be changed without detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardHeader {
    /// Random id of the key store, from its `meta.json`.
    pub store_id: [u8; STORE_ID_LEN],
    /// Number of shards in the store.
    pub shard_count: u32,
    /// This shard's index, below `shard_count`.
    pub shard_id: u32,
    /// Incremented on every write of this shard.
    pub generation: u64,
    /// Which KMS key wrapped the shard key (provider-defined, UTF-8).
    pub kms_key_ref: String,
    /// The shard key, wrapped by the KMS (opaque bytes).
    pub wrapped_shard_key: Vec<u8>,
}

impl ShardHeader {
    /// Serialise the header (everything before the body nonce).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ShardError> {
        check_count(self.shard_count)?;
        if self.shard_id >= self.shard_count {
            return Err(ShardError::OutOfRange);
        }
        let key_ref = self.kms_key_ref.as_bytes();
        let ref_len = u16::try_from(key_ref.len()).map_err(|_| ShardError::OutOfRange)?;
        let wrapped_len =
            u16::try_from(self.wrapped_shard_key.len()).map_err(|_| ShardError::OutOfRange)?;
        let mut out = Vec::with_capacity(41 + key_ref.len() + self.wrapped_shard_key.len());
        out.extend_from_slice(SHARD_MAGIC);
        out.push(SHARD_FORMAT_VERSION);
        out.extend_from_slice(&self.store_id);
        out.extend_from_slice(&self.shard_count.to_be_bytes());
        out.extend_from_slice(&self.shard_id.to_be_bytes());
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&ref_len.to_be_bytes());
        out.extend_from_slice(key_ref);
        out.extend_from_slice(&wrapped_len.to_be_bytes());
        out.extend_from_slice(&self.wrapped_shard_key);
        Ok(out)
    }
}

/// One subject in a shard.
#[derive(Clone)]
pub struct Entry {
    /// The subject id, exactly as given by the caller.
    pub subject_id: Vec<u8>,
    /// Id of the subject's DEK, stored in every ciphertext it produces.
    pub key_id: KeyId,
    /// The subject's DEK.
    pub dek: Dek,
    /// When the DEK was created, in seconds since the Unix epoch.
    pub created_at: u64,
}

/// A bounds-checked reader over a byte slice. Never panics.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
}

/// Parse the header of a shard file without decrypting it. Returns the header
/// and its length in bytes (the offset of the body nonce).
pub fn decode_header(file: &[u8]) -> Result<(ShardHeader, usize), ShardError> {
    let mut r = Reader { buf: file, pos: 0 };
    let parse = |r: &mut Reader<'_>| -> Option<ShardHeader> {
        if r.take(4)? != SHARD_MAGIC || r.take(1)?[0] != SHARD_FORMAT_VERSION {
            return None;
        }
        let store_id = r.array()?;
        let shard_count = r.u32()?;
        let shard_id = r.u32()?;
        let generation = r.u64()?;
        let ref_len = r.u16()? as usize;
        let kms_key_ref = String::from_utf8(r.take(ref_len)?.to_vec()).ok()?;
        let wrapped_len = r.u16()? as usize;
        let wrapped_shard_key = r.take(wrapped_len)?.to_vec();
        Some(ShardHeader {
            store_id,
            shard_count,
            shard_id,
            generation,
            kms_key_ref,
            wrapped_shard_key,
        })
    };
    let header = parse(&mut r).ok_or(ShardError::Malformed)?;
    if check_count(header.shard_count).is_err() || header.shard_id >= header.shard_count {
        return Err(ShardError::Malformed);
    }
    if r.rest().len() < SEAL_OVERHEAD {
        return Err(ShardError::Malformed);
    }
    Ok((header, r.pos))
}

fn body_aad(header_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BODY_AAD_LABEL.len() + header_bytes.len());
    aad.extend_from_slice(BODY_AAD_LABEL);
    aad.extend_from_slice(header_bytes);
    aad
}

/// Serialise entries into the body plaintext, sorted by subject id. Zeroed
/// when dropped, because it contains DEKs.
fn body_plaintext(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>, ShardError> {
    let count = u32::try_from(entries.len()).map_err(|_| ShardError::OutOfRange)?;
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.subject_id.cmp(&b.subject_id));
    if sorted
        .windows(2)
        .any(|w| w[0].subject_id == w[1].subject_id)
    {
        return Err(ShardError::OutOfRange); // one key per subject
    }
    let size = 4 + entries
        .iter()
        .map(|e| 4 + e.subject_id.len() + KEY_ID_LEN + DEK_LEN + 8)
        .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&count.to_be_bytes());
    for e in sorted {
        let len = u32::try_from(e.subject_id.len()).map_err(|_| ShardError::OutOfRange)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&e.subject_id);
        out.extend_from_slice(&e.key_id.0);
        out.extend_from_slice(e.dek.as_bytes());
        out.extend_from_slice(&e.created_at.to_be_bytes());
    }
    Ok(out)
}

/// Encode a complete shard file: header, then the body sealed under
/// `shard_key` with a fresh random nonce.
pub fn encode(
    header: &ShardHeader,
    shard_key: &SecretKey,
    entries: &[Entry],
) -> Result<Vec<u8>, ShardError> {
    let header_bytes = header.to_bytes()?;
    let body = body_plaintext(entries)?;
    let sealed = seal(shard_key, &body_aad(&header_bytes), &body)?;
    Ok([header_bytes, sealed].concat())
}

/// Encode with a caller-supplied nonce.
///
/// For producing test vectors only. Use [`encode`] everywhere else.
#[doc(hidden)]
pub fn encode_with_nonce(
    header: &ShardHeader,
    shard_key: &SecretKey,
    entries: &[Entry],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, ShardError> {
    let header_bytes = header.to_bytes()?;
    let body = body_plaintext(entries)?;
    let sealed = seal_with_nonce(shard_key, &body_aad(&header_bytes), &body, nonce);
    Ok([header_bytes, sealed].concat())
}

/// Verify and decrypt the body of a shard file whose header has already been
/// read with [`decode_header`]. Entries come back sorted by subject id.
pub fn decode_body(
    file: &[u8],
    header_len: usize,
    shard_key: &SecretKey,
) -> Result<Vec<Entry>, ShardError> {
    let header_bytes = file.get(..header_len).ok_or(ShardError::Malformed)?;
    let sealed = &file[header_len..];
    let body = open(shard_key, &body_aad(header_bytes), sealed)?;
    // The body is authenticated, so a parse failure means a bug in the writer,
    // not an attack. It is still reported as an error, never a panic.
    let mut r = Reader { buf: &body, pos: 0 };
    let count = r.u32().ok_or(ShardError::Malformed)?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let entry = (|| {
            let len = r.u32()? as usize;
            let subject_id = r.take(len)?.to_vec();
            let key_id = KeyId(r.array()?);
            let dek = Dek::from_bytes(r.array()?);
            let created_at = r.u64()?;
            Some(Entry {
                subject_id,
                key_id,
                dek,
                created_at,
            })
        })()
        .ok_or(ShardError::Malformed)?;
        entries.push(entry);
    }
    if !r.rest().is_empty() {
        return Err(ShardError::Malformed);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> ShardHeader {
        ShardHeader {
            store_id: [5; STORE_ID_LEN],
            shard_count: 16,
            shard_id: 3,
            generation: 1,
            kms_key_ref: "dev".into(),
            wrapped_shard_key: vec![0xaa; 40],
        }
    }

    fn entry(subject: &[u8]) -> Entry {
        Entry {
            subject_id: subject.to_vec(),
            key_id: KeyId([7; KEY_ID_LEN]),
            dek: Dek::from_bytes([9; DEK_LEN]),
            created_at: 1_766_275_200,
        }
    }

    #[test]
    fn round_trip() {
        let key = SecretKey::generate().unwrap();
        let file = encode(&header(), &key, &[entry(b"b"), entry(b"a")]).unwrap();
        let (h, len) = decode_header(&file).unwrap();
        assert_eq!(h, header());
        let entries = decode_body(&file, len, &key).unwrap();
        let subjects: Vec<_> = entries.iter().map(|e| e.subject_id.clone()).collect();
        assert_eq!(subjects, vec![b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(entries[0].dek.as_bytes(), &[9; DEK_LEN]);
    }

    #[test]
    fn empty_shard_round_trips() {
        let key = SecretKey::generate().unwrap();
        let file = encode(&header(), &key, &[]).unwrap();
        let (_, len) = decode_header(&file).unwrap();
        assert!(decode_body(&file, len, &key).unwrap().is_empty());
    }

    #[test]
    fn header_change_or_wrong_key_fails() {
        let key = SecretKey::generate().unwrap();
        let file = encode(&header(), &key, &[entry(b"a")]).unwrap();
        let (_, len) = decode_header(&file).unwrap();
        assert!(matches!(
            decode_body(&file, len, &SecretKey::generate().unwrap()),
            Err(ShardError::AuthenticationFailed)
        ));
        let mut changed = file.clone();
        changed[30] ^= 1; // generation
        assert!(matches!(
            decode_body(&changed, len, &key),
            Err(ShardError::AuthenticationFailed)
        ));
    }

    #[test]
    fn duplicate_subjects_rejected() {
        let key = SecretKey::generate().unwrap();
        assert!(matches!(
            encode(&header(), &key, &[entry(b"a"), entry(b"a")]),
            Err(ShardError::OutOfRange)
        ));
    }

    #[test]
    fn malformed_headers_never_panic() {
        let key = SecretKey::generate().unwrap();
        let file = encode(&header(), &key, &[entry(b"a")]).unwrap();
        for n in 0..file.len() {
            let _ = decode_header(&file[..n]);
        }
        let mut bad = file.clone();
        bad[4] = 0x02;
        assert_eq!(decode_header(&bad), Err(ShardError::Malformed));
        let mut bad = file;
        bad[21..25].copy_from_slice(&0u32.to_be_bytes()); // shard count 0
        assert_eq!(decode_header(&bad), Err(ShardError::Malformed));
    }

    #[test]
    fn shard_index_is_stable_and_in_range() {
        assert_eq!(shard_index(b"4711", 4096), shard_index(b"4711", 4096));
        for i in 0..1000u32 {
            assert!(shard_index(&i.to_be_bytes(), 7).unwrap() < 7);
        }
        assert_eq!(shard_index(b"x", 0), Err(ShardError::OutOfRange));
        assert_eq!(shard_index(b"x", 1), Ok(0));
    }
}
