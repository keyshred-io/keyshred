// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred key store.
//!
//! Stores each data subject's DEK separately from the data it protects. Every
//! backend must guarantee:
//!
//! 1. **Exactly one key per subject**, even with concurrent writers on many
//!    machines (atomic create-if-absent).
//! 2. **Durability.**
//! 3. **Real deletion**, with any backup retention under the operator's
//!    control, so that [`KeyStore::destroy`] removes key material for good.
//! 4. **Separation** from the data, with its own access control. Key material
//!    is only ever stored encrypted.
//!
//! The default implementation is [`ShardedKeyStore`]: subjects are spread over
//! a fixed number of shard files, each sealed by its own shard key, which the
//! KMS wraps. It runs on any [`BlobStore`] that supports conditional writes:
//! a [`LocalFolder`], or object storage (S3 and S3-compatible, GCS, Azure
//! Blob) with the `aws`, `gcp` or `azure` features. Postgres and DynamoDB will implement [`KeyStore`] directly.
//!
//! The format is specified in `docs/spec/key-store-format.md`.

#![forbid(unsafe_code)]

mod blob;
mod local;
#[cfg(feature = "object-store")]
mod object;
mod sharded;

pub use blob::{Blob, BlobStore, PutMode, PutOutcome, Version};
pub use local::LocalFolder;
#[cfg(feature = "object-store")]
pub use object::{ObjectStoreBlobs, VersioningDetection};
pub use sharded::{ShardedKeyStore, DEFAULT_CACHE_TTL, DEFAULT_SHARD_COUNT};

use async_trait::async_trait;
use keyshred_core::{Dek, KeyId};
use keyshred_kms::KmsError;

/// Errors from a key store. Messages never contain key material or subject ids.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Reading or writing the underlying storage failed.
    #[error("key store I/O error")]
    Io(#[from] std::io::Error),
    /// The KMS failed to wrap or unwrap a shard key.
    #[error(transparent)]
    Kms(#[from] KmsError),
    /// Stored data is malformed, failed authentication, or belongs to a
    /// different store or shard. Deliberately one error, with no detail.
    #[error("key store data is malformed or failed authentication")]
    Corrupt,
    /// No key store has been initialised at this location.
    #[error("no key store found at this location")]
    NotInitialised,
    /// A key store already exists at this location.
    #[error("a key store already exists at this location")]
    AlreadyInitialised,
    /// The store's configuration does not match (for example a different KMS
    /// key) or an argument is out of range.
    #[error("key store configuration error: {0}")]
    Config(String),
    /// Too many concurrent writers changed the same shard; try again.
    #[error("too many concurrent updates to one shard; try again")]
    Contention,
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed")]
    Rng,
}

/// A subject's key, as returned by the store. The DEK is zeroed when dropped.
#[derive(Clone)]
pub struct SubjectKey {
    /// The subject id the key belongs to.
    pub subject_id: Vec<u8>,
    /// Id of the key; stored in every ciphertext it produces.
    pub key_id: KeyId,
    /// The subject's DEK.
    pub dek: Dek,
}

/// Result of [`KeyStore::destroy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destroyed {
    /// The subject's key existed and has been removed.
    Destroyed {
        /// Id of the destroyed key, for the erasure certificate.
        key_id: KeyId,
    },
    /// The subject had no key.
    NotFound,
}

/// Stores exactly one DEK per data subject.
#[async_trait]
pub trait KeyStore: Send + Sync {
    /// Return each subject's key, creating keys for subjects that have none.
    /// Results are in the same order as `subjects`. A key is returned only
    /// after it has been durably stored.
    async fn get_or_create_many(&self, subjects: &[&[u8]]) -> Result<Vec<SubjectKey>, StoreError>;

    /// Return each subject's key, or `None` if the subject has no key (never
    /// had one, or it was destroyed). Results are in the same order as
    /// `subjects`.
    async fn get_many(&self, subjects: &[&[u8]]) -> Result<Vec<Option<SubjectKey>>, StoreError>;

    /// Destroy a subject's key. Every value encrypted under it becomes
    /// unreadable once no copy of the key remains (see the threat model for
    /// caches and backups). A later `get_or_create_many` for the same subject
    /// creates a new, different key.
    async fn destroy(&self, subject: &[u8]) -> Result<Destroyed, StoreError>;
}
