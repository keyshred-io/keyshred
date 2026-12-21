// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Minimal blob storage with conditional writes: the one primitive the sharded
//! key store needs from a local folder or an object store.

use crate::StoreError;
use async_trait::async_trait;

/// Opaque version tag of a stored blob (for example an ETag). Changes on every
/// write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version(pub String);

/// A blob and its current version.
pub struct Blob {
    /// The blob's contents.
    pub bytes: Vec<u8>,
    /// Its version, for a later conditional write.
    pub version: Version,
}

/// Condition for a write.
#[derive(Clone, Debug)]
pub enum PutMode {
    /// Write only if no blob exists at the path (`If-None-Match: *`).
    Create,
    /// Write only if the blob still has this version (`If-Match`).
    Update(Version),
}

/// Outcome of a conditional write.
#[derive(Debug)]
pub enum PutOutcome {
    /// The blob was written durably and has this new version.
    Written(Version),
    /// The condition failed: another writer got there first. Re-read and retry.
    Conflict,
}

/// Storage for whole blobs addressed by relative paths such as
/// `v1/shards/0001.ks`.
///
/// Writes must be atomic (readers see the old or the new blob, never a mix)
/// and conditional (see [`PutMode`]). Overwriting a blob must not keep the old
/// contents retrievable (no object versioning).
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Read a blob, or `None` if it does not exist.
    async fn get(&self, path: &str) -> Result<Option<Blob>, StoreError>;

    /// Write a blob if `mode`'s condition holds.
    async fn put(&self, path: &str, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, StoreError>;

    /// Fail if the storage keeps old versions of overwritten blobs, where the
    /// backend can tell. Called before the first write of key material. The
    /// default (for local folders) does nothing.
    async fn ensure_no_versioning(&self) -> Result<(), StoreError> {
        Ok(())
    }
}
