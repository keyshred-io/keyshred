// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred KMS providers.
//!
//! A KMS master key, which never leaves the KMS, wraps one shard key per
//! key-store shard. Subject DEKs sit inside the shard, sealed by the shard
//! key, so reading many subjects costs one KMS call per shard, not one per
//! subject.
//!
//! Providers: [`DevKms`], a local development key, and `AwsKms` (feature
//! `aws`). Planned: GCP KMS, Azure Key Vault and HashiCorp Vault, and master-key
//! rotation.

#![forbid(unsafe_code)]

#[cfg(feature = "aws")]
mod aws;
mod dev;

#[cfg(feature = "aws")]
pub use aws::AwsKms;
pub use dev::DevKms;

use async_trait::async_trait;
use keyshred_core::secret::SecretKey;

/// Errors from a KMS provider. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum KmsError {
    /// The wrapped key, its context or the master key did not match.
    /// Deliberately one error, with no detail.
    #[error("KMS unwrap failed: wrong key, wrong context, or tampered data")]
    AuthenticationFailed,
    /// The provider is misconfigured (for example an unreadable key file).
    #[error("KMS configuration error: {0}")]
    Config(String),
    /// Reading or writing local provider state failed.
    #[error("KMS I/O error")]
    Io(#[from] std::io::Error),
    /// The KMS provider failed (network, permissions, throttling, disabled
    /// key). The message comes from the provider and holds no key material.
    #[error("KMS provider error: {0}")]
    Provider(String),
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed")]
    Rng,
}

/// Wraps and unwraps shard keys with a master key held by a KMS.
///
/// `context` is additional authenticated data: unwrapping only succeeds with
/// the same context that was used to wrap. Providers map it to their own
/// mechanism (for example AWS KMS encryption context).
#[async_trait]
pub trait Kms: Send + Sync {
    /// Identifies the master key. Recorded in every shard header.
    fn key_ref(&self) -> &str;

    /// Wrap `key` under the master key, bound to `context`.
    async fn wrap(&self, key: &SecretKey, context: &[u8]) -> Result<Vec<u8>, KmsError>;

    /// Unwrap a key produced by [`Kms::wrap`] with the same `context`.
    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> Result<SecretKey, KmsError>;
}
