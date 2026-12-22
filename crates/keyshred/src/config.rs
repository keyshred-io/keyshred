// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Opening a client from URLs.

use crate::Error;
use keyshred_kms::{DevKms, Kms};
use keyshred_store::{
    BlobStore, LocalFolder, ObjectStoreBlobs, DEFAULT_CACHE_TTL, DEFAULT_SHARD_COUNT,
};
use std::sync::Arc;
use std::time::Duration;

/// Where a client keeps its keys and audit log, and which KMS protects them.
///
/// | Setting | Examples |
/// |---|---|
/// | `key_store`, `audit` | `s3://acme-keyshred-keys/prod`, `gs://bucket/prefix`, `az://container/prefix`, `file:///var/lib/keyshred/store`, `memory://` (tests) |
/// | `kms` | `aws-kms://arn:aws:kms:eu-west-2:111122223333:key/…`, `dev:///home/me/.keyshred/dev-master.key` (development only) |
///
/// Cloud credentials, regions and endpoints come from the standard
/// environment variables of each provider. `s3://` and `aws-kms://` need the
/// `aws` feature, `gs://` the `gcp` feature and `az://` the `azure` feature.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Key-store location. Use a bucket with object versioning off.
    pub key_store: String,
    /// Audit-log location. Must differ from the key store; on object storage,
    /// use a separate bucket with Object Lock.
    pub audit: String,
    /// KMS that wraps shard keys and the audit key.
    pub kms: String,
    /// Who is acting, recorded in every audit entry.
    pub actor: String,
    /// How long decrypted shards are cached ([`DEFAULT_CACHE_TTL`]). A key
    /// destroyed elsewhere may be used here for up to this long.
    pub cache_ttl: Duration,
    /// Shard count if a new key store is created ([`DEFAULT_SHARD_COUNT`]).
    pub shard_count: u32,
    /// Confirm that versioning is off where KeyShred cannot check it (GCS).
    pub allow_unverified_versioning: bool,
}

impl ClientConfig {
    /// A configuration with default cache lifetime and shard count.
    pub fn new(
        key_store: impl Into<String>,
        audit: impl Into<String>,
        kms: impl Into<String>,
        actor: impl Into<String>,
    ) -> Self {
        ClientConfig {
            key_store: key_store.into(),
            audit: audit.into(),
            kms: kms.into(),
            actor: actor.into(),
            cache_ttl: DEFAULT_CACHE_TTL,
            shard_count: DEFAULT_SHARD_COUNT,
            allow_unverified_versioning: false,
        }
    }
}

/// Open blob storage from a URL.
pub(crate) fn blob_store(url: &str, allow_unverified: bool) -> Result<Arc<dyn BlobStore>, Error> {
    if let Some(path) = url.strip_prefix("file://") {
        return Ok(Arc::new(LocalFolder::new(absolute_path(path, "file")?)));
    }
    Ok(Arc::new(
        ObjectStoreBlobs::from_url(url)?.allow_unverified_versioning(allow_unverified),
    ))
}

/// The path part of a `file://` or `dev://` URL, which must be absolute
/// (`file:///var/lib/keyshred`, or `file:///C:/keyshred` on Windows).
fn absolute_path(path: &str, scheme: &str) -> Result<std::path::PathBuf, Error> {
    let b = path.as_bytes();
    // "/C:/..." from a Windows file URL: drop the leading slash.
    let path = if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
        &path[1..]
    } else {
        path
    };
    let path = std::path::PathBuf::from(path);
    if !path.is_absolute() {
        return Err(Error::Config(format!(
            "{scheme} URLs must hold an absolute path ({scheme}:///path)"
        )));
    }
    Ok(path)
}

/// Open a KMS from a URL. With `create`, a missing development key file is
/// created; without it, a missing file is an error.
pub(crate) async fn kms(url: &str, create: bool) -> Result<Arc<dyn Kms>, Error> {
    if let Some(path) = url.strip_prefix("dev://") {
        let path = absolute_path(path, "dev")?;
        return Ok(Arc::new(if create {
            DevKms::open_or_create(&path)?
        } else {
            DevKms::open(&path).map_err(|e| match e {
                keyshred_kms::KmsError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
                    Error::Config("no development master key at this location".into())
                }
                other => other.into(),
            })?
        }));
    }
    #[cfg(feature = "aws")]
    if let Some(key) = url.strip_prefix("aws-kms://") {
        return Ok(Arc::new(keyshred_kms::AwsKms::new(key).await?));
    }
    Err(Error::Config(format!(
        "unsupported KMS URL (or feature not enabled): {}",
        url.split("://").next().unwrap_or("")
    )))
}
