// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Blob storage on object stores (S3 and S3-compatible, GCS, Azure Blob)
//! through the `object_store` crate.

use crate::blob::{Blob, BlobStore, PutMode, PutOutcome, Version};
use crate::StoreError;
use async_trait::async_trait;
use object_store::path::Path as ObjectPath;
use object_store::{
    GetOptions, ObjectStore, PutMode as OsPutMode, PutOptions, PutPayload, UpdateVersion,
};
use std::sync::Arc;

/// Where the versioning check comes from for a given provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersioningDetection {
    /// The provider returns a version id on writes only when versioning is
    /// enabled or suspended (S3, S3-compatible, Azure Blob): a probe write
    /// detects it.
    VersionIdOnWrite,
    /// The provider returns a version (for example a GCS generation) on every
    /// write, so versioning cannot be detected. The operator must confirm it
    /// is off with [`ObjectStoreBlobs::allow_unverified_versioning`].
    Unverifiable,
    /// No versioning exists (in-memory store for tests).
    None,
}

const PROBE_PATH: &str = "v1/.versioning-probe";

/// A [`BlobStore`] on an object store, using ETags for conditional writes.
///
/// The key bucket must have **object versioning off**: otherwise every shard
/// rewrite, including the one that destroys a key, keeps the old object as a
/// previous version. Call [`BlobStore::ensure_no_versioning`] (the sharded key
/// store does this before its first write) to check where the provider allows
/// it. Provider soft delete (GCS, Azure) and replication cannot be detected;
/// see the threat model.
pub struct ObjectStoreBlobs {
    store: Arc<dyn ObjectStore>,
    prefix: ObjectPath,
    detection: VersioningDetection,
    allow_unverified: bool,
}

impl ObjectStoreBlobs {
    /// Wrap an object store. `prefix` is prepended to every blob path (may be
    /// empty). `detection` says how versioning can be checked for this provider.
    pub fn new(store: Arc<dyn ObjectStore>, prefix: &str, detection: VersioningDetection) -> Self {
        ObjectStoreBlobs {
            store,
            prefix: ObjectPath::from(prefix.trim_matches('/')),
            detection,
            allow_unverified: false,
        }
    }

    /// Open a store from a URL, with credentials and endpoints from the
    /// environment (for S3: `AWS_REGION`, `AWS_ACCESS_KEY_ID`,
    /// `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT`, `AWS_ALLOW_HTTP`, ...).
    ///
    /// Supported: `memory://` (tests), and with the matching feature
    /// `s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`.
    pub fn from_url(url: &str) -> Result<Self, StoreError> {
        let bad = || StoreError::Config(format!("unsupported key store URL: {url}"));
        let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
        #[allow(unused_variables)] // bucket and os_err are unused without cloud features
        let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        #[allow(unused_variables)]
        let os_err = |e: object_store::Error| StoreError::Config(format!("object store: {e}"));
        match scheme {
            // No bucket: the whole rest is the prefix.
            "memory" => Ok(Self::new(
                Arc::new(object_store::memory::InMemory::new()),
                rest,
                VersioningDetection::None,
            )),
            #[cfg(feature = "aws")]
            "s3" => {
                let store = object_store::aws::AmazonS3Builder::from_env()
                    .with_bucket_name(bucket)
                    .with_conditional_put(object_store::aws::S3ConditionalPut::ETagMatch)
                    // A checksum on every write: integrity in transit, and
                    // required by buckets with Object Lock (the audit log).
                    .with_checksum_algorithm(object_store::aws::Checksum::SHA256)
                    .build()
                    .map_err(os_err)?;
                Ok(Self::new(
                    Arc::new(store),
                    prefix,
                    VersioningDetection::VersionIdOnWrite,
                ))
            }
            #[cfg(feature = "gcp")]
            "gs" => {
                let store = object_store::gcp::GoogleCloudStorageBuilder::from_env()
                    .with_bucket_name(bucket)
                    .build()
                    .map_err(os_err)?;
                Ok(Self::new(
                    Arc::new(store),
                    prefix,
                    VersioningDetection::Unverifiable,
                ))
            }
            #[cfg(feature = "azure")]
            "az" => {
                let store = object_store::azure::MicrosoftAzureBuilder::from_env()
                    .with_container_name(bucket)
                    .build()
                    .map_err(os_err)?;
                Ok(Self::new(
                    Arc::new(store),
                    prefix,
                    VersioningDetection::VersionIdOnWrite,
                ))
            }
            _ => Err(bad()),
        }
    }

    /// Confirm that versioning is off on a provider where KeyShred cannot
    /// check it (GCS). The operator takes responsibility for this setting.
    pub fn allow_unverified_versioning(mut self, allow: bool) -> Self {
        self.allow_unverified = allow;
        self
    }

    fn path(&self, path: &str) -> ObjectPath {
        self.prefix
            .parts()
            .chain(ObjectPath::from(path).parts())
            .collect()
    }
}

fn os_error(e: object_store::Error) -> StoreError {
    StoreError::Io(std::io::Error::other(e.to_string()))
}

#[async_trait]
impl BlobStore for ObjectStoreBlobs {
    async fn get(&self, path: &str) -> Result<Option<Blob>, StoreError> {
        let result = match self
            .store
            .get_opts(&self.path(path), GetOptions::default())
            .await
        {
            Ok(r) => r,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(os_error(e)),
        };
        let e_tag =
            result.meta.e_tag.clone().ok_or_else(|| {
                StoreError::Config("the object store did not return an ETag".into())
            })?;
        let bytes = result.bytes().await.map_err(os_error)?;
        Ok(Some(Blob {
            bytes: bytes.to_vec(),
            version: Version(e_tag),
        }))
    }

    async fn put(&self, path: &str, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, StoreError> {
        let mode = match mode {
            PutMode::Create => OsPutMode::Create,
            PutMode::Update(v) => OsPutMode::Update(UpdateVersion {
                e_tag: Some(v.0),
                version: None,
            }),
        };
        let opts = PutOptions {
            mode,
            ..PutOptions::default()
        };
        match self
            .store
            .put_opts(&self.path(path), PutPayload::from(bytes.to_vec()), opts)
            .await
        {
            Ok(result) => {
                let e_tag = result.e_tag.ok_or_else(|| {
                    StoreError::Config("the object store did not return an ETag".into())
                })?;
                Ok(PutOutcome::Written(Version(e_tag)))
            }
            Err(object_store::Error::AlreadyExists { .. })
            | Err(object_store::Error::Precondition { .. }) => Ok(PutOutcome::Conflict),
            Err(e) => Err(os_error(e)),
        }
    }

    async fn ensure_no_versioning(&self) -> Result<(), StoreError> {
        match self.detection {
            VersioningDetection::None => Ok(()),
            VersioningDetection::Unverifiable if self.allow_unverified => Ok(()),
            VersioningDetection::Unverifiable => Err(StoreError::Config(
                "KeyShred cannot check object versioning on this provider. Turn versioning \
                 (and soft delete) off on the key bucket, then confirm it with \
                 allow_unverified_versioning"
                    .into(),
            )),
            VersioningDetection::VersionIdOnWrite => {
                let opts = PutOptions::default(); // plain overwrite
                let result = self
                    .store
                    .put_opts(
                        &self.path(PROBE_PATH),
                        PutPayload::from_static(b"probe"),
                        opts,
                    )
                    .await
                    .map_err(os_error)?;
                match result.version {
                    None => Ok(()),
                    Some(_) => Err(StoreError::Config(
                        "object versioning is enabled (or suspended) on the key bucket. \
                         KeyShred refuses to write keys there: destroyed keys would survive \
                         as old object versions. Use a bucket with versioning never enabled"
                            .into(),
                    )),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn conditional_writes_on_memory_store() {
        let store = ObjectStoreBlobs::from_url("memory://prefix").unwrap();
        assert!(store.get("a.ks").await.unwrap().is_none());
        let PutOutcome::Written(v1) = store.put("a.ks", b"one", PutMode::Create).await.unwrap()
        else {
            panic!("create failed")
        };
        assert!(matches!(
            store.put("a.ks", b"x", PutMode::Create).await.unwrap(),
            PutOutcome::Conflict
        ));
        let PutOutcome::Written(_) = store
            .put("a.ks", b"two", PutMode::Update(v1.clone()))
            .await
            .unwrap()
        else {
            panic!("update failed")
        };
        assert!(matches!(
            store
                .put("a.ks", b"stale", PutMode::Update(v1))
                .await
                .unwrap(),
            PutOutcome::Conflict
        ));
        assert_eq!(store.get("a.ks").await.unwrap().unwrap().bytes, b"two");
        store.ensure_no_versioning().await.unwrap();
    }

    #[test]
    fn prefixes_paths() {
        let s = ObjectStoreBlobs::from_url("memory://keys/prod").unwrap();
        assert_eq!(s.path("v1/meta.json").as_ref(), "keys/prod/v1/meta.json");
        let s = ObjectStoreBlobs::from_url("memory://").unwrap();
        assert_eq!(s.path("v1/meta.json").as_ref(), "v1/meta.json");
        assert!(ObjectStoreBlobs::from_url("ftp://x").is_err());
    }
}
