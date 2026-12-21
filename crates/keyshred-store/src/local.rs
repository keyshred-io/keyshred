// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Blob storage in a local folder, for laptops, tests and the quickstart.

use crate::blob::{Blob, BlobStore, PutMode, PutOutcome, Version};
use crate::StoreError;
use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

/// A [`BlobStore`] in a local folder (for example `~/.keyshred/store`).
///
/// Conditional writes take an exclusive OS file lock on `<blob>.lock`, compare
/// the current contents, write a temporary file, flush it to disk and rename
/// it over the blob. The lock is released when the write finishes or the
/// process exits, so a crash never leaves the store locked. The version of a
/// blob is the SHA-256 of its contents.
///
/// On macOS a durable write needs `F_FULLFSYNC`, which empties the whole
/// drive cache and costs tens of milliseconds. [`put`](BlobStore::put) pays
/// it for every write; [`put_unflushed`](BlobStore::put_unflushed) only
/// sends the data to the drive (`fsync`) and [`flush`](BlobStore::flush)
/// then empties the drive cache once for all of them. Elsewhere `fsync` is
/// already a full flush and `flush` does nothing.
///
/// File I/O runs synchronously inside the async methods; operations are short.
///
/// Deleting or overwriting a file does not guarantee that the old bytes are
/// erased from the disk (SSDs, copy-on-write file systems, snapshots,
/// backups). Use this backend for development and tests, not to protect real
/// personal data.
pub struct LocalFolder {
    root: PathBuf,
}

impl LocalFolder {
    /// Use `root` as the store's folder. It is created on first write.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        LocalFolder { root: root.into() }
    }

    /// The store's folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve(&self, path: &str) -> Result<PathBuf, StoreError> {
        let rel = Path::new(path);
        let safe = !path.is_empty() && rel.components().all(|c| matches!(c, Component::Normal(_)));
        if !safe {
            return Err(StoreError::Config("invalid blob path".into()));
        }
        Ok(self.root.join(rel))
    }

    fn put_sync(
        &self,
        path: &str,
        bytes: &[u8],
        mode: PutMode,
        full: bool,
    ) -> Result<PutOutcome, StoreError> {
        let target = self.resolve(path)?;
        let parent = target
            .parent()
            .ok_or_else(|| StoreError::Config("invalid blob path".into()))?;
        std::fs::create_dir_all(parent)?;

        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(with_suffix(&target, ".lock"))?;
        lock.lock()?; // released when `lock` is dropped, also on error

        let current = read_optional(&target)?;
        let ok = match (&mode, &current) {
            (PutMode::Create, None) => true,
            (PutMode::Update(expected), Some(bytes)) => version_of(bytes) == *expected,
            _ => false,
        };
        if !ok {
            return Ok(PutOutcome::Conflict);
        }

        let mut suffix = [0u8; 8];
        OsRng
            .try_fill_bytes(&mut suffix)
            .map_err(|_| StoreError::Rng)?;
        let tmp = with_suffix(&target, &format!(".tmp-{}", hex::encode(suffix)));
        let result = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(bytes)?;
            sync_file(&f, full)?;
            std::fs::rename(&tmp, &target)?;
            sync_dir(parent, full)
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        drop(lock);
        Ok(PutOutcome::Written(version_of(bytes)))
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn version_of(bytes: &[u8]) -> Version {
    Version(hex::encode(Sha256::digest(bytes)))
}

/// Send a file's data to the drive. `full`: also empty the drive's cache
/// (only differs on macOS, where `sync_all` is `F_FULLFSYNC`).
fn sync_file(f: &std::fs::File, full: bool) -> std::io::Result<()> {
    #[cfg(target_vendor = "apple")]
    if !full {
        return rustix::fs::fsync(f).map_err(std::io::Error::from);
    }
    let _ = full;
    f.sync_all()
}

/// Flush a directory entry change (the rename) to disk where the OS allows it.
fn sync_dir(dir: &Path, full: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        sync_file(&std::fs::File::open(dir)?, full)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, full);
        Ok(())
    }
}

#[async_trait]
impl BlobStore for LocalFolder {
    async fn get(&self, path: &str) -> Result<Option<Blob>, StoreError> {
        let target = self.resolve(path)?;
        Ok(read_optional(&target)?.map(|bytes| Blob {
            version: version_of(&bytes),
            bytes,
        }))
    }

    async fn put(&self, path: &str, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, StoreError> {
        self.put_sync(path, bytes, mode, true)
    }

    async fn put_unflushed(
        &self,
        path: &str,
        bytes: &[u8],
        mode: PutMode,
    ) -> Result<PutOutcome, StoreError> {
        self.put_sync(path, bytes, mode, false)
    }

    async fn flush(&self) -> Result<(), StoreError> {
        // F_FULLFSYNC on any file empties the drive cache, which holds the
        // data that put_unflushed sent with fsync.
        #[cfg(target_vendor = "apple")]
        match std::fs::File::open(&self.root) {
            Ok(dir) => dir.sync_all()?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn conditional_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFolder::new(dir.path());
        assert!(store.get("a/b.ks").await.unwrap().is_none());

        let PutOutcome::Written(v1) = store.put("a/b.ks", b"one", PutMode::Create).await.unwrap()
        else {
            panic!("create failed");
        };
        assert!(matches!(
            store
                .put("a/b.ks", b"again", PutMode::Create)
                .await
                .unwrap(),
            PutOutcome::Conflict
        ));
        let PutOutcome::Written(v2) = store
            .put("a/b.ks", b"two", PutMode::Update(v1.clone()))
            .await
            .unwrap()
        else {
            panic!("update failed");
        };
        assert!(matches!(
            store
                .put("a/b.ks", b"stale", PutMode::Update(v1))
                .await
                .unwrap(),
            PutOutcome::Conflict
        ));
        let blob = store.get("a/b.ks").await.unwrap().unwrap();
        assert_eq!(blob.bytes, b"two");
        assert_eq!(blob.version, v2);
    }

    #[tokio::test]
    async fn unflushed_writes_keep_the_conditions() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFolder::new(dir.path().join("not-yet-created"));
        store.flush().await.unwrap(); // nothing written yet
        let PutOutcome::Written(v1) = store
            .put_unflushed("s/1.ks", b"one", PutMode::Create)
            .await
            .unwrap()
        else {
            panic!("create failed");
        };
        assert!(matches!(
            store
                .put_unflushed("s/1.ks", b"x", PutMode::Create)
                .await
                .unwrap(),
            PutOutcome::Conflict
        ));
        assert!(matches!(
            store
                .put_unflushed("s/1.ks", b"two", PutMode::Update(v1))
                .await
                .unwrap(),
            PutOutcome::Written(_)
        ));
        store.flush().await.unwrap();
        assert_eq!(store.get("s/1.ks").await.unwrap().unwrap().bytes, b"two");
    }

    #[tokio::test]
    async fn rejects_paths_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFolder::new(dir.path());
        for bad in ["", "../x", "/etc/passwd", "a/../../x"] {
            assert!(store.get(bad).await.is_err(), "{bad}");
        }
    }
}
