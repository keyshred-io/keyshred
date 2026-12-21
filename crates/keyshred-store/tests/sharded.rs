// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Behaviour of the sharded key store on a local folder: exactly one key per
//! subject under concurrency, and real deletion on destroy.

use keyshred_core::secret::SecretKey;
use keyshred_core::shard;
use keyshred_kms::{DevKms, Kms, KmsError};
use keyshred_store::{BlobStore, Destroyed, KeyStore, LocalFolder, ShardedKeyStore, StoreError};
use std::path::Path;
use std::sync::Arc;

fn kms(dir: &Path) -> Arc<DevKms> {
    Arc::new(DevKms::open_or_create(&dir.join("dev-master.key")).unwrap())
}

async fn store(dir: &Path, shards: u32) -> ShardedKeyStore {
    let blobs = Arc::new(LocalFolder::new(dir.join("store")));
    ShardedKeyStore::open_or_init(blobs, kms(dir), shards)
        .await
        .unwrap()
}

#[tokio::test]
async fn create_get_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let ks = store(dir.path(), 16).await;
    let created = ks
        .get_or_create_many(&[b"4711", b"4712", b"4711"])
        .await
        .unwrap();
    assert_eq!(created.len(), 3);
    assert_eq!(
        created[0].key_id, created[2].key_id,
        "same subject, same key"
    );
    assert_ne!(created[0].key_id, created[1].key_id);

    // A second instance (as on another machine) sees the same keys.
    let again = store(dir.path(), 16).await;
    let got = again.get_many(&[b"4711", b"nobody"]).await.unwrap();
    let k = got[0].as_ref().unwrap();
    assert_eq!(k.key_id, created[0].key_id);
    assert_eq!(k.dek.as_bytes(), created[0].dek.as_bytes());
    assert!(got[1].is_none());
}

/// A batch spread over many shards (written concurrently, flushed once)
/// returns one key per subject, and every key is in the store afterwards.
#[tokio::test]
async fn large_batch_across_many_shards() {
    let dir = tempfile::tempdir().unwrap();
    let ks = store(dir.path(), 4096).await;
    let ids: Vec<Vec<u8>> = (0..3000).map(|i| format!("{i}").into_bytes()).collect();
    let mut subjects: Vec<&[u8]> = ids.iter().map(Vec::as_slice).collect();
    subjects.push(b"7"); // a repeat within the batch
    let started = std::time::Instant::now();
    let created = ks.get_or_create_many(&subjects).await.unwrap();
    eprintln!("created 3000 keys in {:?}", started.elapsed());
    assert_eq!(created.len(), subjects.len());
    for (k, s) in created.iter().zip(&subjects) {
        assert_eq!(k.subject_id, *s);
    }
    assert_eq!(created[7].key_id, created[3000].key_id);

    // Creating again returns the same keys; a fresh instance reads them all.
    let again = ks.get_or_create_many(&subjects).await.unwrap();
    let other = store(dir.path(), 4096).await;
    let read = other.get_many(&subjects).await.unwrap();
    for ((a, b), c) in created.iter().zip(&again).zip(&read) {
        let c = c.as_ref().expect("key persisted");
        assert_eq!(a.key_id, b.key_id);
        assert_eq!(a.key_id, c.key_id);
        assert_eq!(a.dek.as_bytes(), c.dek.as_bytes());
    }
}

/// Many writers, each with its own store instance and OS thread (as separate
/// processes would be), create keys for the same subjects at once. Every
/// writer must get the same key for each subject.
#[test]
fn concurrent_writers_get_exactly_one_key_per_subject() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let subjects: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("customer-{i}").into_bytes())
        .collect();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(store(&root, 4)); // initialise once

    let handles: Vec<_> = (0..8)
        .map(|w| {
            let root = root.clone();
            let mut subjects = subjects.clone();
            subjects.rotate_left(w * 5); // different orders per writer
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let ks = store(&root, 4).await;
                    let refs: Vec<&[u8]> = subjects.iter().map(|s| s.as_slice()).collect();
                    let keys = ks.get_or_create_many(&refs).await.unwrap();
                    keys.into_iter()
                        .map(|k| (k.subject_id, k.key_id, *k.dek.as_bytes()))
                        .collect::<Vec<_>>()
                })
            })
        })
        .collect();

    let mut seen = std::collections::HashMap::new();
    for h in handles {
        for (subject, key_id, dek) in h.join().unwrap() {
            let first = seen.entry(subject).or_insert((key_id, dek));
            assert_eq!(first.0, key_id, "two different keys for one subject");
            assert_eq!(first.1, dek);
        }
    }
    assert_eq!(seen.len(), subjects.len());
}

/// Every file under `root`, recursively.
fn all_files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Decrypt every shard file in the store with the KMS and return all DEKs
/// found, as an attacker holding the KMS key and the current store could.
async fn recoverable_deks(root: &Path, kms: &dyn Kms) -> Vec<[u8; 32]> {
    let mut found = Vec::new();
    for path in all_files(&root.join("store")) {
        if path.extension().and_then(|e| e.to_str()) != Some("ks") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let (h, len) = shard::decode_header(&bytes).unwrap();
        let ctx = shard::shard_key_context(&h.store_id, h.shard_count, h.shard_id);
        let key = kms.unwrap(&h.wrapped_shard_key, &ctx).await.unwrap();
        for e in shard::decode_body(&bytes, len, &key).unwrap() {
            found.push(*e.dek.as_bytes());
        }
    }
    found
}

#[tokio::test]
async fn destroyed_key_cannot_be_recovered_from_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let ks = store(dir.path(), 1).await; // one shard: both subjects share it
    let keys = ks.get_or_create_many(&[b"ada", b"bob"]).await.unwrap();
    let (ada, bob) = (&keys[0], &keys[1]);
    let shard_file = dir.path().join("store/v1/shards/0000.ks");
    let before = std::fs::read(&shard_file).unwrap();

    assert_eq!(
        ks.destroy(b"ada").await.unwrap(),
        Destroyed::Destroyed { key_id: ada.key_id }
    );
    assert_eq!(ks.destroy(b"ada").await.unwrap(), Destroyed::NotFound);

    // The store no longer returns it; the other subject is unaffected.
    let got = ks.get_many(&[b"ada", b"bob"]).await.unwrap();
    assert!(got[0].is_none());
    assert_eq!(got[1].as_ref().unwrap().dek.as_bytes(), bob.dek.as_bytes());

    // Nothing in the store, even decrypted with the KMS, holds the DEK, and
    // no file contains it in the clear.
    let kms = kms(dir.path());
    let deks = recoverable_deks(dir.path(), kms.as_ref()).await;
    assert!(!deks.contains(ada.dek.as_bytes()));
    assert!(deks.contains(bob.dek.as_bytes()));
    for path in all_files(dir.path()) {
        let bytes = std::fs::read(&path).unwrap();
        assert!(!contains(&bytes, ada.dek.as_bytes()), "{}", path.display());
        assert!(
            !path.to_string_lossy().contains(".tmp-"),
            "temporary file left behind"
        );
    }

    // The shard was re-sealed under a new shard key: an old copy of the file
    // (for example a backup) cannot be opened with the current shard key.
    let after = std::fs::read(&shard_file).unwrap();
    let (old_h, old_len) = shard::decode_header(&before).unwrap();
    let (new_h, _) = shard::decode_header(&after).unwrap();
    assert_ne!(old_h.wrapped_shard_key, new_h.wrapped_shard_key);
    let ctx = shard::shard_key_context(&new_h.store_id, new_h.shard_count, 0);
    let current_key: SecretKey = kms.unwrap(&new_h.wrapped_shard_key, &ctx).await.unwrap();
    assert!(shard::decode_body(&before, old_len, &current_key).is_err());

    // A returning subject gets a new, different key.
    let fresh = ks.get_or_create_many(&[b"ada"]).await.unwrap();
    assert_ne!(fresh[0].key_id, ada.key_id);
}

#[tokio::test]
async fn shards_cannot_be_moved_or_opened_with_another_kms() {
    let dir = tempfile::tempdir().unwrap();
    let ks = store(dir.path(), 2).await;
    // Find two subjects in different shards.
    let (a, b) = {
        let a = b"subject-a".to_vec();
        let ia = shard::shard_index(&a, 2).unwrap();
        let b = (0..100)
            .map(|i| format!("subject-{i}").into_bytes())
            .find(|s| shard::shard_index(s, 2).unwrap() != ia)
            .unwrap();
        (a, b)
    };
    ks.get_or_create_many(&[&a, &b]).await.unwrap();

    // Swapping the two shard files is detected.
    let shards = dir.path().join("store/v1/shards");
    let (f0, f1) = (shards.join("0000.ks"), shards.join("0001.ks"));
    let (b0, b1) = (std::fs::read(&f0).unwrap(), std::fs::read(&f1).unwrap());
    std::fs::write(&f0, &b1).unwrap();
    std::fs::write(&f1, &b0).unwrap();
    assert!(matches!(ks.get_many(&[&a]).await, Err(StoreError::Corrupt)));
    std::fs::write(&f0, &b0).unwrap();
    std::fs::write(&f1, &b1).unwrap();

    // A different master key cannot unwrap the shard keys.
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFolder::new(dir.path().join("store")));
    let other = ShardedKeyStore::open(blobs, Arc::new(DevKms::ephemeral().unwrap()))
        .await
        .unwrap();
    assert!(matches!(
        other.get_many(&[&a]).await,
        Err(StoreError::Kms(KmsError::AuthenticationFailed))
    ));
}

#[tokio::test]
async fn init_twice_fails_and_open_requires_init() {
    let dir = tempfile::tempdir().unwrap();
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalFolder::new(dir.path().join("store")));
    let kms: Arc<dyn Kms> = kms(dir.path());
    assert!(matches!(
        ShardedKeyStore::open(blobs.clone(), kms.clone()).await,
        Err(StoreError::NotInitialised)
    ));
    ShardedKeyStore::init(blobs.clone(), kms.clone(), 8)
        .await
        .unwrap();
    assert!(matches!(
        ShardedKeyStore::init(blobs.clone(), kms.clone(), 8).await,
        Err(StoreError::AlreadyInitialised)
    ));
    assert!(matches!(
        ShardedKeyStore::init(blobs, kms, 0).await,
        Err(StoreError::Config(_))
    ));
}
