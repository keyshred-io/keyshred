// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The sharded key store on object storage (in-memory object store), and the
//! shard cache.

#![cfg(feature = "object-store")]

use keyshred_kms::{DevKms, Kms};
use keyshred_store::{
    BlobStore, Destroyed, KeyStore, ObjectStoreBlobs, ShardedKeyStore, StoreError,
    VersioningDetection,
};
use object_store::memory::InMemory;
use object_store::ObjectStore;
use std::sync::Arc;
use std::time::Duration;

fn blobs(store: &Arc<InMemory>) -> Arc<dyn BlobStore> {
    let store: Arc<dyn ObjectStore> = store.clone();
    Arc::new(ObjectStoreBlobs::new(
        store,
        "keys",
        VersioningDetection::None,
    ))
}

async fn open(store: &Arc<InMemory>, kms: &Arc<DevKms>, ttl: Duration) -> ShardedKeyStore {
    let kms: Arc<dyn Kms> = kms.clone();
    ShardedKeyStore::open_or_init(blobs(store), kms, 4)
        .await
        .unwrap()
        .with_cache_ttl(ttl)
}

#[test]
fn concurrent_writers_get_exactly_one_key_per_subject() {
    let store = Arc::new(InMemory::new());
    let kms = Arc::new(DevKms::ephemeral().unwrap());
    let subjects: Vec<Vec<u8>> = (0..40).map(|i| format!("c-{i}").into_bytes()).collect();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(open(&store, &kms, Duration::ZERO));

    let handles: Vec<_> = (0..8)
        .map(|w| {
            let (store, kms) = (store.clone(), kms.clone());
            let mut subjects = subjects.clone();
            subjects.rotate_left(w * 5);
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let ks = open(&store, &kms, Duration::from_secs(60)).await;
                        let refs: Vec<&[u8]> = subjects.iter().map(|s| s.as_slice()).collect();
                        ks.get_or_create_many(&refs)
                            .await
                            .unwrap()
                            .into_iter()
                            .map(|k| (k.subject_id, k.key_id))
                            .collect::<Vec<_>>()
                    })
            })
        })
        .collect();
    let mut seen = std::collections::HashMap::new();
    for h in handles {
        for (subject, key_id) in h.join().unwrap() {
            assert_eq!(*seen.entry(subject).or_insert(key_id), key_id);
        }
    }
    assert_eq!(seen.len(), 40);
}

#[tokio::test]
async fn destroy_on_object_storage() {
    let store = Arc::new(InMemory::new());
    let kms = Arc::new(DevKms::ephemeral().unwrap());
    let ks = open(&store, &kms, Duration::from_secs(60)).await;
    let keys = ks.get_or_create_many(&[b"ada", b"bob"]).await.unwrap();
    assert_eq!(
        ks.destroy(b"ada").await.unwrap(),
        Destroyed::Destroyed {
            key_id: keys[0].key_id
        }
    );
    // Its own cache is cleared at once.
    let got = ks.get_many(&[b"ada", b"bob"]).await.unwrap();
    assert!(got[0].is_none());
    assert_eq!(got[1].as_ref().unwrap().key_id, keys[1].key_id);
}

#[tokio::test]
async fn cache_serves_hits_but_never_hides_new_keys() {
    let store = Arc::new(InMemory::new());
    let kms = Arc::new(DevKms::ephemeral().unwrap());
    let writer = open(&store, &kms, Duration::ZERO).await;
    let cached = open(&store, &kms, Duration::from_secs(3600)).await;
    let uncached = open(&store, &kms, Duration::ZERO).await;

    writer.get_or_create_many(&[b"ada"]).await.unwrap();
    assert!(cached.get_many(&[b"ada"]).await.unwrap()[0].is_some());

    // A key created elsewhere is found at once, even with a warm cache.
    writer.get_or_create_many(&[b"bob"]).await.unwrap();
    assert!(cached.get_many(&[b"bob"]).await.unwrap()[0].is_some());

    // A key destroyed elsewhere stays usable from the cache until it expires
    // (the documented erasure delay); without a cache it is gone at once.
    writer.destroy(b"ada").await.unwrap();
    assert!(cached.get_many(&[b"ada"]).await.unwrap()[0].is_some());
    assert!(uncached.get_many(&[b"ada"]).await.unwrap()[0].is_none());

    let short = open(&store, &kms, Duration::from_millis(50)).await;
    writer.get_or_create_many(&[b"cy"]).await.unwrap();
    assert!(short.get_many(&[b"cy"]).await.unwrap()[0].is_some());
    writer.destroy(b"cy").await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(short.get_many(&[b"cy"]).await.unwrap()[0].is_none());
}

#[tokio::test]
async fn refuses_unverifiable_versioning_unless_confirmed() {
    let mem: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let kms: Arc<dyn Kms> = Arc::new(DevKms::ephemeral().unwrap());
    let unverified: Arc<dyn BlobStore> = Arc::new(ObjectStoreBlobs::new(
        mem.clone(),
        "",
        VersioningDetection::Unverifiable,
    ));
    assert!(matches!(
        ShardedKeyStore::init(unverified, kms.clone(), 4).await,
        Err(StoreError::Config(msg)) if msg.contains("versioning")
    ));
    let confirmed: Arc<dyn BlobStore> = Arc::new(
        ObjectStoreBlobs::new(mem, "", VersioningDetection::Unverifiable)
            .allow_unverified_versioning(true),
    );
    ShardedKeyStore::init(confirmed, kms, 4).await.unwrap();
}
