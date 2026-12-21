// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred on real object storage and KMS (S3 or S3-compatible, AWS KMS or an
//! emulator). Runs only when these are set (scripts/test-object-storage.sh
//! does it with local containers):
//!
//! - KEYSHRED_TEST_S3_URL            s3:// URL of a bucket with versioning off
//! - KEYSHRED_TEST_S3_AUDIT_URL      s3:// URL for audit logs
//! - KEYSHRED_TEST_S3_VERSIONED_URL  s3:// URL of a bucket with versioning on
//! - KEYSHRED_TEST_AWS_KMS_KEY       AWS KMS key ARN
//!
//! Every test works under a fresh random prefix.

#![cfg(feature = "aws")]

use arrow_array::{ArrayRef, Int64Array, RecordBatch, StringArray};
use keyshred::kms::{AwsKms, Kms};
use keyshred::store::{BlobStore, KeyStore, ObjectStoreBlobs, ShardedKeyStore, StoreError};
use keyshred::{Client, ClientConfig, ErasureOutcome, Error, Policy};
use std::sync::Arc;
use std::time::Duration;

struct Env {
    keys: String,
    audit: String,
    versioned: String,
    kms_key: String,
}

fn env() -> Option<Env> {
    let get = |k: &str| std::env::var(k).ok();
    let e = Env {
        keys: get("KEYSHRED_TEST_S3_URL")?,
        audit: get("KEYSHRED_TEST_S3_AUDIT_URL")?,
        versioned: get("KEYSHRED_TEST_S3_VERSIONED_URL")?,
        kms_key: get("KEYSHRED_TEST_AWS_KMS_KEY")?,
    };
    Some(e)
}

macro_rules! require_env {
    () => {
        match env() {
            Some(e) => e,
            None => {
                eprintln!("skipped: object-storage test environment is not set");
                return;
            }
        }
    };
}

fn unique(url: &str) -> String {
    let mut id = [0u8; 8];
    getrandom(&mut id);
    format!("{}/run-{}", url.trim_end_matches('/'), hex(&id))
}

fn getrandom(buf: &mut [u8]) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    for chunk in buf.chunks_mut(8) {
        let v = RandomState::new().build_hasher().finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn store(url: &str, kms_key: &str, shards: u32) -> ShardedKeyStore {
    let blobs: Arc<dyn BlobStore> = Arc::new(ObjectStoreBlobs::from_url(url).unwrap());
    let kms: Arc<dyn Kms> = Arc::new(AwsKms::new(kms_key).await.unwrap());
    ShardedKeyStore::open_or_init(blobs, kms, shards)
        .await
        .unwrap()
}

#[tokio::test]
async fn refuses_a_versioned_key_bucket() {
    let e = require_env!();
    let mut config = ClientConfig::new(
        unique(&e.versioned),
        unique(&e.audit),
        format!("aws-kms://{}", e.kms_key),
        "live-test",
    );
    config.shard_count = 4;
    match Client::open(config).await {
        Err(Error::Store(StoreError::Config(msg))) => assert!(msg.contains("versioning"), "{msg}"),
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("opened a key store on a versioned bucket"),
    }
}

#[tokio::test]
async fn end_to_end_with_s3_and_kms() {
    let e = require_env!();
    let mut config = ClientConfig::new(
        unique(&e.keys),
        unique(&e.audit),
        format!("aws-kms://{}", e.kms_key),
        "live-test",
    );
    config.shard_count = 16;
    config.cache_ttl = Duration::from_secs(30);
    let ks = Client::open(config).await.unwrap();
    let policy = Policy::from_yaml(
        "version: 1\ntables:\n  customers:\n    subject: customer_id\n    encrypt: [email]\n",
    )
    .unwrap();
    let batch = RecordBatch::try_from_iter(vec![
        (
            "customer_id",
            Arc::new(Int64Array::from(vec![1, 2, 1])) as ArrayRef,
        ),
        (
            "email",
            Arc::new(StringArray::from(vec![
                "a@example.com",
                "b@example.com",
                "c@example.com",
            ])) as ArrayRef,
        ),
    ])
    .unwrap();
    let safe = ks.encrypt(&batch, &policy, "customers").await.unwrap();
    let cert = ks.forget(b"1", "live test").await.unwrap();
    assert_eq!(cert.outcome, ErasureOutcome::KeyDestroyed);
    let back = ks
        .decrypt(&safe, &policy, "customers", "live test")
        .await
        .unwrap();
    assert_eq!(back.erased.true_count(), 2);
    assert_eq!(ks.audit().verify().await.unwrap(), 3);
}

/// Separate store instances on separate threads, as separate machines would
/// be, create keys for the same subjects at once.
#[test]
fn concurrent_writers_on_s3() {
    let Some(e) = env() else {
        eprintln!("skipped: object-storage test environment is not set");
        return;
    };
    let url = unique(&e.keys);
    let subjects: Vec<Vec<u8>> = (0..20).map(|i| format!("c-{i}").into_bytes()).collect();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(store(&url, &e.kms_key, 2));
    let handles: Vec<_> = (0..6)
        .map(|w| {
            let (url, key) = (url.clone(), e.kms_key.clone());
            let mut subjects = subjects.clone();
            subjects.rotate_left(w * 3);
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let ks = store(&url, &key, 2).await;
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
            assert_eq!(
                *seen.entry(subject).or_insert(key_id),
                key_id,
                "two keys for one subject"
            );
        }
    }
    assert_eq!(seen.len(), 20);
}

#[tokio::test]
async fn destroyed_key_cannot_be_recovered_from_s3() {
    use keyshred::format::shard;
    let e = require_env!();
    let url = unique(&e.keys);
    let ks = store(&url, &e.kms_key, 1).await;
    let keys = ks.get_or_create_many(&[b"ada", b"bob"]).await.unwrap();
    ks.destroy(b"ada").await.unwrap();

    // Read the shard object directly and decrypt it with the KMS, as someone
    // holding both would: the destroyed DEK is not there.
    let blobs = ObjectStoreBlobs::from_url(&url).unwrap();
    let file = blobs.get("v1/shards/0000.ks").await.unwrap().unwrap().bytes;
    let (h, len) = shard::decode_header(&file).unwrap();
    let kms = AwsKms::new(e.kms_key.clone()).await.unwrap();
    let ctx = shard::shard_key_context(&h.store_id, h.shard_count, h.shard_id);
    let shard_key = kms.unwrap(&h.wrapped_shard_key, &ctx).await.unwrap();
    let deks: Vec<[u8; 32]> = shard::decode_body(&file, len, &shard_key)
        .unwrap()
        .iter()
        .map(|e| *e.dek.as_bytes())
        .collect();
    assert!(!deks.contains(keys[0].dek.as_bytes()));
    assert!(deks.contains(keys[1].dek.as_bytes()));
    assert!(!file.windows(32).any(|w| w == keys[0].dek.as_bytes()));
}
