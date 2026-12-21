// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The sharded key store: one sealed file per shard, on any [`BlobStore`].

use crate::blob::{BlobStore, PutMode, PutOutcome, Version};
use crate::{Destroyed, KeyStore, StoreError, SubjectKey};
use async_trait::async_trait;
use futures_util::stream::{self, StreamExt};
use keyshred_core::secret::SecretKey;
use keyshred_core::shard::{self, Entry, ShardError, ShardHeader, MAX_SHARD_COUNT, STORE_ID_LEN};
use keyshred_core::{Dek, KeyId, KEY_ID_LEN};
use keyshred_kms::Kms;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default number of shards for a new store.
pub const DEFAULT_SHARD_COUNT: u32 = 4096;

/// Default lifetime of a cached shard. A key destroyed by another machine can
/// still be served from a reader's cache for up to this long.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);

/// How often a write is retried after losing a race for the same shard.
const MAX_ATTEMPTS: usize = 32;

/// How many shards a batch call reads or writes at the same time. Bounds the
/// parallel storage and KMS requests of one call.
const SHARD_CONCURRENCY: usize = 32;

const META_PATH: &str = "v1/meta.json";
const META_FORMAT: &str = "keyshred-store";

#[derive(Serialize, Deserialize)]
struct Meta {
    format: String,
    version: u32,
    store_id: String,
    shard_count: u32,
    kms_key_ref: String,
}

/// A decrypted shard and the version it was read at.
struct LoadedShard {
    header: ShardHeader,
    shard_key: SecretKey,
    entries: Vec<Entry>,
    version: Version,
}

/// The default [`KeyStore`]: subjects are spread over a fixed number of shard
/// files (`v1/shards/0000.ks`, ...), each sealed by its own shard key, which
/// the KMS wraps. Store settings live in `v1/meta.json`.
///
/// Writes use conditional puts and retry on conflict, so concurrent writers on
/// many machines never create two keys for one subject. Destroying a key
/// re-seals its shard under a fresh shard key.
///
/// Decrypted shards are cached for [`DEFAULT_CACHE_TTL`] (see
/// [`ShardedKeyStore::with_cache_ttl`]), so repeated reads cost no storage or
/// KMS calls. The cache only ever answers "this subject has this key": a
/// subject missing from a cached shard triggers a fresh read, so new keys are
/// always found. Writes always start from a fresh read. A key destroyed
/// elsewhere can still be served from the cache until its entry expires;
/// destroying through this instance clears its own cache immediately.
///
/// Before the first write, the store checks that the storage does not keep
/// old object versions ([`BlobStore::ensure_no_versioning`]).
pub struct ShardedKeyStore {
    blobs: Arc<dyn BlobStore>,
    kms: Arc<dyn Kms>,
    store_id: [u8; STORE_ID_LEN],
    shard_count: u32,
    cache_ttl: Duration,
    cache: Mutex<HashMap<u32, (Instant, Arc<LoadedShard>)>>,
    versioning_checked: AtomicBool,
}

fn shard_path(shard_id: u32) -> String {
    format!("v1/shards/{shard_id:04}.ks")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn corrupt(_: ShardError) -> StoreError {
    StoreError::Corrupt
}

impl ShardedKeyStore {
    /// Create a new, empty store with `shard_count` shards. Fails with
    /// [`StoreError::AlreadyInitialised`] if one exists.
    pub async fn init(
        blobs: Arc<dyn BlobStore>,
        kms: Arc<dyn Kms>,
        shard_count: u32,
    ) -> Result<Self, StoreError> {
        if shard_count == 0 || shard_count > MAX_SHARD_COUNT {
            return Err(StoreError::Config(format!(
                "shard count must be between 1 and {MAX_SHARD_COUNT}"
            )));
        }
        let mut store_id = [0u8; STORE_ID_LEN];
        OsRng
            .try_fill_bytes(&mut store_id)
            .map_err(|_| StoreError::Rng)?;
        let meta = Meta {
            format: META_FORMAT.into(),
            version: 1,
            store_id: hex::encode(store_id),
            shard_count,
            kms_key_ref: kms.key_ref().into(),
        };
        let json =
            serde_json::to_vec_pretty(&meta).map_err(|e| StoreError::Config(e.to_string()))?;
        blobs.ensure_no_versioning().await?;
        match blobs.put(META_PATH, &json, PutMode::Create).await? {
            PutOutcome::Written(_) => {
                let store = Self::assemble(blobs, kms, store_id, shard_count);
                store.versioning_checked.store(true, Ordering::Release);
                Ok(store)
            }
            PutOutcome::Conflict => Err(StoreError::AlreadyInitialised),
        }
    }

    /// Open an existing store. Fails if its KMS key reference differs from
    /// `kms`.
    pub async fn open(blobs: Arc<dyn BlobStore>, kms: Arc<dyn Kms>) -> Result<Self, StoreError> {
        let blob = blobs
            .get(META_PATH)
            .await?
            .ok_or(StoreError::NotInitialised)?;
        let meta: Meta = serde_json::from_slice(&blob.bytes).map_err(|_| StoreError::Corrupt)?;
        if meta.format != META_FORMAT || meta.version != 1 {
            return Err(StoreError::Config(
                "unsupported key store format version".into(),
            ));
        }
        let store_id: [u8; STORE_ID_LEN] = hex::decode(&meta.store_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(StoreError::Corrupt)?;
        if meta.shard_count == 0 || meta.shard_count > MAX_SHARD_COUNT {
            return Err(StoreError::Corrupt);
        }
        if meta.kms_key_ref != kms.key_ref() {
            return Err(StoreError::Config(
                "this key store was created with a different KMS key".into(),
            ));
        }
        Ok(Self::assemble(blobs, kms, store_id, meta.shard_count))
    }

    fn assemble(
        blobs: Arc<dyn BlobStore>,
        kms: Arc<dyn Kms>,
        store_id: [u8; STORE_ID_LEN],
        shard_count: u32,
    ) -> Self {
        ShardedKeyStore {
            blobs,
            kms,
            store_id,
            shard_count,
            cache_ttl: DEFAULT_CACHE_TTL,
            cache: Mutex::new(HashMap::new()),
            versioning_checked: AtomicBool::new(false),
        }
    }

    /// Set how long decrypted shards are cached. `Duration::ZERO` turns the
    /// cache off. This bounds how long a key destroyed by another machine can
    /// still be used here.
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// The configured cache lifetime.
    pub fn cache_ttl(&self) -> Duration {
        self.cache_ttl
    }

    /// A shard from the cache if fresh (`true`), otherwise read now (`false`).
    async fn load_cached(
        &self,
        shard_id: u32,
    ) -> Result<(Option<Arc<LoadedShard>>, bool), StoreError> {
        if !self.cache_ttl.is_zero() {
            let cache = self.cache.lock().map_err(|_| StoreError::Corrupt)?;
            if let Some((at, shard)) = cache.get(&shard_id) {
                if at.elapsed() < self.cache_ttl {
                    return Ok((Some(shard.clone()), true));
                }
            }
        }
        Ok((self.load_fresh(shard_id).await?, false))
    }

    /// Read a shard from storage and refresh the cache with it.
    async fn load_fresh(&self, shard_id: u32) -> Result<Option<Arc<LoadedShard>>, StoreError> {
        let loaded = self.load(shard_id).await?.map(Arc::new);
        if !self.cache_ttl.is_zero() {
            let mut cache = self.cache.lock().map_err(|_| StoreError::Corrupt)?;
            match &loaded {
                Some(shard) => {
                    cache.insert(shard_id, (Instant::now(), shard.clone()));
                }
                None => {
                    cache.remove(&shard_id);
                }
            }
        }
        Ok(loaded)
    }

    fn invalidate(&self, shard_id: u32) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.remove(&shard_id);
        }
    }

    /// Check storage versioning once, before the first write of key material.
    async fn before_write(&self) -> Result<(), StoreError> {
        if !self.versioning_checked.load(Ordering::Acquire) {
            self.blobs.ensure_no_versioning().await?;
            self.versioning_checked.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Open the store, or create it with `shard_count` shards if none exists.
    pub async fn open_or_init(
        blobs: Arc<dyn BlobStore>,
        kms: Arc<dyn Kms>,
        shard_count: u32,
    ) -> Result<Self, StoreError> {
        match Self::open(blobs.clone(), kms.clone()).await {
            Err(StoreError::NotInitialised) => {
                match Self::init(blobs.clone(), kms.clone(), shard_count).await {
                    Err(StoreError::AlreadyInitialised) => Self::open(blobs, kms).await,
                    other => other,
                }
            }
            other => other,
        }
    }

    /// Number of shards in this store.
    pub fn shard_count(&self) -> u32 {
        self.shard_count
    }

    fn index(&self, subject: &[u8]) -> Result<u32, StoreError> {
        shard::shard_index(subject, self.shard_count).map_err(corrupt)
    }

    fn context(&self, shard_id: u32) -> Vec<u8> {
        shard::shard_key_context(&self.store_id, self.shard_count, shard_id)
    }

    async fn load(&self, shard_id: u32) -> Result<Option<LoadedShard>, StoreError> {
        let Some(blob) = self.blobs.get(&shard_path(shard_id)).await? else {
            return Ok(None);
        };
        let (header, header_len) = shard::decode_header(&blob.bytes).map_err(corrupt)?;
        if header.store_id != self.store_id
            || header.shard_count != self.shard_count
            || header.shard_id != shard_id
        {
            return Err(StoreError::Corrupt);
        }
        let shard_key = self
            .kms
            .unwrap(&header.wrapped_shard_key, &self.context(shard_id))
            .await?;
        let entries = shard::decode_body(&blob.bytes, header_len, &shard_key).map_err(corrupt)?;
        Ok(Some(LoadedShard {
            header,
            shard_key,
            entries,
            version: blob.version,
        }))
    }

    /// Write `entries` as shard `shard_id`. `previous` is the shard as read
    /// (None for a new shard). A new shard key is generated for a new shard
    /// and whenever `rotate_key` is set.
    async fn store(
        &self,
        shard_id: u32,
        previous: Option<&LoadedShard>,
        entries: &[Entry],
        rotate_key: bool,
        flushed: bool,
    ) -> Result<PutOutcome, StoreError> {
        let (shard_key, wrapped, generation, mode) = match previous {
            Some(prev) if !rotate_key => (
                prev.shard_key.clone(),
                prev.header.wrapped_shard_key.clone(),
                prev.header.generation + 1,
                PutMode::Update(prev.version.clone()),
            ),
            _ => {
                let key = SecretKey::generate().map_err(|_| StoreError::Rng)?;
                let wrapped = self.kms.wrap(&key, &self.context(shard_id)).await?;
                let (generation, mode) = match previous {
                    Some(prev) => (
                        prev.header.generation + 1,
                        PutMode::Update(prev.version.clone()),
                    ),
                    None => (1, PutMode::Create),
                };
                (key, wrapped, generation, mode)
            }
        };
        let header = ShardHeader {
            store_id: self.store_id,
            shard_count: self.shard_count,
            shard_id,
            generation,
            kms_key_ref: self.kms.key_ref().into(),
            wrapped_shard_key: wrapped,
        };
        let file = shard::encode(&header, &shard_key, entries).map_err(|e| match e {
            ShardError::Rng => StoreError::Rng,
            ShardError::OutOfRange => StoreError::Config("value too large for a shard".into()),
            _ => StoreError::Corrupt,
        })?;
        let path = shard_path(shard_id);
        if flushed {
            self.blobs.put(&path, &file, mode).await
        } else {
            self.blobs.put_unflushed(&path, &file, mode).await
        }
    }

    /// Group the positions of `subjects` by shard.
    fn by_shard(&self, subjects: &[&[u8]]) -> Result<BTreeMap<u32, Vec<usize>>, StoreError> {
        let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (i, s) in subjects.iter().enumerate() {
            groups.entry(self.index(s)?).or_default().push(i);
        }
        Ok(groups)
    }
}

fn find<'a>(entries: &'a [Entry], subject: &[u8]) -> Option<&'a Entry> {
    entries
        .binary_search_by(|e| e.subject_id.as_slice().cmp(subject))
        .ok()
        .map(|i| &entries[i])
}

fn to_key(e: &Entry) -> SubjectKey {
    SubjectKey {
        subject_id: e.subject_id.clone(),
        key_id: e.key_id,
        dek: e.dek.clone(),
    }
}

fn new_entry(subject: &[u8]) -> Result<Entry, StoreError> {
    let mut id = [0u8; KEY_ID_LEN];
    OsRng.try_fill_bytes(&mut id).map_err(|_| StoreError::Rng)?;
    Ok(Entry {
        subject_id: subject.to_vec(),
        key_id: KeyId(id),
        dek: Dek::generate().map_err(|_| StoreError::Rng)?,
        created_at: now(),
    })
}

impl ShardedKeyStore {
    /// Keys for `positions` of `subjects`, all in shard `shard_id`, creating
    /// missing ones. Returns the keys in `positions` order and whether the
    /// shard was written (with `put_unflushed`: the caller must flush).
    async fn get_or_create_in_shard(
        &self,
        shard_id: u32,
        positions: &[usize],
        subjects: &[&[u8]],
    ) -> Result<(Vec<SubjectKey>, bool), StoreError> {
        let collect = |entries: &[Entry]| -> Result<Vec<SubjectKey>, StoreError> {
            positions
                .iter()
                .map(|&i| {
                    find(entries, subjects[i])
                        .map(to_key)
                        .ok_or(StoreError::Corrupt)
                })
                .collect()
        };
        // Fast path: every subject already has a key in the shard.
        let (first, from_cache) = self.load_cached(shard_id).await?;
        if let Some(shard) = &first {
            if positions
                .iter()
                .all(|&i| find(&shard.entries, subjects[i]).is_some())
            {
                return Ok((collect(&shard.entries)?, false));
            }
        }
        // Writes start from a fresh read; reuse the first one if it was.
        let mut fresh = if from_cache { None } else { Some(first) };
        for _ in 0..MAX_ATTEMPTS {
            let loaded = match fresh.take() {
                Some(l) => l,
                None => self.load_fresh(shard_id).await?,
            };
            let mut entries = loaded
                .as_ref()
                .map(|l| l.entries.clone())
                .unwrap_or_default();
            let mut added = false;
            for &i in positions {
                if find(&entries, subjects[i]).is_none() {
                    entries.push(new_entry(subjects[i])?);
                    entries.sort_by(|a, b| a.subject_id.cmp(&b.subject_id));
                    added = true;
                }
            }
            if added {
                self.before_write().await?;
                let outcome = self
                    .store(shard_id, loaded.as_deref(), &entries, false, false)
                    .await?;
                self.invalidate(shard_id);
                if let PutOutcome::Conflict = outcome {
                    continue; // new keys discarded, never used
                }
            }
            return Ok((collect(&entries)?, added));
        }
        Err(StoreError::Contention)
    }

    /// Existing keys for `positions` of `subjects`, all in shard `shard_id`.
    async fn get_in_shard(
        &self,
        shard_id: u32,
        positions: &[usize],
        subjects: &[&[u8]],
    ) -> Result<Vec<Option<SubjectKey>>, StoreError> {
        let (mut shard, from_cache) = self.load_cached(shard_id).await?;
        // The cache only answers positively: re-read if anything is missing.
        let missing = |s: &Option<Arc<LoadedShard>>| {
            positions.iter().any(|&i| {
                s.as_ref()
                    .is_none_or(|l| find(&l.entries, subjects[i]).is_none())
            })
        };
        if from_cache && missing(&shard) {
            shard = self.load_fresh(shard_id).await?;
        }
        Ok(positions
            .iter()
            .map(|&i| {
                shard
                    .as_ref()
                    .and_then(|l| find(&l.entries, subjects[i]).map(to_key))
            })
            .collect())
    }
}

#[async_trait]
impl KeyStore for ShardedKeyStore {
    async fn get_or_create_many(&self, subjects: &[&[u8]]) -> Result<Vec<SubjectKey>, StoreError> {
        let mut out: Vec<Option<SubjectKey>> = vec![None; subjects.len()];
        let mut results = stream::iter(self.by_shard(subjects)?)
            .map(|(shard_id, positions)| async move {
                let r = self
                    .get_or_create_in_shard(shard_id, &positions, subjects)
                    .await;
                (positions, r)
            })
            .buffer_unordered(SHARD_CONCURRENCY);
        let mut wrote = false;
        while let Some((positions, result)) = results.next().await {
            let (keys, written) = result?;
            wrote |= written;
            for (i, key) in positions.into_iter().zip(keys) {
                out[i] = Some(key);
            }
        }
        // New keys are returned only once they are durable.
        if wrote {
            self.blobs.flush().await?;
        }
        out.into_iter()
            .map(|k| k.ok_or(StoreError::Corrupt))
            .collect()
    }

    async fn get_many(&self, subjects: &[&[u8]]) -> Result<Vec<Option<SubjectKey>>, StoreError> {
        let mut out: Vec<Option<SubjectKey>> = vec![None; subjects.len()];
        let mut results = stream::iter(self.by_shard(subjects)?)
            .map(|(shard_id, positions)| async move {
                let r = self.get_in_shard(shard_id, &positions, subjects).await;
                (positions, r)
            })
            .buffer_unordered(SHARD_CONCURRENCY);
        while let Some((positions, result)) = results.next().await {
            for (i, key) in positions.into_iter().zip(result?) {
                out[i] = key;
            }
        }
        Ok(out)
    }

    async fn destroy(&self, subject: &[u8]) -> Result<Destroyed, StoreError> {
        let shard_id = self.index(subject)?;
        for _ in 0..MAX_ATTEMPTS {
            let Some(loaded) = self.load_fresh(shard_id).await? else {
                return Ok(Destroyed::NotFound);
            };
            let Some(gone) = find(&loaded.entries, subject).map(|e| e.key_id) else {
                return Ok(Destroyed::NotFound);
            };
            let remaining: Vec<Entry> = loaded
                .entries
                .iter()
                .filter(|e| e.subject_id != subject)
                .cloned()
                .collect();
            self.before_write().await?;
            // Re-seal under a fresh shard key, so the destroyed DEK survives
            // only in old copies sealed by a shard key that is itself only in
            // those old copies.
            let outcome = self
                .store(shard_id, Some(&loaded), &remaining, true, true)
                .await?;
            self.invalidate(shard_id);
            match outcome {
                PutOutcome::Written(_) => return Ok(Destroyed::Destroyed { key_id: gone }),
                PutOutcome::Conflict => continue,
            }
        }
        Err(StoreError::Contention)
    }
}
