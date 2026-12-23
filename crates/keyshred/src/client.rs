// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The KeyShred client: encrypt, decrypt, forget and legal holds.

use crate::audit::{
    check_hold_id, check_hold_reason, Action, AuditEvent, AuditLog, HoldAdded, LegalHold,
};
use crate::certificate::{
    ErasureCertificate, ErasureOutcome, STATEMENT_DESTROYED, STATEMENT_NO_KEY,
};
use crate::columns::{
    build_plain, bytes_of, encrypted_metadata, subject_ids, Plain, ENCRYPTION_V1, META_ENCRYPTION,
    META_ORIGINAL_TYPE, META_SUBJECT, META_TABLE,
};
use crate::{ClientConfig, Error, Policy};
use arrow_array::{ArrayRef, BooleanArray, LargeBinaryArray, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use keyshred_core::{Context, KeyId};
use keyshred_kms::{DevKms, Kms};
use keyshred_store::{
    BlobStore, Destroyed, KeyStore, LocalFolder, ShardedKeyStore, StoreError, SubjectKey,
    DEFAULT_SHARD_COUNT,
};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

/// The result of [`Client::decrypt`].
pub struct Decrypted {
    /// The batch with protected columns decrypted to their original types.
    /// Values of forgotten subjects are null.
    pub batch: RecordBatch,
    /// One entry per row: `true` where a protected value was present but its
    /// subject's key has been destroyed (the value is now null).
    pub erased: BooleanArray,
}

/// How many legal-hold updates a bulk operation runs at once.
const BULK_HOLD_CONCURRENCY: usize = 16;

/// What happened to one subject in a bulk hold operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoldOutcome {
    /// The hold was placed (or released).
    Changed,
    /// Nothing to do: the subject already had this hold with the same reason
    /// (placing), or did not have it (releasing).
    Unchanged,
    /// The subject already has this hold id with a different reason.
    Conflict,
    /// The update failed; running the operation again retries it. The
    /// message never contains the subject id.
    Failed(String),
}

/// The result of [`Client::place_legal_hold_many`] or
/// [`Client::release_legal_hold_many`]: one outcome per input subject, in
/// input order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkHoldReport {
    /// One outcome per subject, in the order given.
    pub outcomes: Vec<HoldOutcome>,
}

impl BulkHoldReport {
    /// Number of subjects with the given kind of outcome (for `Failed`, any
    /// message matches).
    pub fn count(&self, kind: &HoldOutcome) -> usize {
        self.outcomes
            .iter()
            .filter(|o| std::mem::discriminant(*o) == std::mem::discriminant(kind))
            .count()
    }

    /// Whether every subject ended in the intended state (changed or
    /// unchanged).
    pub fn is_complete(&self) -> bool {
        self.outcomes
            .iter()
            .all(|o| matches!(o, HoldOutcome::Changed | HoldOutcome::Unchanged))
    }

    /// The counts as one line, for example
    /// `changed 3, unchanged 1, conflicts 0, failed 0`, as written to the
    /// audit log's `bulk_done` entry.
    pub fn summary(&self) -> String {
        format!(
            "changed {}, unchanged {}, conflicts {}, failed {}",
            self.count(&HoldOutcome::Changed),
            self.count(&HoldOutcome::Unchanged),
            self.count(&HoldOutcome::Conflict),
            self.count(&HoldOutcome::Failed(String::new())),
        )
    }
}

/// What [`Client::init`] found and did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitReport {
    /// The key store was created now (otherwise it already existed).
    pub key_store_created: bool,
    /// The audit log was created now (otherwise it already existed).
    pub audit_created: bool,
    /// Number of shards in the key store (fixed when it was created).
    pub shard_count: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    OpenOrInit,
    Existing,
    Init,
}

/// Encrypts, decrypts and forgets, using a key store and an audit log.
///
/// Every operation that uses keys is written to the audit log.
pub struct Client {
    store: Arc<dyn KeyStore>,
    audit: AuditLog,
    actor: String,
}

impl Client {
    /// A client over an existing key store and audit log. `actor` names the
    /// service or person acting, and appears in every audit entry.
    pub fn new(store: Arc<dyn KeyStore>, audit: AuditLog, actor: impl Into<String>) -> Self {
        Client {
            store,
            audit,
            actor: actor.into(),
        }
    }

    /// A local development client in `dir`: key store in `dir/store`, audit
    /// log in `dir/audit`, and a development master key in
    /// `dir/dev-master.key`. Created on first use. **Development only**: the
    /// master key is an unencrypted file.
    pub async fn local(dir: impl AsRef<Path>, actor: impl Into<String>) -> Result<Self, Error> {
        let dir = dir.as_ref();
        let kms: Arc<dyn Kms> = Arc::new(DevKms::open_or_create(&dir.join("dev-master.key"))?);
        let blobs: Arc<dyn BlobStore> = Arc::new(LocalFolder::new(dir.join("store")));
        let store = ShardedKeyStore::open_or_init(blobs, kms.clone(), DEFAULT_SHARD_COUNT).await?;
        let audit_blobs: Arc<dyn BlobStore> = Arc::new(LocalFolder::new(dir.join("audit")));
        let audit = AuditLog::open_or_init(audit_blobs, kms).await?;
        Ok(Self::new(Arc::new(store), audit, actor))
    }

    /// Open a client from a [`ClientConfig`]: key store and audit log on
    /// object storage or local folders, protected by a KMS. Creates the key
    /// store and audit log if they do not exist.
    pub async fn open(config: ClientConfig) -> Result<Self, Error> {
        Ok(Self::open_with(config, Mode::OpenOrInit).await?.0)
    }

    /// Open a client whose key store and audit log must already exist.
    /// Nothing is created (not even a development key file), so a mistyped
    /// location fails instead of starting an empty store. Use this for
    /// operations such as `forget`, where an empty store would wrongly report
    /// that no key exists.
    pub async fn open_existing(config: ClientConfig) -> Result<Self, Error> {
        Ok(Self::open_with(config, Mode::Existing).await?.0)
    }

    /// Create the key store and audit log where they do not exist, check the
    /// key store's storage (versioning must be off, also for an existing
    /// store) and the KMS, and report what was found. Safe to run again.
    pub async fn init(config: ClientConfig) -> Result<(Self, InitReport), Error> {
        Self::open_with(config, Mode::Init).await
    }

    async fn open_with(config: ClientConfig, mode: Mode) -> Result<(Self, InitReport), Error> {
        if config.key_store.trim_end_matches('/') == config.audit.trim_end_matches('/') {
            return Err(Error::Config(
                "the key store and the audit log must be in different locations".into(),
            ));
        }
        // Parse every location before the first side effect.
        let blobs =
            crate::config::blob_store(&config.key_store, config.allow_unverified_versioning)?;
        // The audit log is append-only by design; versioning or Object Lock
        // there is welcome, so it is not checked.
        let audit_blobs = crate::config::blob_store(&config.audit, true)?;
        let kms = crate::config::kms(&config.kms, mode != Mode::Existing).await?;
        let (store, key_store_created) = match mode {
            Mode::Existing => (
                ShardedKeyStore::open(blobs.clone(), kms.clone()).await?,
                false,
            ),
            Mode::OpenOrInit | Mode::Init => {
                match ShardedKeyStore::open(blobs.clone(), kms.clone()).await {
                    Err(StoreError::NotInitialised) => {
                        match ShardedKeyStore::init(blobs.clone(), kms.clone(), config.shard_count)
                            .await
                        {
                            Err(StoreError::AlreadyInitialised) => (
                                ShardedKeyStore::open(blobs.clone(), kms.clone()).await?,
                                false,
                            ),
                            other => (other?, true),
                        }
                    }
                    other => (other?, false),
                }
            }
        };
        if mode == Mode::Init && !key_store_created {
            // A new store was checked when created; check an existing one too.
            blobs.ensure_no_versioning().await?;
        }
        let report = InitReport {
            key_store_created,
            audit_created: false,
            shard_count: store.shard_count(),
        };
        let store = store.with_cache_ttl(config.cache_ttl);
        let (audit, audit_created) =
            AuditLog::open_or_create(audit_blobs, kms, mode != Mode::Existing).await?;
        Ok((
            Self::new(Arc::new(store), audit, config.actor),
            InitReport {
                audit_created,
                ..report
            },
        ))
    }

    /// The audit log.
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Encrypt the policy's columns of `batch` for `table`. Each value is
    /// encrypted under its row's subject key (created if needed) and bound to
    /// the table, column and subject. Encrypted columns become `LargeBinary`
    /// with their original type in the field metadata, and the schema
    /// metadata records the table name and subject column, so the result (and
    /// a Parquet file written from it) can be decrypted with
    /// [`Client::decrypt_from_metadata`]. Nulls stay null.
    pub async fn encrypt(
        &self,
        batch: &RecordBatch,
        policy: &Policy,
        table: &str,
    ) -> Result<RecordBatch, Error> {
        let tp = policy.table(table)?;
        let subjects = subject_ids(column(batch, &tp.subject)?.as_ref(), &tp.subject)?;

        // Check every column before creating any key.
        let schema = batch.schema();
        for (key, expected) in [(META_TABLE, table), (META_SUBJECT, tp.subject.as_str())] {
            if let Some(found) = schema.metadata().get(key) {
                if found != expected {
                    return Err(Error::Schema(format!(
                        "the batch already holds values encrypted with {key} '{found}', \
                         not '{expected}'"
                    )));
                }
            }
        }
        let mut targets = Vec::new();
        for name in &tp.encrypt {
            let (idx, field) = schema
                .column_with_name(name)
                .ok_or_else(|| Error::Schema(format!("column '{name}' is not in the batch")))?;
            if field.metadata().contains_key(META_ENCRYPTION) {
                return Err(Error::Schema(format!(
                    "column '{name}' is already encrypted"
                )));
            }
            let kind = Plain::of(field.data_type()).ok_or_else(|| {
                Error::Schema(format!(
                    "column '{name}' has type {}; only string and binary columns can be encrypted",
                    field.data_type()
                ))
            })?;
            targets.push((idx, kind));
        }

        let keys = self.keys_for(&subjects, true).await?;
        let mut columns: Vec<ArrayRef> = batch.columns().to_vec();
        let mut fields: Vec<Field> = schema.fields().iter().map(|f| f.as_ref().clone()).collect();
        for (idx, kind) in targets {
            let name = fields[idx].name().clone();
            let values = bytes_of(columns[idx].as_ref()).ok_or(Error::Internal("column type"))?;
            let mut out: Vec<Option<Vec<u8>>> = Vec::with_capacity(values.len());
            for (row, value) in values.into_iter().enumerate() {
                out.push(match value {
                    None => None,
                    Some(plain) => {
                        let key = keys
                            .get(&subjects[row])
                            .ok_or(Error::Internal("missing subject key"))?;
                        let ctx = Context {
                            table: table.as_bytes(),
                            column: name.as_bytes(),
                            subject_id: &subjects[row],
                        };
                        Some(keyshred_core::encrypt(&key.dek, &key.key_id, &ctx, plain)?)
                    }
                });
            }
            columns[idx] = Arc::new(LargeBinaryArray::from_iter(
                out.iter().map(|v| v.as_deref()),
            ));
            let f = &fields[idx];
            fields[idx] = Field::new(f.name(), DataType::LargeBinary, f.is_nullable())
                .with_metadata(encrypted_metadata(f.metadata(), kind));
        }

        let mut metadata = schema.metadata().clone();
        metadata.insert(META_TABLE, table);
        metadata.insert(META_SUBJECT, tp.subject.as_str());
        let out = RecordBatch::try_new(
            Arc::new(Schema::new_with_metadata(fields, metadata)),
            columns,
        )?;
        self.audit
            .append(AuditEvent {
                actor: self.actor.clone(),
                action: Some(Action::Encrypt),
                table: Some(table.into()),
                columns: Some(tp.encrypt.clone()),
                rows: Some(batch.num_rows() as u64),
                subjects: Some(keys.len() as u64),
                ..AuditEvent::default()
            })
            .await?;
        Ok(out)
    }

    /// Decrypt the policy's encrypted columns of `batch` for `table`.
    ///
    /// `purpose` states why plaintext is needed and is written to the audit
    /// log; it must not be empty. Values whose subject has been forgotten
    /// become null and are flagged in [`Decrypted::erased`]; they never cause
    /// an error. A value that fails authentication (wrong table, column or
    /// subject, or altered bytes) is an error.
    pub async fn decrypt(
        &self,
        batch: &RecordBatch,
        policy: &Policy,
        table: &str,
        purpose: &str,
    ) -> Result<Decrypted, Error> {
        if purpose.trim().is_empty() {
            return Err(Error::PurposeRequired);
        }
        let tp = policy.table(table)?;
        self.decrypt_columns(batch, table, &tp.subject, &tp.encrypt, purpose)
            .await
    }

    /// Decrypt every encrypted column of `batch`, using the table name and
    /// subject column that [`Client::encrypt`] recorded in the schema
    /// metadata (kept in Parquet files). No policy is needed.
    ///
    /// The metadata only says where to look: every value is still
    /// authenticated against its table, column and subject, so altered
    /// metadata makes decryption fail or report rows as erased, and never
    /// returns another value's plaintext. Same `purpose`, erased and error
    /// rules as [`Client::decrypt`]. A batch with no encrypted columns (for
    /// example only clear columns were read) is returned unchanged, without
    /// using any key.
    pub async fn decrypt_from_metadata(
        &self,
        batch: &RecordBatch,
        purpose: &str,
    ) -> Result<Decrypted, Error> {
        if purpose.trim().is_empty() {
            return Err(Error::PurposeRequired);
        }
        let schema = batch.schema();
        let mut encrypted = Vec::new();
        for field in schema.fields() {
            match field.metadata().get(META_ENCRYPTION) {
                None => {}
                Some(v) if v == ENCRYPTION_V1 => encrypted.push(field.name().clone()),
                Some(v) => {
                    return Err(Error::Schema(format!(
                        "column '{}' uses unsupported encryption '{v}'",
                        field.name()
                    )))
                }
            }
        }
        if encrypted.is_empty() {
            return Ok(Decrypted {
                batch: batch.clone(),
                erased: BooleanArray::from(vec![false; batch.num_rows()]),
            });
        }
        let meta = |key: &str| {
            schema.metadata().get(key).cloned().ok_or_else(|| {
                Error::Schema(format!(
                    "the batch has encrypted columns but no '{key}' metadata (a tool may have \
                     dropped it); decrypt with a policy and table name instead"
                ))
            })
        };
        let (table, subject) = (meta(META_TABLE)?, meta(META_SUBJECT)?);
        self.decrypt_columns(batch, &table, &subject, &encrypted, purpose)
            .await
    }

    /// Decrypt `names` in `batch`, bound to `table` and the subject ids in
    /// `subject`, and write the audit entry.
    async fn decrypt_columns(
        &self,
        batch: &RecordBatch,
        table: &str,
        subject: &str,
        names: &[String],
        purpose: &str,
    ) -> Result<Decrypted, Error> {
        let subjects = subject_ids(column(batch, subject)?.as_ref(), subject)?;
        let schema = batch.schema();

        let mut targets = Vec::new();
        for name in names {
            let Some((idx, field)) = schema.column_with_name(name) else {
                return Err(Error::Schema(format!(
                    "column '{name}' is not in the batch"
                )));
            };
            let kind = match field.metadata().get(META_ORIGINAL_TYPE) {
                Some(t) => Plain::from_name(t).ok_or_else(|| {
                    Error::Schema(format!("column '{name}' has an unknown original type"))
                })?,
                None => Plain::Binary,
            };
            if !matches!(
                field.data_type(),
                DataType::LargeBinary | DataType::Binary | DataType::BinaryView
            ) {
                return Err(Error::Schema(format!(
                    "column '{name}' is not encrypted (type {})",
                    field.data_type()
                )));
            }
            targets.push((idx, kind));
        }

        let keys = self.keys_for(&subjects, false).await?;
        // Key ids of every subject in this batch: a value carrying another
        // subject's live key id was moved between rows, not erased.
        let live_ids: std::collections::HashSet<KeyId> = keys.values().map(|k| k.key_id).collect();
        let mut erased = vec![false; batch.num_rows()];
        let mut columns: Vec<ArrayRef> = batch.columns().to_vec();
        let mut fields: Vec<Field> = schema.fields().iter().map(|f| f.as_ref().clone()).collect();
        for (idx, kind) in targets {
            let name = fields[idx].name().clone();
            let values = bytes_of(columns[idx].as_ref()).ok_or(Error::Internal("column type"))?;
            let mut out: Vec<Option<Vec<u8>>> = Vec::with_capacity(values.len());
            for (row, value) in values.into_iter().enumerate() {
                let Some(ct) = value else {
                    out.push(None);
                    continue;
                };
                let integrity = || Error::Integrity {
                    column: name.clone(),
                    row,
                };
                let key_id = keyshred_core::key_id(ct).map_err(|_| integrity())?;
                match keys.get(&subjects[row]) {
                    Some(key) if key.key_id == key_id => {
                        let ctx = Context {
                            table: table.as_bytes(),
                            column: name.as_bytes(),
                            subject_id: &subjects[row],
                        };
                        let plain =
                            keyshred_core::decrypt(&key.dek, &ctx, ct).map_err(|_| integrity())?;
                        out.push(Some(plain));
                    }
                    // The value belongs to another subject in this batch.
                    _ if live_ids.contains(&key_id) => return Err(integrity()),
                    // No key, or a newer key for a returning subject: the key
                    // that encrypted this value has been destroyed. (A value
                    // moved from a subject outside this batch also lands here:
                    // it stays unreadable, but is reported as erased.)
                    _ => {
                        erased[row] = true;
                        out.push(None);
                    }
                }
            }
            columns[idx] = build_plain(kind, out, &name)?;
            let f = &fields[idx];
            let mut metadata = f.metadata().clone();
            metadata.remove(META_ENCRYPTION);
            metadata.remove(META_ORIGINAL_TYPE);
            // Erased values are null, so the column is nullable.
            fields[idx] = Field::new(f.name(), kind.data_type(), true).with_metadata(metadata);
        }

        let mut metadata = schema.metadata().clone();
        if !fields
            .iter()
            .any(|f| f.metadata().contains_key(META_ENCRYPTION))
        {
            // Nothing is encrypted any more.
            metadata.remove(META_TABLE);
            metadata.remove(META_SUBJECT);
        }
        let out = RecordBatch::try_new(
            Arc::new(Schema::new_with_metadata(fields, metadata)),
            columns,
        )?;
        self.audit
            .append(AuditEvent {
                actor: self.actor.clone(),
                action: Some(Action::Decrypt),
                table: Some(table.into()),
                columns: Some(names.to_vec()),
                rows: Some(batch.num_rows() as u64),
                subjects: Some(keys.len() as u64),
                purpose: Some(purpose.into()),
                outcome: Some(format!(
                    "{} rows erased",
                    erased.iter().filter(|e| **e).count()
                )),
                ..AuditEvent::default()
            })
            .await?;
        Ok(Decrypted {
            batch: out,
            erased: BooleanArray::from(erased),
        })
    }

    /// Erase a subject: check for a legal hold, destroy the subject's key,
    /// write an audit entry and return an erasure certificate.
    ///
    /// `reason` (for example an erasure-request reference) is recorded in the
    /// audit log and the certificate; it must not be empty. Returns
    /// [`Error::OnLegalHold`], naming the holds, while the subject has any.
    pub async fn forget(
        &self,
        subject_id: &[u8],
        reason: &str,
    ) -> Result<ErasureCertificate, Error> {
        if reason.trim().is_empty() {
            return Err(Error::ReasonRequired);
        }
        let subject_hash = self.audit.subject_hash(subject_id);
        let holds = self.audit.legal_holds(&subject_hash).await?;
        if !holds.is_empty() {
            let hold_ids: Vec<String> = holds.into_iter().map(|h| h.hold_id).collect();
            self.audit
                .append(AuditEvent {
                    actor: self.actor.clone(),
                    action: Some(Action::ForgetRefused),
                    subject_hash: Some(subject_hash),
                    purpose: Some(reason.into()),
                    outcome: Some("on_legal_hold".into()),
                    hold_ids: Some(hold_ids.clone()),
                    ..AuditEvent::default()
                })
                .await?;
            return Err(Error::OnLegalHold { hold_ids });
        }

        let (outcome, key_id): (ErasureOutcome, Option<KeyId>) =
            match self.store.destroy(subject_id).await? {
                Destroyed::Destroyed { key_id } => (ErasureOutcome::KeyDestroyed, Some(key_id)),
                Destroyed::NotFound => (ErasureOutcome::NoKeyFound, None),
            };
        let key_hex = key_id.map(|k| hex::encode(k.0));
        let outcome_text = match outcome {
            ErasureOutcome::KeyDestroyed => "key_destroyed",
            ErasureOutcome::NoKeyFound => "no_key_found",
        };
        let record = self
            .audit
            .append(AuditEvent {
                actor: self.actor.clone(),
                action: Some(Action::Forget),
                subject_hash: Some(subject_hash.clone()),
                key_id: key_hex.clone(),
                purpose: Some(reason.into()),
                outcome: Some(outcome_text.into()),
                ..AuditEvent::default()
            })
            .await?;

        let mut id = [0u8; 16];
        OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Rng)?;
        Ok(ErasureCertificate {
            format: "keyshred-erasure-certificate".into(),
            version: 1,
            certificate_id: hex::encode(id),
            erased_at: record.at.clone(),
            outcome,
            subject_hash,
            key_id: key_hex,
            actor: self.actor.clone(),
            reason: reason.into(),
            audit_seq: record.seq,
            audit_hash: record.hash,
            statement: match outcome {
                ErasureOutcome::KeyDestroyed => STATEMENT_DESTROYED,
                ErasureOutcome::NoKeyFound => STATEMENT_NO_KEY,
            }
            .into(),
        })
    }

    /// Place legal hold `hold_id` (normally the legal matter's reference, such
    /// as `L-17`) on a subject: `forget` refuses the subject while it has any
    /// hold. A subject can have several holds, each released separately.
    ///
    /// Returns `false` if the subject already had this hold with the same
    /// reason; a different reason is [`Error::HoldConflict`]. Hold ids and
    /// reasons are logged in the clear: they must not contain personal data.
    pub async fn place_legal_hold(
        &self,
        subject_id: &[u8],
        hold_id: &str,
        reason: &str,
    ) -> Result<bool, Error> {
        check_hold_id(hold_id)?;
        check_hold_reason(reason)?;
        let subject_hash = self.audit.subject_hash(subject_id);
        let hold = LegalHold {
            hold_id: hold_id.into(),
            reason: reason.into(),
            actor: self.actor.clone(),
            placed_at: crate::audit::now().1,
        };
        if self.audit.add_hold(&subject_hash, &hold).await? == HoldAdded::AlreadyPresent {
            return Ok(false);
        }
        self.audit
            .append(AuditEvent {
                actor: self.actor.clone(),
                action: Some(Action::HoldPlaced),
                subject_hash: Some(subject_hash),
                purpose: Some(reason.into()),
                hold_ids: Some(vec![hold_id.into()]),
                ..AuditEvent::default()
            })
            .await?;
        Ok(true)
    }

    /// Release legal hold `hold_id` on a subject. `reason` (for example
    /// "case L-17 closed") is recorded in the audit log. Returns the released
    /// hold, or `None` if the subject did not have it. Other holds on the
    /// subject stay in place.
    pub async fn release_legal_hold(
        &self,
        subject_id: &[u8],
        hold_id: &str,
        reason: &str,
    ) -> Result<Option<LegalHold>, Error> {
        check_hold_id(hold_id)?;
        check_hold_reason(reason)?;
        let subject_hash = self.audit.subject_hash(subject_id);
        let released = self.audit.remove_hold(&subject_hash, hold_id).await?;
        if released.is_some() {
            self.audit
                .append(AuditEvent {
                    actor: self.actor.clone(),
                    action: Some(Action::HoldReleased),
                    subject_hash: Some(subject_hash),
                    purpose: Some(reason.into()),
                    hold_ids: Some(vec![hold_id.into()]),
                    ..AuditEvent::default()
                })
                .await?;
        }
        Ok(released)
    }

    /// Place legal hold `hold_id` on many subjects, for example everyone a
    /// legal matter covers. Same rules as [`Client::place_legal_hold`] for
    /// each subject; up to 16 run at once.
    ///
    /// Each subject succeeds or fails on its own, and placing is idempotent,
    /// so running the same call again after a partial failure completes it.
    /// The audit log gets two entries: one before any hold is placed
    /// (`outcome` `bulk_started`, `subjects` = number requested) and one
    /// with the counts when done, so an interrupted run is still visible.
    /// Per-subject details are in each subject's hold file: as for batch
    /// encryption, the log records counts, not subject lists.
    pub async fn place_legal_hold_many(
        &self,
        subjects: &[&[u8]],
        hold_id: &str,
        reason: &str,
    ) -> Result<BulkHoldReport, Error> {
        self.bulk_hold(subjects, hold_id, reason, true).await
    }

    /// Release legal hold `hold_id` on many subjects, for example when a
    /// matter closes. Other holds on each subject stay. Same audit entries
    /// and retry behaviour as [`Client::place_legal_hold_many`].
    pub async fn release_legal_hold_many(
        &self,
        subjects: &[&[u8]],
        hold_id: &str,
        reason: &str,
    ) -> Result<BulkHoldReport, Error> {
        self.bulk_hold(subjects, hold_id, reason, false).await
    }

    async fn bulk_hold(
        &self,
        subjects: &[&[u8]],
        hold_id: &str,
        reason: &str,
        place: bool,
    ) -> Result<BulkHoldReport, Error> {
        use futures_util::stream::{self, StreamExt};
        check_hold_id(hold_id)?;
        check_hold_reason(reason)?;
        let action = if place {
            Action::HoldPlaced
        } else {
            Action::HoldReleased
        };
        let event = |outcome: String| AuditEvent {
            actor: self.actor.clone(),
            action: Some(action),
            subjects: Some(subjects.len() as u64),
            purpose: Some(reason.into()),
            outcome: Some(outcome),
            hold_ids: Some(vec![hold_id.into()]),
            ..AuditEvent::default()
        };
        self.audit.append(event("bulk_started".into())).await?;

        let placed_at = crate::audit::now().1;
        let mut indexed: Vec<(usize, HoldOutcome)> = stream::iter(subjects.iter().enumerate())
            .map(|(i, subject)| {
                let placed_at = placed_at.clone();
                async move {
                    let hash = self.audit.subject_hash(subject);
                    let result = if place {
                        let hold = LegalHold {
                            hold_id: hold_id.into(),
                            reason: reason.into(),
                            actor: self.actor.clone(),
                            placed_at,
                        };
                        self.audit.add_hold(&hash, &hold).await.map(|added| {
                            if added == HoldAdded::Added {
                                HoldOutcome::Changed
                            } else {
                                HoldOutcome::Unchanged
                            }
                        })
                    } else {
                        self.audit.remove_hold(&hash, hold_id).await.map(|r| {
                            if r.is_some() {
                                HoldOutcome::Changed
                            } else {
                                HoldOutcome::Unchanged
                            }
                        })
                    };
                    let outcome = match result {
                        Ok(o) => o,
                        Err(Error::HoldConflict { .. }) => HoldOutcome::Conflict,
                        Err(e) => HoldOutcome::Failed(e.to_string()),
                    };
                    (i, outcome)
                }
            })
            .buffer_unordered(BULK_HOLD_CONCURRENCY)
            .collect()
            .await;
        indexed.sort_by_key(|(i, _)| *i);
        let report = BulkHoldReport {
            outcomes: indexed.into_iter().map(|(_, o)| o).collect(),
        };
        self.audit
            .append(event(format!("bulk_done: {}", report.summary())))
            .await?;
        Ok(report)
    }

    /// A subject's legal holds, sorted by hold id (empty if none). Reading
    /// holds is not recorded in the audit log.
    pub async fn legal_holds(&self, subject_id: &[u8]) -> Result<Vec<LegalHold>, Error> {
        self.audit
            .legal_holds(&self.audit.subject_hash(subject_id))
            .await
    }

    /// Keys for the distinct subjects in `subjects`, keyed by subject id.
    async fn keys_for(
        &self,
        subjects: &[Vec<u8>],
        create: bool,
    ) -> Result<HashMap<Vec<u8>, SubjectKey>, Error> {
        let mut unique: Vec<&[u8]> = subjects.iter().map(Vec::as_slice).collect();
        unique.sort_unstable();
        unique.dedup();
        let mut map = HashMap::with_capacity(unique.len());
        if create {
            for k in self.store.get_or_create_many(&unique).await? {
                map.insert(k.subject_id.clone(), k);
            }
        } else {
            for k in self.store.get_many(&unique).await?.into_iter().flatten() {
                map.insert(k.subject_id.clone(), k);
            }
        }
        Ok(map)
    }
}

fn column<'a>(batch: &'a RecordBatch, name: &str) -> Result<&'a ArrayRef, Error> {
    batch
        .column_by_name(name)
        .ok_or_else(|| Error::Schema(format!("column '{name}' is not in the batch")))
}
