// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Append-only, hash-chained audit log and legal holds.
//!
//! Each entry is its own blob, `v1/log/000000000001.json`, ..., written with
//! create-if-absent, so two writers can never both claim the same sequence
//! number. Each entry contains the hash of the previous one, so removing or
//! changing an entry is detectable with [`AuditLog::verify`]. On object storage
//! the audit bucket should also use Object Lock (write-once).
//!
//! The log contains no subject ids. Subjects appear only as
//! HMAC-SHA256 hashes under an audit key that the KMS wraps, so a hash cannot
//! be reversed by trying every possible customer number without the KMS.
//! These hashes are pseudonymous, not anonymous: whoever can unwrap the audit
//! key can test whether a given subject appears.

use crate::Error;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use keyshred_core::secret::SecretKey;
use keyshred_kms::Kms;
use keyshred_store::{BlobStore, PutMode, PutOutcome, StoreError};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const META_PATH: &str = "v1/meta.json";
const HEAD_PATH: &str = "v1/head.json";
/// The pre-release (0.0.x) single-file hold list; see the spec, section 5.
const LEGACY_HOLDS_PATH: &str = "v1/holds.json";
const META_FORMAT: &str = "keyshred-audit";
const AUDIT_KEY_CONTEXT: &[u8] = b"keyshred/audit-key/v1";
const SUBJECT_LABEL: &[u8] = b"keyshred/subject/v1";
const ENTRY_LABEL: &[u8] = b"keyshred/audit/v1\n";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_ATTEMPTS: usize = 64;

fn entry_path(seq: u64) -> String {
    format!("v1/log/{seq:012}.json")
}

/// What an audit entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Values were encrypted (keys were obtained or created).
    Encrypt,
    /// Keys were obtained to decrypt values.
    Decrypt,
    /// A subject's key was destroyed (or found absent).
    Forget,
    /// A forget was refused because the subject is on legal hold.
    ForgetRefused,
    /// A legal hold was placed.
    HoldPlaced,
    /// A legal hold was released.
    HoldReleased,
}

/// The caller-supplied part of an audit entry.
#[derive(Clone, Debug, Default)]
pub struct AuditEvent {
    /// Who acted (service or person), as configured on the client.
    pub actor: String,
    /// What happened. Required.
    pub action: Option<Action>,
    /// Table concerned.
    pub table: Option<String>,
    /// Columns concerned.
    pub columns: Option<Vec<String>>,
    /// Number of rows processed.
    pub rows: Option<u64>,
    /// Number of distinct subjects whose keys were used.
    pub subjects: Option<u64>,
    /// Pseudonymous subject hash (see [`AuditLog::subject_hash`]).
    pub subject_hash: Option<String>,
    /// Key id, in hex.
    pub key_id: Option<String>,
    /// Stated purpose or reason.
    pub purpose: Option<String>,
    /// Result, for example `key_destroyed`.
    pub outcome: Option<String>,
    /// Legal holds concerned: the hold placed or released, or the holds that
    /// blocked a forget.
    pub hold_ids: Option<Vec<String>>,
}

/// One entry in the audit log, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// Position in the log, from 1.
    pub seq: u64,
    /// Time of the entry, RFC 3339 in UTC.
    pub at: String,
    /// Who acted.
    pub actor: String,
    /// What happened.
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Table concerned.
    pub table: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Columns concerned.
    pub columns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Number of rows processed.
    pub rows: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Number of distinct subjects whose keys were used.
    pub subjects: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Pseudonymous subject hash.
    pub subject_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Key id, in hex.
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Stated purpose or reason.
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Result.
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Legal holds concerned (omitted when absent, so entries written before
    /// this field existed keep their hashes).
    pub hold_ids: Option<Vec<String>>,
    /// Hash of the previous entry (all zeros for the first).
    pub prev_hash: String,
    /// SHA-256 over this entry without `hash`, hex.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
}

impl AuditRecord {
    fn compute_hash(&self) -> Result<String, Error> {
        let mut unsigned = self.clone();
        unsigned.hash.clear();
        let json = serde_json::to_vec(&unsigned).map_err(|e| Error::Audit(e.to_string()))?;
        Ok(hex::encode(
            Sha256::new()
                .chain_update(ENTRY_LABEL)
                .chain_update(&json)
                .finalize(),
        ))
    }
}

#[derive(Serialize, Deserialize)]
struct Meta {
    format: String,
    version: u32,
    audit_id: String,
    kms_key_ref: String,
    wrapped_audit_key: String,
}

#[derive(Serialize, Deserialize)]
struct Head {
    seq: u64,
    hash: String,
}

/// One legal hold on a subject (see `docs/spec/legal-holds.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegalHold {
    /// The hold's id, normally the legal matter's reference (`L-17`).
    pub hold_id: String,
    /// Why the subject's data must be kept.
    pub reason: String,
    /// Who placed the hold.
    pub actor: String,
    /// When, RFC 3339 in UTC.
    pub placed_at: String,
}

/// A hold as stored, under its hold id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredHold {
    reason: String,
    actor: String,
    placed_at: String,
}

/// One subject's holds: `v1/holds/<subject_hash>.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectHolds {
    format: String,
    version: u32,
    holds: BTreeMap<String, StoredHold>,
}

const HOLDS_FORMAT: &str = "keyshred-holds";
/// The most holds one subject can have.
pub const MAX_HOLDS_PER_SUBJECT: usize = 100;
const MAX_HOLD_ID_LEN: usize = 128;
const MAX_HOLD_REASON_LEN: usize = 1024;

fn holds_path(subject_hash: &str) -> String {
    format!("v1/holds/{subject_hash}.json")
}

/// Check a hold id: 1 to 128 bytes, no control characters, no surrounding
/// whitespace.
pub(crate) fn check_hold_id(id: &str) -> Result<(), Error> {
    if id.is_empty() || id.len() > MAX_HOLD_ID_LEN {
        return Err(Error::InvalidHold(format!(
            "a hold id must be 1 to {MAX_HOLD_ID_LEN} bytes"
        )));
    }
    if id.trim() != id || id.chars().any(char::is_control) {
        return Err(Error::InvalidHold(
            "a hold id must not contain control characters or surrounding whitespace".into(),
        ));
    }
    Ok(())
}

/// Check a hold reason: 1 to 1024 bytes, not only whitespace.
pub(crate) fn check_hold_reason(reason: &str) -> Result<(), Error> {
    if reason.trim().is_empty() {
        return Err(Error::ReasonRequired);
    }
    if reason.len() > MAX_HOLD_REASON_LEN {
        return Err(Error::InvalidHold(format!(
            "a hold reason must be at most {MAX_HOLD_REASON_LEN} bytes"
        )));
    }
    Ok(())
}

/// What [`AuditLog::add_hold`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HoldAdded {
    Added,
    AlreadyPresent,
}

/// The audit log and legal-hold list, on any [`BlobStore`]. Keep it in a
/// different location from the key store, with its own access policy.
pub struct AuditLog {
    blobs: Arc<dyn BlobStore>,
    audit_key: SecretKey,
}

/// Current time as (seconds since the Unix epoch, RFC 3339 UTC).
pub(crate) fn now() -> (u64, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (secs, rfc3339(secs))
}

/// Format seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

fn store_err(e: StoreError) -> Error {
    Error::Audit(e.to_string())
}

const NOT_FOUND: &str = "no audit log found at this location";

/// Fail if the pre-release single-file hold list still holds entries, so no
/// hold is silently ignored (spec section 5).
async fn refuse_legacy_holds(blobs: &dyn BlobStore) -> Result<(), Error> {
    #[derive(Deserialize)]
    struct Legacy {
        #[serde(default)]
        holds: BTreeMap<String, serde_json::Value>,
    }
    if let Some(legacy) = get_json_at::<Legacy>(blobs, LEGACY_HOLDS_PATH).await? {
        if !legacy.holds.is_empty() {
            return Err(Error::Audit(format!(
                "this audit log has {} legal hold(s) in the pre-release format \
                 ({LEGACY_HOLDS_PATH}), which this version does not read. Release them with \
                 the version that placed them, then place them again with this version",
                legacy.holds.len()
            )));
        }
    }
    Ok(())
}

/// The result of verifying an audit log's hash chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditSummary {
    /// Number of entries, all verified.
    pub entries: u64,
    /// The newest entry's hash: record it elsewhere to detect a later
    /// truncation of the log.
    pub head_hash: Option<String>,
    /// The newest entry's time, RFC 3339 in UTC.
    pub head_at: Option<String>,
}

async fn get_json_at<T: for<'de> Deserialize<'de>>(
    blobs: &dyn BlobStore,
    path: &str,
) -> Result<Option<T>, Error> {
    match blobs.get(path).await.map_err(store_err)? {
        None => Ok(None),
        Some(blob) => serde_json::from_slice(&blob.bytes)
            .map(Some)
            .map_err(|_| Error::Audit(format!("{path} is malformed"))),
    }
}

async fn read_entries(blobs: &dyn BlobStore) -> Result<Vec<AuditRecord>, Error> {
    let mut out = Vec::new();
    while let Some(e) = get_json_at::<AuditRecord>(blobs, &entry_path(out.len() as u64 + 1)).await?
    {
        out.push(e);
    }
    Ok(out)
}

/// Every entry of the audit log in `blobs`, and its recorded head. Fails if
/// there is no audit log at `blobs`.
async fn load(blobs: &dyn BlobStore) -> Result<(Vec<AuditRecord>, Option<Head>), Error> {
    if blobs.get(META_PATH).await.map_err(store_err)?.is_none() {
        return Err(Error::Audit(NOT_FOUND.into()));
    }
    let entries = read_entries(blobs).await?;
    let head = get_json_at::<Head>(blobs, HEAD_PATH).await?;
    Ok((entries, head))
}

/// Check sequence numbers, links and hashes, and that no entries are missing
/// before the recorded head.
fn check_chain(entries: &[AuditRecord], head: Option<&Head>) -> Result<AuditSummary, Error> {
    let mut prev = GENESIS.to_string();
    for (i, e) in entries.iter().enumerate() {
        let expected_seq = i as u64 + 1;
        if e.seq != expected_seq || e.prev_hash != prev || e.compute_hash()? != e.hash {
            return Err(Error::AuditIntegrity(format!(
                "audit log entry {expected_seq} is altered or out of place"
            )));
        }
        prev = e.hash.clone();
    }
    if let Some(head) = head {
        if head.seq > entries.len() as u64 {
            return Err(Error::AuditIntegrity(format!(
                "audit log is missing entries after {} (head is at {})",
                entries.len(),
                head.seq
            )));
        }
    }
    let last = entries.last();
    Ok(AuditSummary {
        entries: entries.len() as u64,
        head_hash: last.map(|e| e.hash.clone()),
        head_at: last.map(|e| e.at.clone()),
    })
}

/// Verify the hash chain of the audit log in `blobs`: sequence numbers, links
/// and hashes, and that no entries are missing before the recorded head.
/// Needs read access to the log only: no KMS, no key store. Fails if there is
/// no audit log at `blobs`.
pub async fn verify_chain(blobs: &dyn BlobStore) -> Result<AuditSummary, Error> {
    let (entries, head) = load(blobs).await?;
    check_chain(&entries, head.as_ref())
}

/// Read every entry of the audit log in `blobs`, oldest first, after checking
/// the hash chain (unless `verify` is false). Read access only.
pub async fn read_chain(
    blobs: &dyn BlobStore,
    verify: bool,
) -> Result<(Vec<AuditRecord>, Option<AuditSummary>), Error> {
    let (entries, head) = load(blobs).await?;
    let summary = if verify {
        Some(check_chain(&entries, head.as_ref())?)
    } else {
        None
    };
    Ok((entries, summary))
}

impl AuditLog {
    /// Open the audit log at `blobs`, creating it (with a new audit key wrapped
    /// by `kms`) if it does not exist.
    pub async fn open_or_init(blobs: Arc<dyn BlobStore>, kms: Arc<dyn Kms>) -> Result<Self, Error> {
        Ok(Self::open_or_create(blobs, kms, true).await?.0)
    }

    /// Open an existing audit log. Fails if there is none at `blobs`, so a
    /// mistyped location is reported instead of starting a new, empty log.
    pub async fn open(blobs: Arc<dyn BlobStore>, kms: Arc<dyn Kms>) -> Result<Self, Error> {
        Ok(Self::open_or_create(blobs, kms, false).await?.0)
    }

    /// Open the log, or with `create` make it if absent. Returns whether it
    /// was created.
    pub(crate) async fn open_or_create(
        blobs: Arc<dyn BlobStore>,
        kms: Arc<dyn Kms>,
        create: bool,
    ) -> Result<(Self, bool), Error> {
        for _ in 0..2 {
            if let Some(blob) = blobs.get(META_PATH).await.map_err(store_err)? {
                let meta: Meta = serde_json::from_slice(&blob.bytes)
                    .map_err(|_| Error::Audit("audit metadata is malformed".into()))?;
                if meta.format != META_FORMAT || meta.version != 1 {
                    return Err(Error::Audit("unsupported audit log version".into()));
                }
                if meta.kms_key_ref != kms.key_ref() {
                    return Err(Error::Audit(
                        "this audit log was created with a different KMS key".into(),
                    ));
                }
                let wrapped = hex::decode(&meta.wrapped_audit_key)
                    .map_err(|_| Error::Audit("audit metadata is malformed".into()))?;
                let audit_key = kms
                    .unwrap(
                        &wrapped,
                        &[AUDIT_KEY_CONTEXT, meta.audit_id.as_bytes()].concat(),
                    )
                    .await?;
                refuse_legacy_holds(blobs.as_ref()).await?;
                return Ok((AuditLog { blobs, audit_key }, false));
            }
            if !create {
                return Err(Error::Audit(NOT_FOUND.into()));
            }
            let mut id = [0u8; 16];
            OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Rng)?;
            let audit_id = hex::encode(id);
            let key = SecretKey::generate().map_err(|_| Error::Rng)?;
            let wrapped = kms
                .wrap(&key, &[AUDIT_KEY_CONTEXT, audit_id.as_bytes()].concat())
                .await?;
            let meta = Meta {
                format: META_FORMAT.into(),
                version: 1,
                audit_id,
                kms_key_ref: kms.key_ref().into(),
                wrapped_audit_key: hex::encode(wrapped),
            };
            let json = serde_json::to_vec_pretty(&meta).map_err(|e| Error::Audit(e.to_string()))?;
            match blobs
                .put(META_PATH, &json, PutMode::Create)
                .await
                .map_err(store_err)?
            {
                PutOutcome::Written(_) => {
                    return Ok((
                        AuditLog {
                            blobs,
                            audit_key: key,
                        },
                        true,
                    ))
                }
                PutOutcome::Conflict => continue, // created concurrently; open it
            }
        }
        Err(Error::Audit(
            "could not open or create the audit log".into(),
        ))
    }

    /// Pseudonymous hash of a subject id:
    /// `HMAC-SHA256(audit_key, "keyshred/subject/v1" || subject_id)`, hex.
    pub fn subject_hash(&self, subject_id: &[u8]) -> String {
        hmac_sha256_hex(self.audit_key.as_bytes(), &[SUBJECT_LABEL, subject_id])
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<Option<(T, keyshred_store::Version)>, Error> {
        match self.blobs.get(path).await.map_err(store_err)? {
            None => Ok(None),
            Some(blob) => {
                let value = serde_json::from_slice(&blob.bytes)
                    .map_err(|_| Error::Audit(format!("{path} is malformed")))?;
                Ok(Some((value, blob.version)))
            }
        }
    }

    /// Append an entry and return it as stored.
    pub async fn append(&self, event: AuditEvent) -> Result<AuditRecord, Error> {
        let action = event
            .action
            .ok_or_else(|| Error::Audit("audit event without an action".into()))?;
        for _ in 0..MAX_ATTEMPTS {
            let head = self.get_json::<Head>(HEAD_PATH).await?;
            let (mut seq, mut prev, head_version) = match head {
                Some((h, v)) => (h.seq, h.hash, Some(v)),
                None => (0, GENESIS.to_string(), None),
            };
            // The head is a hint: catch up with entries written after it.
            while let Some((e, _)) = self.get_json::<AuditRecord>(&entry_path(seq + 1)).await? {
                seq += 1;
                prev = e.hash;
            }
            let mut record = AuditRecord {
                seq: seq + 1,
                at: now().1,
                actor: event.actor.clone(),
                action,
                table: event.table.clone(),
                columns: event.columns.clone(),
                rows: event.rows,
                subjects: event.subjects,
                subject_hash: event.subject_hash.clone(),
                key_id: event.key_id.clone(),
                purpose: event.purpose.clone(),
                outcome: event.outcome.clone(),
                hold_ids: event.hold_ids.clone(),
                prev_hash: prev,
                hash: String::new(),
            };
            record.hash = record.compute_hash()?;
            let json = serde_json::to_vec(&record).map_err(|e| Error::Audit(e.to_string()))?;
            match self
                .blobs
                .put(&entry_path(record.seq), &json, PutMode::Create)
                .await
                .map_err(store_err)?
            {
                PutOutcome::Conflict => continue,
                PutOutcome::Written(_) => {
                    let head = Head {
                        seq: record.seq,
                        hash: record.hash.clone(),
                    };
                    let json =
                        serde_json::to_vec(&head).map_err(|e| Error::Audit(e.to_string()))?;
                    let mode = head_version.map_or(PutMode::Create, PutMode::Update);
                    // Losing this race is fine: another writer moved the head on.
                    let _ = self
                        .blobs
                        .put(HEAD_PATH, &json, mode)
                        .await
                        .map_err(store_err)?;
                    return Ok(record);
                }
            }
        }
        Err(Error::Audit(
            "too many concurrent audit writers; try again".into(),
        ))
    }

    /// Read every entry, in order.
    pub async fn entries(&self) -> Result<Vec<AuditRecord>, Error> {
        read_entries(self.blobs.as_ref()).await
    }

    /// Check the whole chain: sequence numbers, links and hashes. Returns the
    /// number of entries, or an error naming the first bad entry.
    pub async fn verify(&self) -> Result<u64, Error> {
        Ok(verify_chain(self.blobs.as_ref()).await?.entries)
    }

    /// A subject's holds, sorted by hold id (empty if none).
    pub async fn legal_holds(&self, subject_hash: &str) -> Result<Vec<LegalHold>, Error> {
        Ok(self
            .read_holds(subject_hash)
            .await?
            .map(|(h, _)| {
                h.holds
                    .into_iter()
                    .map(|(hold_id, s)| LegalHold {
                        hold_id,
                        reason: s.reason,
                        actor: s.actor,
                        placed_at: s.placed_at,
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn read_holds(
        &self,
        subject_hash: &str,
    ) -> Result<Option<(SubjectHolds, keyshred_store::Version)>, Error> {
        let path = holds_path(subject_hash);
        match self.get_json::<SubjectHolds>(&path).await? {
            Some((h, _)) if h.format != HOLDS_FORMAT || h.version != 1 => Err(Error::Audit(
                format!("{path} has an unsupported format; treating the subject as held"),
            )),
            other => Ok(other),
        }
    }

    /// Change one subject's holds with a conditional write, retrying on
    /// conflict. `change` returns whether it changed anything.
    async fn update_holds<T>(
        &self,
        subject_hash: &str,
        mut change: impl FnMut(&mut BTreeMap<String, StoredHold>) -> Result<(bool, T), Error>,
    ) -> Result<T, Error> {
        let path = holds_path(subject_hash);
        for _ in 0..MAX_ATTEMPTS {
            let (mut holds, mode) = match self.read_holds(subject_hash).await? {
                Some((h, v)) => (h, PutMode::Update(v)),
                None => (
                    SubjectHolds {
                        format: HOLDS_FORMAT.into(),
                        version: 1,
                        holds: BTreeMap::new(),
                    },
                    PutMode::Create,
                ),
            };
            let (changed, result) = change(&mut holds.holds)?;
            if !changed {
                return Ok(result);
            }
            let json =
                serde_json::to_vec_pretty(&holds).map_err(|e| Error::Audit(e.to_string()))?;
            match self
                .blobs
                .put(&path, &json, mode)
                .await
                .map_err(store_err)?
            {
                PutOutcome::Written(_) => return Ok(result),
                PutOutcome::Conflict => continue,
            }
        }
        Err(Error::Audit(
            "too many concurrent hold updates; try again".into(),
        ))
    }

    /// Add a hold. Placing an existing hold id with the same reason changes
    /// nothing; with a different reason it is a [`Error::HoldConflict`].
    pub(crate) async fn add_hold(
        &self,
        subject_hash: &str,
        hold: &LegalHold,
    ) -> Result<HoldAdded, Error> {
        self.update_holds(subject_hash, |holds| match holds.get(&hold.hold_id) {
            Some(existing) if existing.reason == hold.reason => {
                Ok((false, HoldAdded::AlreadyPresent))
            }
            Some(_) => Err(Error::HoldConflict {
                hold_id: hold.hold_id.clone(),
            }),
            None if holds.len() >= MAX_HOLDS_PER_SUBJECT => Err(Error::InvalidHold(format!(
                "a subject can have at most {MAX_HOLDS_PER_SUBJECT} holds"
            ))),
            None => {
                holds.insert(
                    hold.hold_id.clone(),
                    StoredHold {
                        reason: hold.reason.clone(),
                        actor: hold.actor.clone(),
                        placed_at: hold.placed_at.clone(),
                    },
                );
                Ok((true, HoldAdded::Added))
            }
        })
        .await
    }

    /// Remove a hold by id. Returns the removed hold, or `None` if the
    /// subject did not have it.
    pub(crate) async fn remove_hold(
        &self,
        subject_hash: &str,
        hold_id: &str,
    ) -> Result<Option<LegalHold>, Error> {
        self.update_holds(subject_hash, |holds| {
            Ok(match holds.remove(hold_id) {
                Some(s) => (
                    true,
                    Some(LegalHold {
                        hold_id: hold_id.into(),
                        reason: s.reason,
                        actor: s.actor,
                        placed_at: s.placed_at,
                    }),
                ),
                None => (false, None),
            })
        })
        .await
    }
}

/// HMAC-SHA256 over the concatenation of `parts`, lower-case hex.
fn hmac_sha256_hex(key: &[u8], parts: &[&[u8]]) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    /// Subject hashes key every hold file and audit entry, so a dependency
    /// upgrade must not change them: RFC 4231 test cases 1 and 2, the
    /// second split as subject_hash splits label and subject id.
    #[test]
    fn hmac_sha256_known_answers() {
        assert_eq!(
            super::hmac_sha256_hex(&[0x0b; 20], &[b"Hi There"]),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            super::hmac_sha256_hex(b"Jefe", &[b"what do ya want ", b"for nothing?"]),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn formats_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_766_318_400), "2025-12-21T12:00:00Z");
        assert_eq!(rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
    }
}
