// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Erasure certificates returned by [`Client::forget`](crate::Client::forget).

use serde::{Deserialize, Serialize};

/// What `forget` found and did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErasureOutcome {
    /// The subject's key existed and was destroyed.
    KeyDestroyed,
    /// The subject had no key in the store (never encrypted, or already
    /// forgotten). Nothing was destroyed.
    NoKeyFound,
}

/// A record that a subject's key was destroyed. Contains no personal data:
/// the subject appears only as a pseudonymous hash.
///
/// The certificate states a technical fact about the key store. It is not a
/// legal opinion; see `docs/compliance.md`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureCertificate {
    /// Always `keyshred-erasure-certificate`.
    pub format: String,
    /// Certificate format version.
    pub version: u32,
    /// Random id of this certificate, hex.
    pub certificate_id: String,
    /// When the key was destroyed, RFC 3339 in UTC.
    pub erased_at: String,
    /// What was found and done.
    pub outcome: ErasureOutcome,
    /// Pseudonymous subject hash (HMAC-SHA256 under the audit key), hex.
    pub subject_hash: String,
    /// Id of the destroyed key, hex (absent if no key was found).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Who requested the erasure.
    pub actor: String,
    /// The stated reason (for example a request reference).
    pub reason: String,
    /// Sequence number of the matching audit-log entry.
    pub audit_seq: u64,
    /// Hash of the matching audit-log entry, hex.
    pub audit_hash: String,
    /// Plain-language statement of what the certificate means and its limits.
    pub statement: String,
}

impl ErasureCertificate {
    /// The certificate as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("certificate serialises to JSON")
    }
}

pub(crate) const STATEMENT_DESTROYED: &str = "The data encryption key identified above was \
destroyed in the KeyShred key store and its shard was re-sealed under a new shard key. Values \
encrypted under this key can no longer be decrypted through this key store. Copies of the key \
held in client caches expire within their configured lifetime. Older copies of the key store \
(for example backups or replicas) remain recoverable until they expire or the KMS master-key \
version that protects them is destroyed. Fields that were not encrypted, and copies made \
outside KeyShred, are not affected.";

pub(crate) const STATEMENT_NO_KEY: &str = "No data encryption key was found for this subject in \
the KeyShred key store, so nothing was destroyed. Either no data was ever encrypted for this \
subject, or it was already forgotten.";
