// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred SDK: per-subject encryption and crypto-shredding for the
//! lakehouse.
//!
//! Personal fields are encrypted with a separate key for every data subject.
//! [`Client::forget`] destroys a subject's key, so every copy of their
//! protected fields, in Parquet files, snapshots and backups, becomes
//! unreadable without rewriting any file.
//!
//! ```no_run
//! # async fn demo(batch: arrow_array::RecordBatch) -> Result<(), keyshred::Error> {
//! use keyshred::{Client, Policy};
//!
//! let policy = Policy::from_yaml(
//!     "version: 1\ntables:\n  customers:\n    subject: customer_id\n    encrypt: [email]\n",
//! )?;
//! let ks = Client::local("/tmp/keyshred-dev", "etl-job").await?; // development only
//! let safe = ks.encrypt(&batch, &policy, "customers").await?;
//! // ... write `safe` to Parquet ...
//! let certificate = ks.forget(b"4711", "erasure request 2026-001").await?;
//! let read = ks.decrypt(&safe, &policy, "customers", "support case 991").await?;
//! // read.batch has NULL email for customer 4711; read.erased flags those rows.
//! # Ok(()) }
//! ```
//!
//! The building blocks are re-exported: the value format
//! (`keyshred::format`), key stores (`keyshred::store`) and KMS providers
//! (`keyshred::kms`).

#![forbid(unsafe_code)]

pub mod audit;
mod certificate;
mod client;
mod columns;
mod config;
mod parquet_layout;
mod policy;

pub use audit::{Action, AuditLog, AuditRecord, AuditSummary, LegalHold, MAX_HOLDS_PER_SUBJECT};
pub use certificate::{ErasureCertificate, ErasureOutcome};
pub use client::{BulkHoldReport, Client, Decrypted, HoldOutcome, InitReport};
pub use columns::{ENCRYPTION_V1, META_ENCRYPTION, META_ORIGINAL_TYPE, META_SUBJECT, META_TABLE};
pub use config::ClientConfig;
pub use parquet_layout::{arrow_schema_layout, EncryptedColumn, SchemaLayout};
pub use policy::{looks_like_sad, Policy, TablePolicy};

/// Verify the hash chain of the audit log at `location` (a URL such as
/// `s3://acme-keyshred-audit/prod` or `file:///var/lib/keyshred/audit`).
///
/// Needs read access to the audit log only: no KMS and no key store, so an
/// auditor can check it without any key access. Fails if no audit log exists
/// there, or if any entry was altered, reordered or removed.
pub async fn verify_audit(location: &str) -> Result<AuditSummary, Error> {
    let blobs = config::blob_store(location, true)?;
    audit::verify_chain(blobs.as_ref()).await
}

/// Read every entry of the audit log at `location`, oldest first, for export.
///
/// With `verify`, the hash chain is checked first and the entries are
/// returned only if it is intact, with a summary; without it, they are
/// returned as stored (for investigating a damaged log). Needs read access to
/// the audit log only. Entries contain no subject ids, only pseudonymous
/// subject hashes.
pub async fn read_audit(
    location: &str,
    verify: bool,
) -> Result<(Vec<AuditRecord>, Option<AuditSummary>), Error> {
    let blobs = config::blob_store(location, true)?;
    audit::read_chain(blobs.as_ref(), verify).await
}

/// The KeyShred encryption format (version 1): per-value AES-256-GCM bound to
/// table, column and subject.
pub use keyshred_core as format;

/// Key stores: exactly one DEK per subject, with real deletion.
pub use keyshred_store as store;

/// KMS providers that wrap shard keys.
pub use keyshred_kms as kms;

/// Errors from the SDK. Messages never contain plaintext, keys or subject ids.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The client configuration is invalid (for example an unsupported URL).
    #[error("configuration error: {0}")]
    Config(String),
    /// The policy is invalid or does not cover the table.
    #[error("policy error: {0}")]
    Policy(String),
    /// The batch does not match the policy (missing column, wrong type).
    #[error("schema error: {0}")]
    Schema(String),
    /// A row has no subject id.
    #[error("subject column '{column}' is null in row {row}")]
    NullSubject {
        /// The subject column.
        column: String,
        /// Row index in the batch.
        row: usize,
    },
    /// A value failed authentication: it was moved from another table,
    /// column or row, or altered.
    #[error("value in column '{column}', row {row} failed authentication")]
    Integrity {
        /// The column.
        column: String,
        /// Row index in the batch.
        row: usize,
    },
    /// `decrypt` needs a stated purpose for the audit log.
    #[error("a purpose is required to decrypt")]
    PurposeRequired,
    /// `forget` and legal holds need a stated reason for the audit log.
    #[error("a reason is required")]
    ReasonRequired,
    /// The subject is on legal hold, so its key was not destroyed.
    #[error("the subject is on legal hold ({}); release every hold before forgetting", hold_ids.join(", "))]
    OnLegalHold {
        /// The holds that blocked the erasure, sorted.
        hold_ids: Vec<String>,
    },
    /// The subject already has a hold with this id but a different reason.
    /// Release it and place it again to change the reason.
    #[error("the subject already has hold '{hold_id}' with a different reason; release it first to change the reason")]
    HoldConflict {
        /// The hold id.
        hold_id: String,
    },
    /// A hold id or reason is invalid, or a subject has too many holds.
    #[error("invalid legal hold: {0}")]
    InvalidHold(String),
    /// The audit log could not be read or written.
    #[error("audit log error: {0}")]
    Audit(String),
    /// The audit log's hash chain is broken: an entry was altered, reordered
    /// or removed.
    #[error("audit log integrity check failed: {0}")]
    AuditIntegrity(String),
    /// The key store failed.
    #[error(transparent)]
    Store(#[from] keyshred_store::StoreError),
    /// The KMS failed.
    #[error(transparent)]
    Kms(#[from] keyshred_kms::KmsError),
    /// Encryption failed.
    #[error(transparent)]
    Format(#[from] keyshred_core::Error),
    /// Arrow rejected a batch.
    #[error(transparent)]
    Arrow(#[from] arrow_schema::ArrowError),
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed")]
    Rng,
    /// A bug in KeyShred: an internal invariant did not hold.
    #[error("internal error: {0}")]
    Internal(&'static str),
}
