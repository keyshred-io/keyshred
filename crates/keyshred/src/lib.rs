// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred SDK: per-subject encryption and crypto-shredding for the
//! lakehouse.
//!
//! Personal fields are encrypted with a separate key for every data subject.
//! Destroying a subject's key (`forget`) makes every copy of their protected
//! fields unreadable, in Parquet files, snapshots and backups, without
//! rewriting any file.
//!
//! Early development: the SDK (`Client`, `Policy`, Arrow encrypt and decrypt,
//! `forget`, audit) is not written yet. Today it re-exports its building
//! blocks: the encryption format (`keyshred::format`), the key store
//! (`keyshred::store`) and KMS providers (`keyshred::kms`).

#![forbid(unsafe_code)]

/// The KeyShred encryption format (version 1): per-value AES-256-GCM bound to
/// table, column and subject.
pub use keyshred_core as format;

/// Key stores: exactly one DEK per subject, with real deletion.
pub use keyshred_store as store;

/// KMS providers that wrap shard keys.
pub use keyshred_kms as kms;
