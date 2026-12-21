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
//! `forget`, audit) is not written yet. Today it re-exports the encryption
//! format from [`keyshred_core`] as `keyshred::format`.

#![forbid(unsafe_code)]

/// The KeyShred encryption format (version 1): per-value AES-256-GCM bound to
/// table, column and subject.
pub use keyshred_core as format;
