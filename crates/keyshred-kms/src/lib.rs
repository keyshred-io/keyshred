// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred KMS providers.
//!
//! A KMS master key, which never leaves the KMS, wraps one shard key per
//! key-store shard. Subject DEKs are then wrapped locally by the shard key, so
//! reading many subjects costs one KMS call per shard, not one per subject.
//!
//! Planned providers: AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, and
//! a local development key that prints a loud "development only" warning.
//! Cloud providers will sit behind Cargo feature flags.
//!
//! Early development: the KMS trait and providers are not written yet.

#![forbid(unsafe_code)]
