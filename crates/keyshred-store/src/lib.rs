// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! KeyShred key store.
//!
//! Stores each data subject's DEK, wrapped by a shard key, separately from the
//! data it protects. Every backend must guarantee:
//!
//! 1. **Exactly one key per subject**, even with concurrent writers on many
//!    machines (atomic create-if-absent).
//! 2. **Durability.**
//! 3. **Real deletion**, with any backup retention under the operator's
//!    control, so that `forget` removes key material for good.
//! 4. **Separation** from the data, with its own access control. Only wrapped
//!    keys are stored.
//!
//! Planned backends: sharded key files in object storage (S3, GCS, Azure Blob,
//! MinIO) and in a local folder, sharing one format; Postgres and DynamoDB as
//! optional backends behind feature flags.
//!
//! Early development: the key-store trait and backends are not written yet.

#![forbid(unsafe_code)]
