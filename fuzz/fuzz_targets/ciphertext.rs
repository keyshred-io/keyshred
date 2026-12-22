// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Untrusted value bytes (from a Parquet file) must never panic the parser,
//! and must never authenticate without the key.

#![no_main]

use keyshred_core::{decrypt, key_id, Context, Dek};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = key_id(data);
    let ctx = Context {
        table: b"customers",
        column: b"email",
        subject_id: b"4711",
    };
    // A forged AES-GCM tag would mean authentication is broken.
    assert!(decrypt(&Dek::from_bytes([7; 32]), &ctx, data).is_err());
});
