// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The ARROW:schema entry of a Parquet file is untrusted: reading its
//! KeyShred layout (as the DuckDB extension does for every file it opens)
//! must never panic. The input is fuzzed as IPC bytes, base64-encoded here so
//! the fuzzer reaches the IPC parser, and also as the raw entry text.

#![no_main]

use base64::Engine;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let entry = base64::engine::general_purpose::STANDARD.encode(data);
    let _ = keyshred::arrow_schema_layout(entry.as_bytes());
    let _ = keyshred::arrow_schema_layout(data);
});
