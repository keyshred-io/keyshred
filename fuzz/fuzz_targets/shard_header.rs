// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Untrusted shard files (from the key bucket) must never panic the header
//! parser, and every header it accepts must serialise back to the same bytes.

#![no_main]

use keyshred_core::shard::decode_header;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((header, len)) = decode_header(data) {
        assert_eq!(header.to_bytes().unwrap(), data[..len]);
    }
});
