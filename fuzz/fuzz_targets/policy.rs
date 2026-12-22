// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Policy YAML is user input: parsing and validation must never panic, hang
//! or overflow the stack, and every accepted policy must be internally valid.

#![no_main]

use keyshred::Policy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(policy) = Policy::from_yaml(text) {
        for name in policy.table_names() {
            let t = policy.table(name).unwrap();
            assert!(!t.encrypt.is_empty());
            assert!(!t.encrypt.contains(&t.subject));
        }
    }
});
