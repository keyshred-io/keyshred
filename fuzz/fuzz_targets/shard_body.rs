// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Shard bodies: entries survive an encode/decode round trip, and the body
//! parser never panics, even on authenticated bytes a buggy writer produced.

#![no_main]

use arbitrary::Arbitrary;
use keyshred_core::secret::{seal_with_nonce, SecretKey};
use keyshred_core::shard::{
    decode_body, decode_header, encode_with_nonce, Entry, ShardHeader, BODY_AAD_LABEL,
};
use keyshred_core::{Dek, KeyId};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct RawEntry {
    subject_id: Vec<u8>,
    key_id: [u8; 16],
    dek: [u8; 32],
    created_at: u64,
}

#[derive(Arbitrary, Debug)]
struct Input {
    entries: Vec<RawEntry>,
    raw_body: Vec<u8>,
    key: [u8; 32],
    nonce: [u8; 12],
    generation: u64,
}

fuzz_target!(|i: Input| {
    let key = SecretKey::from_bytes(i.key);
    let header = ShardHeader {
        store_id: [1; 16],
        shard_count: 16,
        shard_id: 3,
        generation: i.generation,
        kms_key_ref: "dev:fuzz".into(),
        wrapped_shard_key: vec![9; 60],
    };

    // Round trip. Duplicate subject ids are refused by the encoder.
    let entries: Vec<Entry> = i
        .entries
        .iter()
        .map(|e| Entry {
            subject_id: e.subject_id.clone(),
            key_id: KeyId(e.key_id),
            dek: Dek::from_bytes(e.dek),
            created_at: e.created_at,
        })
        .collect();
    if let Ok(file) = encode_with_nonce(&header, &key, &entries, &i.nonce) {
        let (decoded, len) = decode_header(&file).unwrap();
        assert_eq!(decoded, header);
        let back = decode_body(&file, len, &key).unwrap();
        let mut want: Vec<&Entry> = entries.iter().collect();
        want.sort_by(|a, b| a.subject_id.cmp(&b.subject_id));
        assert_eq!(back.len(), want.len());
        for (got, want) in back.iter().zip(want) {
            assert_eq!(got.subject_id, want.subject_id);
            assert_eq!(got.key_id.0, want.key_id.0);
            assert_eq!(got.dek.as_bytes(), want.dek.as_bytes());
            assert_eq!(got.created_at, want.created_at);
        }
    }

    // Arbitrary body bytes, correctly sealed: parsing must fail cleanly.
    let header_bytes = header.to_bytes().unwrap();
    let aad = [BODY_AAD_LABEL, &header_bytes].concat();
    let sealed = seal_with_nonce(&key, &aad, &i.raw_body, &i.nonce);
    let file = [header_bytes.clone(), sealed].concat();
    let _ = decode_body(&file, header_bytes.len(), &key);
});
