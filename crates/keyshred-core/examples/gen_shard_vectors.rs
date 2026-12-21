// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Generate testdata/shard-vectors.json (maintainers only).
//! cargo run -p keyshred-core --example gen_shard_vectors > testdata/shard-vectors.json
//! Only regenerate when the shard format version changes: vectors are a contract.

use keyshred_core::secret::SecretKey;
use keyshred_core::shard::{
    encode_with_nonce, shard_index, shard_key_context, Entry, ShardHeader, SHARD_FORMAT_VERSION,
};
use keyshred_core::{Dek, KeyId};
use serde_json::{json, Value};

fn entry(subject: &str, key_id: u8, dek: u8, created_at: u64) -> (Entry, Value) {
    let e = Entry {
        subject_id: subject.as_bytes().to_vec(),
        key_id: KeyId([key_id; 16]),
        dek: Dek::from_bytes([dek; 32]),
        created_at,
    };
    let v = json!({
        "subject_id": subject,
        "key_id": hex::encode(e.key_id.0),
        "dek": hex::encode(e.dek.as_bytes()),
        "created_at": created_at,
    });
    (e, v)
}

/// (subject, key id byte, DEK byte, created_at)
type RawEntry = (&'static str, u8, u8, u64);
/// (description, shard key byte, nonce byte, generation, entries in insertion order)
type Case = (&'static str, u8, u8, u64, Vec<RawEntry>);

fn main() {
    let index_cases = [
        ("4711", 4096u32),
        ("", 4096),
        ("ada@example.com", 16),
        ("Zoë", 4096),
        ("customer-42", 1),
        ("customer-42", 1_048_576),
    ];
    let shard_index_vectors: Vec<Value> = index_cases
        .iter()
        .map(|(s, n)| {
            json!({
                "subject_id": s,
                "shard_count": n,
                "shard_index": shard_index(s.as_bytes(), *n).unwrap(),
            })
        })
        .collect();

    let store_id = [0x5a; 16];
    let context = shard_key_context(&store_id, 4096, 7);

    let cases: Vec<Case> = vec![
        ("empty shard", 0x31, 0x41, 1, vec![]),
        (
            "two entries given out of order",
            0x32,
            0x42,
            3,
            vec![
                ("bob", 0xb2, 0xd2, 1_766_275_201),
                ("ada", 0xb1, 0xd1, 1_766_275_200),
            ],
        ),
    ];
    let shard_vectors: Vec<Value> = cases
        .into_iter()
        .map(|(description, key, nonce, generation, raw)| {
            let header = ShardHeader {
                store_id,
                shard_count: 4096,
                shard_id: 7,
                generation,
                kms_key_ref: "dev".into(),
                wrapped_shard_key: vec![0xee; 65],
            };
            let (entries, entries_json): (Vec<Entry>, Vec<Value>) = raw
                .into_iter()
                .map(|(s, k, d, t)| entry(s, k, d, t))
                .unzip();
            let shard_key = SecretKey::from_bytes([key; 32]);
            let nonce = [nonce; 12];
            let file = encode_with_nonce(&header, &shard_key, &entries, &nonce).unwrap();
            json!({
                "description": description,
                "store_id": hex::encode(header.store_id),
                "shard_count": header.shard_count,
                "shard_id": header.shard_id,
                "generation": header.generation,
                "kms_key_ref": header.kms_key_ref,
                "wrapped_shard_key": hex::encode(&header.wrapped_shard_key),
                "shard_key": hex::encode(shard_key.as_bytes()),
                "nonce": hex::encode(nonce),
                "entries": entries_json,
                "file": hex::encode(file),
            })
        })
        .collect();

    let doc = json!({
        "format": "keyshred key-store shard",
        "version": SHARD_FORMAT_VERSION,
        "spec": "docs/spec/key-store-format.md",
        "note": "Fixed keys and nonces for testing only. Never reuse a nonce in production.",
        "shard_index": shard_index_vectors,
        "shard_key_context": {
            "store_id": hex::encode(store_id),
            "shard_count": 4096,
            "shard_id": 7,
            "context": hex::encode(context),
        },
        "shards": shard_vectors,
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
