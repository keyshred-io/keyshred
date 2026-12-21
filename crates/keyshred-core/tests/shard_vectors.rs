// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! The shard vectors in testdata/shard-vectors.json are the contract for the
//! key-store format (docs/spec/key-store-format.md).

use keyshred_core::secret::SecretKey;
use keyshred_core::shard::{
    decode_body, decode_header, encode_with_nonce, shard_index, shard_key_context, Entry,
    ShardHeader,
};
use keyshred_core::{Dek, KeyId};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../testdata/shard-vectors.json");

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

#[test]
fn shard_vectors_match() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();

    for v in doc["shard_index"].as_array().unwrap() {
        let subject = v["subject_id"].as_str().unwrap().as_bytes();
        let count = v["shard_count"].as_u64().unwrap() as u32;
        assert_eq!(
            shard_index(subject, count).unwrap() as u64,
            v["shard_index"].as_u64().unwrap(),
            "shard index of {subject:?}"
        );
    }

    let c = &doc["shard_key_context"];
    assert_eq!(
        shard_key_context(
            &arr(&c["store_id"]),
            c["shard_count"].as_u64().unwrap() as u32,
            c["shard_id"].as_u64().unwrap() as u32
        ),
        bytes(&c["context"])
    );

    for v in doc["shards"].as_array().unwrap() {
        let header = ShardHeader {
            store_id: arr(&v["store_id"]),
            shard_count: v["shard_count"].as_u64().unwrap() as u32,
            shard_id: v["shard_id"].as_u64().unwrap() as u32,
            generation: v["generation"].as_u64().unwrap(),
            kms_key_ref: v["kms_key_ref"].as_str().unwrap().into(),
            wrapped_shard_key: bytes(&v["wrapped_shard_key"]),
        };
        let entries: Vec<Entry> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Entry {
                subject_id: e["subject_id"].as_str().unwrap().as_bytes().to_vec(),
                key_id: KeyId(arr(&e["key_id"])),
                dek: Dek::from_bytes(arr(&e["dek"])),
                created_at: e["created_at"].as_u64().unwrap(),
            })
            .collect();
        let key = SecretKey::from_bytes(arr(&v["shard_key"]));
        let file = bytes(&v["file"]);
        let desc = v["description"].as_str().unwrap();

        assert_eq!(
            encode_with_nonce(&header, &key, &entries, &arr(&v["nonce"])).unwrap(),
            file,
            "encode: {desc}"
        );
        let (h, len) = decode_header(&file).unwrap();
        assert_eq!(h, header, "header: {desc}");
        let decoded = decode_body(&file, len, &key).unwrap();
        let mut expected: Vec<_> = entries.iter().map(|e| e.subject_id.clone()).collect();
        expected.sort();
        let got: Vec<_> = decoded.iter().map(|e| e.subject_id.clone()).collect();
        assert_eq!(got, expected, "entries: {desc}");
    }
}
