// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Property-based tests of the security invariants: they must hold for every
//! input, not only the examples in the unit tests and vectors.

use keyshred_core::secret::SecretKey;
use keyshred_core::shard::{
    decode_body, decode_header, encode, shard_index, Entry, ShardHeader, MAX_SHARD_COUNT,
};
use keyshred_core::{decrypt, encrypt, key_id, Context, Dek, KeyId};
use proptest::collection::vec;
use proptest::prelude::*;

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..max)
}

proptest! {
    #[test]
    fn values_round_trip(
        dek in any::<[u8; 32]>(), id in any::<[u8; 16]>(),
        table in bytes(32), column in bytes(32), subject in bytes(32), plain in bytes(256),
    ) {
        let dek = Dek::from_bytes(dek);
        let ctx = Context { table: &table, column: &column, subject_id: &subject };
        let ct = encrypt(&dek, &KeyId(id), &ctx, &plain).unwrap();
        prop_assert_eq!(key_id(&ct).unwrap().0, id);
        prop_assert_eq!(decrypt(&dek, &ctx, &ct).unwrap(), plain);
    }

    #[test]
    fn any_changed_byte_fails(plain in bytes(64), at in any::<prop::sample::Index>(), x in 1u8..) {
        let dek = Dek::from_bytes([3; 32]);
        let ctx = Context { table: b"t", column: b"c", subject_id: b"s" };
        let mut ct = encrypt(&dek, &KeyId([1; 16]), &ctx, &plain).unwrap();
        let i = at.index(ct.len());
        ct[i] ^= x;
        prop_assert!(decrypt(&dek, &ctx, &ct).is_err());
    }

    #[test]
    fn truncation_or_extension_fails(plain in bytes(64), cut in 1usize..64, extra in bytes(8)) {
        let dek = Dek::from_bytes([3; 32]);
        let ctx = Context { table: b"t", column: b"c", subject_id: b"s" };
        let ct = encrypt(&dek, &KeyId([1; 16]), &ctx, &plain).unwrap();
        let short = &ct[..ct.len().saturating_sub(cut)];
        prop_assert!(decrypt(&dek, &ctx, short).is_err());
        if !extra.is_empty() {
            let long = [ct.clone(), extra].concat();
            prop_assert!(decrypt(&dek, &ctx, &long).is_err());
        }
    }

    /// The context fields are length-prefixed, so moving bytes between table,
    /// column and subject (same concatenation) still fails.
    #[test]
    fn context_is_unambiguous(joined in bytes(24), a in any::<prop::sample::Index>(),
                              b in any::<prop::sample::Index>(), plain in bytes(32)) {
        let split = |i: usize, j: usize| {
            let (i, j) = (i.min(j), i.max(j));
            (joined[..i].to_vec(), joined[i..j].to_vec(), joined[j..].to_vec())
        };
        let n = joined.len() + 1;
        let (t1, c1, s1) = split(a.index(n), b.index(n));
        let (t2, c2, s2) = split(b.index(n) / 2, a.index(n));
        prop_assume!((&t1, &c1, &s1) != (&t2, &c2, &s2));
        let dek = Dek::from_bytes([5; 32]);
        let ctx1 = Context { table: &t1, column: &c1, subject_id: &s1 };
        let ctx2 = Context { table: &t2, column: &c2, subject_id: &s2 };
        let ct = encrypt(&dek, &KeyId([2; 16]), &ctx1, &plain).unwrap();
        prop_assert!(decrypt(&dek, &ctx2, &ct).is_err());
    }

    #[test]
    fn wrong_key_fails(k1 in any::<[u8; 32]>(), k2 in any::<[u8; 32]>(), plain in bytes(32)) {
        prop_assume!(k1 != k2);
        let ctx = Context { table: b"t", column: b"c", subject_id: b"s" };
        let ct = encrypt(&Dek::from_bytes(k1), &KeyId([0; 16]), &ctx, &plain).unwrap();
        prop_assert!(decrypt(&Dek::from_bytes(k2), &ctx, &ct).is_err());
    }

    #[test]
    fn shard_index_is_in_range(subject in bytes(64), count in 1u32..=MAX_SHARD_COUNT) {
        prop_assert!(shard_index(&subject, count).unwrap() < count);
    }

    #[test]
    fn shards_round_trip(
        subjects in prop::collection::btree_set(bytes(24), 0..20),
        generation in any::<u64>(), key in any::<[u8; 32]>(),
    ) {
        let header = ShardHeader {
            store_id: [4; 16], shard_count: 4096, shard_id: 7, generation,
            kms_key_ref: "dev:test".into(), wrapped_shard_key: vec![1; 40],
        };
        let entries: Vec<Entry> = subjects.iter().enumerate().map(|(i, s)| Entry {
            subject_id: s.clone(), key_id: KeyId([i as u8; 16]),
            dek: Dek::from_bytes([i as u8; 32]), created_at: i as u64,
        }).collect();
        let key = SecretKey::from_bytes(key);
        let file = encode(&header, &key, &entries).unwrap();
        let (got, len) = decode_header(&file).unwrap();
        prop_assert_eq!(&got, &header);
        let back = decode_body(&file, len, &key).unwrap();
        prop_assert_eq!(back.len(), entries.len());
        for (b, e) in back.iter().zip(&entries) {   // btree_set: already sorted
            prop_assert_eq!(&b.subject_id, &e.subject_id);
            prop_assert_eq!(b.dek.as_bytes(), e.dek.as_bytes());
        }
        // The header is authenticated: changing the generation is detected.
        let mut tampered = file.clone();
        tampered[4 + 1 + 16 + 4 + 4 + 7] ^= 1;
        prop_assert!(decode_body(&tampered, len, &key).is_err());
    }
}
