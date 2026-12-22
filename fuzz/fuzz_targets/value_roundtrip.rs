// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Any value encrypts and decrypts back unchanged; changing any byte, or any
//! part of the context (table, column, subject), makes decryption fail.

#![no_main]

use arbitrary::Arbitrary;
use keyshred_core::{decrypt, encrypt_with_nonce, key_id, Context, Dek, KeyId};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    dek: [u8; 32],
    key_id: [u8; 16],
    nonce: [u8; 12],
    table: Vec<u8>,
    column: Vec<u8>,
    subject: Vec<u8>,
    plaintext: Vec<u8>,
    flip_at: usize,
    flip_with: u8,
    other: Vec<u8>,
}

fuzz_target!(|i: Input| {
    let dek = Dek::from_bytes(i.dek);
    let ctx = Context {
        table: &i.table,
        column: &i.column,
        subject_id: &i.subject,
    };
    let ct = encrypt_with_nonce(&dek, &KeyId(i.key_id), &ctx, &i.plaintext, &i.nonce);
    assert_eq!(ct.len(), keyshred_core::ciphertext_len(i.plaintext.len()));
    assert_eq!(key_id(&ct).unwrap().0, i.key_id);
    assert_eq!(decrypt(&dek, &ctx, &ct).unwrap(), i.plaintext);

    // Any single-byte change fails.
    if i.flip_with != 0 {
        let mut bad = ct.clone();
        let at = i.flip_at % bad.len();
        bad[at] ^= i.flip_with;
        assert!(decrypt(&dek, &ctx, &bad).is_err());
    }
    // Any different context fails, including ones that concatenate to the
    // same bytes (the AAD fields are length-prefixed).
    for moved in [
        Context {
            table: &i.other,
            ..ctx
        },
        Context {
            column: &i.other,
            ..ctx
        },
        Context {
            subject_id: &i.other,
            ..ctx
        },
    ] {
        let same = moved.table == ctx.table
            && moved.column == ctx.column
            && moved.subject_id == ctx.subject_id;
        if !same {
            assert!(decrypt(&dek, &moved, &ct).is_err());
        }
    }
});
