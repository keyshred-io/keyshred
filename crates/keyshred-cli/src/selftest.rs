// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! `keyshred selftest`: check this build against the shared test vectors.

use keyshred_core::{decrypt, encrypt_with_nonce, Context, Dek, KeyId};
use serde::Deserialize;

#[derive(Deserialize)]
struct Doc {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    description: String,
    dek: String,
    key_id: String,
    nonce: String,
    table: String,
    column: String,
    subject_id: String,
    plaintext_hex: String,
    ciphertext: String,
}

const VECTORS: &str = include_str!("../../../testdata/vectors.json");

/// Number of vectors checked, or the first mismatch.
pub fn run() -> Result<usize, String> {
    let doc: Doc = serde_json::from_str(VECTORS).map_err(|e| e.to_string())?;
    for v in &doc.vectors {
        let fail = |what: &str| format!("{what}: {}", v.description);
        let dek: [u8; 32] = hex::decode(&v.dek)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| fail("bad dek"))?;
        let id: [u8; 16] = hex::decode(&v.key_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| fail("bad key id"))?;
        let nonce: [u8; 12] = hex::decode(&v.nonce)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| fail("bad nonce"))?;
        let pt = hex::decode(&v.plaintext_hex).map_err(|_| fail("bad plaintext"))?;
        let expected = hex::decode(&v.ciphertext).map_err(|_| fail("bad ciphertext"))?;
        let dek = Dek::from_bytes(dek);
        let ctx = Context {
            table: v.table.as_bytes(),
            column: v.column.as_bytes(),
            subject_id: v.subject_id.as_bytes(),
        };
        if encrypt_with_nonce(&dek, &KeyId(id), &ctx, &pt, &nonce) != expected {
            return Err(fail("encryption mismatch"));
        }
        if decrypt(&dek, &ctx, &expected).map_err(|e| fail(&e.to_string()))? != pt {
            return Err(fail("decryption mismatch"));
        }
    }
    Ok(doc.vectors.len())
}
