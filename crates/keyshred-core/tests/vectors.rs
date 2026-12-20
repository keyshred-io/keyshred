//! The shared test vectors are the contract between this crate, the C++
//! DuckDB extension and any other implementation.

use keyshred_core::{decrypt, encrypt_with_nonce, key_id, Context, Dek, KeyId};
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

fn arr<const N: usize>(h: &str) -> [u8; N] {
    hex::decode(h).unwrap().try_into().unwrap()
}

#[test]
fn vectors_match() {
    let doc: Doc = serde_json::from_str(include_str!("../../../testdata/vectors.json")).unwrap();
    assert!(!doc.vectors.is_empty());
    for v in doc.vectors {
        let dek = Dek::from_bytes(arr::<32>(&v.dek));
        let id = KeyId(arr::<16>(&v.key_id));
        let ctx = Context {
            table: v.table.as_bytes(),
            column: v.column.as_bytes(),
            subject_id: v.subject_id.as_bytes(),
        };
        let pt = hex::decode(&v.plaintext_hex).unwrap();
        let expected = hex::decode(&v.ciphertext).unwrap();

        let ct = encrypt_with_nonce(&dek, &id, &ctx, &pt, &arr::<12>(&v.nonce));
        assert_eq!(ct, expected, "encrypt: {}", v.description);
        assert_eq!(
            decrypt(&dek, &ctx, &expected).unwrap(),
            pt,
            "decrypt: {}",
            v.description
        );
        assert_eq!(key_id(&expected).unwrap(), id, "key id: {}", v.description);
    }
}
