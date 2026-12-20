//! Regenerate testdata/vectors.json (maintainers only).
//! cargo run -p keyshred-core --example gen_vectors > testdata/vectors.json
//! Only regenerate when the format version changes: vectors are a contract.

use keyshred_core::{encrypt_with_nonce, Context, Dek, KeyId, FORMAT_VERSION};

type Case = (
    &'static str,
    u8,
    u8,
    u8,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

fn main() {
    // (description, dek byte, key id byte, nonce byte, table, column, subject, plaintext)
    let cases: &[Case] = &[
        (
            "ascii email",
            0x11,
            0xa1,
            0x01,
            "customers",
            "email",
            "4711",
            "ada@example.com",
        ),
        (
            "empty plaintext",
            0x22,
            0xa2,
            0x02,
            "customers",
            "phone",
            "4711",
            "",
        ),
        (
            "unicode name",
            0x33,
            0xa3,
            0x03,
            "customers",
            "full_name",
            "c-0042",
            "Олена Коваленко",
        ),
        (
            "same plaintext, other subject",
            0x11,
            0xa1,
            0x04,
            "customers",
            "email",
            "4712",
            "ada@example.com",
        ),
    ];
    let mut out = Vec::new();
    for (desc, d, k, n, table, column, subject, pt) in cases {
        let dek = Dek::from_bytes([*d; 32]);
        let id = KeyId([*k; 16]);
        let nonce = [*n; 12];
        let ctx = Context {
            table: table.as_bytes(),
            column: column.as_bytes(),
            subject_id: subject.as_bytes(),
        };
        let ct = encrypt_with_nonce(&dek, &id, &ctx, pt.as_bytes(), &nonce);
        out.push(serde_json::json!({
            "description": desc,
            "dek": hex::encode(dek.as_bytes()),
            "key_id": hex::encode(id.0),
            "nonce": hex::encode(nonce),
            "table": table, "column": column, "subject_id": subject,
            "plaintext_hex": hex::encode(pt.as_bytes()),
            "ciphertext": hex::encode(ct),
        }));
    }
    let doc = serde_json::json!({
        "format_version": FORMAT_VERSION,
        "note": "Test-only keys and nonces. Never reuse a nonce with a real key.",
        "vectors": out,
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
