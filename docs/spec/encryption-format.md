# KeyShred encryption format, version 1

Status: **draft**. This document is the contract between every KeyShred
implementation: `keyshred-core` (Rust), the C++ DuckDB extension, and any
future port. An implementation is correct only if it reproduces every entry in
[`testdata/vectors.json`](../../testdata/vectors.json).

## 1. Keys

| Key | Size | Where it lives |
|---|---|---|
| **DEK** (data encryption key) | 256 bits | One per data subject. Stored only encrypted, in the key store (see [key-store-format.md](key-store-format.md)). |
| **Master key** | Provider-defined | Never leaves the KMS (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault). Protects the key store's shard keys. |
| **Key id** | 128 bits | Random, unique per DEK. Stored in every ciphertext so the right DEK can be found. |

DEKs are generated from the operating system's cryptographically secure random
number generator. Destroying a subject's DEK (and every copy of its wrapped
form) is what erases the subject's data. How DEKs are stored is specified in
[key-store-format.md](key-store-format.md); this document covers only the
encrypted values.

## 2. Cipher

AES-256-GCM with a 96-bit nonce and a 128-bit tag.

Version 1 defines one mode:

| Mode byte | Name | Nonce |
|---|---|---|
| `0x01` | Randomised | 12 random bytes per value |

A deterministic mode (equal plaintexts give equal ciphertexts, so equality
joins and filters work) is planned for a later version. It will get its own
mode byte and its own test vectors.

## 3. Ciphertext layout

```
offset  size  field
0       1     version     0x01
1       1     mode        0x01 (randomised)
2       16    key_id
18      12    nonce
30      n     encrypted value
30+n    16    GCM tag
```

Total length: `30 + plaintext_length + 16` bytes. Values are stored as binary
(`BLOB`/`bytea`) columns. Text encodings such as base64 are an application
choice, outside this format.

## 4. Additional authenticated data (AAD)

Every value is bound to where it lives. The AAD is:

```
"keyshred/v1"                      11 ASCII bytes
u32be(len(table))  || table        UTF-8 bytes
u32be(len(column)) || column       UTF-8 bytes
u32be(len(subject_id)) || subject_id   UTF-8 bytes
version || mode || key_id          the first 18 bytes of the ciphertext
```

`u32be` is a 4-byte big-endian unsigned length. The length prefixes make the
encoding unambiguous.

Consequences:

- A value copied to another subject's row, another column or another table
  fails to decrypt.
- Changing the version, mode or key id bytes makes decryption fail.

`table` and `column` are the logical names configured in the KeyShred policy,
not physical file paths, so moving data between storage locations does not
break decryption. Renaming a protected column requires re-encryption or a
policy alias.

## 5. Decryption

1. Reject input shorter than 46 bytes (`TooShort`).
2. Reject an unknown version byte or mode byte.
3. Read the key id, look up and unwrap the subject's DEK.
4. If the DEK has been destroyed, return the **erased** result (SQL `NULL`
   with an erased flag, never an error that aborts a whole query).
5. Rebuild the AAD and decrypt. Any authentication failure is reported as a
   single error type, without detail about which part was wrong.

## 6. Columns and subject ids

These rules make files written by one implementation (for example the Python
package) decrypt in another (for example the DuckDB extension).

**Subject id bytes.** The `subject_id` in the AAD is derived from the value in
the policy's subject column:

| Subject column type | Bytes |
|---|---|
| Text (`Utf8`, `LargeUtf8`, `Utf8View`, `VARCHAR`) | The UTF-8 bytes, unchanged (no trimming or normalisation) |
| Binary | The raw bytes |
| Signed or unsigned integer, any width | Decimal ASCII digits, with a leading `-` for negatives and no leading zeros or `+` (`4711`, `-3`, `0`) |

A null subject id is an error: the row cannot be encrypted. Other types
(dates, decimals, UUID) are not defined in version 1; cast them to text first.

**Table and column names** are the UTF-8 bytes of the names in the policy.

**Encrypted columns.** Only text and binary values are encrypted in version 1.
Each non-null value is encrypted on its own (section 3); nulls stay null,
which reveals which values are missing. In Arrow and Parquet an encrypted
column is `LargeBinary` (Parquet `BYTE_ARRAY`), with field metadata:

| Key | Value |
|---|---|
| `keyshred.encryption` | `v1` |
| `keyshred.original_type` | `Utf8`, `LargeUtf8`, `Utf8View`, `Binary`, `LargeBinary` or `BinaryView` |

A reader restores the original type from `keyshred.original_type`, or returns
binary if the metadata was lost (for example after a tool rewrote the file).

**Table metadata.** A writer also records, in the schema (file-level)
metadata, where each value's context comes from:

| Key | Value |
|---|---|
| `keyshred.table` | The table name bound into every value's AAD |
| `keyshred.subject` | The name of the subject column |

With these, a reader can decrypt every column marked `keyshred.encryption`
without a policy. A writer must refuse to add encrypted columns to a batch
whose existing `keyshred.table` or `keyshred.subject` differs from its own.
The metadata is a hint, not a security boundary. Each value is still
authenticated against its table, column and subject, so altered metadata can
make values fail to decrypt, or show them as erased, but never yields another
value's plaintext. If the metadata is missing, the reader needs the table
name and subject column from a policy. A reader that decrypts every
encrypted column removes both keys from its output.

**Erased values.** When decrypting a value whose subject has no key, or whose
key id differs from the subject's current key (the subject was forgotten and
later received a new key), the result is null with an erased flag. If the key
id belongs to another subject in the same batch, the value was moved between
rows: report an authentication failure instead.

## 7. Rules for implementers

- Never reuse a nonce with the same DEK. Always draw nonces from a CSPRNG.
- Zero DEKs in memory after use.
- Never log plaintexts, DEKs or wrapped DEKs.
- Changing anything in sections 2 to 4, or the subject id bytes in section 6,
  requires a new version byte and new test vectors. Old versions remain
  readable.
