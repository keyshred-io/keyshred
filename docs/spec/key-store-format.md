# KeyShred key-store format, version 1

Status: **draft**. This document specifies how KeyShred stores per-subject keys
(DEKs) in sharded files on object storage or a local folder. It is the
contract between every implementation that reads or writes a key store. An
implementation is correct only if it reproduces every entry in
[`testdata/shard-vectors.json`](../../testdata/shard-vectors.json).

The format of encrypted values is specified separately in
[encryption-format.md](encryption-format.md).

## 1. Key hierarchy

```
KMS master key                 never leaves the KMS
  └─ shard key                 one per shard, 256-bit, wrapped by the KMS
       └─ shard body           sealed with the shard key (AES-256-GCM)
            └─ subject DEKs    one per data subject, 256-bit
```

| Key | Size | Where it lives |
|---|---|---|
| KMS master key | Provider-defined | Inside the KMS only |
| Shard key | 256 bits | In the shard file's header, wrapped by the KMS |
| DEK | 256 bits | In the shard file's sealed body |

All keys and nonces come from the operating system's cryptographically secure
random number generator. Reading a shard costs one KMS unwrap; the DEKs of
every subject in that shard then need no further KMS call.

## 2. Store layout

```
<root>/
  v1/meta.json                 store settings
  v1/shards/0000.ks            one file per shard that has ever held a subject
  v1/shards/0001.ks
  ...
```

`<root>` is a dedicated bucket (or prefix) with **object versioning and soft
delete off** and its own access policy, or a local folder. Shard file names are
the shard index in decimal, zero-padded to at least four digits. Shard files
are created on first use.

Implementations may also write `v1/.versioning-probe` (arbitrary content) to
check that the store does not keep object versions. Readers ignore it.

### 2.1 meta.json

```json
{
  "format": "keyshred-store",
  "version": 1,
  "store_id": "<32 lowercase hex characters: 16 random bytes>",
  "shard_count": 4096,
  "kms_key_ref": "<provider-defined reference to the master key>"
}
```

Written once, when the store is created, with a create-if-absent write.
`shard_count` is between 1 and 1,048,576 and never changes for the life of the
store (resharding is not defined in version 1). The default is 4096.

## 3. Shard index

A subject's shard is:

```
digest = SHA-256("keyshred/shard-index/v1" || subject_id)
index  = u64be(digest[0..8]) mod shard_count
```

`subject_id` is the raw bytes of the subject id (UTF-8 for text ids). The label
is 23 ASCII bytes with no terminator.

## 4. Shard file layout

All integers are unsigned big-endian.

```
offset  size   field
0       4      magic               "KSSH"
4       1      version             0x01
5       16     store_id            from meta.json
21      4      shard_count         from meta.json
25      4      shard_id            this shard's index, < shard_count
29      8      generation          1 for a new shard, +1 on every write
37      2      R = len(kms_key_ref)
39      R      kms_key_ref         UTF-8
39+R    2      W = len(wrapped_shard_key)
41+R    W      wrapped_shard_key   opaque KMS output
H = 41+R+W     (end of header)
H       12     nonce
H+12    n      sealed body         AES-256-GCM ciphertext of the body
H+12+n  16     GCM tag
```

A reader must reject a file whose magic or version is unknown, whose
`shard_count` is 0 or above 1,048,576, whose `shard_id` is not below
`shard_count`, or which is shorter than `H + 28` bytes. It must also reject a
file whose `store_id`, `shard_count` or `shard_id` differ from what it
expects for that path.

### 4.1 Shard key wrapping

The shard key is wrapped by the KMS with this context (additional
authenticated data, or the provider's equivalent such as AWS KMS encryption
context):

```
"keyshred/shard-key/v1"   21 ASCII bytes
store_id                  16 bytes
u32be(shard_count)
u32be(shard_id)
```

A wrapped shard key therefore cannot be moved to another shard or store.

### 4.2 Body sealing

The body is encrypted with AES-256-GCM under the shard key, with a 96-bit
random nonce and a 128-bit tag. The AAD is:

```
"keyshred/shard/v1" || header bytes [0, H)
```

The label is 17 ASCII bytes. Because the whole header is authenticated, any
change to it (including the generation or the wrapped shard key) makes the
body fail to decrypt.

### 4.3 Body plaintext

```
u32be(entry_count)
entry_count times, sorted by subject_id (bytewise, ascending), no duplicates:
  u32be(len(subject_id)) || subject_id
  key_id       16 bytes
  dek          32 bytes
  created_at   u64be, seconds since the Unix epoch
```

Readers must reject trailing bytes. Implementations must zero the body
plaintext in memory after use.

## 5. Operations

All writes are conditional: create-if-absent for a new shard or for
`meta.json`, and replace-if-unchanged (compare the version or ETag read
earlier) for an existing shard. On a conflict the writer re-reads the shard
and tries again. This is what guarantees **exactly one key per subject**: a
key is returned to the caller only after the write that added it succeeded.

- **Get or create.** Read the shard. If the subject is missing, add an entry
  with a new random DEK and key id, keep the same shard key, increment the
  generation and write.
- **Get.** Read the shard and look up the subject.
- **Destroy.** Read the shard, remove the subject's entry, generate a **new
  shard key**, wrap it with the KMS, increment the generation and write. A
  shard with no entries left is kept as an empty shard.

### 5.1 Why destroy rotates the shard key

After a destroy, the destroyed DEK survives only in old copies of the shard
file (backups, replicas, provider soft delete). Those copies are sealed by the
old shard key, which itself exists only wrapped by the KMS inside those same
old copies. So:

- the current store reveals nothing about the destroyed DEK, even to someone
  who can call the KMS;
- old copies become unreadable as soon as either they expire **or** the KMS
  master-key version that wrapped their shard key is destroyed. Scheduled
  master-key rotation with destruction of old versions therefore gives a hard
  upper bound on how long a destroyed key can be recovered, even from backups
  the operator does not control. (Master-key rotation is planned; it re-wraps
  each shard key under the new version.)

Without rotation, the current file would hold the old shard key, wrapped by a
live master key, and an old copy of the file could be decrypted with it.

## 6. Development KMS

The development KMS (`keyshred-kms`, `DevKms`) keeps its master key unencrypted
in a local JSON file and prints a warning whenever it is used. It must never
protect real data. Its wrapped-key format, for completeness:

```
"KSDK" || 0x01 || nonce(12) || AES-256-GCM(master, shard key) || tag(16)
AAD = "keyshred/dev-kms/v1" || context
```

## 7. Security notes

- Subject ids and DEKs are never stored in the clear. File sizes and the number
  of shard files reveal roughly how many subjects exist.
- Anyone who can read the store **and** call the KMS unwrap operation can
  obtain every DEK that has not been destroyed. Restrict both.
- Reading a shard decrypts the DEKs of every subject in it into memory.
- An attacker with write access to the store can delete keys (a denial of
  service) or restore an old copy of a shard. A restored copy is only useful
  to them if its shard key can still be unwrapped; see section 5.1.

## 8. Changes

Any change to the layout, labels, cipher or index function requires a new
version byte, new test vectors and an update to this document. Readers keep
support for older versions.
