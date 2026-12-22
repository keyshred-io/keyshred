# Threat model

Status: **draft**, to be reviewed before the first release. It describes the
target design in [architecture.md](architecture.md); most of it is not
implemented yet.

## Assets

- **Plaintext personal data** in protected columns.
- **Subject DEKs** (one per data subject), stored only wrapped by a shard key.
- **Shard keys**, stored only wrapped by the KMS master key.
- **The KMS master key**, which never leaves the KMS.
- **The audit log**, the evidence that erasures happened.

## What KeyShred protects against

| Threat | Protection |
|---|---|
| An AI agent, BI tool or analyst reads personal data it does not need | Protected columns are ciphertext unless the session can obtain keys. Access depends on key-store, KMS and IAM rights, not SQL permissions. |
| A prompt injection makes an agent query or export personal data | The agent has no key access, so any query or export yields only ciphertext. |
| Someone reads Parquet files, snapshots or backups directly from storage | Files contain only ciphertext. Keys live in a separate bucket with its own access policy, wrapped twice. |
| A data subject asks to be erased (GDPR Article 17) | Destroying the subject's DEK makes every copy of their protected fields unreadable, including old snapshots, time travel and backups, without rewriting files. |
| An encrypted value is copied to another row, column or table | Decryption fails: each value is bound to its table, column and subject (see the [format spec](spec/encryption-format.md), section 4). |
| Concurrent writers create two keys for one subject, and data under one of them is later lost | Create-if-absent uses conditional writes (object storage) or transactions (Postgres, DynamoDB). Every backend has a concurrency test. |
| Someone with read access to the key bucket copies it | They get wrapped keys only. Unwrapping needs the KMS master key, which also requires KMS permissions. |
| A forgotten key survives in an old object version | KeyShred refuses to run if it detects versioning on the key bucket (S3, S3-compatible, Azure Blob). On GCS it cannot detect it and runs only after the operator confirms versioning and soft delete are off. |
| Silent changes to the erasure history | The audit log is append-only, hash-chained and written to a write-once (Object Lock) bucket, so edits and deletions are detectable or prevented. |

## What KeyShred does not protect against

- **Columns that are not in the policy.** Quasi-identifiers such as postcode,
  date of birth and gender can re-identify a person even when names are
  encrypted. Classify every column, not only the obvious ones.
- **A compromised decrypting client.** A session with decryption rights sees
  plaintext and can leak it, as can its memory, logs or exports.
- **A compromised KMS or KMS account.** Whoever can call unwrap on the master
  key and read the key bucket can decrypt everything whose DEK still exists.
- **Over-broad IAM.** If an agent's credentials can read the key bucket and
  call the KMS, it is a reader. Keep agent credentials separate.
- **Plaintext that has already left the system**, for example earlier
  exports, logs or copies made before KeyShred was in place.
- **Altered file metadata.** Encrypted files record their table and subject
  column in the schema metadata, so they can be read without a policy.
  Someone who can rewrite a file can change that metadata and make values
  fail to decrypt or appear erased, but never read another value's
  plaintext. Readers that must tell erasure apart from tampering should pass
  the policy explicitly.
- **Traffic analysis.** Ciphertext length reveals plaintext length. Which
  subjects appear in which files, and the unprotected columns, stay visible.
- **Card sensitive authentication data.** CVV2/CVC2, PINs and track data must
  not be stored after authorisation at all (PCI DSS 3.3.1). Encrypting them
  with KeyShred does not make storing them acceptable. See
  [compliance.md](compliance.md).
- **The development key.** The dev KMS provider stores its key locally and is
  for development only. It prints a warning and must never protect real data.

## Conditions for crypto-shredding to hold

1. **No surviving copies of the wrapped DEK.** Erasure is complete only when
   the destroyed DEK no longer exists anywhere it could be unwrapped from:
   - Key-bucket versioning and soft delete must be off. Versioning is
     checked before the first write on S3, S3-compatible stores and Azure
     Blob; on GCS, and for soft delete everywhere, the operator must confirm
     it.
   - Provider-side retention outside KeyShred's view (for example,
     bucket replication, AWS Backup, or GCS or Azure soft delete where the API
     does not report it) must be off or have a short, documented window.
   - **Local-folder backend:** file-system deletion does not guarantee that
     the bytes are overwritten (SSDs, copy-on-write file systems, snapshots,
     Time Machine and similar backups). Use it for development and tests, not
     for real personal data.
   - **Postgres backend:** deleted rows can persist in dead tuples, the WAL,
     replicas and base backups until vacuumed and expired.

   Erasure is complete once the longest of these windows has passed. That
   window is the "erasure is complete after N days" promise, and it must be
   documented for each deployment.
2. **Key caches.** Each client caches the shards it has read for a
   configurable TTL (default 60 seconds; 0 turns the cache off). A `forget`
   invalidates the cache of the client that ran it at once; other running
   clients may keep serving the destroyed key until their cached copy
   expires. Erasure therefore takes effect everywhere within the TTL. Cached keys are zeroized on
   eviction.
3. **Shard reads expose neighbours.** Reading a shard decrypts the DEKs of
   every subject in it into the reading process's memory. Shard keys, DEKs
   and decrypted shard bodies are zeroized after use and never logged.
4. **Destroy rotates the shard key.** After a destroy, the current store holds
   no copy of the destroyed DEK, even for someone who can call the KMS. Old
   copies of the shard (backups, replicas, soft delete) stay recoverable by
   whoever can still unwrap their shard key, until they expire or the KMS
   master-key version that wrapped it is destroyed (see
   [spec/key-store-format.md](spec/key-store-format.md), section 5.1).
5. **Legal position.** Regulators generally accept that encrypted data whose
   key has been destroyed is put beyond use, but this is not settled
   everywhere. While a DEK exists, the data is pseudonymised, and therefore
   still personal data under GDPR.

## Implementation invariants

These are enforced in code review and tests:

- Nonces and DEKs come only from the OS CSPRNG; a nonce is never reused with
  the same key.
- DEKs and shard keys are zeroized after use and never logged, printed,
  serialised or included in panics or errors.
- Authentication failures return one generic error, with no detail about
  which part was wrong.
- No panic unwinds across the C interface.
- Every backend has a test that a forgotten key cannot be recovered from the
  store.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
