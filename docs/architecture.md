# Architecture

Status: **draft**. Most components below are planned; see
[What exists today](#what-exists-today).

## Components

All Rust code lives in one Cargo workspace in this repository, so the format,
key store, bindings and test vectors change together in one pull request.

| Component | Location | Role |
|---|---|---|
| `keyshred-core` | `crates/keyshred-core` | Encryption format and crypto only. No I/O. |
| `keyshred-store` | `crates/keyshred-store` | Key-store trait and backends: local folder, object storage (S3, GCS, Azure Blob, MinIO); optional Postgres and DynamoDB behind feature flags |
| `keyshred-kms` | `crates/keyshred-kms` | KMS trait (wrap, unwrap, destroy key version) and providers: AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, development key |
| `keyshred` (SDK) | `crates/keyshred` | `Client`, `Policy`, encrypt and decrypt Arrow tables, `forget`, retention, audit |
| `keyshred-ffi` | `crates/keyshred-ffi` | C interface over the whole SDK: `libkeyshred.a` and `keyshred.h` |
| `keyshred` CLI | `crates/keyshred-cli` | Operator commands: init, forget, audit, selftest |
| Python package | `python/` | PyO3 bindings over the SDK, built with maturin, published to PyPI |
| DuckDB extension | [keyshred-duckdb](https://github.com/keyshred-io/keyshred-duckdb) | Thin C++ layer: DuckDB functions that call `libkeyshred.a` |
| Quickstart | [keyshred-quickstart](https://github.com/keyshred-io/keyshred-quickstart) | docker-compose demo |

The C interface wraps the SDK, not only the crypto, so key lookup, caching,
KMS calls and forget are implemented once in Rust and never again in C++.
Files encrypted from Python decrypt in DuckDB and the other way round.

## Key hierarchy

```
KMS master key                 never leaves the KMS
  └─ shard key (one per key-store shard)
       wrapped by the master key; one KMS call per shard read
       └─ shard body: every subject's DEK, key id and subject id,
            sealed with the shard key (AES-256-GCM); no KMS call
```

- Each data subject gets a 256-bit **DEK** from the OS CSPRNG.
- One KMS call per subject would not scale (cost, latency, rate limits), and
  one KMS key per subject would cost about $1 per subject per month on AWS.
  The shard layer keeps KMS calls proportional to the number of shards read.
- Forget removes the subject's entry and re-seals the shard under a **new
  shard key**. The destroyed DEK then survives only in old copies of the file,
  sealed by a shard key that exists only (KMS-wrapped) in those copies.
- Rotating the master key (planned) re-wraps shard keys only, and destroying
  old master-key versions makes every old shard copy unreadable. Data in the
  lake is never rewritten.
- The byte layout is specified in
  [spec/key-store-format.md](spec/key-store-format.md).

## Key store

Every backend must provide:

1. **Exactly one key per subject**, even with concurrent writers on many
   machines (atomic create-if-absent).
2. **Durability.**
3. **Real deletion**, with any backup retention under the operator's control.
4. **Separation** from the data, with its own access control. It stores only
   wrapped keys.

### Default: sharded key files in object storage

```
s3://<org>-keyshred-keys/      separate bucket, versioning OFF, own IAM policy
  v1/meta.json                 format version, shard count, KMS key reference
  v1/shards/0000.ks … 4095.ks  sealed shards; shard = SHA-256(label||subject_id) mod N
s3://<org>-keyshred-audit/     separate bucket with Object Lock (write-once)
```

- **Create**: read the shard, add the entry, write it back with a conditional
  write (`If-Match` on the ETag, or `If-None-Match` for a new shard), and
  retry on conflict. AWS S3, GCS, Azure Blob and MinIO all support this.
- **Forget**: rewrite the shard without the entry, under a new shard key,
  using the same conditional write.
- **Startup check**: before the first write, KeyShred overwrites a probe
  object (`v1/.versioning-probe`) and refuses to run if the provider returns
  an object version id, which means versioning is on. This works on S3 and
  S3-compatible stores and on Azure Blob. GCS returns a generation for every
  object, so the check cannot tell; the operator must confirm that versioning
  and soft delete are off (`allow_unverified_versioning`). Soft delete, AWS
  Backup and replication are not visible to the probe and must be checked per
  provider.
- **Bulk reads** touch at most N shards, not one object per subject. Shards
  are cached for a TTL (default 60 seconds). Only hits are served from the
  cache; a missing subject triggers a fresh read, and every write starts from
  a fresh read and invalidates the cached shard.
- The same shard format runs on a **local folder** (`~/.keyshred/`) for
  laptops, the quickstart and tests, so laptop and production share one code
  path.

Trade-offs: the first read of a shard costs tens of milliseconds; heavy
concurrent creates in one shard cause retries; reading a shard decrypts the
DEKs of every subject in it into memory.

### Optional backends

**Postgres** (schema in [`migrations/`](../migrations)) and **DynamoDB**, for
high write rates or low latency. Each uses transactions or conditional writes
for create-if-absent and has its own concurrency and forget tests.

SQLite was considered and rejected as the default: it is unsafe on network
file systems with writers on several hosts, a single file is easily copied
into backups, images and git, and deleted rows can survive in free pages and
the WAL.

## Flows

**Write.** Typically a Python extraction job or a DuckDB `COPY`:
1. The SDK reads the policy (which column identifies the subject, which
   columns to encrypt).
2. It gets or creates the DEKs for all subjects in the batch
   (`get_or_create_many`), reading each affected shard once.
3. It encrypts the protected columns directly on Arrow buffers. Each value is
   bound to its table, column and subject (see the
   [format spec](spec/encryption-format.md)).
4. The caller writes Parquet to the lake. Plaintext never lands in storage.

**Read.**
- A session with decryption rights obtains the DEKs for the subjects in each
  batch, caches them for a short TTL, and decrypts.
- A session without rights sees ciphertext or a mask. Aggregates and joins on
  unprotected columns (surrogate ids, amounts, dates) still work.
- A value whose DEK has been destroyed decrypts to **erased**: SQL NULL plus a
  flag. It never raises an error that aborts the whole query.

**Forget.** `forget(subject_id)`:
1. Checks for a legal hold.
2. Destroys the DEK in the key store.
3. Invalidates caches where invalidation is pushed.
4. Appends an audit entry.
5. Returns an erasure certificate (time, subject hash, destroyed key id).

From then on, every copy of the subject's protected fields, including old
snapshots, time travel and backups of the lake, decrypts to erased.

**Retention.** Rules such as "erase 5 years after account closure unless on
legal hold" run as scheduled forgets.

## Audit

The audit log is append-only and hash-chained, written to a separate bucket
with Object Lock (or the `audit_log` table in the Postgres backend). It holds
no personal data: subject ids are hashed.

## Roles

Authorisation lives in the key store, the KMS and IAM, not in SQL. DuckDB is
embedded and has no server-side roles, so the same SQL returns plaintext to an
authorised session and ciphertext to everyone else.

| Role | Can |
|---|---|
| writer | Create keys and encrypt |
| reader-decrypt | Obtain keys for permitted tables, columns or tenants, with a stated purpose |
| dpo | Forget, manage retention and legal holds |
| agent (default) | Nothing: no key access, ciphertext only |

## Deployment modes

1. **Library mode (first).** The SDK, Python package, CLI and DuckDB extension
   talk to the key store and KMS directly, using the caller's own cloud
   credentials. There is no separate service.
2. **Service mode (later).** A standalone key service with central policy,
   audit, SSO and multi-tenancy.

## What exists today

- The workspace layout above. `keyshred-core` implements format v1 with unit
  and test-vector tests. `keyshred-ffi` builds `libkeyshred.a` and exposes the
  format to C.
- The key hierarchy and shard format, the `KeyStore`, `BlobStore` and `Kms`
  traits, the local-folder backend and the development KMS.
- The SDK: `Client` (encrypt and decrypt Arrow record batches, `forget`, legal
  holds), YAML policies, erased semantics, erasure certificates and the
  hash-chained audit log. `Client::open` takes URLs for the key store, audit
  log and KMS.
- The object-storage backend (S3 and S3-compatible, GCS, Azure Blob, through
  the `object_store` crate) with conditional writes, the versioning check and
  the shard cache, and the AWS KMS provider. Live tests run against emulators
  (`scripts/test-object-storage.sh`).
- The Python package (`python/`) over the SDK, with an end-to-end Parquet
  test and a wheel-building workflow.
- `keyshred-cli`: `version`, `selftest`, `dev-key`.
- `migrations/0001_init.sql`: the schema of the optional Postgres backend.

Everything else on this page is planned.
