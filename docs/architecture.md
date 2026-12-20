# Architecture

Status: **draft**.

## Components

| Component | Repository | Role |
|---|---|---|
| `keyshred-core` | this repo | The encryption format in Rust, with a C interface |
| `keyshred` CLI and key service | this repo | Creates, unwraps and destroys per-subject keys; writes the audit log |
| `keyshred` DuckDB extension | [keyshred-duckdb](https://github.com/keyshred-io/keyshred-duckdb) | Encrypts on write and decrypts on read inside DuckDB, linking `keyshred-core` |
| Quickstart | [keyshred-quickstart](https://github.com/keyshred-io/keyshred-quickstart) | docker-compose demo |

## Envelope encryption

- Each data subject gets a 256-bit **DEK**.
- The DEK is stored only **wrapped** by a **KEK** held in a KMS.
- The KEK never leaves the KMS.
- Rotating the KEK means re-wrapping DEKs, which are small rows. The data in the lake is never rewritten.

## Flows

**Write.** Rows arrive in batches (CDC or batch load):
1. For each subject in the batch, the extension gets or creates the subject's DEK.
2. It encrypts the protected columns.
3. It writes Parquet to DuckLake.

**Read.**
- A session with decryption rights authenticates to the key service, gets the DEKs for the subjects in each batch, caches them briefly, and decrypts.
- A session without rights sees ciphertext. Aggregates and joins on non-protected columns, such as `customer_id`, amounts and dates, still work.

**Forget.** `forget(subject_id)` does the following:
1. Checks for a legal hold.
2. Destroys the DEK.
3. Writes an audit entry.
4. Returns an erasure certificate.

After that, the subject's protected fields decrypt to "erased" everywhere.

## Roles

| Role | Can |
|---|---|
| writer | Create keys and encrypt |
| reader-decrypt | Fetch keys for permitted tables, columns or tenants, with a stated purpose |
| dpo | Call `forget`, manage retention and legal holds |
| agent (default) | Nothing: no key-service access, ciphertext only |

## Deployment modes

1. **Library mode (MVP).** The extension reads `subject_keys` in Postgres and calls the KMS directly. There is no separate service.
2. **Service mode (later).** A standalone key service with central policy, audit and multi-tenancy.
