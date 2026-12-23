# KeyShred

[![CI](https://github.com/keyshred-io/keyshred/actions/workflows/ci.yml/badge.svg)](https://github.com/keyshred-io/keyshred/actions/workflows/ci.yml)
[![Python](https://github.com/keyshred-io/keyshred/actions/workflows/python.yml/badge.svg)](https://github.com/keyshred-io/keyshred/actions/workflows/python.yml)
[![Fuzz](https://github.com/keyshred-io/keyshred/actions/workflows/fuzz.yml/badge.svg)](https://github.com/keyshred-io/keyshred/actions/workflows/fuzz.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![MSRV 1.95](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](Cargo.toml)

**Crypto-shredding for the lakehouse.** Destroy the key, not the data.

KeyShred encrypts personal data field by field, with a separate key for every
data subject (for example, every customer). To erase someone, destroy their
key: every copy of their protected fields, in Parquet files, lake snapshots,
time travel, backups and exports, becomes unreadable at once. No files are
rewritten.

- **Analytics keep working.** Non-personal columns (amounts, dates, statuses,
  surrogate ids) stay in the clear, so aggregates and joins still run, and
  records you must retain for regulators survive erasure.
- **Safe for AI agents.** Agents, BI tools and analysts query the lake with the engine of your choice
  (DuckDB first).
  Without decryption rights they see only ciphertext. Access is enforced by who
  can obtain keys, not by SQL permissions, so a different query, direct file
  access or a prompt injection cannot get around it.

> **Status: early development (0.1.0, first working release).** The encryption
> format is a draft and the APIs will change. Do not use it to protect
> production data yet.

**Try it:** [examples/customers](examples/customers) takes a customer table
from a source database to an encrypted Parquet file in the lake. An AI agent
reads it and sees ciphertext, an administrator reads plaintext with a stated
purpose, and one customer is erased.

## What exists today

| Path | What it is |
|---|---|
| [`crates/keyshred-core`](crates/keyshred-core) | The encryption format (AES-256-GCM, per-subject key, context-bound) in Rust. No I/O. |
| [`crates/keyshred`](crates/keyshred) | The SDK: YAML policies, encrypt and decrypt Arrow record batches, `forget` with legal holds and erasure certificates, hash-chained audit log |
| [`crates/keyshred-store`](crates/keyshred-store), [`crates/keyshred-kms`](crates/keyshred-kms) | Key store (sharded format on a local folder or object storage: S3 and S3-compatible, GCS, Azure Blob) and KMS (AWS KMS, development key) |
| [`python/`](python) | The Python package (`keyshred`, not yet on PyPI): encrypt and decrypt pyarrow, Polars or DuckDB data, read and write self-describing encrypted Parquet, `forget`, legal holds |
| [`examples/customers`](examples/customers) | End-to-end sample: encrypt at ingest, what an AI agent sees, audited admin access, erasure (tested in CI) |
| [`crates/keyshred-ffi`](crates/keyshred-ffi) | C interface: `libkeyshred.a` and [`keyshred.h`](crates/keyshred-ffi/include/keyshred.h) |
| [`crates/keyshred-cli`](crates/keyshred-cli) | The `keyshred` operator command: `init` (create and check stores), `forget` (erase a subject, print the certificate), `hold place/release/show`, `audit verify`, `audit export`. See [docs/cli.md](docs/cli.md) |
| [`docs/spec/encryption-format.md`](docs/spec/encryption-format.md), [`docs/spec/key-store-format.md`](docs/spec/key-store-format.md), [`docs/spec/legal-holds.md`](docs/spec/legal-holds.md) | Formats of encrypted values, the key store and legal holds: the contract between implementations |
| [`testdata/`](testdata) | Test vectors every implementation must reproduce |
| [`docs/threat-model.md`](docs/threat-model.md), [`docs/architecture.md`](docs/architecture.md) | Architecture (target design) and threat model |
| [`migrations/`](migrations) | Schema for the optional Postgres key-store backend |

## What is planned

All in this repository, as one Rust workspace:

- **Key store**: Postgres and DynamoDB as optional backends.
- **KMS**: GCP KMS, Azure Key Vault and HashiCorp Vault.
- **SDK additions**: scheduled retention rules, more column types.
- **Python package on PyPI**: `pip install keyshred`, once the first release
  is published.
- **DuckDB extension** ([keyshred-duckdb](https://github.com/keyshred-io/keyshred-duckdb)),
  linking the same Rust core, so files written from Python decrypt in DuckDB
  and the other way round.

| Package | Published to |
|---|---|
| `keyshred` (Python) | PyPI |
| `keyshred`, `keyshred-core` (Rust) | crates.io |
| `keyshred` CLI | GitHub Releases, later Homebrew |
| `libkeyshred.a` + `keyshred.h` | GitHub Releases |

None of these packages is published yet.

## Build

Requires Rust 1.95 or later. No services are needed.

```bash
cargo test --all
cargo run -p keyshred-cli -- selftest
```

The object-storage and AWS KMS code is behind the `aws`, `gcp` and `azure`
Cargo features (`cargo test --all --all-features`). Its live tests run against
local emulators (RustFS and local-kms) with Docker:

```bash
scripts/test-object-storage.sh        # start emulators, run the live tests
scripts/test-object-storage.sh down   # remove them
```

`cargo build --release -p keyshred-ffi` produces `libkeyshred.a` for linking
into C and C++ code. `scripts/ffi-smoke.sh` builds it and links a small C test
program against it.

Python package, in a virtualenv with `maturin`, `pyarrow` and `pytest`:

```bash
maturin build --release --manifest-path python/Cargo.toml --out dist
pip install --no-deps --find-links dist keyshred
python -I -m pytest -q python/tests
```

Optional: `docker compose -f docker-compose.dev.yml up -d` starts Postgres and
a Vault dev server for work on the Postgres backend and Vault KMS provider.

## Related work

KeyShred did not invent crypto-shredding. It builds on prior art, including
Conduktor Gateway (Kafka), the Axon and Akka event-sourcing libraries, Cossack
Labs Acra, Skyflow, the DuckDB `privacy` extension and VCrypt (CWI, 2025).
What it adds is ready-to-use per-subject erasure for the lakehouse, whichever engine queries it.

## Regulations

KeyShred is designed to help with UK GDPR and the Data Protection Act 2018,
the EU GDPR, PCI DSS (rendering stored card numbers unreadable, key
management, retention) and retention rules such as AML and MiFID II that
conflict with erasure. See [docs/compliance.md](docs/compliance.md) for the
mapping and its gaps.

KeyShred is a technical control, not a compliance certificate. It must never
be used to store card security codes (CVV2/CVC2), PINs or track data, which
PCI DSS forbids keeping after authorisation even when encrypted.
Crypto-shredding is widely accepted as a way to erase personal data, but its
legal standing is not settled in every jurisdiction. Take your own legal
advice.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Parsers of untrusted input are fuzzed
([fuzz/](fuzz)), the format's security properties have property-based tests,
and every dependency is checked for licences and advisories
([deny.toml](deny.toml)).

## Security

Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
The cryptographic design has not yet been independently reviewed.

Release files come with SHA-256 checksums, SBOMs and signed build provenance;
[docs/releasing.md](docs/releasing.md#4-verifying-a-download) shows how to
verify a download.

## Licence

Apache License 2.0. Copyright 2026 DataToGo Limited. KeyShred is developed by
[DataToGo Limited](https://datatogo.uk).
