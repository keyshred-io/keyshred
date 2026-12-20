# KeyShred

**Crypto-shredding for DuckDB and the lakehouse.**

KeyShred encrypts personal data with a separate key for every data subject.
To erase someone, destroy their key: every copy of their data, in Parquet
files, snapshots and backups, becomes unreadable at once. AI agents and
analysts query through DuckDB and see only ciphertext unless they are allowed
to decrypt.

> **Status: early development.** The encryption format is a draft and the
> APIs will change. Do not use it to protect production data yet.

## This repository

| Path | What it is |
|---|---|
| [`crates/keyshred-core`](crates/keyshred-core) | The encryption format in Rust, with a C interface ([`keyshred.h`](crates/keyshred-core/include/keyshred.h)) for the C++ DuckDB extension |
| [`crates/keyshred-cli`](crates/keyshred-cli) | The `keyshred` command-line tool |
| [`docs/spec/encryption-format.md`](docs/spec/encryption-format.md) | The byte-level format: the contract between implementations |
| [`docs/threat-model.md`](docs/threat-model.md) | What KeyShred protects against, and what it does not |
| [`docs/architecture.md`](docs/architecture.md) | Components, flows and roles |
| [`migrations/`](migrations) | Postgres schema for the key store and audit log |
| [`testdata/vectors.json`](testdata/vectors.json) | Test vectors every implementation must reproduce |

Related repositories: [keyshred-duckdb](https://github.com/keyshred-io/keyshred-duckdb)
(the DuckDB extension) and [keyshred-quickstart](https://github.com/keyshred-io/keyshred-quickstart).

## Build

Requires Rust 1.80 or later.

```bash
cargo test
cargo run -p keyshred-cli -- selftest
```

`cargo build --release -p keyshred-core` produces `libkeyshred_core.a` for
linking into C and C++ code.

## Local development stack

```bash
docker compose -f docker-compose.dev.yml up -d   # Postgres and a Vault dev server
psql postgres://keyshred:keyshred@localhost:5432/keyshred -f migrations/0001_init.sql
```

## Security

Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. Copyright 2026 DataToGo Limited. KeyShred is developed by
[DataToGo Limited](https://datatogo.uk).
