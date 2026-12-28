# KeyShred

[![PyPI](https://img.shields.io/pypi/v/keyshred.svg)](https://pypi.org/project/keyshred/)
[![Release](https://img.shields.io/github/v/release/keyshred-io/keyshred)](https://github.com/keyshred-io/keyshred/releases/latest)
[![CI](https://github.com/keyshred-io/keyshred/actions/workflows/ci.yml/badge.svg)](https://github.com/keyshred-io/keyshred/actions/workflows/ci.yml)
[![Python](https://github.com/keyshred-io/keyshred/actions/workflows/python.yml/badge.svg)](https://github.com/keyshred-io/keyshred/actions/workflows/python.yml)
[![Fuzz](https://github.com/keyshred-io/keyshred/actions/workflows/fuzz.yml/badge.svg)](https://github.com/keyshred-io/keyshred/actions/workflows/fuzz.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![MSRV 1.95](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](Cargo.toml)

**Crypto-shredding for the lakehouse.** Destroy the key, not the data.

KeyShred encrypts personal data field by field, with a separate key for every
data subject (for example, every customer). To erase someone, you destroy
their key: every copy of their protected fields, in Parquet files, lake
snapshots, time travel, backups and exports, becomes unreadable. No files are
rewritten.

- **Analytics keep working.** Non-personal columns (amounts, dates, statuses,
  surrogate ids) stay in the clear, so aggregates and joins still run, and
  records you must keep for regulators survive erasure.
- **Safe for AI agents.** An agent, BI tool or analyst without key access
  reads the same files and sees only ciphertext in the protected columns.
  Access is enforced by who can obtain keys, not by SQL permissions, so a
  different query, direct file access or a prompt injection cannot get
  around it.
- **Auditable erasure.** Every erasure returns a certificate, legal holds
  block erasure while a matter is open, and every use of keys is recorded
  in a hash-chained audit log, each decryption with its stated purpose.

> [!WARNING]
> **Early development (0.1.0).** The encryption format is a draft, the APIs
> will change, and the cryptographic design has not been independently
> reviewed. Do not use KeyShred to protect production data yet.

## How it works: AI agents on customer data

A typical deployment. A company wants an AI agent to answer questions such
as *"which regions grew fastest last quarter?"* over its customer and
transaction data. Customers' names and contact details must never reach the
model provider, a customer must be erasable on request, and transaction
records must be kept for years for anti-money-laundering rules.

```mermaid
flowchart LR
    subgraph src["Your systems"]
        db[("Databases<br/>Postgres, MySQL, ...")]
        apps["Apps and SaaS<br/>CRM, billing, support"]
    end

    pipe["CDC stream or batch job<br/>+ KeyShred SDK<br/><i>encrypts personal fields</i>"]

    subgraph lake["Lakehouse: S3, GCS, Azure"]
        files[("Parquet files<br/>name, email, phone: <b>ciphertext</b><br/>amount, date, region: clear")]
    end

    keys[("KeyShred key store<br/>one key per customer<br/>own bucket, wrapped by KMS")]

    agent["AI agent<br/><b>no key access</b>"]
    llm["Model provider<br/>(third party)"]
    app["Support app, DPO<br/>keys + stated purpose<br/><i>audited</i>"]

    db --> pipe
    apps --> pipe
    keys -. "keys" .-> pipe
    pipe --> files
    files -- "SQL, DuckDB, pandas" --> agent
    agent -- "only ciphertext and<br/>clear columns leave" --> llm
    files --> app
    keys -. "keys" .-> app
    app -. "forget: destroy key" .-> keys
```

1. **Extract and encrypt before the data lands.** A CDC stream or a
   scheduled batch job reads from your databases and apps and calls KeyShred
   before writing to the lake. The columns named in a YAML policy (name,
   email, phone) are encrypted, each value under its customer's own key and
   bound to its table, column and customer, so a value copied elsewhere fails
   to decrypt. Amounts, dates, regions and ids stay in the clear. Today you
   call the SDK from your own pipeline (for example a Python job, or a
   consumer of your CDC tool); a built-in Postgres CDC connector is planned.
2. **The agent works on the lake, without keys.** The agent's environment
   has no access to the key store. It queries the files with any engine,
   and joins and aggregates on the clear columns. Whatever it sends to the
   model provider contains ciphertext in place of names and emails, never
   the personal data itself, and no prompt injection can make it reveal
   values it cannot decrypt.
3. **People who need plaintext get it, audited.** A support application or
   the data protection officer obtains keys, states a purpose for each read,
   and every read is written to a hash-chained audit log.
4. **Erasure on request.** `forget` destroys the customer's key. Every copy
   of their protected fields (files, snapshots, backups, exports) becomes
   unreadable without rewriting anything; their transactions stay, with the
   personal fields reading as erased (null), and an erasure certificate is
   returned. A legal hold blocks erasure while a legal matter is open.

Columns left in the clear do reach the model, so classify them with care:
see [Limitations](#limitations). Keys live in a separate key store (sharded
files on object storage or a local folder), wrapped by your KMS; see
[docs/architecture.md](docs/architecture.md) and the
[threat model](docs/threat-model.md).

## Example

```python
import pyarrow as pa
import pyarrow.parquet as pq
import keyshred

ks = keyshred.Client.local("./.keyshred", actor="etl-job")  # development only
policy = keyshred.Policy.from_yaml("""
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [name, email]
""")

customers = pa.table({
    "customer_id": [1, 2],
    "name": ["Alice Example", "Bob Example"],
    "email": ["alice@example.com", "bob@example.com"],
    "balance": [120.50, 99.00],
})

# Encrypt before the file lands in the lake.
ks.write_table(customers, "customers.parquet", policy, table_name="customers")

# Without key access (any Parquet reader): protected columns are ciphertext.
pq.read_table("customers.parquet").to_pylist()[0]
# {'customer_id': 1, 'name': b'\x01\x01]w\x1fLO...', 'email': b'\x01\x01]w...', 'balance': 120.5}

# An authorised reader decrypts, stating a purpose for the audit log.
ks.read_table("customers.parquet", purpose="support case 991").to_pylist()[0]
# {'customer_id': 1, 'name': 'Alice Example', 'email': 'alice@example.com', 'balance': 120.5}

# Erase customer 2 by destroying their key. The file is not rewritten.
ks.forget(2, reason="erasure request 2026-001")["outcome"]
# 'key_destroyed'
ks.read_table("customers.parquet", purpose="audit", erased_column="erased").to_pylist()[1]
# {'customer_id': 2, 'name': None, 'email': None, 'balance': 99.0, 'erased': True}
```

Operators use the `keyshred` command for the same store
([docs/cli.md](docs/cli.md)):

```bash
keyshred --local ./.keyshred hold place 1 --id L-17 --reason "litigation hold"
keyshred --local ./.keyshred forget 1 --reason "erasure request 2026-002" --yes  # refused (exit 3): on hold
keyshred --local ./.keyshred audit verify
```

For a fuller walk-through, from a source database to an erased customer, see
[examples/customers](examples/customers).

## Features

| | |
|---|---|
| **Encryption** | AES-256-GCM per value, a separate 256-bit key per subject, bound to table, column and subject. [Specified](docs/spec/encryption-format.md), with [test vectors](testdata) checked by an independent implementation. |
| **Erasure** | `forget` destroys the key, re-seals its key-store shard under a new shard key, and returns an erasure certificate. Erased values read as null with a per-row flag, never as an error that aborts a query. |
| **Legal holds** | Several holds per subject, one per legal matter, placed and released singly or in bulk from a file. `forget` refuses while any hold remains. [Specified](docs/spec/legal-holds.md). |
| **Audit** | Append-only, hash-chained log of key access (who, purpose, tables, columns, counts) and erasures, with pseudonymous subject hashes and no personal data. Verify and export it with read access only. |
| **Key store** | Sharded, sealed key files with exactly one key per subject under concurrent writers (conditional writes). Local folder, or object storage: Amazon S3 and S3-compatible stores, Google Cloud Storage, Azure Blob Storage. [Specified](docs/spec/key-store-format.md). |
| **KMS** | AWS KMS, or a local development key. |
| **Interfaces** | Python (pyarrow, Polars and DuckDB objects; Parquet), Rust SDK (Arrow), C library (`libkeyshred` and [`keyshred.h`](crates/keyshred-ffi/include/keyshred.h), Arrow C Data Interface), the `keyshred` CLI, and the [DuckDB extension](https://github.com/keyshred-io/keyshred-duckdb) (reads and decrypts KeyShred Parquet files in SQL). |

## Limitations

Know these before relying on KeyShred:

- **Not yet reviewed.** No independent cryptographic review has taken place.
- **Erasure is not instantaneous everywhere.** Other running clients may use
  a cached key until their cache expires (60 seconds by default,
  configurable). Copies of the key store held outside KeyShred's control
  (backups, replicas, provider soft delete) keep old keys until the KMS key
  version that wrapped them is destroyed; KeyShred does not automate that
  yet. See the [threat model](docs/threat-model.md).
- **No equality joins or filters on encrypted columns.** Encryption is
  randomised; a deterministic mode needs its own design and review. Join on
  surrogate ids kept in the clear.
- **Text and binary columns only** are encrypted today.
- **Quasi-identifiers** (postcode, date of birth, gender) can re-identify
  people even when names are encrypted. Decide which columns to protect.
- **DuckDB reads only.** The [DuckDB extension](https://github.com/keyshred-io/keyshred-duckdb)
  decrypts in SQL; encrypting, `forget` and legal holds are done with the
  Python package or the `keyshred` command for now.
- **Key rotation** (KMS master key, per-subject keys) and resharding are not
  implemented yet.

## Getting started

**Python** (3.11 or later; wheels for Linux x86_64 and arm64, macOS Apple
silicon and Intel, and Windows x64):

```bash
pip install keyshred
```

**The `keyshred` command and the C library** (`libkeyshred` with
`keyshred.h`): download the archive for your platform from
[GitHub Releases](https://github.com/keyshred-io/keyshred/releases/latest).
Every file has a SHA-256 checksum, an SBOM and signed build provenance;
[docs/releasing.md](docs/releasing.md#4-verifying-a-download) shows how to
verify a download. For example, on a Mac with Apple silicon:

```bash
curl -LO https://github.com/keyshred-io/keyshred/releases/download/v0.1.0/keyshred-0.1.0-aarch64-apple-darwin.tar.gz
tar -xzf keyshred-0.1.0-aarch64-apple-darwin.tar.gz
keyshred-0.1.0-aarch64-apple-darwin/keyshred selftest
```

**DuckDB** (v2.0.1): the [extension](https://github.com/keyshred-io/keyshred-duckdb)
reads and decrypts KeyShred Parquet files in SQL. It comes from DuckDB
Community Extensions:

```sql
INSTALL keyshred FROM community;
LOAD keyshred;
```

**Rust:** the crates are not on crates.io yet. Build from source, with Rust
1.95 or later:

```bash
git clone https://github.com/keyshred-io/keyshred && cd keyshred
cargo test --all                          # Rust tests
cargo run -p keyshred-cli -- selftest     # check the build against the test vectors
```

More for contributors, including building the Python package from source,
object-storage tests against local emulators and the C library:
[CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

| Document | What it covers |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Key hierarchy, key store, caches, roles |
| [docs/threat-model.md](docs/threat-model.md) | What KeyShred protects against, and what it does not |
| [docs/cli.md](docs/cli.md) | The `keyshred` command: init, forget, holds, audit |
| [docs/spec/](docs/spec) | Formats of encrypted values, the key store and legal holds: the contract between implementations |
| [docs/compliance.md](docs/compliance.md) | Mapping to UK and EU GDPR, PCI DSS and retention rules, with gaps |
| [docs/releasing.md](docs/releasing.md) | Releases, and how to verify a download |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |

## Roadmap

- **DuckDB extension:** encrypting, `forget` and legal holds in SQL (0.1.0
  reads and decrypts); then DuckLake.
- **Distribution:** Rust crates on crates.io, and the CLI on Homebrew.
- **Quickstart:** a Docker Compose demo of an AI agent before and after
  `forget`.
- **Key lifecycle:** KMS master-key rotation, resharding, scheduled retention.
- **More backends:** GCP KMS, Azure Key Vault, HashiCorp Vault; Postgres and
  DynamoDB key stores.
- **Deterministic mode** for equality joins, after a separate design review.

## Regulations

KeyShred is designed to help with UK GDPR and the Data Protection Act 2018,
the EU GDPR, PCI DSS (rendering stored card numbers unreadable, key
management, retention) and retention rules such as AML and MiFID II that
conflict with erasure. See [docs/compliance.md](docs/compliance.md) for the
mapping and its gaps.

KeyShred is a technical control, not a compliance certificate: using it does
not by itself make anyone compliant. It must never be used to store card
security codes (CVV2/CVC2), PINs or track data, which PCI DSS forbids keeping
after authorisation, even encrypted. Crypto-shredding is widely accepted as a
way to erase personal data, but its legal standing is not settled in every
jurisdiction. Take your own legal advice.

## Related work

KeyShred did not invent crypto-shredding. It builds on prior art, including
Conduktor Gateway (Kafka), the Axon and Akka event-sourcing libraries, Cossack
Labs Acra, Skyflow, the DuckDB `privacy` extension and VCrypt (CWI, 2025).
What it adds is ready-to-use per-subject erasure for the lakehouse, whichever
engine queries it.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Parsers of untrusted input are fuzzed
([fuzz/](fuzz)), the format's security properties have property-based tests,
and every dependency is checked for licences and advisories
([deny.toml](deny.toml)).

## Security

Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
Release files come with SHA-256 checksums, SBOMs and signed build
provenance; [docs/releasing.md](docs/releasing.md#4-verifying-a-download)
shows how to verify a download.

## Licence

Apache License 2.0. Copyright 2026 DataToGo Limited. KeyShred is developed by
[DataToGo Limited](https://datatogo.uk).
