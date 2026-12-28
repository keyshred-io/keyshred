# Changelog

All notable changes to KeyShred. Versions follow [semantic versioning](https://semver.org/):
while the major version is 0, any minor release may change the API or the
draft encryption format.

## 0.2.0 (unreleased)

### Changed

- Releases from a plain version tag are published as normal releases, shown
  as Latest; a tag with a suffix (`v0.2.0-rc.1`) becomes a pre-release.
  0.1.0 was first published as a pre-release.

### Documentation

- The README installs the DuckDB extension from DuckDB Community Extensions
  (`INSTALL keyshred FROM community;`), and the customers example installs
  `keyshred` from PyPI instead of building it from source.

## 0.1.0 (2026-12-26)

The first working release: a Python job can encrypt personal columns at
ingest, tools without keys see ciphertext, authorised readers decrypt with a
stated purpose, and `forget` erases a subject without rewriting files.

### Added

- Release pipeline (`.github/workflows/release.yml`): a `v*` tag builds the
  CLI and libkeyshred for Linux (x86_64, arm64), macOS (Apple silicon,
  Intel) and Windows, smoke-tests the shipped files, and creates a draft
  pre-release with SHA-256 checksums, CycloneDX SBOMs and signed build
  provenance (GitHub artifact attestations). A manual run is a dry run.
  `scripts/release-check.sh` checks the version, tag and changelog. Maintainer
  guide and download verification: [docs/releasing.md](docs/releasing.md).
- Repository protection as code: rulesets for `main` and release tags
  (`.github/rulesets/`) and `CODEOWNERS`. TestPyPI dry runs can be repeated,
  and PyPI uploads carry PEP 740 attestations.
- Self-describing encrypted data. `encrypt` records the table name and
  subject column in the schema metadata (`keyshred.table`,
  `keyshred.subject`), which Parquet keeps. See
  [the format spec](docs/spec/encryption-format.md), section 6.
- Rust SDK: `Client::decrypt_from_metadata(batch, purpose)` decrypts every
  encrypted column without a policy.
- Python: `Client.decrypt` works without `policy` and `table_name`;
  `Client.write_table` (encrypt and write Parquet) and `Client.read_table`
  (read Parquet and decrypt), passing extra keyword arguments to
  `pyarrow.parquet`.
- [`examples/customers`](examples/customers): an end-to-end sample from a
  source database to an erased customer, run in CI.
- The `keyshred` operator command ([docs/cli.md](docs/cli.md)): `init`
  (create missing stores; check key-bucket versioning and the KMS; safe to
  repeat), `forget` (confirmation or `--yes`, certificate to standard output
  or `--output`), and `audit verify` (read access to the audit log only,
  `--json` for monitoring). Configured by flags, `KEYSHRED_*` environment
  variables, or `--local DIR`. Exit codes 3 (legal hold) and 4 (audit
  integrity).
- **Several legal holds per subject**, one per legal matter, identified by
  an operator-chosen hold id and released separately; `forget` refuses
  while any remains and names the blocking holds. One file per subject
  (`v1/holds/<subject_hash>.json`), specified in
  [docs/spec/legal-holds.md](docs/spec/legal-holds.md). Audit entries gain
  an optional `hold_ids` field. Holds in the pre-release single-file format
  (`v1/holds.json`) make opening the audit log fail instead of being
  ignored.
- `keyshred hold place | release --id <hold id>` and `hold show`.
- **Bulk holds:** `keyshred hold place | release --from-file FILE` (or `-`
  for standard input) applies one hold id to every subject listed, after
  checking the whole file; conflicts and failures are reported by line
  number with the new exit code 5, and re-running completes a partial run.
  Two audit entries per run (`bulk_started`, `bulk_done` with counts).
  Rust SDK: `Client::place_legal_hold_many` and `release_legal_hold_many`
  returning a `BulkHoldReport` of `HoldOutcome`s (with a public
  `summary()`). Python: the same method names, returning a dict of counts,
  conflict indexes and failures. C: `ks_legal_hold_place_many` and
  `ks_legal_hold_release_many`, filling a caller-allocated array with one
  `KS_HOLD_*` outcome per subject and returning the new `KS_ERR_PARTIAL`
  (11) when some subjects conflict or failed.
- C: `ks_legal_holds` lists a subject's holds as JSON (free with
  `ks_string_free`), with the same fields as the Python dicts.
- C: `ks_audit_verify(location, &summary)` and `ks_audit_export(location,
  after_seq, verify, &entries, &summary)`, with read access to the audit
  log only (no client handle). The export is JSON Lines, the same lines
  as `keyshred audit export`; a broken hash chain gives
  `KS_ERR_AUTHENTICATION_FAILED`.
- C: `ks_client_init(config, &client, &report)` (creates missing stores and
  checks versioning and the KMS, safe to repeat; both out-pointers
  optional; `ks_init_report` struct) and `ks_client_open_existing`, which
  creates nothing, not even a development key, so a mistyped location
  fails instead of `ks_forget` certifying an empty store.
- Reading a Parquet file's KeyShred layout from its `ARROW:schema` entry
  (the base64 Arrow IPC schema pyarrow and arrow-rs write), for readers that
  do not decode it, such as DuckDB. Rust SDK: `keyshred::arrow_schema_layout`
  returning a `SchemaLayout` (table, subject column, encrypted columns with
  their original types). C: `ks_arrow_schema_info`, the same as JSON. Uses no
  key. The entry is untrusted input: new fuzz target `arrow_schema`.
- C: `ks_decrypt_from_metadata` decrypts a whole record batch from its
  KeyShred schema metadata, without a policy. The batch crosses as an
  Arrow C Data Interface struct array (as DuckDB, pyarrow and nanoarrow
  export it); the input is always moved in, and erased rows are flagged in
  a caller-allocated array. `keyshred.h` now carries the C Data Interface
  structs behind the standard `ARROW_C_DATA_INTERFACE` guard.
- `keyshred audit export`: JSON Lines export of the audit log (no personal
  data), verified first; `--after SEQ`, `--action`, `--output`,
  `--unverified`. Rust SDK: `keyshred::read_audit(location, verify)`.
- Rust SDK: `Client::init` with an `InitReport`, `Client::open_existing`
  (never creates a store or development key, so a mistyped location fails),
  `keyshred::verify_audit(location)` returning an `AuditSummary`,
  `AuditLog::open`, and the `Error::AuditIntegrity` variant for a broken
  hash chain (Python: `IntegrityError`; C: `KS_ERR_AUTHENTICATION_FAILED`).
- Fuzz targets for value ciphertexts, value round trips, shard headers and
  bodies, and policy YAML ([fuzz/](fuzz)), run in CI on relevant pull
  requests and weekly.
- Property-based tests of the format's security properties
  (`crates/keyshred-core/tests/properties.rs`).
- Dependency checks with `cargo-deny` (licences, RustSec advisories,
  sources) in CI, and Dependabot updates.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue forms, a pull-request
  template, and an expanded security policy (scope, timelines, safe
  harbour).

### Changed

- Crypto dependencies upgraded together to the current RustCrypto
  generation: `aes-gcm` 0.11, `sha2` 0.11, `hmac` 0.13. No change to any
  byte on disk: the format and shard test vectors pass unchanged, and a
  new RFC 4231 known-answer test pins the HMAC behind subject hashes.
- A broken audit-log hash chain is reported as `Error::AuditIntegrity`
  instead of `Error::Audit`.
- **Legal-hold API (breaking):** `place_legal_hold(subject, hold_id,
  reason)`, `release_legal_hold(subject, hold_id, reason)` (returns the
  released hold, or `None`) and new `legal_holds(subject)`, in Rust and
  Python; `ks_legal_hold_place` and `ks_legal_hold_release` take a hold id.
  `Error::OnLegalHold` carries the blocking hold ids; new
  `Error::HoldConflict` and `Error::InvalidHold`.
- `DevKms::open` is public.

- `encrypt` refuses to add columns to a batch whose KeyShred metadata names
  a different table or subject column.
- Decrypting every encrypted column removes the KeyShred schema metadata
  from the result.

### Already in place before 0.1.0

Encryption format v1 (AES-256-GCM, per-subject keys, context-bound AAD); the
sharded key store on a local folder or object storage (S3 and S3-compatible,
GCS, Azure Blob); AWS KMS and a development KMS; YAML policies that refuse
card sensitive authentication data; legal holds; erasure certificates; a
hash-chained audit log; the Python package; and the C interface.
