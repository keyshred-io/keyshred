# Contributing to KeyShred

Thank you for helping. KeyShred protects personal data, so we review
changes carefully, especially anything that touches cryptography, key
handling or erasure. This guide explains what we look for.

**Security issues:** do not open a public issue or pull request. See
[SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first and describe
  the problem and your approach. That saves you from building something we
  cannot merge.
- Read [docs/architecture.md](docs/architecture.md) and
  [docs/threat-model.md](docs/threat-model.md). Changes to the encryption or
  key-store format also need [docs/spec/](docs/spec/).

## Set up

You need:

- **Rust 1.95 or later** (the minimum supported version, checked in CI).
  Install it with [rustup](https://rustup.rs). The current stable release
  works for everything except fuzzing.
- **Python 3.11 or later**, for the Python package: a virtualenv with
  `maturin`, `pyarrow` and `pytest`.
- **Docker**, only for the object-storage tests.
- **Nightly Rust and `cargo-fuzz`**, only for fuzzing (see
  [fuzz/README.md](fuzz/README.md)).

## Checks to run

CI runs all of these. Run them before you push:

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all --all-features
cargo run -p keyshred-cli -- selftest
cargo deny --all-features check          # licences and advisories (cargo install cargo-deny)

maturin build --release --manifest-path python/Cargo.toml --out dist
pip install --force-reinstall --no-deps --find-links dist keyshred
python -I -m pytest -q python/tests      # includes examples/customers end to end
```

Optional: `scripts/test-object-storage.sh` runs the S3 and AWS KMS tests on
local emulators, and `scripts/ffi-smoke.sh` links the C library.

## What a pull request needs

`main` is protected: every change goes through a pull request, and the Linux
CI, Python, MSRV, cargo-deny and object-storage checks must pass before it
can merge ([docs/releasing.md](docs/releasing.md) lists them). Fuzz jobs run
when fuzzed code changes. macOS jobs run on release tags and weekly, not on pull
requests or pushes to `main` (macOS runners are scarce); a maintainer can run them on a branch
by hand when a change is platform-specific.

- **Tests for every behaviour change.** Bug fixes come with a test that fails
  without the fix.
- **Documentation in the same pull request:** doc comments on public items,
  and updates to `docs/`, the READMEs and [CHANGELOG.md](CHANGELOG.md)
  (under "Unreleased") where users would notice the change.
- **British English** in user-facing text: plain and precise. Docs must never
  claim that KeyShred makes anyone "compliant".
- **The licence header** at the top of new source files:

  ```rust
  // Copyright 2026 DataToGo Limited
  // SPDX-License-Identifier: Apache-2.0
  ```

- **Small, focused commits** with messages that say why, not only what.

## Rules for security-sensitive code

These come from the [security invariants](CLAUDE.md#5-security-invariants-must-never-be-broken)
and are never relaxed:

- **Never change an existing format.** Any change to the byte layout, cipher,
  AAD or key derivation needs a new format version byte, new test vectors
  verified by an independent implementation, and a spec update. Never edit
  or regenerate `testdata/vectors.json` or `testdata/shard-vectors.json`.
- **Never implement cryptographic primitives.** Use audited crates
  (RustCrypto, `aws-lc-rs`). Justify any new crypto dependency in the pull
  request.
- **Never log, print, panic with or serialise** plaintexts, keys or wrapped
  keys. Zeroize keys after use.
- **`unsafe` only in `keyshred-ffi`**, each block with a `// SAFETY:` comment.
- **Every key-store backend** needs a concurrency test (exactly one key per
  subject) and a test that a forgotten key cannot be recovered.
- **Use synthetic test data only.** Use example.com addresses, reserved
  phone numbers and published test card numbers. Never real personal data,
  and never card security codes, PINs or track data, even as fixtures.
- **Heavy or provider-specific dependencies** go behind Cargo features.

## Licence of contributions

KeyShred is licensed under Apache-2.0. Under section 5 of the licence, any
contribution you submit is licensed under the same terms, without additional
conditions. You confirm that you have the right to submit it.

## Conduct

Everyone taking part follows our [Code of Conduct](CODE_OF_CONDUCT.md).
