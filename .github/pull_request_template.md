## What and why

<!-- What does this change, and why is it needed? Link the issue: "Closes #123". -->

## Checklist

- [ ] Tests cover the change (a bug fix has a test that fails without it)
- [ ] `cargo fmt`, `cargo clippy -- -D warnings` and the test suites pass locally
- [ ] Docs, READMEs and `CHANGELOG.md` updated where users would notice
- [ ] New source files carry the Apache-2.0 header
- [ ] Test data is synthetic: no real personal data, and no card security codes, PINs or track data

### Only if this touches cryptography, keys or formats

- [ ] No change to an existing format version (or: new version byte, new vectors verified independently, spec updated)
- [ ] No new crypto dependency (or: justified below)
- [ ] Nothing logs, prints or serialises plaintexts, keys or wrapped keys
- [ ] New key-store backend: concurrency test and forgotten-key-unrecoverable test

<!-- Justification for any crypto dependency or security-relevant decision: -->
