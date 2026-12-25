# Fuzzing

Coverage-guided fuzz targets ([cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz),
libFuzzer) for the code that parses untrusted bytes, and for the codecs whose
round trips the format depends on.

| Target | What it checks |
|---|---|
| `ciphertext` | Arbitrary value bytes (as read from a Parquet file) never panic `key_id` or `decrypt`, and never authenticate without the key |
| `value_roundtrip` | Every value decrypts back unchanged; any changed byte, or another table, column or subject, fails |
| `shard_header` | Arbitrary key-store files never panic the header parser; every accepted header serialises back to the same bytes |
| `shard_body` | Shard entries survive encode and decode; arbitrary authenticated body bytes fail cleanly, never panic |
| `policy` | Arbitrary policy YAML never panics or overflows the stack; every accepted policy is valid |
| `arrow_schema` | Arbitrary Parquet `ARROW:schema` entries never panic the KeyShred layout reader (`arrow_schema_layout`, used by the DuckDB extension for every file it opens) |

## Run

Needs a nightly toolchain and cargo-fuzz:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run ciphertext -- -max_total_time=300
```

Run the commands from the repository root or from `fuzz/`. A crash writes
the failing input to `fuzz/artifacts/<target>/`. To reproduce it, and to
shrink it to a minimal input:

```bash
cargo +nightly fuzz run <target> fuzz/artifacts/<target>/crash-<hash>
cargo +nightly fuzz tmin <target> fuzz/artifacts/<target>/crash-<hash>
```

A fixed crash becomes a regression test in the crate it affects. Corpora
and artifacts are not committed.

## In CI

`.github/workflows/fuzz.yml` runs every target for 60 seconds on pull
requests that touch `keyshred-core`, the policy parser, the `ARROW:schema`
layout reader or `fuzz/`; for 15
minutes every Sunday; and for a chosen time on a manual run. The corpus is
cached between runs. A crash fails the job and uploads its input as an
artifact.

## Adding a target

Add `fuzz_targets/<name>.rs` and a `[[bin]]` entry in `Cargo.toml`, then add
the name to the matrix in the workflow. Good candidates are any new parser of
bytes from storage, a KMS or users, and any new format version.
