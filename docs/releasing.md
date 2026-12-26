# Releasing KeyShred

How a maintainer protects `main`, rehearses a release and publishes one, and
how users verify what they download. Publishing is always a deliberate
maintainer step: CI never publishes on its own, and AI agents never publish.

What a release contains:

| Artefact | Built by | Published to |
|---|---|---|
| `keyshred` CLI for Linux (x86_64, arm64), macOS (Apple silicon, Intel), Windows (x64) | `release.yml` | GitHub Releases |
| `libkeyshred` static library, `keyshred.h` and `native-static-libs.txt`, same platforms | `release.yml` | GitHub Releases |
| `SHA256SUMS`, CycloneDX SBOMs, signed build provenance (Sigstore) | `release.yml` | GitHub Releases and attestations |
| Python wheels (abi3) and sdist, with PEP 740 attestations | `python.yml` | TestPyPI, then PyPI |
| Rust crates | `cargo publish` by hand (later) | crates.io |

## 1. One-time setup

### Protect `main` and the release tags

The rulesets live in [`.github/rulesets/`](../.github/rulesets), so changes
to them are reviewed like code. Apply them once (repository admin):

```bash
gh api -X POST repos/keyshred-io/keyshred/rulesets --input .github/rulesets/main.json
gh api -X POST repos/keyshred-io/keyshred/rulesets --input .github/rulesets/release-tags.json
```

To change one later, edit the file, then update the ruleset by id:

```bash
gh api repos/keyshred-io/keyshred/rulesets --jq '.[] | "\(.id) \(.name)"'
gh api -X PUT repos/keyshred-io/keyshred/rulesets/<id> --input .github/rulesets/main.json
```

**Protect main** requires a pull request for every change, no force pushes
or deletion, resolved review threads, and these checks passing (from GitHub
Actions only):

| Check | Workflow |
|---|---|
| `test (ubuntu-latest)` | CI: fmt, clippy, tests, selftest, C smoke test, independent vector check |
| `deny` | CI: licences, advisories, sources |
| `msrv` | CI: Rust 1.95 with the committed `Cargo.lock` |
| `object-storage` | CI: S3 and AWS KMS emulators, Python client |
| `test (ubuntu-latest, 3.11)`, `test (ubuntu-latest, 3.14)` | Python |

Not required, on purpose:

- **macOS jobs.** Hosted macOS runners are scarce: jobs were often
  cancelled unacquired after 15 minutes, on pull requests and on pushes to
  `main`, which reported false failures. macOS therefore runs only on
  release tags, manual runs and the weekly schedule. For a platform-specific
  change (workflows, FFI, build scripts), test the branch on macOS before
  merging with `gh workflow run ci.yml --ref <branch>` (and `python.yml`).
- **Fuzz jobs.** They run only when fuzzed code changes, and a required check
  that never runs would block every other pull request.

With one maintainer no approval is required, since GitHub does not let you
approve your own pull request. Raise `required_approving_review_count` to 1
and set `require_code_owner_review` when a second maintainer joins.
Repository admins may bypass the rules, but only through a pull request, so
the bypass stays visible.

**Protect release tags** lets only repository admins create, move or delete
`v*` tags. A tag starts a release, so nobody else can start one.

### Python publishing environments

1. In the repository settings, under **Environments**, create `testpypi` and
   `pypi`. For each, add yourself as a **required reviewer**, and restrict
   deployments to the `main` branch and `v*` tags.
2. On [TestPyPI](https://test.pypi.org/manage/account/publishing/), add a
   pending trusted publisher: project `keyshred`, owner `keyshred-io`,
   repository `keyshred`, workflow `python.yml`, environment `testpypi`.
3. Do the same on [PyPI](https://pypi.org/manage/account/publishing/) with
   environment `pypi`, when you are ready for the first real release.

No API token is stored anywhere: publishing uses OIDC (Trusted Publishing).

## 2. Rehearse (dry runs)

Neither run publishes anything to GitHub Releases or PyPI:

```bash
# Build and package every platform; artefacts appear on the run page.
gh workflow run release.yml --ref main

# Build every wheel and upload to TestPyPI (after approving the environment).
gh workflow run python.yml --ref main -f publish=testpypi
```

Check the TestPyPI package installs and works in a fresh virtual environment
(dependencies such as pyarrow come from PyPI):

```bash
python3 -m venv /tmp/ks-test && . /tmp/ks-test/bin/activate
pip install --index-url https://test.pypi.org/simple/ \
            --extra-index-url https://pypi.org/simple/ keyshred
python -c "import keyshred; print(keyshred.__version__)"
```

Each version can be uploaded to TestPyPI only once; repeated dry runs skip
the files already there.

## 3. Release

1. **Prepare** on a branch: set `version` in `[workspace.package]` in
   `Cargo.toml` (every crate and the Python package inherit it), and give the
   changelog section its date, for example `## 0.1.0 (2026-12-24)`. Run the
   check locally:

   ```bash
   scripts/release-check.sh v0.1.0
   ```

2. **Merge** that pull request once its checks pass, then run CI and Python
   on `main` by hand so macOS is tested before tagging:
   `gh workflow run ci.yml --ref main` and
   `gh workflow run python.yml --ref main -f publish=none`. If macOS runners
   were unavailable, rerun them: `gh run rerun --failed <run id>`.
3. **Tag** the merge commit on `main` and push the tag (admins only):

   ```bash
   git switch main && git pull --ff-only
   git tag -a v0.1.0 -m "KeyShred 0.1.0"
   git push origin v0.1.0
   ```

4. **Review the draft.** The tag runs `release.yml`, which repeats the
   checks, builds every platform, smoke-tests the shipped files, attests them
   and creates a **draft release** with the changelog section as notes.
   Check the files and notes on the Releases page, then publish it. Use the
   draft's **Edit** button, never "Draft a new release", which would create a
   second, empty release for the same tag.
5. **Python:** run `python.yml` with `publish=testpypi` from the tag, check
   it as above, then with `publish=pypi`, approving each environment:

   ```bash
   gh workflow run python.yml --ref v0.1.0 -f publish=testpypi
   gh workflow run python.yml --ref v0.1.0 -f publish=pypi
   ```

6. Start the next changelog section (`## 0.2.0 (unreleased)`).

A plain version tag (`v0.2.0`) becomes a normal release, shown as Latest:
the 0.x version already says the encryption format is a draft, and the
README says nothing should protect production data yet. A tag with a suffix
(`v0.2.0-rc.1`) becomes a pre-release, for release candidates.

## 4. Verifying a download

Every file of a release has signed build provenance: a Sigstore-signed
statement, recorded in a public transparency log, that it was built by this
repository's release workflow from a specific commit. To verify a download
before using it:

```bash
# Integrity: the file matches the published checksum.
sha256sum --ignore-missing -c SHA256SUMS

# Provenance: built by keyshred-io/keyshred's release workflow (needs the gh CLI).
gh attestation verify keyshred-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo keyshred-io/keyshred
```

The SBOMs (`sbom-keyshred-cli-<version>.cdx.json` and
`sbom-keyshred-ffi-<version>.cdx.json`) list every Rust dependency compiled
into the CLI and the library, for vulnerability scanning. Python wheels on
PyPI carry their own attestations, shown on each file's page on pypi.org.

### Linking libkeyshred

The archive holds `lib/libkeyshred.a` (`lib/keyshred.lib` on Windows),
`include/keyshred.h`, and `native-static-libs.txt`: the system libraries the
static library needs, to pass to the linker after it:

```bash
cc -I libkeyshred-0.1.0-x86_64-unknown-linux-gnu/include app.c \
   libkeyshred-0.1.0-x86_64-unknown-linux-gnu/lib/libkeyshred.a \
   $(cat libkeyshred-0.1.0-x86_64-unknown-linux-gnu/native-static-libs.txt)
```

The release library includes every cloud backend (S3, GCS, Azure, AWS KMS).
Linux builds need glibc 2.35 or later (Ubuntu 22.04, Debian 12, RHEL 10).
