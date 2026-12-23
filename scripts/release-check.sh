#!/usr/bin/env bash
# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
#
# Check that the repository is ready to release, and print the version.
#
#   scripts/release-check.sh                  # dry run: report, never fail on the changelog
#   scripts/release-check.sh v0.1.0           # a real release: every check must pass
#   scripts/release-check.sh v0.1.0 notes.md  # also write that version's changelog section
#
# Checks: every workspace package has the workspace version; the tag (if
# given) is "v" followed by that version; CHANGELOG.md has a dated section
# for it ("## 0.1.0 (2026-12-24)", not "unreleased"). Prints "version=X.Y.Z"
# on standard output (for $GITHUB_OUTPUT); messages go to standard error.
set -euo pipefail
cd "$(dirname "$0")/.."

tag="${1:-}"
notes="${2:-}"
fail=0
say() { echo "$*" >&2; }
problem() {
  say "error: $*"
  fail=1
}

# The workspace version, from [workspace.package] in Cargo.toml.
version=$(awk '
  /^\[workspace\.package\]/ { in_section = 1; next }
  /^\[/                     { in_section = 0 }
  in_section && $1 == "version" { gsub(/"/, "", $3); print $3; exit }
' Cargo.toml)
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  problem "cannot read a semantic version from [workspace.package] in Cargo.toml (got '$version')"
  exit 1
fi

# Every member must inherit it (crates.io, PyPI and the release share one number).
for manifest in crates/*/Cargo.toml python/Cargo.toml; do
  if ! grep -q '^version.workspace = true' "$manifest"; then
    problem "$manifest does not use version.workspace = true"
  fi
done

if [[ -n "$tag" && "$tag" != "v$version" ]]; then
  problem "tag $tag does not match the workspace version $version (expected v$version)"
fi

# The changelog section for this version, from its heading to the next "## ".
heading=$(grep -m1 -E "^## ${version//./\\.}( |$)" CHANGELOG.md || true)
if [[ -z "$heading" ]]; then
  problem "CHANGELOG.md has no '## $version' section"
elif [[ ! "$heading" =~ \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$ ]]; then
  if [[ -n "$tag" ]]; then
    problem "CHANGELOG.md heading '$heading' needs the release date, for example '## $version ($(date -u +%F))'"
  else
    say "note: CHANGELOG.md heading '$heading' has no release date yet (required for a tagged release)"
  fi
fi

if [[ "$fail" -ne 0 ]]; then
  exit 1
fi

if [[ -n "$notes" ]]; then
  awk -v h="$heading" '
    $0 == h  { on = 1; next }
    on && /^## / { exit }
    on { print }
  ' CHANGELOG.md >"$notes"
  say "wrote the $version release notes to $notes"
fi
say "ok: release checks passed for $version${tag:+ (tag $tag)}"
echo "version=$version"
