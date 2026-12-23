#!/usr/bin/env bash
# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
#
# Build libkeyshred.a and link a small C program against it, to check that the
# static library and keyshred.h work from C (as the DuckDB extension uses them):
# one value round trip, and bulk legal holds on a local development store.
set -euo pipefail
cd "$(dirname "$0")/.."

# Ask rustc which system libraries a static library needs on this platform.
# rustc only prints this when it compiles the crate, so clean it first.
cargo clean --release -p keyshred-ffi --quiet
# Colour off: CI sets CARGO_TERM_COLOR=always, and escape codes would end up
# in the linker flags. Any that slip through are stripped as well.
native_libs=$(cargo rustc --release -p keyshred-ffi --quiet --color never \
    -- --print native-static-libs 2>&1 \
  | sed $'s/\x1b\\[[0-9;]*m//g' \
  | sed -n 's/.*native-static-libs: //p' | tail -n 1 \
  | tr ' ' '\n' | awk 'NF && !seen[$0]++' | tr '\n' ' ')
if [ -z "$native_libs" ]; then
  echo "could not determine native static libraries" >&2
  exit 1
fi

target_dir=$(cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
out_dir=$(mktemp -d)
trap 'rm -rf "$out_dir"' EXIT

# shellcheck disable=SC2086  # native_libs is a list of linker flags
${CC:-cc} -Wall -Wextra -Werror \
  -I crates/keyshred-ffi/include \
  crates/keyshred-ffi/tests/c/smoke.c \
  "$target_dir/release/libkeyshred.a" $native_libs \
  -o "$out_dir/smoke"
mkdir "$out_dir/store"
"$out_dir/smoke" "$out_dir/store"
