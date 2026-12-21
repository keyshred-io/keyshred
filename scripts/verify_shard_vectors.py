#!/usr/bin/env python3
# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Check testdata/shard-vectors.json against docs/spec/key-store-format.md.

Written from the spec alone, using the Python `cryptography` package, so it is
an independent implementation. Run: python3 -I scripts/verify_shard_vectors.py
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
doc = json.loads((ROOT / "testdata" / "shard-vectors.json").read_text())


def shard_index(subject: bytes, count: int) -> int:
    digest = hashlib.sha256(b"keyshred/shard-index/v1" + subject).digest()
    return struct.unpack(">Q", digest[:8])[0] % count


def shard_key_context(store_id: bytes, count: int, shard_id: int) -> bytes:
    return b"keyshred/shard-key/v1" + store_id + struct.pack(">II", count, shard_id)


def header(v) -> bytes:
    ref = v["kms_key_ref"].encode()
    wrapped = bytes.fromhex(v["wrapped_shard_key"])
    return (
        b"KSSH" + b"\x01" + bytes.fromhex(v["store_id"])
        + struct.pack(">IIQ", v["shard_count"], v["shard_id"], v["generation"])
        + struct.pack(">H", len(ref)) + ref
        + struct.pack(">H", len(wrapped)) + wrapped
    )


def body(entries) -> bytes:
    rows = sorted(entries, key=lambda e: e["subject_id"].encode())
    out = struct.pack(">I", len(rows))
    for e in rows:
        s = e["subject_id"].encode()
        out += struct.pack(">I", len(s)) + s
        out += bytes.fromhex(e["key_id"]) + bytes.fromhex(e["dek"])
        out += struct.pack(">Q", e["created_at"])
    return out


failures = 0
for v in doc["shard_index"]:
    got = shard_index(v["subject_id"].encode(), v["shard_count"])
    if got != v["shard_index"]:
        failures += 1
        print(f"shard_index mismatch for {v['subject_id']!r}: {got} != {v['shard_index']}")

c = doc["shard_key_context"]
if shard_key_context(bytes.fromhex(c["store_id"]), c["shard_count"], c["shard_id"]).hex() != c["context"]:
    failures += 1
    print("shard_key_context mismatch")

for v in doc["shards"]:
    h = header(v)
    nonce = bytes.fromhex(v["nonce"])
    sealed = AESGCM(bytes.fromhex(v["shard_key"])).encrypt(nonce, body(v["entries"]), b"keyshred/shard/v1" + h)
    expected = h + nonce + sealed
    if expected.hex() != v["file"]:
        failures += 1
        print(f"shard file mismatch: {v['description']}")
    # And decrypt the published file back.
    file = bytes.fromhex(v["file"])
    plain = AESGCM(bytes.fromhex(v["shard_key"])).decrypt(
        file[len(h):len(h) + 12], file[len(h) + 12:], b"keyshred/shard/v1" + file[:len(h)]
    )
    assert plain == body(v["entries"])

total = len(doc["shard_index"]) + 1 + len(doc["shards"])
if failures:
    print(f"FAILED: {failures} of {total} vectors")
    sys.exit(1)
print(f"ok: {total} shard vectors match the spec")
