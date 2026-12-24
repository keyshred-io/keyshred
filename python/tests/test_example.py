# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Run examples/customers end to end, as its README describes, so it never drifts."""

import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

import pyarrow.parquet as pq
import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "customers"

pytestmark = pytest.mark.skipif(not EXAMPLE.is_dir(), reason="examples/ not available")


def run(workdir: Path, script: str, *args: str) -> str:
    # -I: ignore the environment and the script's folder; use the installed wheel.
    done = subprocess.run(
        [sys.executable, "-I", str(EXAMPLE / script), *args],
        cwd=workdir,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def admin_row(workdir: Path) -> dict:
    out = run(workdir, "admin.py", "--customer", "4711")
    # The script prints the row's repr; only datetime is needed to read it back.
    return eval(out.strip().splitlines()[-1], {"__builtins__": {}, "datetime": datetime})


def test_customers_example(tmp_path):
    run(tmp_path, "make_source.py", "--rows", "200")
    source = pq.read_table(tmp_path / "source/customers.parquet")
    assert source.num_rows == 200

    run(tmp_path, "encrypt.py")
    lake = tmp_path / "lake/customers.parquet"
    raw = lake.read_bytes()
    assert b"ada@example.com" not in raw and b"Ada Archer" not in raw and b"7700 900" not in raw

    agent = run(tmp_path, "agent.py")
    assert "'customer_id': 4711" in agent and "'amount': 10.5" in agent
    # Ciphertext starts with version and mode bytes; repr quotes vary.
    assert "ada@example.com" not in agent
    assert re.search(r"""b['"]\\x01\\x01""", agent), agent
    assert "GB:" in agent

    row = admin_row(tmp_path)
    assert row["name"] == "Ada Archer" and row["email"] == "ada@example.com"
    assert row["erased"] is False

    cert = json.loads(run(tmp_path, "forget.py", "4711", "--reason", "erasure request 2026-001"))
    assert cert["outcome"] == "key_destroyed"
    # A whole-token search: the certificate's random hex (hashes, key id)
    # may contain the digits 4711 by chance.
    assert not re.search(r"\b4711\b", json.dumps(cert)), cert

    row = admin_row(tmp_path)
    assert row["erased"] is True and row["email"] is None and row["name"] is None
    assert row["amount"] == 10.5 and row["country"] == "GB"
    # The file was never rewritten.
    assert lake.read_bytes() == raw
