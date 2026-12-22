# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Step 1: encrypt at ingest.

Reads the source file, encrypts the columns listed in keyshred.yaml (name,
email, phone) with each customer's own key, and writes the result to the lake.
Plaintext personal data never reaches lake storage.

    python encrypt.py
"""

from pathlib import Path

import pyarrow.parquet as pq

import keyshred

POLICY = Path(__file__).with_name("keyshred.yaml")


def main() -> None:
    policy = keyshred.Policy.from_yaml_file(POLICY)
    # Development only: the key store, audit log and an unencrypted master
    # key live in ./.keyshred. In production, pass key_store=, audit= and
    # kms= URLs to keyshred.Client instead (see the README).
    etl = keyshred.Client.local(".keyshred", actor="etl-job")

    source = pq.read_table("source/customers.parquet")
    out = Path("lake/customers.parquet")
    out.parent.mkdir(parents=True, exist_ok=True)
    etl.write_table(source, out, policy, table_name="customers")

    encrypted = [f.name for f in pq.read_schema(out) if f.metadata and b"keyshred.encryption" in f.metadata]
    print(f"wrote {out}: {source.num_rows} rows; encrypted columns: {encrypted}")


if __name__ == "__main__":
    main()
