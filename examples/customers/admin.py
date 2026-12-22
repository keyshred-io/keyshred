# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Step 3: an administrator who can obtain keys reads plaintext.

Every read states a purpose, which is written to the audit log, and decrypts
only the rows it needs (here one customer, chosen with a filter on the clear
customer_id column). No policy file is needed: the Parquet file records its
table and subject column.

    python admin.py [--customer 4711] [--purpose "support case 991"]
"""

import argparse

import keyshred


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--customer", type=int, default=4711)
    parser.add_argument("--purpose", default="support case 991")
    args = parser.parse_args()

    admin = keyshred.Client.local(".keyshred", actor="admin")
    table = admin.read_table(
        "lake/customers.parquet",
        purpose=args.purpose,
        erased_column="erased",
        filters=[("customer_id", "=", args.customer)],
    )
    if table.num_rows == 0:
        raise SystemExit(f"customer {args.customer} not found")
    print(table.to_pylist()[0])


if __name__ == "__main__":
    main()
