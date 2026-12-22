# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Step 2: what an AI agent (or any tool without keys) sees.

Plain pyarrow, no KeyShred and no keys: personal columns are ciphertext, but
the clear columns still answer analytical questions.

    python agent.py
"""

import pyarrow.parquet as pq


class Short:
    """Ciphertext shortened for display: b'\\x01\\x01Un/6…'."""

    def __init__(self, value: bytes):
        self.value = value

    def __repr__(self) -> str:
        r = repr(self.value[:12])  # b'...' or b"..." depending on the bytes
        return r[:-1] + "…" + r[-1]


def short(value):
    return Short(value) if isinstance(value, bytes) and len(value) > 12 else value


def main() -> None:
    table = pq.read_table("lake/customers.parquet")
    row = {k: short(v) for k, v in table.slice(0, 1).to_pylist()[0].items()}
    print("first row:", row)

    by_country = (
        table.group_by("country")
        .aggregate([("amount", "sum"), ("customer_id", "count")])
        .sort_by([("amount_sum", "descending")])
    )
    print("revenue by country (works on encrypted data):")
    for r in by_country.to_pylist():
        print(f"  {r['country']}: {r['amount_sum']:>12,.2f} from {r['customer_id_count']} customers")


if __name__ == "__main__":
    main()
