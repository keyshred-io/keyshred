# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Step 0: create the source database, a Parquet file of customers.

Stands in for whatever your extraction job reads from (Postgres, an API, a
CSV export). The data is synthetic: example.com addresses and phone numbers
from the range Ofcom reserves for drama (07700 900000 to 900999).

    python make_source.py [--rows 500]
"""

import argparse
import datetime
import random
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

FIRST = ["Ada", "Bob", "Chloe", "Dev", "Erin", "Farid", "Grace", "Hugo", "Isla", "Jonah",
         "Kemi", "Liam", "Maya", "Niall", "Olu", "Priya", "Quinn", "Rosa", "Sami", "Tess"]
LAST = ["Archer", "Byrne", "Clarke", "Dunmore", "Ellis", "Fenwick", "Garrow", "Hollis",
        "Ingram", "Jessop", "Kerrigan", "Lowther", "Marlow", "Nayar", "Okafor", "Pryce"]
COUNTRIES = ["GB", "GB", "GB", "IE", "FR", "DE", "NL"]
STATUSES = ["active", "active", "active", "dormant", "closed"]


def customers(rows: int) -> pa.Table:
    rng = random.Random(4711)  # deterministic, so every run gives the same file
    ids, names, emails, phones, countries, signups, statuses, amounts = ([] for _ in range(8))
    for i in range(rows):
        first, last = rng.choice(FIRST), rng.choice(LAST)
        if i == 0:  # a fixed first row, used in the README
            first, last = "Ada", "Archer"
        ids.append(4711 + i)
        names.append(f"{first} {last}")
        emails.append("ada@example.com" if i == 0 else f"{first}.{last}.{i}@example.com".lower())
        # About one customer in ten has no phone number: nulls stay null.
        phones.append(None if i and rng.random() < 0.1 else f"+44 7700 900{rng.randrange(1000):03d}")
        countries.append(COUNTRIES[0] if i == 0 else rng.choice(COUNTRIES))
        signups.append(datetime.date(2021, 1, 1) + datetime.timedelta(days=rng.randrange(1800)))
        statuses.append("active" if i == 0 else rng.choice(STATUSES))
        amounts.append(10.5 if i == 0 else round(rng.uniform(5, 2500), 2))
    return pa.table({
        "customer_id": pa.array(ids, pa.int64()),
        "name": names,
        "email": emails,
        "phone": phones,
        "country": countries,
        "signup_date": pa.array(signups, pa.date32()),
        "status": statuses,
        "amount": amounts,
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=int, default=500)
    args = parser.parse_args()
    out = Path("source/customers.parquet")
    out.parent.mkdir(parents=True, exist_ok=True)
    table = customers(args.rows)
    pq.write_table(table, out)
    print(f"wrote {out}: {table.num_rows} customers, columns {table.column_names}")


if __name__ == "__main__":
    main()
