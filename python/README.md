# keyshred

**Crypto-shredding for the lakehouse.** Destroy the key, not the data.

> **Early development.** The encryption format is a draft and the API will
> change. Do not use it to protect production data yet.

KeyShred encrypts personal fields with a separate key for every data subject
(for example, every customer) **before** your data lands in storage. To erase
someone, destroy their key: every copy of their protected fields, in Parquet
files, snapshots and backups, becomes unreadable at once. Non-personal columns
stay in the clear, so analytics keep working.

```python
import pyarrow as pa
import pyarrow.parquet as pq
import keyshred

policy = keyshred.Policy.from_yaml("""
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [email, phone]
""")

# Development only: keys and an unencrypted master key in a local folder.
ks = keyshred.Client.local("./.keyshred", actor="etl-job")

table = pa.table({
    "customer_id": [4711, 4712],
    "email": ["ada@example.com", "bob@example.com"],
    "phone": ["+44 20 7946 0000", None],
    "amount": [10.5, 20.0],
})
# Encrypt and write Parquet. The file records its table and subject column.
ks.write_table(table, "customers.parquet", policy, table_name="customers")

# A tool without keys sees ciphertext in email and phone, clear amounts.
pq.read_table("customers.parquet").to_pylist()[0]
# {'customer_id': 4711, 'email': b'\x01\x01...', 'phone': b'\x01\x01...', 'amount': 10.5}

# A client that can obtain keys reads plaintext, stating a purpose (audited).
ks.read_table("customers.parquet", purpose="support case 991").to_pylist()[0]
# {'customer_id': 4711, 'email': 'ada@example.com', 'phone': '+44 20 7946 0000', 'amount': 10.5}

certificate = ks.forget(4711, reason="erasure request 2026-001")

back = ks.read_table("customers.parquet", purpose="support case 991",
                     erased_column="erased")
# customer 4711: email and phone are None, erased is True; amount is intact.
```

`encrypt` and `decrypt` accept any Arrow table, record batch or stream (pyarrow,
Polars, DuckDB) and return a `pyarrow.Table`. `decrypt` and `read_table` need
no policy: they use the table name and subject column that `encrypt` stored
in the schema metadata. If a tool dropped that metadata, pass `policy=` and
`table_name=`. `write_table` and `read_table` pass extra keyword arguments
(`columns`, `filters`, `filesystem`, ...) to `pyarrow.parquet`.

A complete walkthrough, from a source database to an erased customer, is in
[examples/customers](https://github.com/keyshred-io/keyshred/tree/main/examples/customers).

Outside development, give the client URLs for the key store, the audit log
and the KMS. Credentials come from each provider's usual environment variables
and configuration files.

```python
ks = keyshred.Client(
    key_store="s3://acme-keyshred-keys/prod",    # versioning must be off
    audit="s3://acme-keyshred-audit/prod",
    kms="aws-kms://arn:aws:kms:eu-west-2:111122223333:key/EXAMPLE",
    actor="etl-job",
    cache_ttl_seconds=60,                        # erasure delay for other clients
)
```

`gs://` and `az://` URLs work the same way. GCS cannot report whether
versioning is on, so it needs `allow_unverified_versioning=True` after you
have checked the bucket yourself. Other cloud KMS providers are on the
roadmap. See https://github.com/keyshred-io/keyshred for the design, threat
model and regulatory notes. Licence: Apache-2.0, DataToGo Limited.
