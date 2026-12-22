# Example: encrypt a customer table at ingest, erase one customer

A source database (here a Parquet file of customers) is copied into a data
lake by a Python job. On the way, KeyShred encrypts the columns that identify
a person, each with that customer's own key. Tools without keys, such as an
AI agent, see ciphertext but can still run analytics. An administrator who
can obtain keys reads plaintext, stating a purpose. Erasing a customer
destroys their key, and every copy of their personal fields becomes
unreadable without any file being rewritten.

All data here is synthetic.

## Run it

You need Python 3.11 or later and the `keyshred` package, which brings
`pyarrow` with it. Until `keyshred` is on PyPI, build it from this
repository (see the main [README](../../README.md#build)).

```bash
cd examples/customers
python make_source.py      # 0. the source database: source/customers.parquet
python encrypt.py          # 1. encrypt at ingest:   lake/customers.parquet
python agent.py            # 2. what a tool without keys sees
python admin.py            # 3. an administrator reads one customer
python forget.py 4711      # 4. erase customer 4711
python admin.py            # 5. the same read now shows the customer as erased
```

The scripts work in the current folder and create `source/`, `lake/` and
`.keyshred/` (the local key store). Delete those three folders to start
again.

## 1. Encrypt at ingest

The policy, [`keyshred.yaml`](keyshred.yaml), lists the columns that identify
a person. The other columns stay in the clear, so aggregates and joins keep
working.

```yaml
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [name, email, phone]
```

[`encrypt.py`](encrypt.py) is the whole ingest job:

```python
policy = keyshred.Policy.from_yaml_file("keyshred.yaml")
etl = keyshred.Client.local(".keyshred", actor="etl-job")      # development only
etl.write_table(pq.read_table("source/customers.parquet"),
                "lake/customers.parquet", policy, table_name="customers")
```

`write_table` encrypts, then writes the file with
`pyarrow.parquet.write_table`. If you write Parquet some other way, call
`etl.encrypt(table, policy, table_name="customers")` and write the
`pyarrow.Table` it returns.

## 2. What an AI agent sees

An agent, BI tool or analyst reading the lake without keys gets ciphertext
in the personal columns and clear values everywhere else:

```
$ python -q          # no KeyShred, no keys
>>> import pyarrow.parquet as pq
>>> pq.read_table("lake/customers.parquet").to_pylist()[0]
{'customer_id': 4711, 'name': b'\x01\x01j\xeb…', 'email': b'\x01\x01j\xeb…',
 'phone': b'\x01\x01j\xeb…', 'country': 'GB', 'signup_date': datetime.date(2024, 2, 2),
 'status': 'active', 'amount': 10.5}
```

[`agent.py`](agent.py) also totals revenue by country, which works because
`country` and `amount` are not encrypted. Access is decided by who can
obtain keys, not by what a query asks for, so another query, direct file
access or a prompt injection cannot reveal the protected columns.

## 3. An administrator reads plaintext

```
$ python -q          # an administrator who can obtain keys
>>> import keyshred
>>> admin = keyshred.Client.local(".keyshred", actor="admin")
>>> admin.read_table("lake/customers.parquet", purpose="support case 991",
...                  filters=[("customer_id", "=", 4711)]).to_pylist()[0]
{'customer_id': 4711, 'name': 'Ada Archer', 'email': 'ada@example.com',
 'phone': '+44 7700 900711', 'country': 'GB', ...}
```

- **A purpose is required.** It is written to the audit log with the actor,
  table, columns and the number of rows and customers decrypted.
- **No policy is needed to read.** `encrypt` records the table name and the
  subject column in the file's schema metadata. If a tool drops that
  metadata, pass `policy=` and `table_name=` as well.
- **Decrypt only what the purpose needs.** The `filters` argument (passed to
  `pyarrow.parquet.read_table`, along with `columns` and other options)
  selects one customer by the clear `customer_id`, so only that customer's
  key is used.

## 4. Erase a customer

```
$ python forget.py 4711 --reason "erasure request 2026-001"
{"format": "keyshred-erasure-certificate", "outcome": "key_destroyed", ...}
$ python admin.py
{'customer_id': 4711, 'name': None, 'email': None, 'phone': None,
 'country': 'GB', ..., 'amount': 10.5, 'erased': True}
```

Operators can do the same without Python, using the
[`keyshred` command](../../docs/cli.md):

```
$ keyshred --local .keyshred forget 4711 --reason "erasure request 2026-001"
$ keyshred --local .keyshred audit verify
ok: 3 entries, hash chain intact
```

`forget` checks for a legal hold, destroys the customer's key, writes an
audit entry and returns an erasure certificate. The certificate holds a keyed
hash of the customer id, never the id itself. `lake/customers.parquet` is
unchanged, byte for byte. The customer's name, email and phone in it, and in
every snapshot, copy and backup of it, can no longer be decrypted. Their
amount, country and dates remain, so records that must be kept (for example
for anti-money-laundering rules) survive.

## What is different in production

This example is for development. `Client.local` keeps the key store, the
audit log and an **unencrypted master key** in `.keyshred/`, so anyone who
can read that folder can decrypt. Here the "agent" has no keys only because
it does not open that folder.

In production:

- The master key stays in a KMS (AWS KMS today). The key store and the audit
  log live in their own buckets with their own access policies:

  ```python
  keyshred.Client(
      key_store="s3://acme-keyshred-keys/prod",     # versioning must be off
      audit="s3://acme-keyshred-audit/prod",        # Object Lock recommended
      kms="aws-kms://arn:aws:kms:eu-west-2:111122223333:key/EXAMPLE",
      actor="etl-job",
  )
  ```

- The ingest job, administrators and the data protection officer get
  separate cloud identities. Agents and BI tools get read access to the lake
  bucket only, with no access to the key bucket or the KMS key. That missing
  access is what keeps them out.

KeyShred is in early development (0.1.0). The encryption format may still
change. Do not use it to protect real personal data yet.
