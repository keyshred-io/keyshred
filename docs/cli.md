# The `keyshred` command

`keyshred` is the operator's tool. Use it to set up a key store, erase a
data subject and check the audit log, without writing code. It uses the same
SDK as the Python package and works on the same stores.

| Command | What it does |
|---|---|
| `keyshred init` | Create the key store and audit log if missing, and check storage and KMS |
| `keyshred forget <subject> --reason <text>` | Erase a data subject and print the erasure certificate |
| `keyshred hold place / release / show <subject>` | Keep a subject's data while a legal matter is open |
| `keyshred audit verify` | Check the audit log's hash chain |
| `keyshred audit export` | Export audit entries as JSON Lines |
| `keyshred version`, `selftest` | Version, and a check of this build against the test vectors |

`keyshred --help` and `keyshred <command> --help` show every option.

## Where the stores are

Every command needs the locations of the key store, the audit log and the
KMS. Pass them as flags, or set environment variables (flags win):

| Flag | Environment variable | Example |
|---|---|---|
| `--key-store` | `KEYSHRED_KEY_STORE` | `s3://acme-keyshred-keys/prod` |
| `--audit` | `KEYSHRED_AUDIT` | `s3://acme-keyshred-audit/prod` |
| `--kms` | `KEYSHRED_KMS` | `aws-kms://arn:aws:kms:eu-west-2:111122223333:key/…` |
| `--actor` | `KEYSHRED_ACTOR` | `dpo-jane` (default: `cli:<your OS user name>`) |

`gs://`, `az://` and `file:///absolute/path` locations work too. Cloud
credentials and regions come from each provider's usual environment and
configuration files (for AWS: `AWS_PROFILE`, `AWS_REGION` and so on). The
actor is recorded in every audit entry and certificate, so use a name that
identifies the person or job.

For development, `--local DIR` (or `KEYSHRED_LOCAL`) uses a folder created
by `keyshred.Client.local(DIR)` in Python, for example the `.keyshred`
folder of [examples/customers](../examples/customers):

```bash
keyshred --local examples/customers/.keyshred audit verify
```

## `keyshred init`

```
$ keyshred init
key store  s3://acme-keyshred-keys/prod
           created (4096 shards); versioning off (checked)
audit log  s3://acme-keyshred-audit/prod
           created
kms        aws-kms://arn:aws:kms:eu-west-2:111122223333:key/…
           reachable (audit key unwrapped)
```

`init` creates whichever of the key store and audit log is missing, then
checks both stores and the KMS:

- **The key bucket must have versioning off.** Otherwise destroyed keys
  would survive as old object versions. `init` checks this on S3,
  S3-compatible stores and Azure every time it runs, including on an
  existing store. GCS cannot report it: check the bucket yourself, then
  pass `--allow-unverified-versioning`.
- **The KMS must be reachable.** `init` proves it can unwrap the audit key.

Running `init` again is safe: existing stores are checked, never replaced.
Run it in your deployment pipeline to catch a misconfigured bucket early.
`--shard-count` (default 4096) applies only when a key store is created,
and cannot change afterwards.

**No other command creates anything.** If a location is mistyped, `forget`
and `audit verify` fail instead of starting an empty store. An empty store
would make `forget` report wrongly that no key exists.

## `keyshred forget`

```
$ keyshred forget 4711 --reason "erasure request 2026-001" --output cert-4711.json
This destroys the key of subject 4711. Every copy of their protected fields
becomes permanently unreadable. This cannot be undone.
Type the subject id again to confirm: 4711
key destroyed (audit entry 1834)
certificate written to cert-4711.json
```

`forget` checks for a legal hold, destroys the subject's key, writes an
audit entry and returns the erasure certificate (JSON). The certificate
holds a keyed hash of the subject id, never the id itself, so it can be
filed with the erasure request.

- **The subject id** is written as it appears in the subject column:
  `4711` for an integer or text column. For a binary column, give the bytes
  in hex and add `--hex`.
- **`--reason`** is required. Use the erasure request's reference; it is
  recorded in the audit log and the certificate.
- **Confirmation.** In a terminal, you must retype the subject id. In scripts
  and scheduled jobs, pass `--yes`. Without it, `forget` refuses to run when
  no terminal is attached, so piped input can never confirm an erasure by
  accident.
- **`--output FILE`** writes the certificate to a new file (never
  overwriting one). Without it, the certificate goes to standard output and
  messages go to standard error, so `keyshred forget … --yes > cert.json`
  works.
- **A subject with no key** (never encrypted, or already erased) is not an
  error. The outcome is `no_key_found`, and it is recorded and certified like
  any other erasure.
- **Legal hold.** If the subject is on hold, nothing is destroyed, the
  refusal is recorded in the audit log, and the exit code is 3.

Other machines that cached the key stop using it within their cache
lifetime (default 60 seconds). Copies of the key store in backups remain
recoverable until they expire: see the
[threat model](threat-model.md#conditions-for-crypto-shredding-to-hold).

## `keyshred hold`

A legal hold keeps a subject's data, for example during litigation or a
regulator's investigation, even if an erasure request arrives. `forget`
refuses a subject on hold (exit code 3) and records the refusal.

```
$ keyshred hold place 4711 --reason "litigation L-17"
hold placed on subject 4711; forget will refuse it until released
$ keyshred hold show 4711
subject 4711 is on hold: "litigation L-17" (placed by cli:jane at 2026-12-22T21:40:02Z)
$ keyshred hold release 4711 --reason "L-17 closed"
hold on subject 4711 released; it was "litigation L-17" (placed by cli:jane at …)
```

- `--reason` is required for `place` and `release`, and both are recorded in
  the audit log. `show` changes nothing and is not recorded.
- **A subject has one hold at a time.** Placing a hold with the same reason
  again changes nothing. Placing one with a different reason is refused,
  and the existing hold is shown, unless you pass `--replace`. Releasing a
  replaced hold releases it for every matter, so when two matters cover the
  same person, keep a single hold until both are closed. (Several holds per
  subject are planned.)
- Releasing a subject that is not on hold is not an error.
- Holds are stored with the audit log under the pseudonymous subject hash,
  never the subject id. `--hex` works as for `forget`.

Retention schedules that erase or keep data automatically are planned; until
then, run `hold` and `forget` from your case-management process.

## `keyshred audit verify`

```
$ keyshred audit verify
ok: 1834 entries, hash chain intact
newest entry 2026-12-22T21:39:55Z, hash c77be512…
```

This checks every entry's sequence number, link and hash, and that no entry
is missing before the recorded head. It needs **read access to the audit log
only**: no KMS and no key store. An auditor or a monitoring job can run it
with `--audit` alone:

```bash
keyshred --audit s3://acme-keyshred-audit/prod audit verify --json
```

`--json` prints `{"ok": true, "entries": …, "head_hash": …, "head_at": …}`
for monitoring. Store `head_hash` somewhere the audit bucket's writers cannot
change. If a later check shows fewer entries, or a different hash at that
position, the log was truncated or rewritten.

## `keyshred audit export`

```bash
keyshred --audit s3://acme-keyshred-audit/prod audit export -o audit-2026-12.jsonl
keyshred audit export --action forget,forget_refused     # erasures only
keyshred audit export --after 1834 >> siem-feed.jsonl     # incremental
```

This writes one JSON object per line (JSON Lines), exactly as stored: `seq`,
`at`, `actor`, `action`, then `table`, `columns`, `rows`, `subjects`,
`subject_hash`, `key_id`, `purpose` and `outcome` where present, and `prev_hash`
and `hash`. Entries never contain subject ids or personal data, so the
export can go to a SIEM, a data protection officer or an auditor.

- **The chain is verified first.** If it is broken, nothing is exported and
  the exit code is 4. `--unverified` exports anyway, to investigate a damaged
  log, and prints the integrity failure as a warning.
- **Filters:** `--after SEQ` exports only newer entries, for incremental
  feeds (keep the last `seq` you exported). `--action` takes `encrypt`,
  `decrypt`, `forget`, `forget_refused`, `hold_placed` and `hold_released`,
  repeated or comma-separated.
- `-o FILE` writes to a new file (never overwriting one); otherwise entries go
  to standard output and the summary goes to standard error.
- Like `verify`, it needs read access to the audit log only. It reads the
  whole log on every run, even with `--after`, to verify the chain.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error (storage, KMS, configuration, no store at this location) |
| 2 | Usage error, confirmation refused or missing, or a hold would be replaced without `--replace` |
| 3 | `forget` refused: the subject is on legal hold |
| 4 | `audit verify` or `audit export`: the audit log was altered, reordered or truncated |

## Permissions each command needs

Give each person or job only what its command needs. For AWS:

| Command | Key bucket | Audit bucket | KMS key |
|---|---|---|---|
| `init` | read, write | read, write | `Encrypt`, `Decrypt` |
| `forget` | read, write | read, write | `Encrypt`, `Decrypt` |
| `hold place`, `release` | read | read, write | `Decrypt` |
| `hold show` | read | read | `Decrypt` |
| `audit verify`, `audit export` | none | read | none |

`forget` overwrites the subject's shard, re-sealed under a new shard key,
so it needs both `Decrypt` (to unwrap the old shard key) and `Encrypt` (to
wrap the new one). It never deletes objects. Keep versioning off on the key
bucket, so the overwritten shard does not survive as an old version.
