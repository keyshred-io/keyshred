# Legal holds, version 1

Status: **draft**, part of the audit-log format (audit store `v1`). This
document is the contract between KeyShred implementations for storing legal
holds.

## 1. Purpose

A legal hold keeps a data subject's protected data while a legal matter is
open, for example litigation, a regulator's inquiry or a fraud
investigation, even if an erasure request arrives. While a subject has any
hold, `forget` must refuse and record the refusal.

One person can be covered by several matters at once, opened and closed
independently. Each matter is therefore its own hold, and the subject can be
forgotten only when the last one is released.

## 2. Model

- A **hold** belongs to one subject and has a **hold id**, a reason, an actor
  and a time.
- The **hold id** is chosen by the operator. It is normally the legal
  matter's reference (`L-17`, `ICO-2026-0042`), and it is unique per
  subject. The same hold id on many subjects means one matter covering many
  people.
- **Placing** a hold that does not exist adds it. Placing a hold id the
  subject already has, with the same reason, changes nothing. With a
  different reason it is refused (a conflict): release and place again to
  change a reason, so the audit log shows both steps.
- **Releasing** removes one hold by its id. Releasing a hold id the subject
  does not have changes nothing and is not an error.
- **`forget`** refuses while the subject has one or more holds, and records
  the refusal with the ids of the holds that blocked it.

| Field | Rule |
|---|---|
| `hold_id` | UTF-8, 1 to 128 bytes, no control characters, no leading or trailing whitespace. Compared byte for byte (case-sensitive) |
| `reason` | UTF-8, 1 to 1024 bytes, not only whitespace |
| holds per subject | at most 100 |

Hold ids and reasons are stored and logged in the clear. **They must not
contain personal data**: use a matter reference, not a person's name (write
`L-17`, not `Smith v Acme`).

## 3. Storage

Holds live in the audit store (the same location as the audit log, never the
key store), one JSON object per subject that has or had holds:

```
v1/holds/<subject_hash>.json
```

`subject_hash` is the audit log's pseudonymous subject hash: lowercase hex of
`HMAC-SHA256(audit_key, "keyshred/subject/v1" || subject_id)`. It is the same
hash that audit entries and erasure certificates carry. Subject ids are never
stored.

```json
{
  "format": "keyshred-holds",
  "version": 1,
  "holds": {
    "L-17": {
      "reason": "litigation hold",
      "actor": "legal-team",
      "placed_at": "2026-12-22T21:40:02Z"
    }
  }
}
```

- `holds` maps hold id to hold. Writers serialise it sorted by hold id.
- A missing file, or an empty `holds` object, means the subject has no
  holds. Releasing the last hold writes an empty object. Files are never
  deleted, so the layout works on buckets with Object Lock, and storage needs
  no delete permission.
- Readers must refuse a file with another `format` or `version`, or with
  unknown fields, and treat the subject as **unreadable, not unheld**:
  `forget` must fail rather than proceed.

**Writes** read the file and its version, change it, and write it back with a
conditional write (`If-Match` on the version, or `If-None-Match: *` when the
file does not exist). On a conflict they read again and retry. Two operators
placing different holds on the same subject at once therefore both succeed,
and neither hold is lost.

## 4. Audit entries

Placing, releasing and refused erasures are written to the audit log as
before (`hold_placed`, `hold_released`, `forget_refused`), with a new
optional field:

| Field | Value |
|---|---|
| `hold_ids` | `hold_placed`, `hold_released`: the one hold id. `forget_refused`: every hold id that blocked the erasure, sorted |

Bulk placement and release (one hold id on many subjects in one call) write
no per-subject entries. They write two `hold_placed` or `hold_released`
entries carrying `hold_ids`, the reason as `purpose`, and `subjects` (the
number of subject ids requested): first with `outcome` `bulk_started`,
before any hold file changes, then with `outcome`
`bulk_done: changed C, unchanged U, conflicts K, failed F`. A
`bulk_started` entry without a matching `bulk_done` marks an interrupted
run. Each subject is updated independently by the procedure in section 3,
so a bulk run and single-subject changes can run at the same time.

The field is omitted when absent. Entries written before it existed serialise
exactly as before, so their hashes, and the hash chain, are unchanged.

## 5. The earlier draft layout

Pre-release builds (0.0.x) kept every hold in one file, `v1/holds.json`, with
at most one hold per subject. Readers must not ignore that file. If it exists
and holds any entry, opening the audit log fails with an error that explains
how to move those holds to the current layout. An empty file is ignored.
Without this check, a subject held in the old file would look unheld, and
could be erased unlawfully.

## 6. Limits and open points

- **A hold placed while a `forget` is already running** may not stop that
  erasure: `forget` checks the holds, then destroys the key. Place holds
  before passing a subject to erasure processing. The audit log shows the
  order of events.
- **Listing every subject under a hold id** needs a list operation, which the
  storage interface does not have yet. Until it does, keep the list of
  subjects for a matter in the case-management system that placed the holds.
- **Bulk runs are not atomic.** Each subject succeeds or fails on its own
  and the caller gets a per-subject outcome. Placing and releasing are
  idempotent, so repeating the same run completes it.
