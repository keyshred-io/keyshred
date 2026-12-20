# Threat model

Status: **draft**, to be reviewed before the first release.

## What KeyShred protects

| Threat | Protection |
|---|---|
| An AI agent, BI tool or analyst reads personal data it does not need | Protected columns are ciphertext unless the session holds decryption rights from the key service. |
| A prompt injection makes an agent query or export personal data | The agent's session has no key-service credentials, so it can only ever see ciphertext. |
| Someone reads Parquet files, snapshots or backups directly from storage | Files contain only ciphertext. Keys are stored separately, wrapped by a KMS key. |
| A data subject asks to be erased (GDPR Article 17) | Destroying the subject's DEK makes every copy of their protected fields unreadable, including old snapshots and backups. |
| An encrypted value is copied to another row, column or table | Decryption fails: each value is bound to its table, column and subject (see the format spec, section 4). |
| Silent changes to the access history | The audit log is append-only and hash-chained, so edits and deletions are detectable. |

## What KeyShred does not protect

- **Columns that are not in the policy.** Quasi-identifiers such as postcode,
  date of birth and gender can re-identify a person even when names are
  encrypted. Classify columns, not only the obvious ones.
- **A compromised decrypting client.** A session with decryption rights sees
  plaintext and can leak it.
- **A compromised KMS or KMS account.** Whoever can unwrap DEKs can decrypt.
- **Plaintext that has already left the system**, for example earlier
  exports, logs or copies made before KeyShred was in place.
- **Traffic analysis.** Ciphertext length reveals plaintext length.

## Conditions for crypto-shredding to hold

1. **Backups of the key store.** If a backup of `subject_keys` survives with a
   destroyed DEK still in it, the subject can be recovered while the KEK
   exists. Keep key-store backups on a short, documented retention period, or
   encrypt them with a backup key that is rotated and destroyed on schedule.
   Erasure is complete once the last such backup has expired.
2. **Key caches.** Sessions cache DEKs for a short time. Erasure takes effect
   everywhere within the cache TTL, or immediately where invalidation is
   pushed. The TTL is documented and configurable.
3. **Legal position.** Regulators generally accept that encrypted data whose
   key has been destroyed is put beyond use, but this is not settled
   everywhere. While a DEK exists, the data is pseudonymised, and therefore
   still personal data under GDPR.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
