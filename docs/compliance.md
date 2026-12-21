# Regulatory mapping

Status: **draft**. This page explains how KeyShred's design relates to data
protection and payment-card rules. It is general information, not legal or
compliance advice. Whether a deployment meets a given requirement is decided
by the operator with their DPO, legal advisers, and (for PCI DSS) their
Qualified Security Assessor (QSA) or acquirer. KeyShred is a technical
control. It does not make any organisation compliant on its own.

Requirement numbers refer to UK GDPR / EU GDPR articles and PCI DSS v4.0.1.

## 1. UK GDPR, Data Protection Act 2018 and EU GDPR

The UK GDPR (with the Data Protection Act 2018) and the EU GDPR share the same
core principles. KeyShred supports the technical side of them:

| Requirement | How KeyShred helps | What remains the operator's job |
|---|---|---|
| Data minimisation and purpose limitation (Art. 5(1)(b), (c)) | Per-column policies: only the columns that need personal data in clear have it, and only for sessions with a stated purpose (reader-decrypt role). Agents and BI see ciphertext by default. | Deciding which data to collect at all, and the lawful basis for it |
| Storage limitation (Art. 5(1)(e)) | Retention rules run as scheduled `forget`s, for example "erase 5 years after account closure unless on legal hold". | Setting the retention periods |
| Right to erasure (Art. 17) | `forget(subject_id)` destroys the subject's key; every copy of their protected fields, including snapshots and backups, becomes unreadable. Returns an erasure certificate. | Handling the request, exemptions, and personal data outside KeyShred |
| Data protection by design and by default (Art. 25) | Encryption happens before data lands in storage; the default role (agent) has no key access. | Overall system design |
| Security of processing (Art. 32) | Field-level encryption with per-subject keys, a KMS-rooted key hierarchy and an append-only audit log. Art. 32(1)(a) names encryption explicitly. | Organisational measures, access reviews, the rest of the stack |
| Breach notification to data subjects (Art. 34(3)(a)) | Leaked lake files contain only ciphertext. If the keys were not compromised, the data may be "unintelligible" to the attacker, which can remove the duty to notify individuals. | The breach assessment and notification to the ICO or supervisory authority, which may still be required (Art. 33) |
| Accountability (Art. 5(2)) | Hash-chained audit of key creation, key access and erasure, with no personal data in the log. | Records of processing, DPIAs |

**Retention conflicts.** Financial rules require keeping transaction records:
for example the UK Money Laundering Regulations 2017 (generally 5 years after
the business relationship ends) and MiFID II record-keeping. KeyShred lets the
record survive (amounts, dates, surrogate ids stay in clear) while the
identity is erased. Legal holds block `forget` where a record must be kept
with its identity.

**Legal standing of crypto-shredding.** Data protection authorities generally
accept that data encrypted under a destroyed key is put beyond use, but this
is not settled everywhere. While a key exists, encrypted data is pseudonymised
and is still personal data.

## 2. PCI DSS

PCI DSS is a contractual standard enforced through card schemes and acquirers,
not UK statute. The first and best option for card data is **not to hold it**:
let a payment gateway or processor store it and keep only their token.
KeyShred complements tokenisation; it is not a card vault and has not been
assessed as one.

### 2.1 Sensitive authentication data must never be stored

PCI DSS Req. 3.3.1: sensitive authentication data (SAD), meaning **CVV2/CVC2,
PINs and PIN blocks, and full track or chip data**, must not be kept after
authorisation, **even if encrypted**. Crypto-shredding does not change this.
KeyShred must never be described or configured as a way to store SAD.
Policy validation refuses to encrypt columns whose names look like SAD (for
example `cvv`, `cvc2`, `pin_block`, `track2`). A false match must be listed
explicitly as a reviewed exception. Detecting SAD by content is planned.

### 2.2 Where KeyShred maps to PCI DSS requirements

If an operator does store primary account numbers (PANs):

| Requirement | How KeyShred relates | Notes and gaps |
|---|---|---|
| 3.2.1 Keep account data to a minimum, with retention and disposal | Retention rules and `forget` render stored PANs unrecoverable on schedule | Whether cryptographic erasure counts as disposal is for the QSA |
| 3.4.1 Mask PAN when displayed | Sessions without decrypt rights see ciphertext or a mask | Showing first six / last four needs a separate truncated column, which must not sit alongside a hash of the same PAN (3.5.1.1) |
| 3.5.1 Render PAN unreadable wherever stored | Field-level strong cryptography (AES-256-GCM) applied before data reaches storage, so Parquet files, snapshots and backups hold only ciphertext | Logs, temp files and anything outside KeyShred are the operator's job |
| 3.6.1.2 Keys stored encrypted with a key-encrypting key at least as strong, stored separately (or in an HSM) | DEKs are wrapped with AES-256 shard keys; shard keys are wrapped by a KMS master key that never leaves the KMS (an HSM in most cloud KMSs); the key store is separate from the data | Documented cryptographic architecture (3.6.1.1, service providers) is the operator's to maintain; architecture.md is a starting point |
| 3.6.1.3 Fewest possible key custodians | Access depends on KMS and IAM permissions; agents get none | IAM design |
| 3.7.4 Change keys at the end of their cryptoperiod | Master-key and shard-key rotation re-wrap keys without touching the data | **Gap:** no DEK rotation design yet. Rotating a DEK means re-encrypting the subject's data in the lake. See open questions. |
| 3.7.5 Retire or replace weakened keys | `forget` destroys a key; KMS key versions can be destroyed | Re-keying a compromised shard needs a procedure |
| 3.7.6 Split knowledge and dual control for manual cleartext key operations | KeyShred never exposes cleartext keys to operators; the dev key is the only exception and is development-only | |
| 3.7.7 Prevent unauthorised key substitution | Conditional writes and one-key-per-subject; key ids bound into every ciphertext | |
| 10.2.1.1 Log all individual access to cardholder data | Every decrypt is written to the audit log with actor, stated purpose, table, columns, row and subject counts; encrypts, erasures and legal holds are logged too | Entries record counts per batch, not which subjects were read; whether that meets 10.2.1.1 is for the QSA. Per-subject access lists are an open question |

### 2.3 Scope reduction

PCI SSC guidance treats encrypted cardholder data as out of scope for an
environment only if that environment has **no access to the decryption keys**.
KeyShred's agent and BI environments, which cannot obtain keys, may therefore
be candidates for scope reduction. This is a QSA decision, not something
KeyShred can claim. Environments that can decrypt remain fully in scope.

### 2.4 Never in logs or prompts

Plaintext card data must never appear in logs, error messages, test data or
AI prompts. KeyShred's own invariants already forbid logging plaintexts and
keys. Test data uses only published test PANs.

## 3. Other regimes (to be mapped)

Not yet analysed in detail; listed so the design keeps them in view:

- **EU DORA** and its RTS on ICT risk management (Delegated Regulation (EU)
  2024/1774): encryption and cryptographic key lifecycle policies for
  financial entities.
- **NIS2**: cryptography and encryption policies for essential and important
  entities.
- **US state privacy laws** (for example CCPA/CPRA): deletion rights.
- **Sector retention rules** (AML, MiFID II, tax and accounting) as inputs to
  retention and legal-hold policies.

## 4. Out of scope

- Paper records and other data outside the lake.
- Lawful basis, transparency notices and consent management.
- Payment processing, authentication (including PSD2 strong customer
  authentication) and fraud controls.
