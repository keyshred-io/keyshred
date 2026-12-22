# Security policy

KeyShred protects personal data, so we treat security reports as our highest
priority.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion.** Report
privately, in either of these ways:

- GitHub's [private vulnerability reporting](https://github.com/keyshred-io/keyshred/security/advisories/new)
  on this repository (preferred), or
- email **security@keyshred.io**.

Please include:

- a description of the issue and its impact,
- steps to reproduce, or a proof of concept,
- the version or commit you tested, and the platform, key store and KMS.

Use synthetic data only. Never send real personal data, production keys or
key-store files.

## What happens next

| Step | Target |
|---|---|
| We acknowledge your report | within 3 working days |
| We confirm whether it is a vulnerability and how severe it is | within 10 working days |
| We release a fix, for a confirmed vulnerability | within 90 days, sooner when severe |

We keep you informed throughout. We agree the disclosure date with you, and
publish a GitHub security advisory with a CVE where appropriate. The advisory
reaches the RustSec and OSV databases, so `cargo audit`, `cargo deny` and
`pip-audit` users are warned. We credit you in the advisory unless you
prefer not to be named.

## Scope

In scope: everything in this repository, including the encryption and
key-store formats and their specifications, the SDK, the key-store and KMS
backends, the Python package, the C interface and the CLI. The following
count as vulnerabilities:

- recovering plaintext or keys without the required KMS or key-store access,
- forging or moving values (to another row, column or table) without
  detection,
- a destroyed key, or its values, remaining recoverable in ways the
  [threat model](docs/threat-model.md) says they are not,
- tampering with the audit log without detection,
- a crash, hang or memory-safety problem triggered by untrusted input
  (Parquet values, key-store files, policy files).

Out of scope, because they are documented limitations: the development KMS
(an unencrypted local key, by design), the erasure guarantees of the
local-folder backend on SSDs and file systems with snapshots, and anything
else listed under "What KeyShred does not protect against" in the threat
model. If you believe one of those is worse than documented, please report
it anyway.

## Safe harbour

We will not take legal action against research done in good faith that
follows this policy. Good faith means that you avoid privacy violations and
service disruption, use only your own accounts and synthetic data, and give
us reasonable time to fix the issue before you disclose it.

## Supported versions

KeyShred is in early development (0.x). Only the latest release receives
security fixes.

| Version | Supported |
|---|---|
| 0.1.x | yes |
| earlier | no |

## Status of the cryptographic design

The encryption format and key hierarchy follow established constructions
(AES-256-GCM from the RustCrypto project, KMS envelope encryption). They
have **not yet been independently reviewed**. Until that review is done
and published here, do not use KeyShred to protect production data.
