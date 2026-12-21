# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""KeyShred: crypto-shredding for the lakehouse.

Personal fields are encrypted with a separate key for every data subject.
``Client.forget`` destroys a subject's key, so every copy of their protected
fields, in Parquet files, snapshots and backups, becomes unreadable without
rewriting any file.

Early development: the encryption format is a draft and the API will change.
Do not use it to protect production data yet.
"""

from keyshred._keyshred import (
    Client,
    IntegrityError,
    KeyShredError,
    LegalHoldError,
    Policy,
    PolicyError,
    __version__,
)

__all__ = [
    "Client",
    "IntegrityError",
    "KeyShredError",
    "LegalHoldError",
    "Policy",
    "PolicyError",
    "__version__",
]
