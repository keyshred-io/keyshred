# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""Type stubs for the native module."""

from os import PathLike
from collections.abc import Iterable
from typing import Any

import pyarrow as pa

__version__: str

class KeyShredError(Exception): ...
class PolicyError(KeyShredError): ...
class IntegrityError(KeyShredError): ...
class LegalHoldError(KeyShredError): ...

SubjectId = str | int | bytes

class Policy:
    @staticmethod
    def from_yaml(text: str) -> Policy: ...
    @staticmethod
    def from_yaml_file(path: str | PathLike[str]) -> Policy: ...
    @property
    def table_names(self) -> list[str]: ...

class Client:
    def __init__(
        self,
        key_store: str,
        audit: str,
        kms: str,
        actor: str,
        cache_ttl_seconds: float = 60.0,
        allow_unverified_versioning: bool = False,
    ) -> None:
        """Open a client: key_store/audit like s3://bucket/prefix (different locations), kms like aws-kms://<arn>."""
    @staticmethod
    def local(path: str | PathLike[str], actor: str) -> Client:
        """Development client: store, audit log and an unencrypted dev master key under path."""
    def encrypt(self, data: Any, policy: Policy, table_name: str) -> pa.Table:
        """Encrypt the policy's columns. data: any Arrow table, batch or stream."""
    def decrypt(
        self,
        data: Any,
        policy: Policy | None = None,
        table_name: str | None = None,
        purpose: str | None = None,
        erased_column: str | None = None,
    ) -> pa.Table:
        """Decrypt; purpose is required. Without policy and table_name, uses the table's KeyShred metadata.

        Forgotten subjects' values become null (flagged in erased_column if given).
        """
    def write_table(
        self,
        data: Any,
        path: str | PathLike[str] | Any,
        policy: Policy,
        table_name: str,
        **kwargs: Any,
    ) -> None:
        """Encrypt and write Parquet (kwargs go to pyarrow.parquet.write_table)."""
    def read_table(
        self,
        path: str | PathLike[str] | Any,
        purpose: str | None = None,
        erased_column: str | None = None,
        policy: Policy | None = None,
        table_name: str | None = None,
        **kwargs: Any,
    ) -> pa.Table:
        """Read Parquet and decrypt; purpose is required (kwargs go to pyarrow.parquet.read_table)."""
    def forget(self, subject_id: SubjectId, reason: str) -> dict[str, Any]:
        """Destroy the subject's key; returns the erasure certificate."""
    def place_legal_hold(self, subject_id: SubjectId, hold_id: str, reason: str) -> bool:
        """Place hold hold_id (the matter's reference); forget refuses while any hold remains."""
    def release_legal_hold(
        self, subject_id: SubjectId, hold_id: str, reason: str
    ) -> dict[str, str] | None:
        """Release one hold; returns it, or None if the subject did not have it."""
    def place_legal_hold_many(
        self, subject_ids: Iterable[SubjectId], hold_id: str, reason: str
    ) -> dict[str, Any]:
        """Place one hold on many subjects; re-run to complete a partial run.

        Returns {"changed": int, "unchanged": int, "conflicts": [index], "failed": [(index, message)]}.
        """
    def release_legal_hold_many(
        self, subject_ids: Iterable[SubjectId], hold_id: str, reason: str
    ) -> dict[str, Any]:
        """Release one hold on many subjects; same result as place_legal_hold_many."""
    def legal_holds(self, subject_id: SubjectId) -> list[dict[str, str]]:
        """The subject's holds (hold_id, reason, actor, placed_at), sorted by hold_id."""
    def verify_audit(self) -> int: ...
    def audit_entries(self) -> list[dict[str, Any]]: ...
