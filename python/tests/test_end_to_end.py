# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
"""End to end: encrypt, write Parquet, forget a subject, read back erased."""

import json
import os
import re
import secrets

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

import keyshred

POLICY = """
version: 1
tables:
  customers:
    subject: customer_id
    encrypt: [email, phone]
"""


@pytest.fixture
def ks(tmp_path):
    return keyshred.Client.local(tmp_path / "keyshred", actor="pytest")


@pytest.fixture
def policy():
    return keyshred.Policy.from_yaml(POLICY)


def customers():
    """Synthetic test data only."""
    return pa.table(
        {
            "customer_id": pa.array([4711, 4712, 4711], pa.int64()),
            "email": ["ada@example.com", "bob@example.com", "ada@example.org"],
            "phone": ["+44 20 7946 0000", None, "+44 20 7946 0001"],
            "amount": [10.5, 20.0, 30.25],
        }
    )


def test_parquet_round_trip_and_forget(ks, policy, tmp_path):
    path = tmp_path / "customers.parquet"
    safe = ks.encrypt(customers(), policy, table_name="customers")
    assert safe.schema.field("email").type == pa.large_binary()
    assert safe.column("amount") == customers().column("amount")
    pq.write_table(safe, path)

    # The file holds no plaintext personal data, but keeps non-personal data.
    raw = path.read_bytes()
    assert b"ada@example" not in raw and b"7946" not in raw

    # Field metadata survives Parquet, so the original types come back.
    back = ks.decrypt(pq.read_table(path), policy, table_name="customers", purpose="pytest")
    assert back.equals(customers().cast(back.schema))
    assert back.schema.field("email").type == pa.string()

    cert = ks.forget(4711, reason="erasure request 2026-001")
    assert cert["format"] == "keyshred-erasure-certificate"
    assert cert["outcome"] == "key_destroyed"
    # Whole token only: a 64-digit hex hash may contain 4711 by chance.
    assert not re.search(r"\b4711\b", json.dumps(cert)), cert

    after = ks.decrypt(
        pq.read_table(path), policy, table_name="customers", purpose="pytest", erased_column="erased"
    )
    assert after.column("erased").to_pylist() == [True, False, True]
    assert after.column("email").to_pylist() == [None, "bob@example.com", None]
    assert after.column("phone").to_pylist() == [None, None, None]
    assert after.column("amount") == customers().column("amount")

    assert ks.forget(4711, reason="again")["outcome"] == "no_key_found"


def test_files_describe_themselves(ks, policy, tmp_path):
    path = tmp_path / "customers.parquet"
    ks.write_table(customers(), path, policy, table_name="customers")
    meta = pq.read_schema(path).metadata
    assert meta[b"keyshred.table"] == b"customers"
    assert meta[b"keyshred.subject"] == b"customer_id"

    # Plain pyarrow (an AI agent with no keys) sees ciphertext, clear amounts.
    row = pq.read_table(path).to_pylist()[0]
    assert row["customer_id"] == 4711 and row["amount"] == 10.5
    assert isinstance(row["email"], bytes) and b"ada" not in row["email"]

    # No policy needed to read it back.
    back = ks.read_table(path, purpose="support case 991")
    assert back.to_pylist()[0]["email"] == "ada@example.com"
    assert back.schema.metadata is None or b"keyshred.table" not in back.schema.metadata
    assert ks.decrypt(pq.read_table(path), purpose="pytest").equals(back)

    ks.forget(4711, reason="erasure request 2026-001")
    after = ks.read_table(path, purpose="pytest", erased_column="erased")
    assert after.column("erased").to_pylist() == [True, False, True]
    assert after.column("email").to_pylist() == [None, "bob@example.com", None]

    # pyarrow.parquet keyword arguments pass through.
    clear = ks.read_table(path, purpose="pytest", columns=["customer_id", "amount"])
    assert clear.column_names == ["customer_id", "amount"]
    actions = [e["action"] for e in ks.audit_entries()]
    assert actions == ["encrypt", "decrypt", "decrypt", "forget", "decrypt"]


def test_self_described_errors(ks, policy, tmp_path):
    path = tmp_path / "customers.parquet"
    ks.write_table(customers(), path, policy, table_name="customers")
    with pytest.raises(ValueError, match="purpose"):
        ks.read_table(path)
    with pytest.raises(ValueError):
        ks.read_table(path, purpose="")
    with pytest.raises(ValueError, match="both"):
        ks.read_table(path, purpose="pytest", policy=policy)
    # Metadata stripped by another tool: name the policy instead.
    bare = pq.read_table(path).replace_schema_metadata(None)
    with pytest.raises(keyshred.PolicyError, match="metadata"):
        ks.decrypt(bare, purpose="pytest")
    assert ks.decrypt(bare, policy, table_name="customers", purpose="pytest").num_rows == 3


def test_accepts_record_batches_and_readers(ks, policy):
    batch = customers().to_batches()[0]
    assert ks.encrypt(batch, policy, table_name="customers").num_rows == 3
    reader = pa.RecordBatchReader.from_batches(customers().schema, customers().to_batches())
    assert ks.encrypt(reader, policy, table_name="customers").num_rows == 3
    empty = customers().slice(0, 0)
    out = ks.encrypt(empty, policy, table_name="customers")
    assert out.num_rows == 0 and out.schema.field("email").type == pa.large_binary()


def test_subject_ids_from_python_match_columns(ks, policy):
    text_policy = keyshred.Policy.from_yaml(POLICY.replace("customers", "leads"))
    leads = customers().set_column(0, "customer_id", pa.array(["L-1", "L-2", "L-1"]))
    safe = ks.encrypt(leads, text_policy, table_name="leads")
    ks.forget("L-1", reason="erasure request")
    back = ks.decrypt(safe, text_policy, table_name="leads", purpose="pytest", erased_column="e")
    assert back.column("e").to_pylist() == [True, False, True]
    with pytest.raises(TypeError):
        ks.forget(True, reason="bool is not a subject id")


def test_legal_holds(ks, policy):
    ks.encrypt(customers(), policy, table_name="customers")
    assert ks.place_legal_hold(4711, "L-17", reason="litigation")
    assert ks.place_legal_hold(4711, "R-3", reason="regulator inquiry")
    assert not ks.place_legal_hold(4711, "R-3", reason="regulator inquiry")
    with pytest.raises(keyshred.LegalHoldError, match="different reason"):
        ks.place_legal_hold(4711, "R-3", reason="something else")
    with pytest.raises(ValueError):
        ks.place_legal_hold(4711, " bad id", reason="r")
    holds = ks.legal_holds(4711)
    assert [h["hold_id"] for h in holds] == ["L-17", "R-3"]
    assert holds[0]["reason"] == "litigation" and holds[0]["actor"] == "pytest"

    with pytest.raises(keyshred.LegalHoldError, match="L-17, R-3"):
        ks.forget(4711, reason="erasure request")
    released = ks.release_legal_hold(4711, "L-17", reason="case closed")
    assert released["reason"] == "litigation"
    assert ks.release_legal_hold(4711, "L-17", reason="again") is None
    with pytest.raises(keyshred.LegalHoldError, match="R-3"):
        ks.forget(4711, reason="erasure request")
    assert ks.release_legal_hold(4711, "R-3", reason="closed")
    assert ks.legal_holds(4711) == []
    assert ks.forget(4711, reason="erasure request")["outcome"] == "key_destroyed"
    refused = [e for e in ks.audit_entries() if e["action"] == "forget_refused"]
    assert refused[0]["hold_ids"] == ["L-17", "R-3"]


def test_bulk_legal_holds(ks):
    ks.place_legal_hold(5, "L-17", reason="something else")
    subjects = [1, 2, "3", b"4", 5, 2]
    report = ks.place_legal_hold_many(subjects, "L-17", reason="litigation")
    assert report == {"changed": 4, "unchanged": 1, "conflicts": [4], "failed": []}
    assert [h["hold_id"] for h in ks.legal_holds("3")] == ["L-17"]
    with pytest.raises(keyshred.LegalHoldError):
        ks.forget(1, reason="erasure request")
    released = ks.release_legal_hold_many(range(1, 5), "L-17", reason="settled")
    assert released["changed"] == 4
    assert ks.forget(1, reason="erasure request")["outcome"] == "no_key_found"
    with pytest.raises(TypeError):
        ks.place_legal_hold_many([1.5], "L-17", reason="r")
    with pytest.raises(ValueError):
        ks.place_legal_hold_many([1], "", reason="r")


def test_errors(ks, policy):
    safe = ks.encrypt(customers(), policy, table_name="customers")
    with pytest.raises(ValueError):
        ks.decrypt(safe, policy, table_name="customers", purpose="")
    other = keyshred.Policy.from_yaml(POLICY.replace("customers", "leads"))
    with pytest.raises(keyshred.IntegrityError):
        ks.decrypt(safe, other, table_name="leads", purpose="pytest")
    with pytest.raises(keyshred.PolicyError, match="PCI DSS 3.3.1"):
        keyshred.Policy.from_yaml(POLICY.replace("[email, phone]", "[email, cvv2]"))
    with pytest.raises(keyshred.PolicyError):
        ks.encrypt(customers(), policy, table_name="orders")
    assert issubclass(keyshred.IntegrityError, keyshred.KeyShredError)


def test_audit_log(ks, policy):
    safe = ks.encrypt(customers(), policy, table_name="customers")
    ks.decrypt(safe, policy, table_name="customers", purpose="fraud review F-3")
    ks.forget(4712, reason="erasure request 2026-002")
    actions = [e["action"] for e in ks.audit_entries()]
    assert actions == ["encrypt", "decrypt", "forget"]
    assert ks.verify_audit() == 3


def test_client_from_urls(tmp_path, policy):
    def open_client():
        return keyshred.Client(
            key_store=(tmp_path / "keys").as_uri(),
            audit=(tmp_path / "audit").as_uri(),
            kms=f"dev://{tmp_path / 'dev-master.key'}",
            actor="pytest",
            cache_ttl_seconds=0,
        )

    safe = open_client().encrypt(customers(), policy, table_name="customers")
    # A second client on the same store finds the same keys.
    other = open_client()
    back = other.decrypt(safe, policy, table_name="customers", purpose="pytest")
    assert back.equals(customers().cast(back.schema))
    other.forget(4711, reason="erasure request")
    after = open_client().decrypt(
        safe, policy, table_name="customers", purpose="pytest", erased_column="erased"
    )
    assert after.column("erased").to_pylist() == [True, False, True]

    with pytest.raises(keyshred.KeyShredError):
        keyshred.Client(
            key_store=(tmp_path / "keys").as_uri(),
            audit=(tmp_path / "keys").as_uri(),
            kms=f"dev://{tmp_path / 'dev-master.key'}",
            actor="pytest",
        )
    with pytest.raises(keyshred.KeyShredError):
        keyshred.Client(key_store="memory://k", audit="memory://a", kms="dev://relative.key", actor="a")


@pytest.mark.skipif(
    "KEYSHRED_TEST_S3_URL" not in os.environ, reason="object-storage test environment not set"
)
def test_client_on_s3_and_aws_kms(policy):
    run = secrets.token_hex(8)
    ks = keyshred.Client(
        key_store=f"{os.environ['KEYSHRED_TEST_S3_URL']}/py-{run}",
        audit=f"{os.environ['KEYSHRED_TEST_S3_AUDIT_URL']}/py-{run}",
        kms=f"aws-kms://{os.environ['KEYSHRED_TEST_AWS_KMS_KEY']}",
        actor="pytest",
    )
    safe = ks.encrypt(customers(), policy, table_name="customers")
    assert ks.forget(4711, reason="erasure request")["outcome"] == "key_destroyed"
    after = ks.decrypt(safe, policy, table_name="customers", purpose="pytest", erased_column="e")
    assert after.column("e").to_pylist() == [True, False, True]
    assert ks.verify_audit() == 3
