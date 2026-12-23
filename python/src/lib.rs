// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! Python bindings for the KeyShred SDK, exposed as `keyshred._keyshred` and
//! re-exported by the `keyshred` Python package.
//!
//! Arrow data crosses the boundary through the Arrow PyCapsule interface, so
//! any pyarrow, Polars or DuckDB object that exports Arrow data is accepted.
//! Results are returned as `pyarrow.Table`. The async SDK runs on a small
//! Tokio runtime owned by each client, with the GIL released.

#![forbid(unsafe_code)]

use arrow_array::{BooleanArray, RecordBatch};
use arrow_schema::{Field, Schema, SchemaRef};
use keyshred::{Client as SdkClient, Error as SdkError, Policy as SdkPolicy};
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyInt, PyString};
use pyo3_arrow::input::AnyRecordBatch;
use pyo3_arrow::PyTable;
use std::sync::Arc;
use tokio::runtime::Runtime;

create_exception!(
    _keyshred,
    KeyShredError,
    PyException,
    "Base class for KeyShred errors."
);
create_exception!(
    _keyshred,
    PolicyError,
    KeyShredError,
    "The policy is invalid, or the data does not match it."
);
create_exception!(
    _keyshred,
    IntegrityError,
    KeyShredError,
    "A value failed authentication: it was moved from another table, column or row, or altered."
);
create_exception!(
    _keyshred,
    LegalHoldError,
    KeyShredError,
    "The subject is on legal hold, so it cannot be forgotten."
);

fn to_py(err: SdkError) -> PyErr {
    let msg = err.to_string();
    match err {
        SdkError::Policy(_) | SdkError::Schema(_) | SdkError::NullSubject { .. } => {
            PolicyError::new_err(msg)
        }
        SdkError::Integrity { .. } | SdkError::AuditIntegrity(_) => IntegrityError::new_err(msg),
        SdkError::OnLegalHold { .. } | SdkError::HoldConflict { .. } => {
            LegalHoldError::new_err(msg)
        }
        SdkError::InvalidHold(_) => PyValueError::new_err(msg),
        SdkError::PurposeRequired | SdkError::ReasonRequired => PyValueError::new_err(msg),
        _ => KeyShredError::new_err(msg),
    }
}

/// Canonical subject id bytes from a Python value: `str` as UTF-8, `bytes`
/// as-is, `int` as decimal digits (the same rule as integer subject columns).
fn subject_bytes(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(
            "subject id must be str, int or bytes, not bool",
        ));
    }
    if let Ok(s) = value.cast::<PyString>() {
        return Ok(s.to_str()?.as_bytes().to_vec());
    }
    if let Ok(b) = value.cast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if value.is_instance_of::<PyInt>() {
        return Ok(value.str()?.to_str()?.as_bytes().to_vec());
    }
    Err(PyTypeError::new_err("subject id must be str, int or bytes"))
}

/// A KeyShred policy: which column identifies the subject and which columns
/// to encrypt, per table.
#[pyclass(frozen, module = "keyshred")]
struct Policy {
    inner: SdkPolicy,
}

#[pymethods]
impl Policy {
    /// Parse and validate a policy from YAML text.
    #[staticmethod]
    fn from_yaml(text: &str) -> PyResult<Self> {
        Ok(Policy {
            inner: SdkPolicy::from_yaml(text).map_err(to_py)?,
        })
    }

    /// Read, parse and validate a policy file.
    #[staticmethod]
    fn from_yaml_file(path: std::path::PathBuf) -> PyResult<Self> {
        Ok(Policy {
            inner: SdkPolicy::from_yaml_file(path).map_err(to_py)?,
        })
    }

    /// Names of the tables in the policy.
    #[getter]
    fn table_names(&self) -> Vec<String> {
        self.inner.table_names().map(String::from).collect()
    }

    fn __repr__(&self) -> String {
        format!("Policy(tables={:?})", self.table_names())
    }
}

/// Encrypts, decrypts and forgets, with a key store and an audit log.
#[pyclass(frozen, module = "keyshred")]
struct Client {
    inner: Arc<SdkClient>,
    runtime: Runtime,
}

fn runtime() -> PyResult<Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("keyshred")
        // Cloud SDKs (object storage, KMS) need timers and I/O.
        .enable_all()
        .build()
        .map_err(|e| KeyShredError::new_err(format!("cannot start runtime: {e}")))
}

/// Apply `f` to every batch; with no batches, to an empty batch, so the
/// result still has the transformed schema.
fn map_batches(
    batches: Vec<RecordBatch>,
    schema: SchemaRef,
    mut f: impl FnMut(&RecordBatch) -> Result<RecordBatch, SdkError>,
) -> Result<(Vec<RecordBatch>, SchemaRef), SdkError> {
    if batches.is_empty() {
        let out = f(&RecordBatch::new_empty(schema))?;
        let schema = out.schema();
        return Ok((vec![], schema));
    }
    let out: Vec<RecordBatch> = batches.iter().map(&mut f).collect::<Result<_, _>>()?;
    let schema = out[0].schema();
    Ok((out, schema))
}

#[pymethods]
impl Client {
    /// Open a client. `key_store` and `audit` are locations such as
    /// `s3://bucket/prefix`, `gs://...`, `az://...` or `file:///path` (they
    /// must differ); `kms` is `aws-kms://<key ARN>` or `dev:///path/to/key`
    /// (development only). Cloud credentials come from the environment.
    #[new]
    #[pyo3(signature = (key_store, audit, kms, actor, cache_ttl_seconds = 60.0, allow_unverified_versioning = false))]
    fn new(
        py: Python<'_>,
        key_store: String,
        audit: String,
        kms: String,
        actor: String,
        cache_ttl_seconds: f64,
        allow_unverified_versioning: bool,
    ) -> PyResult<Self> {
        if !(cache_ttl_seconds.is_finite() && cache_ttl_seconds >= 0.0) {
            return Err(PyValueError::new_err(
                "cache_ttl_seconds must be zero or positive",
            ));
        }
        let mut config = keyshred::ClientConfig::new(key_store, audit, kms, actor);
        config.cache_ttl = std::time::Duration::from_secs_f64(cache_ttl_seconds);
        config.allow_unverified_versioning = allow_unverified_versioning;
        let runtime = runtime()?;
        let inner = py
            .detach(|| runtime.block_on(SdkClient::open(config)))
            .map_err(to_py)?;
        Ok(Client {
            inner: Arc::new(inner),
            runtime,
        })
    }

    /// A local **development** client: key store, audit log and an
    /// unencrypted development master key, all under `path`.
    #[staticmethod]
    #[pyo3(signature = (path, actor))]
    fn local(py: Python<'_>, path: std::path::PathBuf, actor: String) -> PyResult<Self> {
        let runtime = runtime()?;
        let inner = py
            .detach(|| runtime.block_on(SdkClient::local(&path, actor)))
            .map_err(to_py)?;
        Ok(Client {
            inner: Arc::new(inner),
            runtime,
        })
    }

    /// Encrypt the policy's columns for `table_name`. Accepts any Arrow table,
    /// record batch or stream (pyarrow, Polars, DuckDB); returns a
    /// `pyarrow.Table`.
    #[pyo3(signature = (data, policy, table_name))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        data: AnyRecordBatch,
        policy: &Policy,
        table_name: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (batches, schema) = data.into_table()?.into_inner();
        let (out, schema) = py
            .detach(|| {
                map_batches(batches, schema, |b| {
                    self.runtime
                        .block_on(self.inner.encrypt(b, &policy.inner, table_name))
                })
            })
            .map_err(to_py)?;
        PyTable::try_new(out, schema)?.into_pyarrow(py)
    }

    /// Decrypt a table encrypted by `encrypt`. `purpose` (why plaintext is
    /// needed) is required and written to the audit log. Without `policy` and
    /// `table_name`, the table name, subject column and encrypted columns come
    /// from the schema metadata that `encrypt` wrote (kept in Parquet files);
    /// give both if a tool dropped that metadata. Values of forgotten subjects
    /// become null; pass `erased_column` to add a boolean column that marks
    /// those rows. Returns a `pyarrow.Table`.
    #[pyo3(signature = (data, policy = None, table_name = None, purpose = None, erased_column = None))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        data: AnyRecordBatch,
        policy: Option<&Policy>,
        table_name: Option<&str>,
        purpose: Option<&str>,
        erased_column: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.decrypt_any(py, data, policy, table_name, purpose, erased_column)
    }

    /// Encrypt `data` like `encrypt` and write it to a Parquet file with
    /// `pyarrow.parquet.write_table`; extra keyword arguments are passed to
    /// it. The file records which table and subject column it belongs to, so
    /// `read_table` needs no policy.
    #[pyo3(signature = (data, path, policy, table_name, **kwargs))]
    fn write_table<'py>(
        &self,
        py: Python<'py>,
        data: AnyRecordBatch,
        path: &Bound<'py, PyAny>,
        policy: &Policy,
        table_name: &str,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<()> {
        let table = self.encrypt(py, data, policy, table_name)?;
        py.import("pyarrow.parquet")?
            .call_method("write_table", (table, path), kwargs)?;
        Ok(())
    }

    /// Read a Parquet file with `pyarrow.parquet.read_table` and decrypt it
    /// like `decrypt`. `purpose` is required and written to the audit log.
    /// Extra keyword arguments (for example `columns` or `filesystem`) are
    /// passed to `pyarrow.parquet.read_table`; `columns` must include the
    /// subject column if any encrypted column is read.
    #[pyo3(signature = (path, purpose = None, erased_column = None, policy = None, table_name = None, **kwargs))]
    // Each argument is a parameter of the Python method.
    #[allow(clippy::too_many_arguments)]
    fn read_table<'py>(
        &self,
        py: Python<'py>,
        path: &Bound<'py, PyAny>,
        purpose: Option<&str>,
        erased_column: Option<String>,
        policy: Option<&Policy>,
        table_name: Option<&str>,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Check arguments before touching the file.
        check_decrypt_args(policy, table_name, purpose)?;
        let table = py
            .import("pyarrow.parquet")?
            .call_method("read_table", (path,), kwargs)?;
        self.decrypt_any(
            py,
            table.extract()?,
            policy,
            table_name,
            purpose,
            erased_column,
        )
    }

    /// Erase a subject: check for a legal hold, destroy the key, write an
    /// audit entry and return the erasure certificate as a dict.
    /// `subject_id` is a str, int or bytes, as in the subject column.
    #[pyo3(signature = (subject_id, reason))]
    fn forget<'py>(
        &self,
        py: Python<'py>,
        subject_id: &Bound<'py, PyAny>,
        reason: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let subject = subject_bytes(subject_id)?;
        let cert = py
            .detach(|| self.runtime.block_on(self.inner.forget(&subject, reason)))
            .map_err(to_py)?;
        py.import("json")?.call_method1("loads", (cert.to_json(),))
    }

    /// Place legal hold `hold_id` (the legal matter's reference, such as
    /// "L-17") on a subject. `forget` refuses the subject while it has any
    /// hold; each hold is released separately. Returns False if the subject
    /// already had this hold with the same reason; a different reason raises
    /// LegalHoldError. Hold ids and reasons are logged: no personal data.
    #[pyo3(signature = (subject_id, hold_id, reason))]
    fn place_legal_hold(
        &self,
        py: Python<'_>,
        subject_id: &Bound<'_, PyAny>,
        hold_id: &str,
        reason: &str,
    ) -> PyResult<bool> {
        let subject = subject_bytes(subject_id)?;
        py.detach(|| {
            self.runtime
                .block_on(self.inner.place_legal_hold(&subject, hold_id, reason))
        })
        .map_err(to_py)
    }

    /// Release legal hold `hold_id` on a subject; other holds stay. Returns
    /// the released hold as a dict, or None if the subject did not have it.
    #[pyo3(signature = (subject_id, hold_id, reason))]
    fn release_legal_hold<'py>(
        &self,
        py: Python<'py>,
        subject_id: &Bound<'py, PyAny>,
        hold_id: &str,
        reason: &str,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        let subject = subject_bytes(subject_id)?;
        let released = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.release_legal_hold(&subject, hold_id, reason))
            })
            .map_err(to_py)?;
        released.map(|h| hold_dict(py, &h)).transpose()
    }

    /// Place legal hold `hold_id` on many subjects (an iterable of str, int or
    /// bytes). Each subject succeeds or fails on its own; calling again with
    /// the same arguments completes a partial run. Returns a dict with counts
    /// "changed" and "unchanged", "conflicts" (indexes of subjects that have
    /// the hold id with another reason) and "failed" (list of (index,
    /// message)).
    #[pyo3(signature = (subject_ids, hold_id, reason))]
    fn place_legal_hold_many<'py>(
        &self,
        py: Python<'py>,
        subject_ids: &Bound<'py, PyAny>,
        hold_id: &str,
        reason: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.bulk_hold(py, subject_ids, hold_id, reason, true)
    }

    /// Release legal hold `hold_id` on many subjects; other holds stay. Same
    /// result as `place_legal_hold_many` ("unchanged": did not have it).
    #[pyo3(signature = (subject_ids, hold_id, reason))]
    fn release_legal_hold_many<'py>(
        &self,
        py: Python<'py>,
        subject_ids: &Bound<'py, PyAny>,
        hold_id: &str,
        reason: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.bulk_hold(py, subject_ids, hold_id, reason, false)
    }

    /// A subject's legal holds, sorted by hold id, as dicts with hold_id,
    /// reason, actor and placed_at (empty if none).
    #[pyo3(signature = (subject_id))]
    fn legal_holds<'py>(
        &self,
        py: Python<'py>,
        subject_id: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let subject = subject_bytes(subject_id)?;
        let holds = py
            .detach(|| self.runtime.block_on(self.inner.legal_holds(&subject)))
            .map_err(to_py)?;
        holds.iter().map(|h| hold_dict(py, h)).collect()
    }

    /// Check the audit log's hash chain; returns the number of entries.
    fn verify_audit(&self, py: Python<'_>) -> PyResult<u64> {
        py.detach(|| self.runtime.block_on(self.inner.audit().verify()))
            .map_err(to_py)
    }

    /// All audit-log entries, oldest first, as dicts.
    fn audit_entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let entries = py
            .detach(|| self.runtime.block_on(self.inner.audit().entries()))
            .map_err(to_py)?;
        let json =
            serde_json::to_string(&entries).map_err(|e| KeyShredError::new_err(e.to_string()))?;
        py.import("json")?.call_method1("loads", (json,))
    }
}

impl Client {
    fn bulk_hold<'py>(
        &self,
        py: Python<'py>,
        subject_ids: &Bound<'py, PyAny>,
        hold_id: &str,
        reason: &str,
        place: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        let subjects: Vec<Vec<u8>> = subject_ids
            .try_iter()?
            .map(|item| subject_bytes(&item?))
            .collect::<PyResult<_>>()?;
        let refs: Vec<&[u8]> = subjects.iter().map(Vec::as_slice).collect();
        let report = py
            .detach(|| {
                self.runtime.block_on(async {
                    if place {
                        self.inner
                            .place_legal_hold_many(&refs, hold_id, reason)
                            .await
                    } else {
                        self.inner
                            .release_legal_hold_many(&refs, hold_id, reason)
                            .await
                    }
                })
            })
            .map_err(to_py)?;
        let (mut changed, mut unchanged) = (0usize, 0usize);
        let (mut conflicts, mut failed) = (Vec::new(), Vec::new());
        for (i, o) in report.outcomes.iter().enumerate() {
            match o {
                keyshred::HoldOutcome::Changed => changed += 1,
                keyshred::HoldOutcome::Unchanged => unchanged += 1,
                keyshred::HoldOutcome::Conflict => conflicts.push(i),
                keyshred::HoldOutcome::Failed(m) => failed.push((i, m.clone())),
            }
        }
        let d = PyDict::new(py);
        d.set_item("changed", changed)?;
        d.set_item("unchanged", unchanged)?;
        d.set_item("conflicts", conflicts)?;
        d.set_item("failed", failed)?;
        Ok(d)
    }

    fn decrypt_any<'py>(
        &self,
        py: Python<'py>,
        data: AnyRecordBatch,
        policy: Option<&Policy>,
        table_name: Option<&str>,
        purpose: Option<&str>,
        erased_column: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let purpose = check_decrypt_args(policy, table_name, purpose)?;
        let target = policy.map(|p| &p.inner).zip(table_name);
        let (batches, schema) = data.into_table()?.into_inner();
        let (out, schema) = py
            .detach(|| {
                map_batches(batches, schema, |b| {
                    let d = self.runtime.block_on(async {
                        match target {
                            Some((policy, table)) => {
                                self.inner.decrypt(b, policy, table, purpose).await
                            }
                            None => self.inner.decrypt_from_metadata(b, purpose).await,
                        }
                    })?;
                    match &erased_column {
                        None => Ok(d.batch),
                        Some(name) => with_column(&d.batch, name, d.erased),
                    }
                })
            })
            .map_err(to_py)?;
        PyTable::try_new(out, schema)?.into_pyarrow(py)
    }
}

/// `policy` and `table_name` come together or not at all; `purpose` is
/// required.
fn check_decrypt_args<'a>(
    policy: Option<&Policy>,
    table_name: Option<&str>,
    purpose: Option<&'a str>,
) -> PyResult<&'a str> {
    if policy.is_some() != table_name.is_some() {
        return Err(PyValueError::new_err(
            "give both policy and table_name, or neither to use the table's KeyShred metadata",
        ));
    }
    purpose.ok_or_else(|| to_py(SdkError::PurposeRequired))
}

fn hold_dict<'py>(py: Python<'py>, h: &keyshred::LegalHold) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("hold_id", &h.hold_id)?;
    d.set_item("reason", &h.reason)?;
    d.set_item("actor", &h.actor)?;
    d.set_item("placed_at", &h.placed_at)?;
    Ok(d)
}

/// `batch` with a boolean column appended.
fn with_column(
    batch: &RecordBatch,
    name: &str,
    values: BooleanArray,
) -> Result<RecordBatch, SdkError> {
    let schema = batch.schema();
    if schema.column_with_name(name).is_some() {
        return Err(SdkError::Schema(format!("column '{name}' already exists")));
    }
    let mut fields: Vec<Field> = schema.fields().iter().map(|f| f.as_ref().clone()).collect();
    fields.push(Field::new(name, arrow_schema::DataType::Boolean, false));
    let mut columns = batch.columns().to_vec();
    columns.push(Arc::new(values));
    Ok(RecordBatch::try_new(
        Arc::new(Schema::new_with_metadata(fields, schema.metadata().clone())),
        columns,
    )?)
}

/// Native module behind the `keyshred` Python package.
#[pymodule]
fn _keyshred(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<Client>()?;
    m.add_class::<Policy>()?;
    let py = m.py();
    m.add("KeyShredError", py.get_type::<KeyShredError>())?;
    m.add("PolicyError", py.get_type::<PolicyError>())?;
    m.add("IntegrityError", py.get_type::<IntegrityError>())?;
    m.add("LegalHoldError", py.get_type::<LegalHoldError>())?;
    Ok(())
}
