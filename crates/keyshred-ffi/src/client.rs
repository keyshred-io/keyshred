// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! SDK-level C interface: a client handle over the async SDK, with blocking
//! batch encrypt and decrypt for one column, forget and legal holds.
//!
//! Each client owns a small Tokio runtime. Calls block the calling thread
//! until the SDK finishes, so they must not be made from inside a Tokio
//! runtime. A client is thread-safe: many threads may use one handle at once.
//! Failures set a per-thread message, read with `ks_last_error`.

use crate::{guarded, slice, KS_ERR_AUTHENTICATION_FAILED, KS_ERR_INTERNAL};
use crate::{KS_ERR_INVALID_ARGUMENT, KS_ERR_RNG, KS_OK};
use arrow_array::ffi::{from_ffi, FFI_ArrowArray, FFI_ArrowSchema};
use arrow_array::{Array, ArrayRef, BinaryArray, LargeBinaryArray, RecordBatch, StructArray};
use arrow_schema::{DataType, Field, Schema};
use sdk::{Client, ClientConfig, Error, Policy, TablePolicy};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{c_char, CStr, CString};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use zeroize::Zeroize;

/// The subject is on legal hold, so it was not forgotten.
pub const KS_ERR_LEGAL_HOLD: i32 = 8;
/// The configuration, table or column name is invalid.
pub const KS_ERR_CONFIG: i32 = 9;
/// The key store, KMS or audit log failed (including missing permissions).
pub const KS_ERR_KEY_ACCESS: i32 = 10;
/// A bulk legal-hold call changed some subjects, but others conflict or
/// failed; see the per-subject outcomes.
pub const KS_ERR_PARTIAL: i32 = 11;

/// Bulk legal-hold outcome: the hold was placed or released.
pub const KS_HOLD_CHANGED: i32 = 0;
/// Bulk legal-hold outcome: nothing to do (already held, or not held).
pub const KS_HOLD_UNCHANGED: i32 = 1;
/// Bulk legal-hold outcome: the subject has this hold id with another reason.
pub const KS_HOLD_CONFLICT: i32 = 2;
/// Bulk legal-hold outcome: storage failed for this subject; retry.
pub const KS_HOLD_FAILED: i32 = 3;

/// Name of the subject column in the internal one-column batches. Starts
/// with a NUL byte, so it cannot clash with a real column name.
const SUBJECT_COLUMN: &str = "\0keyshred.subject";

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_error(message: &str) {
    let text = CString::new(message.replace('\0', " ")).unwrap_or_default();
    LAST_ERROR.with(|e| *e.borrow_mut() = text);
}

/// Record an SDK error and return its status code. SDK messages never
/// contain plaintext, keys or subject ids.
fn fail(err: Error) -> i32 {
    set_error(&err.to_string());
    match err {
        Error::Integrity { .. } | Error::AuditIntegrity(_) => KS_ERR_AUTHENTICATION_FAILED,
        Error::OnLegalHold { .. } | Error::HoldConflict { .. } => KS_ERR_LEGAL_HOLD,
        Error::InvalidHold(_) => KS_ERR_INVALID_ARGUMENT,
        Error::PurposeRequired | Error::ReasonRequired | Error::NullSubject { .. } => {
            KS_ERR_INVALID_ARGUMENT
        }
        Error::Config(_) | Error::Policy(_) | Error::Schema(_) => KS_ERR_CONFIG,
        Error::Store(_) | Error::Kms(_) | Error::Audit(_) => KS_ERR_KEY_ACCESS,
        Error::Format(e) => crate::code(&e),
        Error::Rng => KS_ERR_RNG,
        Error::Arrow(_) | Error::Internal(_) => KS_ERR_INTERNAL,
    }
}

fn invalid(message: &str) -> i32 {
    set_error(message);
    KS_ERR_INVALID_ARGUMENT
}

/// The message of the last failed call on this thread, or an empty string.
/// Valid until the next KeyShred call on the same thread.
#[no_mangle]
pub extern "C" fn ks_last_error() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// A client handle. Field order matters: the client is dropped before the
/// runtime its connections belong to.
pub struct KsClient {
    client: Client,
    runtime: Runtime,
}

/// Configuration for `ks_client_open`. Strings are NUL-terminated.
#[repr(C)]
pub struct KsClientConfig {
    pub key_store: *const c_char,
    pub audit: *const c_char,
    pub kms: *const c_char,
    pub actor: *const c_char,
    /// Shard cache lifetime in seconds; negative for the default.
    pub cache_ttl_seconds: i64,
    /// Non-zero to accept stores whose versioning cannot be checked (GCS).
    pub allow_unverified_versioning: i32,
}

/// A (pointer, length) byte string.
#[repr(C)]
pub struct KsBytes {
    pub data: *const u8,
    pub len: usize,
}

/// The values produced by a batch call, owned by the library.
pub struct KsResult {
    data: Vec<u8>,
    offsets: Vec<usize>,
    erased: Vec<u8>,
}

impl Drop for KsResult {
    fn drop(&mut self) {
        // Decrypted values are plaintext.
        self.data.zeroize();
    }
}

fn runtime() -> Result<Runtime, i32> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("keyshred")
        // Cloud SDKs (object storage, KMS) need timers and I/O.
        .enable_all()
        .build()
        .map_err(|e| {
            set_error(&format!("cannot start runtime: {e}"));
            KS_ERR_INTERNAL
        })
}

/// Borrow a NUL-terminated string as UTF-8.
///
/// # Safety
/// `ptr` must be null or point to a NUL-terminated string.
unsafe fn c_str<'a>(ptr: *const c_char, what: &str) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(invalid(&format!("{what} is required")));
    }
    // SAFETY: non-null and NUL-terminated per the caller's contract.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| invalid(&format!("{what} is not valid UTF-8")))
}

/// Borrow a (pointer, length) string as UTF-8.
///
/// # Safety
/// The pair must describe readable memory.
unsafe fn text<'a>(ptr: *const u8, len: usize, what: &str) -> Result<&'a str, i32> {
    // SAFETY: forwarded from this function's contract.
    let bytes = unsafe { slice(ptr, len) }.ok_or_else(|| invalid(&format!("{what} is null")))?;
    std::str::from_utf8(bytes).map_err(|_| invalid(&format!("{what} is not valid UTF-8")))
}

/// Borrow `n` byte strings as one Arrow binary array.
///
/// # Safety
/// `items` must point to `n` `KsBytes`, each describing readable memory.
unsafe fn binary(items: *const KsBytes, n: usize, what: &str) -> Result<ArrayRef, i32> {
    if n == 0 {
        return Ok(Arc::new(BinaryArray::from_iter_values(std::iter::empty::<
            &[u8],
        >())));
    }
    if items.is_null() {
        return Err(invalid(&format!("{what} is null")));
    }
    // SAFETY: `items` points to `n` entries per the contract.
    let items = unsafe { std::slice::from_raw_parts(items, n) };
    let mut values = Vec::with_capacity(n);
    for item in items {
        // SAFETY: each entry describes readable memory per the contract.
        values.push(
            unsafe { slice(item.data, item.len) }
                .ok_or_else(|| invalid(&format!("{what} is null")))?,
        );
    }
    Ok(Arc::new(BinaryArray::from_iter_values(values)))
}

fn store_out<T>(value: T, out: *mut *mut T) -> i32 {
    // SAFETY: `out` was checked non-null by the caller of this helper.
    unsafe { *out = Box::into_raw(Box::new(value)) };
    KS_OK
}

/// A one-column batch (subject, column) and a policy that encrypts `column`.
fn one_column(
    table: &str,
    column: &str,
    subjects: ArrayRef,
    values: ArrayRef,
) -> Result<(RecordBatch, Policy), Error> {
    let schema = Schema::new(vec![
        Field::new(SUBJECT_COLUMN, DataType::Binary, false),
        Field::new(column, values.data_type().clone(), true),
    ]);
    let batch = RecordBatch::try_new(Arc::new(schema), vec![subjects, values])?;
    let mut tables = BTreeMap::new();
    tables.insert(
        table.to_string(),
        TablePolicy {
            subject: SUBJECT_COLUMN.into(),
            encrypt: vec![column.into()],
            not_sensitive_authentication_data: Vec::new(),
        },
    );
    Ok((batch, Policy::from_tables(tables)?))
}

/// Copy a binary column into a result, with per-row erased flags.
fn collect(array: &dyn Array, erased: Vec<u8>) -> Result<KsResult, Error> {
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(array.len() + 1);
    offsets.push(0);
    let mut push = |v: Option<&[u8]>| {
        if let Some(v) = v {
            data.extend_from_slice(v);
        }
        offsets.push(data.len());
    };
    if let Some(a) = array.as_any().downcast_ref::<BinaryArray>() {
        a.iter().for_each(&mut push);
    } else if let Some(a) = array.as_any().downcast_ref::<LargeBinaryArray>() {
        a.iter().for_each(&mut push);
    } else {
        return Err(Error::Internal("unexpected result column type"));
    }
    Ok(KsResult {
        data,
        offsets,
        erased,
    })
}

/// Read a `KsClientConfig` into the SDK's configuration.
///
/// # Safety
/// `config` must be null or point to a valid `KsClientConfig` whose strings
/// are null or NUL-terminated.
unsafe fn client_config(config: *const KsClientConfig) -> Result<ClientConfig, i32> {
    if config.is_null() {
        return Err(invalid("config is required"));
    }
    // SAFETY: non-null and valid per the contract.
    let c = unsafe { &*config };
    // SAFETY: the strings are NUL-terminated per the contract.
    let (key_store, audit, kms, actor) = unsafe {
        (
            c_str(c.key_store, "key_store")?,
            c_str(c.audit, "audit")?,
            c_str(c.kms, "kms")?,
            c_str(c.actor, "actor")?,
        )
    };
    let mut cfg = ClientConfig::new(key_store, audit, kms, actor);
    if c.cache_ttl_seconds >= 0 {
        cfg.cache_ttl = Duration::from_secs(c.cache_ttl_seconds as u64);
    }
    cfg.allow_unverified_versioning = c.allow_unverified_versioning != 0;
    Ok(cfg)
}

/// Open a client from URLs (see the SDK's `ClientConfig`). On success
/// `*out` holds a handle to free with `ks_client_free`.
///
/// # Safety
/// `config` must point to a valid `KsClientConfig` and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn ks_client_open(
    config: *const KsClientConfig,
    out: *mut *mut KsClient,
) -> i32 {
    guarded(|| {
        if out.is_null() {
            return invalid("out is required");
        }
        // SAFETY: forwarded from this function's contract.
        let cfg = match unsafe { client_config(config) } {
            Ok(c) => c,
            Err(rc) => return rc,
        };
        let runtime = match runtime() {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        match runtime.block_on(Client::open(cfg)) {
            Ok(client) => store_out(KsClient { client, runtime }, out),
            Err(e) => fail(e),
        }
    })
}

/// Open a client whose key store and audit log must already exist (made by
/// `ks_client_init` or `keyshred init`). Nothing is created, not even a
/// development key file, so a mistyped location fails instead of starting
/// an empty store: use this for `ks_forget`, where an empty store would
/// certify that no key was found. On success `*out` holds a handle to free
/// with `ks_client_free`.
///
/// # Safety
/// `config` must point to a valid `KsClientConfig` and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn ks_client_open_existing(
    config: *const KsClientConfig,
    out: *mut *mut KsClient,
) -> i32 {
    guarded(|| {
        if out.is_null() {
            return invalid("out is required");
        }
        // SAFETY: forwarded from this function's contract.
        let cfg = match unsafe { client_config(config) } {
            Ok(c) => c,
            Err(rc) => return rc,
        };
        let runtime = match runtime() {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        match runtime.block_on(Client::open_existing(cfg)) {
            Ok(client) => store_out(KsClient { client, runtime }, out),
            Err(e) => fail(e),
        }
    })
}

/// What `ks_client_init` found and did.
#[repr(C)]
pub struct KsInitReport {
    /// 1 if the key store was created now, 0 if it already existed.
    pub key_store_created: i32,
    /// 1 if the audit log was created now, 0 if it already existed.
    pub audit_created: i32,
    /// Number of shards in the key store (fixed when it was created).
    pub shard_count: u32,
}

/// Create the key store and audit log where they do not exist, check the key
/// store's storage (versioning must be off, also for an existing store) and
/// the KMS. Safe to run again. `*report`, if not null, receives what was
/// found; `*out`, if not null, receives a client handle to free with
/// `ks_client_free` (pass null to only initialise).
///
/// # Safety
/// `config` must point to a valid `KsClientConfig`; `out` and `report` must
/// each be null or writable.
#[no_mangle]
pub unsafe extern "C" fn ks_client_init(
    config: *const KsClientConfig,
    out: *mut *mut KsClient,
    report: *mut KsInitReport,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded from this function's contract.
        let cfg = match unsafe { client_config(config) } {
            Ok(c) => c,
            Err(rc) => return rc,
        };
        let runtime = match runtime() {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let (client, found) = match runtime.block_on(Client::init(cfg)) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        if !report.is_null() {
            // SAFETY: non-null and writable per the contract.
            unsafe {
                *report = KsInitReport {
                    key_store_created: i32::from(found.key_store_created),
                    audit_created: i32::from(found.audit_created),
                    shard_count: found.shard_count,
                };
            }
        }
        if out.is_null() {
            // Close the client before its runtime (field order in KsClient).
            drop(client);
            return KS_OK;
        }
        store_out(KsClient { client, runtime }, out)
    })
}

/// Open a local development client in `dir` (key store, audit log and an
/// unencrypted development master key). **Development only.**
///
/// # Safety
/// `dir` and `actor` must be NUL-terminated strings and `out` writable.
#[no_mangle]
pub unsafe extern "C" fn ks_client_open_local(
    dir: *const c_char,
    actor: *const c_char,
    out: *mut *mut KsClient,
) -> i32 {
    guarded(|| {
        if out.is_null() {
            return invalid("out is required");
        }
        // SAFETY: NUL-terminated per the contract.
        let (dir, actor) = match unsafe { (c_str(dir, "dir"), c_str(actor, "actor")) } {
            (Ok(d), Ok(a)) => (d, a),
            (Err(rc), _) | (_, Err(rc)) => return rc,
        };
        let runtime = match runtime() {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        match runtime.block_on(Client::local(dir, actor)) {
            Ok(client) => store_out(KsClient { client, runtime }, out),
            Err(e) => fail(e),
        }
    })
}

/// Close a client. Null is ignored. No other thread may be using it.
///
/// # Safety
/// `client` must be null or a handle from `ks_client_open*` not yet freed.
#[no_mangle]
pub unsafe extern "C" fn ks_client_free(client: *mut KsClient) {
    if client.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: created by Box::into_raw in ks_client_open*, freed once.
        drop(unsafe { Box::from_raw(client) });
    }));
}

/// Encrypt `n` values of one column. `subjects[i]` is row i's subject id
/// (UTF-8 for text, decimal digits for integers, raw bytes for binary ids).
/// Every row's key is fetched or created in one call. On success `*out`
/// holds `n` ciphertexts; free it with `ks_result_free`.
///
/// # Safety
/// `client` must be a live handle; `table`/`column` (pointer, length) pairs
/// readable; `subjects` and `values` must point to `n` entries each; `out`
/// writable.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn ks_encrypt_batch(
    client: *const KsClient,
    table: *const u8,
    table_len: usize,
    column: *const u8,
    column_len: usize,
    subjects: *const KsBytes,
    values: *const KsBytes,
    n: usize,
    out: *mut *mut KsResult,
) -> i32 {
    guarded(|| {
        if client.is_null() || out.is_null() {
            return invalid("client and out are required");
        }
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        // SAFETY: forwarded from this function's contract.
        let args = unsafe {
            (|| {
                Ok::<_, i32>((
                    text(table, table_len, "table")?,
                    text(column, column_len, "column")?,
                    binary(subjects, n, "subject id")?,
                    binary(values, n, "value")?,
                ))
            })()
        };
        let (table, column, subjects, values) = match args {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let run = || -> Result<KsResult, Error> {
            let (batch, policy) = one_column(table, column, subjects, values)?;
            let enc = c
                .runtime
                .block_on(c.client.encrypt(&batch, &policy, table))?;
            let col = enc
                .column_by_name(column)
                .ok_or(Error::Internal("encrypted column missing"))?;
            collect(col.as_ref(), Vec::new())
        };
        match run() {
            Ok(r) => store_out(r, out),
            Err(e) => fail(e),
        }
    })
}

/// Decrypt `n` ciphertexts of one column. `purpose` (non-empty) is written to
/// the audit log. Rows whose subject has been forgotten are flagged as
/// erased and have an empty value; they are not an error. A value moved to
/// another table, column or subject, or altered, fails the whole call with
/// `KS_ERR_AUTHENTICATION_FAILED`.
///
/// # Safety
/// As for `ks_encrypt_batch`; `purpose` must be readable.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn ks_decrypt_batch(
    client: *const KsClient,
    table: *const u8,
    table_len: usize,
    column: *const u8,
    column_len: usize,
    purpose: *const u8,
    purpose_len: usize,
    subjects: *const KsBytes,
    ciphertexts: *const KsBytes,
    n: usize,
    out: *mut *mut KsResult,
) -> i32 {
    guarded(|| {
        if client.is_null() || out.is_null() {
            return invalid("client and out are required");
        }
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        // SAFETY: forwarded from this function's contract.
        let args = unsafe {
            (|| {
                Ok::<_, i32>((
                    text(table, table_len, "table")?,
                    text(column, column_len, "column")?,
                    text(purpose, purpose_len, "purpose")?,
                    binary(subjects, n, "subject id")?,
                    binary(ciphertexts, n, "ciphertext")?,
                ))
            })()
        };
        let (table, column, purpose, subjects, values) = match args {
            Ok(v) => v,
            Err(rc) => return rc,
        };
        let run = || -> Result<KsResult, Error> {
            let (batch, policy) = one_column(table, column, subjects, values)?;
            let dec = c
                .runtime
                .block_on(c.client.decrypt(&batch, &policy, table, purpose))?;
            let col = dec
                .batch
                .column_by_name(column)
                .ok_or(Error::Internal("decrypted column missing"))?;
            let erased = dec
                .erased
                .iter()
                .map(|e| u8::from(e == Some(true)))
                .collect();
            collect(col.as_ref(), erased)
        };
        match run() {
            Ok(r) => store_out(r, out),
            Err(e) => fail(e),
        }
    })
}

/// View a result without copying. `*data` holds all values back to back;
/// value i is `data[offsets[i] .. offsets[i+1]]` (`offsets` has `n + 1`
/// entries). `*erased` has `n` flags (1 = erased) for decrypt results and
/// is null for encrypt results. The pointers stay valid until
/// `ks_result_free`.
///
/// # Safety
/// `result` must be a live result; the out pointers must be writable.
#[no_mangle]
pub unsafe extern "C" fn ks_result_view(
    result: *const KsResult,
    data: *mut *const u8,
    offsets: *mut *const usize,
    erased: *mut *const u8,
    n: *mut usize,
) -> i32 {
    if result.is_null() || data.is_null() || offsets.is_null() || erased.is_null() || n.is_null() {
        return KS_ERR_INVALID_ARGUMENT;
    }
    // SAFETY: all pointers checked non-null and valid per the contract.
    unsafe {
        let r = &*result;
        *data = r.data.as_ptr();
        *offsets = r.offsets.as_ptr();
        *erased = if r.erased.is_empty() {
            std::ptr::null()
        } else {
            r.erased.as_ptr()
        };
        *n = r.offsets.len() - 1;
    }
    KS_OK
}

/// Free a result, overwriting its values first. Null is ignored.
///
/// # Safety
/// `result` must be null or a result not yet freed.
#[no_mangle]
pub unsafe extern "C" fn ks_result_free(result: *mut KsResult) {
    if !result.is_null() {
        // SAFETY: created by Box::into_raw, freed once.
        drop(unsafe { Box::from_raw(result) });
    }
}

/// Forget a subject: check for a legal hold, destroy their key and write the
/// audit entry. On success `*certificate` holds the erasure certificate as
/// NUL-terminated JSON; free it with `ks_string_free`. Fails with
/// `KS_ERR_LEGAL_HOLD` while a hold is active.
///
/// # Safety
/// `client` must be a live handle, the pairs readable, `certificate` writable.
#[no_mangle]
pub unsafe extern "C" fn ks_forget(
    client: *const KsClient,
    subject_id: *const u8,
    subject_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    certificate: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        if client.is_null() || certificate.is_null() {
            return invalid("client and certificate are required");
        }
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        // SAFETY: forwarded from this function's contract.
        let (subject, reason) = match unsafe {
            (
                slice(subject_id, subject_id_len),
                text(reason, reason_len, "reason"),
            )
        } {
            (Some(s), Ok(r)) => (s, r),
            (None, _) => return invalid("subject id is null"),
            (_, Err(rc)) => return rc,
        };
        match c.runtime.block_on(c.client.forget(subject, reason)) {
            Ok(cert) => {
                let json = match serde_json::to_string(&cert) {
                    Ok(j) => j,
                    Err(_) => return fail(Error::Internal("certificate serialisation")),
                };
                match CString::new(json) {
                    // SAFETY: `certificate` checked non-null above.
                    Ok(s) => unsafe {
                        *certificate = s.into_raw();
                        KS_OK
                    },
                    Err(_) => fail(Error::Internal("certificate contains NUL")),
                }
            }
            Err(e) => fail(e),
        }
    })
}

/// Free a string returned by the library. Null is ignored.
///
/// # Safety
/// `s` must be null or a string from this library, not yet freed.
#[no_mangle]
pub unsafe extern "C" fn ks_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: created by CString::into_raw, freed once.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Shared body of the legal-hold functions.
///
/// # Safety
/// As for `ks_legal_hold_place`.
// The pointer and length pairs of the C functions it serves.
#[allow(clippy::too_many_arguments)]
unsafe fn hold(
    client: *const KsClient,
    subject_id: *const u8,
    subject_id_len: usize,
    hold_id: *const u8,
    hold_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    changed: *mut i32,
    place: bool,
) -> i32 {
    guarded(|| {
        if client.is_null() || changed.is_null() {
            return invalid("client and changed are required");
        }
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        // SAFETY: forwarded from the caller's contract.
        let (subject, hold_id, reason) = match unsafe {
            (
                slice(subject_id, subject_id_len),
                text(hold_id, hold_id_len, "hold id"),
                text(reason, reason_len, "reason"),
            )
        } {
            (Some(s), Ok(h), Ok(r)) => (s, h, r),
            (None, _, _) => return invalid("subject id is null"),
            (_, Err(rc), _) | (_, _, Err(rc)) => return rc,
        };
        let result = if place {
            c.runtime
                .block_on(c.client.place_legal_hold(subject, hold_id, reason))
        } else {
            c.runtime
                .block_on(c.client.release_legal_hold(subject, hold_id, reason))
                .map(|released| released.is_some())
        };
        match result {
            // SAFETY: `changed` checked non-null above.
            Ok(v) => unsafe {
                *changed = i32::from(v);
                KS_OK
            },
            Err(e) => fail(e),
        }
    })
}

/// Place legal hold `hold_id` (the matter's reference) on a subject:
/// `ks_forget` refuses the subject while it has any hold. `*changed` is 0 if
/// the subject already had this hold with the same reason; a different reason
/// fails with `KS_ERR_LEGAL_HOLD`.
///
/// # Safety
/// `client` must be a live handle, the pairs readable, `changed` writable.
#[no_mangle]
pub unsafe extern "C" fn ks_legal_hold_place(
    client: *const KsClient,
    subject_id: *const u8,
    subject_id_len: usize,
    hold_id: *const u8,
    hold_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    changed: *mut i32,
) -> i32 {
    // SAFETY: forwarded from this function's contract.
    unsafe {
        hold(
            client,
            subject_id,
            subject_id_len,
            hold_id,
            hold_id_len,
            reason,
            reason_len,
            changed,
            true,
        )
    }
}

/// Release legal hold `hold_id` on a subject; other holds stay. `*changed` is
/// 0 if the subject did not have it.
///
/// # Safety
/// As for `ks_legal_hold_place`.
#[no_mangle]
pub unsafe extern "C" fn ks_legal_hold_release(
    client: *const KsClient,
    subject_id: *const u8,
    subject_id_len: usize,
    hold_id: *const u8,
    hold_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    changed: *mut i32,
) -> i32 {
    // SAFETY: forwarded from this function's contract.
    unsafe {
        hold(
            client,
            subject_id,
            subject_id_len,
            hold_id,
            hold_id_len,
            reason,
            reason_len,
            changed,
            false,
        )
    }
}

/// Import a record batch exported through the Arrow C Data Interface as a
/// struct array, with its schema metadata.
///
/// # Safety
/// `array` and `schema` must be valid C Data Interface structs; they are
/// moved out (their release callbacks become null).
unsafe fn import_batch(
    array: *mut FFI_ArrowArray,
    schema: *mut FFI_ArrowSchema,
) -> Result<RecordBatch, i32> {
    // SAFETY: valid per the contract; from_raw moves them and leaves the
    // caller's structs marked released.
    let (array, schema) = unsafe {
        (
            FFI_ArrowArray::from_raw(array),
            FFI_ArrowSchema::from_raw(schema),
        )
    };
    if array.is_released() || schema.release().is_none() {
        return Err(invalid("array or schema is already released"));
    }
    let bad = |e: arrow_schema::ArrowError| invalid(&format!("invalid Arrow input: {e}"));
    let arrow_schema = Schema::try_from(&schema)
        .map_err(|_| invalid("the Arrow schema must be a struct (a record batch)"))?;
    // SAFETY: the structs follow the C Data Interface per the contract.
    let data = unsafe { from_ffi(array, &schema) }.map_err(bad)?;
    // The buffers come from the caller: check them before reading.
    data.validate_full().map_err(bad)?;
    let rows = StructArray::from(data);
    if rows.null_count() > 0 {
        return Err(invalid("the record batch struct must have no null rows"));
    }
    RecordBatch::try_new(Arc::new(arrow_schema), rows.columns().to_vec()).map_err(bad)
}

/// Decrypt a record batch written by `encrypt` (from any language), using
/// the table name and subject column in its schema metadata, so no policy is
/// needed. The batch crosses as an Arrow C Data Interface struct array, the
/// form DuckDB, pyarrow and nanoarrow export a record batch in.
///
/// `*array` and `*schema` are always moved in: after the call their release
/// callbacks are null, whether it succeeded or not, and the caller must not
/// release them. On success `*out_array` and `*out_schema` hold the
/// decrypted batch (other metadata kept; the `keyshred.*` metadata is
/// removed once no column is encrypted); release each with its own
/// `release` callback. Decrypted values are plaintext in those buffers and
/// are not overwritten on release. `erased`, if not null, must have
/// `erased_len` = the number of rows and receives 1 where a protected value
/// was present but its subject's key has been destroyed (that value is
/// null), else 0. `purpose` (non-empty) is written to the audit log.
///
/// # Safety
/// `client` must be a live handle; `array` and `schema` valid C Data
/// Interface structs or null; `out_array` and `out_schema` writable (their
/// previous contents are overwritten, not released); `purpose` readable;
/// `erased` null or writable for `erased_len` bytes.
// The pointer and length pairs of the C interface.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn ks_decrypt_from_metadata(
    client: *const KsClient,
    array: *mut FFI_ArrowArray,
    schema: *mut FFI_ArrowSchema,
    purpose: *const u8,
    purpose_len: usize,
    out_array: *mut FFI_ArrowArray,
    out_schema: *mut FFI_ArrowSchema,
    erased: *mut u8,
    erased_len: usize,
) -> i32 {
    guarded(|| {
        if array.is_null() || schema.is_null() {
            return invalid("array and schema are required");
        }
        // Move the input in first, so it is released on every path below.
        // SAFETY: forwarded from this function's contract.
        let batch = unsafe { import_batch(array, schema) };
        if client.is_null() || out_array.is_null() || out_schema.is_null() {
            return invalid("client, out_array and out_schema are required");
        }
        let batch = match batch {
            Ok(b) => b,
            Err(rc) => return rc,
        };
        if !erased.is_null() && erased_len != batch.num_rows() {
            return invalid("erased_len must equal the number of rows");
        }
        // SAFETY: forwarded from this function's contract.
        let purpose = match unsafe { text(purpose, purpose_len, "purpose") } {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        let result = match c
            .runtime
            .block_on(c.client.decrypt_from_metadata(&batch, purpose))
        {
            Ok(r) => r,
            Err(e) => return fail(e),
        };
        let c_schema = match FFI_ArrowSchema::try_from(result.batch.schema().as_ref()) {
            Ok(s) => s,
            Err(_) => return fail(Error::Internal("cannot export the result schema")),
        };
        let c_array = FFI_ArrowArray::new(&StructArray::from(result.batch).to_data());
        if !erased.is_null() {
            // SAFETY: writable for `erased_len` bytes, which equals the row
            // count, checked above.
            let out = unsafe { std::slice::from_raw_parts_mut(erased, erased_len) };
            for (slot, flag) in out.iter_mut().zip(result.erased.iter()) {
                *slot = u8::from(flag == Some(true));
            }
        }
        // SAFETY: writable per the contract; previous contents are not
        // dropped, as they may be uninitialised.
        unsafe {
            std::ptr::write(out_array, c_array);
            std::ptr::write(out_schema, c_schema);
        }
        KS_OK
    })
}

/// Hand `text` to C as a library-owned NUL-terminated string in `*out`.
///
/// # Safety
/// `out` must be non-null and writable.
unsafe fn string_out(text: String, out: *mut *mut c_char) -> i32 {
    match CString::new(text) {
        // SAFETY: non-null and writable per this function's contract.
        Ok(s) => unsafe {
            *out = s.into_raw();
            KS_OK
        },
        Err(_) => fail(Error::Internal("output contains NUL")),
    }
}

/// An audit summary as JSON: `entries`, `head_hash` and `head_at`.
fn summary_json(summary: &sdk::AuditSummary) -> String {
    serde_json::json!({
        "entries": summary.entries,
        "head_hash": summary.head_hash,
        "head_at": summary.head_at,
    })
    .to_string()
}

/// Verify the hash chain of the audit log at `location` (a NUL-terminated
/// URL such as `s3://acme-keyshred-audit/prod` or `file:///abs/audit`). On
/// success `*summary` holds JSON `{"entries", "head_hash", "head_at"}`;
/// free it with `ks_string_free`. Needs read access to the audit log only:
/// no client, key store or KMS. Fails with `KS_ERR_AUTHENTICATION_FAILED`
/// if any entry was altered, reordered or removed, and with
/// `KS_ERR_KEY_ACCESS` if no audit log exists there or it cannot be read.
///
/// # Safety
/// `location` must be a NUL-terminated string and `summary` writable.
#[no_mangle]
pub unsafe extern "C" fn ks_audit_verify(
    location: *const c_char,
    summary: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        if summary.is_null() {
            return invalid("summary is required");
        }
        // SAFETY: forwarded from this function's contract.
        let location = match unsafe { c_str(location, "location") } {
            Ok(l) => l,
            Err(rc) => return rc,
        };
        let rt = match runtime() {
            Ok(rt) => rt,
            Err(rc) => return rc,
        };
        match rt.block_on(sdk::verify_audit(location)) {
            // SAFETY: `summary` checked non-null above.
            Ok(s) => unsafe { string_out(summary_json(&s), summary) },
            Err(e) => fail(e),
        }
    })
}

/// Export the audit log at `location` as JSON Lines in `*entries`: one
/// entry per line, oldest first, as stored (the same lines as `keyshred
/// audit export`), only entries with `seq` greater than `after_seq` (0 for
/// all). An empty string if there are none. Entries contain no subject ids,
/// only pseudonymous subject hashes.
///
/// With `verify` non-zero the hash chain is checked first and nothing is
/// exported unless it is intact (`KS_ERR_AUTHENTICATION_FAILED`); `summary`,
/// if not null, then receives the same JSON as `ks_audit_verify`. With
/// `verify` zero the entries are returned as stored, to investigate a
/// damaged log, and `*summary` is set to null. Free both strings with
/// `ks_string_free`. Needs read access to the audit log only.
///
/// # Safety
/// `location` must be a NUL-terminated string, `entries` writable, and
/// `summary` null or writable.
#[no_mangle]
pub unsafe extern "C" fn ks_audit_export(
    location: *const c_char,
    after_seq: u64,
    verify: i32,
    entries: *mut *mut c_char,
    summary: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        if entries.is_null() {
            return invalid("entries is required");
        }
        // SAFETY: forwarded from this function's contract.
        let location = match unsafe { c_str(location, "location") } {
            Ok(l) => l,
            Err(rc) => return rc,
        };
        let rt = match runtime() {
            Ok(rt) => rt,
            Err(rc) => return rc,
        };
        let (records, checked) = match rt.block_on(sdk::read_audit(location, verify != 0)) {
            Ok(r) => r,
            Err(e) => return fail(e),
        };
        let mut lines = String::new();
        for record in records.iter().filter(|r| r.seq > after_seq) {
            match serde_json::to_string(record) {
                Ok(line) => {
                    lines.push_str(&line);
                    lines.push('\n');
                }
                Err(_) => return fail(Error::Internal("audit entry serialisation")),
            }
        }
        let summary_text = checked.as_ref().map(summary_json);
        // SAFETY: `entries` checked non-null above.
        let rc = unsafe { string_out(lines, entries) };
        if rc != KS_OK || summary.is_null() {
            return rc;
        }
        match summary_text {
            Some(text) => {
                // SAFETY: `summary` checked non-null just above.
                let rc = unsafe { string_out(text, summary) };
                if rc != KS_OK {
                    // Do not hand back half a result.
                    // SAFETY: `*entries` was set by string_out above.
                    unsafe {
                        ks_string_free(*entries);
                        *entries = std::ptr::null_mut();
                    }
                }
                rc
            }
            // SAFETY: `summary` checked non-null just above.
            None => unsafe {
                *summary = std::ptr::null_mut();
                KS_OK
            },
        }
    })
}

/// A subject's legal holds as NUL-terminated JSON in `*holds`: an array
/// sorted by hold id, each element an object with `hold_id`, `reason`,
/// `actor` and `placed_at` (RFC 3339, UTC); `[]` if the subject has none.
/// Free it with `ks_string_free`. Reading holds is not recorded in the audit
/// log, and the JSON never contains the subject id.
///
/// # Safety
/// `client` must be a live handle, the subject pair readable, `holds`
/// writable.
#[no_mangle]
pub unsafe extern "C" fn ks_legal_holds(
    client: *const KsClient,
    subject_id: *const u8,
    subject_id_len: usize,
    holds: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        if client.is_null() || holds.is_null() {
            return invalid("client and holds are required");
        }
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        // SAFETY: forwarded from this function's contract.
        let Some(subject) = (unsafe { slice(subject_id, subject_id_len) }) else {
            return invalid("subject id is null");
        };
        let list = match c.runtime.block_on(c.client.legal_holds(subject)) {
            Ok(l) => l,
            Err(e) => return fail(e),
        };
        let json: Vec<serde_json::Value> = list
            .iter()
            .map(|h| {
                serde_json::json!({
                    "hold_id": h.hold_id,
                    "reason": h.reason,
                    "actor": h.actor,
                    "placed_at": h.placed_at,
                })
            })
            .collect();
        match serde_json::to_string(&json) {
            // SAFETY: `holds` checked non-null above.
            Ok(text) => unsafe { string_out(text, holds) },
            Err(_) => fail(Error::Internal("hold list serialisation")),
        }
    })
}

/// Shared body of the bulk legal-hold functions.
///
/// # Safety
/// As for `ks_legal_hold_place_many`.
// The pointer and length pairs of the C functions it serves.
#[allow(clippy::too_many_arguments)]
unsafe fn hold_many(
    client: *const KsClient,
    subject_ids: *const KsBytes,
    n: usize,
    hold_id: *const u8,
    hold_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    outcomes: *mut i32,
    place: bool,
) -> i32 {
    use sdk::HoldOutcome;
    guarded(|| {
        if client.is_null() || (n > 0 && (subject_ids.is_null() || outcomes.is_null())) {
            return invalid("client, subject ids and outcomes are required");
        }
        // SAFETY: live handle per the contract.
        let c = unsafe { &*client };
        // SAFETY: forwarded from the caller's contract.
        let (hold_id, reason) = match unsafe {
            (
                text(hold_id, hold_id_len, "hold id"),
                text(reason, reason_len, "reason"),
            )
        } {
            (Ok(h), Ok(r)) => (h, r),
            (Err(rc), _) | (_, Err(rc)) => return rc,
        };
        let mut subjects: Vec<&[u8]> = Vec::with_capacity(n);
        if n > 0 {
            // SAFETY: `subject_ids` points to `n` entries per the contract.
            for item in unsafe { std::slice::from_raw_parts(subject_ids, n) } {
                // SAFETY: each entry describes readable memory per the contract.
                match unsafe { slice(item.data, item.len) } {
                    Some(s) => subjects.push(s),
                    None => return invalid("subject id is null"),
                }
            }
        }
        let report = match if place {
            c.runtime
                .block_on(c.client.place_legal_hold_many(&subjects, hold_id, reason))
        } else {
            c.runtime
                .block_on(c.client.release_legal_hold_many(&subjects, hold_id, reason))
        } {
            Ok(r) => r,
            Err(e) => return fail(e),
        };
        if n > 0 {
            // SAFETY: `outcomes` points to `n` writable entries per the
            // contract, and the report has one outcome per subject.
            let out = unsafe { std::slice::from_raw_parts_mut(outcomes, n) };
            for (slot, outcome) in out.iter_mut().zip(&report.outcomes) {
                *slot = match outcome {
                    HoldOutcome::Changed => KS_HOLD_CHANGED,
                    HoldOutcome::Unchanged => KS_HOLD_UNCHANGED,
                    HoldOutcome::Conflict => KS_HOLD_CONFLICT,
                    HoldOutcome::Failed(_) => KS_HOLD_FAILED,
                };
            }
        }
        if report.is_complete() {
            return KS_OK;
        }
        let first_failure = report.outcomes.iter().find_map(|o| match o {
            HoldOutcome::Failed(m) => Some(m.as_str()),
            _ => None,
        });
        set_error(&match first_failure {
            Some(m) => format!(
                "bulk hold incomplete: {}; first error: {m}",
                report.summary()
            ),
            None => format!("bulk hold incomplete: {}", report.summary()),
        });
        KS_ERR_PARTIAL
    })
}

/// Place legal hold `hold_id` on `n` subjects, for example everyone a legal
/// matter covers. `outcomes` receives one `KS_HOLD_*` value per subject, in
/// order. Returns `KS_OK` if every subject now has the hold, and
/// `KS_ERR_PARTIAL` if some conflict or failed while the rest succeeded;
/// calling again with the same arguments completes a partial run. Any other
/// code means the call failed as a whole and `outcomes` is unspecified
/// (holds may have been placed on some subjects: call again).
///
/// # Safety
/// `client` must be a live handle; `subject_ids` must point to `n` readable
/// `KsBytes` and `outcomes` to `n` writable `int32_t` (either may be null
/// when `n` is 0); the hold id and reason pairs must be readable.
#[no_mangle]
pub unsafe extern "C" fn ks_legal_hold_place_many(
    client: *const KsClient,
    subject_ids: *const KsBytes,
    n: usize,
    hold_id: *const u8,
    hold_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    outcomes: *mut i32,
) -> i32 {
    // SAFETY: forwarded from this function's contract.
    unsafe {
        hold_many(
            client,
            subject_ids,
            n,
            hold_id,
            hold_id_len,
            reason,
            reason_len,
            outcomes,
            true,
        )
    }
}

/// Release legal hold `hold_id` on `n` subjects, for example when a matter
/// closes; other holds stay. Outcomes and return codes as for
/// `ks_legal_hold_place_many`.
///
/// # Safety
/// As for `ks_legal_hold_place_many`.
#[no_mangle]
pub unsafe extern "C" fn ks_legal_hold_release_many(
    client: *const KsClient,
    subject_ids: *const KsBytes,
    n: usize,
    hold_id: *const u8,
    hold_id_len: usize,
    reason: *const u8,
    reason_len: usize,
    outcomes: *mut i32,
) -> i32 {
    // SAFETY: forwarded from this function's contract.
    unsafe {
        hold_many(
            client,
            subject_ids,
            n,
            hold_id,
            hold_id_len,
            reason,
            reason_len,
            outcomes,
            false,
        )
    }
}

/// Describe the KeyShred columns recorded in a Parquet file's `ARROW:schema`
/// key-value entry (the base64 Arrow IPC schema that pyarrow and arrow-rs
/// write), so a reader that does not decode it (such as DuckDB) can find the
/// encrypted columns, their original types, the table and the subject
/// column. Uses no key and no client.
///
/// # Safety
/// The (`arrow_schema`, `arrow_schema_len`) pair must be readable and
/// `info` writable.
#[no_mangle]
pub unsafe extern "C" fn ks_arrow_schema_info(
    arrow_schema: *const u8,
    arrow_schema_len: usize,
    info: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        if info.is_null() {
            return invalid("info is required");
        }
        // SAFETY: forwarded from this function's contract.
        let Some(entry) = (unsafe { slice(arrow_schema, arrow_schema_len) }) else {
            return invalid("arrow_schema is null");
        };
        let layout = match sdk::arrow_schema_layout(entry) {
            Ok(l) => l,
            Err(e) => return fail(e),
        };
        let columns: Vec<serde_json::Value> = layout
            .columns
            .iter()
            .map(|c| serde_json::json!({"name": c.name, "original_type": c.original_type}))
            .collect();
        let json = serde_json::json!({
            "table": layout.table,
            "subject": layout.subject,
            "columns": columns,
        });
        match serde_json::to_string(&json) {
            // SAFETY: `info` checked non-null above.
            Ok(text) => unsafe { string_out(text, info) },
            Err(_) => fail(Error::Internal("schema info serialisation")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    fn bytes(v: &[&[u8]]) -> Vec<KsBytes> {
        v.iter()
            .map(|b| KsBytes {
                data: b.as_ptr(),
                len: b.len(),
            })
            .collect()
    }

    fn view(r: *const KsResult) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
        let (mut data, mut offsets, mut erased, mut n) = (ptr::null(), ptr::null(), ptr::null(), 0);
        assert_eq!(
            unsafe { ks_result_view(r, &mut data, &mut offsets, &mut erased, &mut n) },
            KS_OK
        );
        let offsets = unsafe { std::slice::from_raw_parts(offsets, n + 1) };
        let all = unsafe { std::slice::from_raw_parts(data, offsets[n]) };
        let values = (0..n)
            .map(|i| all[offsets[i]..offsets[i + 1]].to_vec())
            .collect();
        let erased =
            (!erased.is_null()).then(|| unsafe { std::slice::from_raw_parts(erased, n) }.to_vec());
        (values, erased)
    }

    fn last_error() -> String {
        unsafe { CStr::from_ptr(ks_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    struct Fixture {
        client: *mut KsClient,
        dir: tempfile::TempDir,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            unsafe { ks_client_free(self.client) };
        }
    }

    fn open() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let path = CString::new(dir.path().to_str().unwrap()).unwrap();
        let actor = CString::new("ffi-test").unwrap();
        let mut client = ptr::null_mut();
        assert_eq!(
            unsafe { ks_client_open_local(path.as_ptr(), actor.as_ptr(), &mut client) },
            KS_OK
        );
        Fixture { client, dir }
    }

    fn encrypt(
        c: *const KsClient,
        column: &str,
        subjects: &[&[u8]],
        values: &[&[u8]],
    ) -> Vec<Vec<u8>> {
        let (s, v) = (bytes(subjects), bytes(values));
        let mut out = ptr::null_mut();
        let rc = unsafe {
            ks_encrypt_batch(
                c,
                b"customers".as_ptr(),
                9,
                column.as_ptr(),
                column.len(),
                s.as_ptr(),
                v.as_ptr(),
                s.len(),
                &mut out,
            )
        };
        assert_eq!(rc, KS_OK, "{}", last_error());
        let (values, erased) = view(out);
        assert!(erased.is_none());
        unsafe { ks_result_free(out) };
        values
    }

    fn decrypt(
        c: *const KsClient,
        column: &str,
        subjects: &[&[u8]],
        cts: &[Vec<u8>],
    ) -> Result<(Vec<Vec<u8>>, Vec<u8>), i32> {
        let s = bytes(subjects);
        let refs: Vec<&[u8]> = cts.iter().map(Vec::as_slice).collect();
        let v = bytes(&refs);
        let mut out = ptr::null_mut();
        let purpose = b"unit test";
        let rc = unsafe {
            ks_decrypt_batch(
                c,
                b"customers".as_ptr(),
                9,
                column.as_ptr(),
                column.len(),
                purpose.as_ptr(),
                purpose.len(),
                s.as_ptr(),
                v.as_ptr(),
                s.len(),
                &mut out,
            )
        };
        if rc != KS_OK {
            return Err(rc);
        }
        let (values, erased) = view(out);
        unsafe { ks_result_free(out) };
        Ok((values, erased.unwrap()))
    }

    #[test]
    fn round_trip_forget_and_holds() {
        let f = open();
        let subjects: [&[u8]; 3] = [b"1", b"2", b"1"];
        let cts = encrypt(
            f.client,
            "email",
            &subjects,
            &[b"ada@example.com", b"", "zoë@example.com".as_bytes()],
        );
        assert_eq!(cts.len(), 3);

        let (plain, erased) = decrypt(f.client, "email", &subjects, &cts).unwrap();
        assert_eq!(plain[0], b"ada@example.com");
        assert_eq!(plain[1], b"");
        assert_eq!(plain[2], "zoë@example.com".as_bytes());
        assert_eq!(erased, vec![0, 0, 0]);

        // Wrong column: authentication fails, no plaintext.
        assert_eq!(
            decrypt(f.client, "phone", &subjects, &cts).unwrap_err(),
            KS_ERR_AUTHENTICATION_FAILED
        );
        // Value moved to another subject in the batch.
        let swapped: [&[u8]; 3] = [b"2", b"1", b"1"];
        assert_eq!(
            decrypt(f.client, "email", &swapped, &cts).unwrap_err(),
            KS_ERR_AUTHENTICATION_FAILED
        );

        // Two legal holds block forget until both are released.
        let hold_call = |place: bool, hold_id: &[u8]| {
            let mut changed = -1;
            let reason = b"litigation";
            let f_ = if place {
                ks_legal_hold_place
            } else {
                ks_legal_hold_release
            };
            let rc = unsafe {
                f_(
                    f.client,
                    b"1".as_ptr(),
                    1,
                    hold_id.as_ptr(),
                    hold_id.len(),
                    reason.as_ptr(),
                    reason.len(),
                    &mut changed,
                )
            };
            (rc, changed)
        };
        let forget = |cert: &mut *mut c_char| {
            let why = b"erasure request 1";
            unsafe { ks_forget(f.client, b"1".as_ptr(), 1, why.as_ptr(), why.len(), cert) }
        };
        assert_eq!(hold_call(true, b"L-17"), (KS_OK, 1));
        assert_eq!(hold_call(true, b"R-3"), (KS_OK, 1));
        assert_eq!(hold_call(true, b"R-3"), (KS_OK, 0));
        assert_eq!(hold_call(true, b"").0, KS_ERR_INVALID_ARGUMENT);
        let list = |subject: &[u8]| {
            let mut out = ptr::null_mut();
            let rc = unsafe { ks_legal_holds(f.client, subject.as_ptr(), subject.len(), &mut out) };
            assert_eq!(rc, KS_OK, "{}", last_error());
            let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
            unsafe { ks_string_free(out) };
            serde_json::from_str::<serde_json::Value>(&json).unwrap()
        };
        let held = list(b"1");
        let ids: Vec<&str> = held
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["hold_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["L-17", "R-3"]);
        assert_eq!(held[0]["reason"], "litigation");
        assert!(held[0]["actor"].is_string() && held[0]["placed_at"].is_string());
        assert_eq!(list(b"2"), serde_json::json!([]));
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { ks_legal_holds(f.client, ptr::null(), 1, &mut out) },
            KS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { ks_legal_holds(f.client, b"1".as_ptr(), 1, ptr::null_mut()) },
            KS_ERR_INVALID_ARGUMENT
        );
        let mut cert = ptr::null_mut();
        assert_eq!(forget(&mut cert), KS_ERR_LEGAL_HOLD);
        assert_eq!(hold_call(false, b"L-17"), (KS_OK, 1));
        assert_eq!(hold_call(false, b"L-17"), (KS_OK, 0));
        assert_eq!(forget(&mut cert), KS_ERR_LEGAL_HOLD);
        assert_eq!(hold_call(false, b"R-3"), (KS_OK, 1));
        assert_eq!(forget(&mut cert), KS_OK);
        let json = unsafe { CStr::from_ptr(cert) }.to_str().unwrap().to_owned();
        unsafe { ks_string_free(cert) };
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["outcome"], "key_destroyed");
        assert!(
            !json.contains("\"1\""),
            "certificate must not hold the subject id"
        );

        let (plain, erased) = decrypt(f.client, "email", &subjects, &cts).unwrap();
        assert_eq!(erased, vec![1, 0, 1]);
        assert!(plain[0].is_empty() && plain[2].is_empty());
    }

    #[test]
    fn bulk_holds() {
        let f = open();
        let call = |place: bool, subjects: &[&[u8]], reason: &[u8]| {
            let s = bytes(subjects);
            let mut out = vec![-1; subjects.len()];
            let hold_id = b"L-17";
            let f_ = if place {
                ks_legal_hold_place_many
            } else {
                ks_legal_hold_release_many
            };
            let rc = unsafe {
                f_(
                    f.client,
                    s.as_ptr(),
                    s.len(),
                    hold_id.as_ptr(),
                    hold_id.len(),
                    reason.as_ptr(),
                    reason.len(),
                    out.as_mut_ptr(),
                )
            };
            (rc, out)
        };
        let forget = |subject: &[u8]| {
            let mut cert = ptr::null_mut();
            let why = b"erasure request";
            let rc = unsafe {
                ks_forget(
                    f.client,
                    subject.as_ptr(),
                    subject.len(),
                    why.as_ptr(),
                    why.len(),
                    &mut cert,
                )
            };
            unsafe { ks_string_free(cert) };
            rc
        };
        let (c, u, k) = (KS_HOLD_CHANGED, KS_HOLD_UNCHANGED, KS_HOLD_CONFLICT);

        assert_eq!(
            call(true, &[b"1", b"2"], b"litigation"),
            (KS_OK, vec![c, c])
        );
        assert_eq!(forget(b"2"), KS_ERR_LEGAL_HOLD);
        // Re-running is a no-op; subject 3 is new.
        assert_eq!(
            call(true, &[b"1", b"2", b"3"], b"litigation"),
            (KS_OK, vec![u, u, c])
        );
        // Another reason conflicts on held subjects; the new one succeeds.
        let (rc, out) = call(true, &[b"1", b"4"], b"other");
        assert_eq!((rc, out), (KS_ERR_PARTIAL, vec![k, c]));
        assert!(last_error().contains("conflicts 1"), "{}", last_error());

        assert_eq!(
            call(false, &[b"1", b"2", b"3", b"4", b"5"], b"settled"),
            (KS_OK, vec![c, c, c, c, u])
        );
        assert_eq!(forget(b"2"), KS_OK);

        // Empty list: nothing to do; invalid hold id: whole call fails.
        assert_eq!(call(true, &[], b"litigation"), (KS_OK, vec![]));
        let s = bytes(&[b"1"]);
        let mut out = [-1];
        let rc = unsafe {
            ks_legal_hold_place_many(
                f.client,
                s.as_ptr(),
                1,
                b"".as_ptr(),
                0,
                b"r".as_ptr(),
                1,
                out.as_mut_ptr(),
            )
        };
        assert_eq!((rc, out), (KS_ERR_INVALID_ARGUMENT, [-1]));
        let rc = unsafe {
            ks_legal_hold_place_many(
                f.client,
                s.as_ptr(),
                1,
                b"L-1".as_ptr(),
                3,
                b"r".as_ptr(),
                1,
                ptr::null_mut(),
            )
        };
        assert_eq!(rc, KS_ERR_INVALID_ARGUMENT);
    }

    fn take(s: *mut c_char) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_owned();
        unsafe { ks_string_free(s) };
        Some(text)
    }

    #[test]
    fn audit_verify_and_export() {
        let f = open();
        // Two hold entries and a forget give a log of at least three entries.
        let call = |id: &[u8]| {
            let (r, mut changed) = (b"litigation", 0);
            let rc = unsafe {
                ks_legal_hold_place(
                    f.client,
                    b"7".as_ptr(),
                    1,
                    id.as_ptr(),
                    id.len(),
                    r.as_ptr(),
                    r.len(),
                    &mut changed,
                )
            };
            assert_eq!(rc, KS_OK);
        };
        call(b"L-1");
        call(b"L-2");
        let audit_dir = f.dir.path().join("audit");
        let url = CString::new(format!("file://{}", audit_dir.display())).unwrap();

        let mut summary = ptr::null_mut();
        assert_eq!(
            unsafe { ks_audit_verify(url.as_ptr(), &mut summary) },
            KS_OK,
            "{}",
            last_error()
        );
        let s: serde_json::Value = serde_json::from_str(&take(summary).unwrap()).unwrap();
        let n = s["entries"].as_u64().unwrap();
        assert!(n >= 2, "{s}");
        assert!(s["head_hash"].is_string() && s["head_at"].is_string());

        let export = |after: u64, verify: i32| {
            let (mut entries, mut summary) = (ptr::null_mut(), ptr::null_mut());
            let rc =
                unsafe { ks_audit_export(url.as_ptr(), after, verify, &mut entries, &mut summary) };
            (rc, take(entries), take(summary))
        };
        let (rc, lines, sum) = export(0, 1);
        assert_eq!(rc, KS_OK, "{}", last_error());
        let lines = lines.unwrap();
        assert_eq!(lines.lines().count() as u64, n);
        assert!(lines.ends_with('\n'));
        assert!(
            !lines.contains("\"7\""),
            "export must not hold the subject id"
        );
        let last: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
        assert_eq!(last["seq"].as_u64(), Some(n));
        assert_eq!(last["hold_ids"], serde_json::json!(["L-2"]));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&sum.unwrap()).unwrap(),
            s
        );
        // after_seq skips older entries; past the end gives an empty export.
        assert_eq!(export(n - 1, 1).1.unwrap().lines().count(), 1);
        assert_eq!(export(n, 1).1.unwrap(), "");
        // Unverified: no summary. A null summary pointer is accepted.
        let (rc, _, sum) = export(0, 0);
        assert_eq!((rc, sum), (KS_OK, None));
        let mut entries = ptr::null_mut();
        assert_eq!(
            unsafe { ks_audit_export(url.as_ptr(), 0, 1, &mut entries, ptr::null_mut()) },
            KS_OK
        );
        assert_eq!(take(entries).unwrap().lines().count() as u64, n);

        // Alter the first entry: verify and verified export fail, the
        // unverified export still reads it.
        let log = audit_dir.join("v1").join("log");
        let mut files: Vec<_> = std::fs::read_dir(&log)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        let text = std::fs::read_to_string(&files[0]).unwrap();
        let altered = text.replacen("ffi-test", "ffi-tesT", 1);
        assert_ne!(text, altered);
        std::fs::write(&files[0], altered).unwrap();
        let mut summary = ptr::null_mut();
        assert_eq!(
            unsafe { ks_audit_verify(url.as_ptr(), &mut summary) },
            KS_ERR_AUTHENTICATION_FAILED
        );
        assert!(summary.is_null());
        let (rc, lines, _) = export(0, 1);
        assert_eq!((rc, lines), (KS_ERR_AUTHENTICATION_FAILED, None));
        let (rc, lines, _) = export(0, 0);
        assert_eq!(rc, KS_OK);
        assert_eq!(lines.unwrap().lines().count() as u64, n);

        // No log at the location; missing arguments.
        let empty = tempfile::tempdir().unwrap();
        let none = CString::new(format!("file://{}", empty.path().display())).unwrap();
        assert_eq!(
            unsafe { ks_audit_verify(none.as_ptr(), &mut summary) },
            KS_ERR_KEY_ACCESS
        );
        assert!(last_error().contains("no audit log"), "{}", last_error());
        assert_eq!(
            unsafe { ks_audit_verify(ptr::null(), &mut summary) },
            KS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { ks_audit_verify(url.as_ptr(), ptr::null_mut()) },
            KS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { ks_audit_export(url.as_ptr(), 0, 1, ptr::null_mut(), ptr::null_mut()) },
            KS_ERR_INVALID_ARGUMENT
        );
    }

    #[test]
    fn init_and_open_existing() {
        let dir = tempfile::tempdir().unwrap();
        let url =
            |name: &str| CString::new(format!("file://{}/{name}", dir.path().display())).unwrap();
        let (keys, audit) = (url("keys"), url("audit"));
        let kms = CString::new(format!("dev://{}/dev-master.key", dir.path().display())).unwrap();
        let actor = CString::new("ffi-test").unwrap();
        let config = KsClientConfig {
            key_store: keys.as_ptr(),
            audit: audit.as_ptr(),
            kms: kms.as_ptr(),
            actor: actor.as_ptr(),
            cache_ttl_seconds: -1,
            allow_unverified_versioning: 0,
        };
        let mut client = ptr::null_mut();

        // Nothing there yet: open_existing creates nothing, not even the key.
        assert_eq!(
            unsafe { ks_client_open_existing(&config, &mut client) },
            KS_ERR_CONFIG
        );
        assert!(client.is_null());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        // init without a client handle creates both stores.
        let mut report = KsInitReport {
            key_store_created: -1,
            audit_created: -1,
            shard_count: 0,
        };
        assert_eq!(
            unsafe { ks_client_init(&config, ptr::null_mut(), &mut report) },
            KS_OK,
            "{}",
            last_error()
        );
        assert_eq!(
            (
                report.key_store_created,
                report.audit_created,
                report.shard_count
            ),
            (1, 1, 4096)
        );
        // Again, with a client and no report: nothing new.
        assert_eq!(
            unsafe { ks_client_init(&config, &mut client, ptr::null_mut()) },
            KS_OK
        );
        assert!(!client.is_null());
        unsafe { ks_client_free(client) };
        assert_eq!(
            unsafe { ks_client_init(&config, ptr::null_mut(), &mut report) },
            KS_OK
        );
        assert_eq!((report.key_store_created, report.audit_created), (0, 0));

        // Now open_existing works, and the client can place a hold.
        let mut client = ptr::null_mut();
        assert_eq!(
            unsafe { ks_client_open_existing(&config, &mut client) },
            KS_OK,
            "{}",
            last_error()
        );
        let (h, r, mut changed) = (b"L-1", b"litigation", 0);
        let rc = unsafe {
            ks_legal_hold_place(
                client,
                b"9".as_ptr(),
                1,
                h.as_ptr(),
                3,
                r.as_ptr(),
                r.len(),
                &mut changed,
            )
        };
        assert_eq!((rc, changed), (KS_OK, 1));
        unsafe { ks_client_free(client) };

        // The key exists but the key store does not: no store is started.
        let other = url("elsewhere");
        let moved = KsClientConfig {
            key_store: other.as_ptr(),
            ..config
        };
        let mut client = ptr::null_mut();
        assert_eq!(
            unsafe { ks_client_open_existing(&moved, &mut client) },
            KS_ERR_KEY_ACCESS
        );
        assert!(!dir.path().join("elsewhere").join("v1").exists());

        // Missing arguments.
        assert_eq!(
            unsafe { ks_client_open_existing(ptr::null(), &mut client) },
            KS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { ks_client_open_existing(&config, ptr::null_mut()) },
            KS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { ks_client_init(ptr::null(), ptr::null_mut(), ptr::null_mut()) },
            KS_ERR_INVALID_ARGUMENT
        );
    }

    #[test]
    fn decrypt_from_metadata_over_the_c_data_interface() {
        use arrow_array::{Int64Array, StringArray};
        let f = open();
        let c = unsafe { &*f.client };
        let plain = RecordBatch::try_from_iter([
            (
                "customer_id",
                Arc::new(Int64Array::from(vec![1, 2, 3])) as ArrayRef,
            ),
            (
                "email",
                Arc::new(StringArray::from(vec![
                    Some("a@example.com"),
                    None,
                    Some("c@example.com"),
                ])),
            ),
            ("amount", Arc::new(Int64Array::from(vec![10, 20, 30]))),
        ])
        .unwrap();
        let policy = Policy::from_yaml(
            "version: 1\ntables:\n  customers:\n    subject: customer_id\n    encrypt: [email]\n",
        )
        .unwrap();
        let safe = c
            .runtime
            .block_on(c.client.encrypt(&plain, &policy, "customers"))
            .unwrap();

        // Export as a C caller would hand it in.
        let export = |b: &RecordBatch| {
            (
                FFI_ArrowArray::new(&StructArray::from(b.clone()).to_data()),
                FFI_ArrowSchema::try_from(b.schema().as_ref()).unwrap(),
            )
        };
        let call = |b: &RecordBatch, purpose: &[u8], erased: &mut [u8]| {
            let (mut a, mut s) = export(b);
            let (mut oa, mut os) = (FFI_ArrowArray::empty(), FFI_ArrowSchema::empty());
            let rc = unsafe {
                ks_decrypt_from_metadata(
                    f.client,
                    &mut a,
                    &mut s,
                    purpose.as_ptr(),
                    purpose.len(),
                    &mut oa,
                    &mut os,
                    erased.as_mut_ptr(),
                    erased.len(),
                )
            };
            // The input is always moved in.
            assert!(a.is_released() && s.release().is_none());
            if rc != KS_OK {
                return Err(rc);
            }
            let schema = Schema::try_from(&os).unwrap();
            let data = unsafe { from_ffi(oa, &os) }.unwrap();
            let rows = StructArray::from(data);
            Ok(RecordBatch::try_new(Arc::new(schema), rows.columns().to_vec()).unwrap())
        };

        let mut erased = [9u8; 3];
        let back = call(&safe, b"support case 1", &mut erased).unwrap();
        assert_eq!(back.column(1).as_ref(), plain.column(1).as_ref());
        assert_eq!(back.column(2).as_ref(), plain.column(2).as_ref());
        // Nothing is encrypted any more, so the KeyShred metadata is gone.
        assert!(!back.schema().metadata().contains_key("keyshred.table"));
        assert!(!back
            .schema()
            .field(1)
            .metadata()
            .contains_key("keyshred.encryption"));
        assert_eq!(erased, [0, 0, 0]);

        // Forget subject 3: its value comes back null and flagged.
        let mut cert = ptr::null_mut();
        let why = b"erasure request";
        assert_eq!(
            unsafe {
                ks_forget(
                    f.client,
                    b"3".as_ptr(),
                    1,
                    why.as_ptr(),
                    why.len(),
                    &mut cert,
                )
            },
            KS_OK
        );
        unsafe { ks_string_free(cert) };
        let back = call(&safe, b"support case 2", &mut erased).unwrap();
        assert_eq!(erased, [0, 0, 1]);
        let email = back
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(email.value(0), "a@example.com");
        assert!(email.is_null(2));

        // Errors: empty purpose, wrong erased length, no KeyShred metadata.
        assert_eq!(
            call(&safe, b"", &mut erased).unwrap_err(),
            KS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            call(&safe, b"case", &mut [0u8; 2]).unwrap_err(),
            KS_ERR_INVALID_ARGUMENT
        );
        assert!(last_error().contains("erased_len"), "{}", last_error());
        let mut tampered = (*safe.schema()).clone();
        tampered.metadata.clear();
        let stripped = RecordBatch::try_new(Arc::new(tampered), safe.columns().to_vec()).unwrap();
        let unprotected = call(&stripped, b"case", &mut erased);
        assert!(
            matches!(
                unprotected,
                Err(KS_ERR_CONFIG) | Err(KS_ERR_INVALID_ARGUMENT)
            ),
            "{unprotected:?}: {}",
            last_error()
        );

        // A non-struct array is refused and still moved in.
        let (mut a, mut s) = (
            FFI_ArrowArray::new(&Int64Array::from(vec![1]).to_data()),
            FFI_ArrowSchema::try_from(&DataType::Int64).unwrap(),
        );
        let (mut oa, mut os) = (FFI_ArrowArray::empty(), FFI_ArrowSchema::empty());
        let rc = unsafe {
            ks_decrypt_from_metadata(
                f.client,
                &mut a,
                &mut s,
                b"case".as_ptr(),
                4,
                &mut oa,
                &mut os,
                ptr::null_mut(),
                0,
            )
        };
        assert_eq!(rc, KS_ERR_INVALID_ARGUMENT);
        assert!(a.is_released() && s.release().is_none());
        // A null client still releases the input.
        let (mut a, mut s) = export(&safe);
        let rc = unsafe {
            ks_decrypt_from_metadata(
                ptr::null(),
                &mut a,
                &mut s,
                b"case".as_ptr(),
                4,
                &mut oa,
                &mut os,
                ptr::null_mut(),
                0,
            )
        };
        assert_eq!(rc, KS_ERR_INVALID_ARGUMENT);
        assert!(a.is_released() && s.release().is_none());
    }

    #[test]
    fn errors_are_reported() {
        let f = open();
        let s = bytes(&[b"1"]);
        let mut out = ptr::null_mut();
        // Sensitive authentication data is refused by policy validation.
        let rc = unsafe {
            ks_encrypt_batch(
                f.client,
                b"cards".as_ptr(),
                5,
                b"cvv".as_ptr(),
                3,
                s.as_ptr(),
                s.as_ptr(),
                1,
                &mut out,
            )
        };
        assert_eq!(rc, KS_ERR_CONFIG);
        assert!(last_error().contains("PCI DSS 3.3.1"));
        // Empty purpose.
        let rc = unsafe {
            ks_decrypt_batch(
                f.client,
                b"t".as_ptr(),
                1,
                b"c".as_ptr(),
                1,
                b"".as_ptr(),
                0,
                s.as_ptr(),
                s.as_ptr(),
                1,
                &mut out,
            )
        };
        assert_eq!(rc, KS_ERR_INVALID_ARGUMENT);
        // Null client.
        let rc = unsafe {
            ks_encrypt_batch(
                ptr::null(),
                b"t".as_ptr(),
                1,
                b"c".as_ptr(),
                1,
                s.as_ptr(),
                s.as_ptr(),
                1,
                &mut out,
            )
        };
        assert_eq!(rc, KS_ERR_INVALID_ARGUMENT);
        // Empty batch is fine.
        let rc = unsafe {
            ks_encrypt_batch(
                f.client,
                b"t".as_ptr(),
                1,
                b"c".as_ptr(),
                1,
                ptr::null(),
                ptr::null(),
                0,
                &mut out,
            )
        };
        assert_eq!(rc, KS_OK, "{}", last_error());
        assert_eq!(view(out).0.len(), 0);
        unsafe { ks_result_free(out) };
    }

    #[test]
    fn shared_across_threads() {
        let f = open();
        let addr = f.client as usize;
        std::thread::scope(|scope| {
            for t in 0..4 {
                scope.spawn(move || {
                    let c = addr as *const KsClient;
                    let ids: Vec<Vec<u8>> = (0..50)
                        .map(|i| format!("{}", t * 1000 + i).into_bytes())
                        .collect();
                    let subjects: Vec<&[u8]> = ids.iter().map(Vec::as_slice).collect();
                    let cts = encrypt(c, "name", &subjects, &subjects);
                    let (plain, _) = decrypt(c, "name", &subjects, &cts).unwrap();
                    assert_eq!(plain, ids);
                });
            }
        });
    }

    /// Encode `schema` as a Parquet ARROW:schema entry: base64 of the
    /// continuation marker, the length and the IPC schema message.
    fn arrow_schema_entry(schema: &Schema) -> String {
        use base64::Engine;
        let gen = arrow_ipc::writer::IpcDataGenerator::default();
        let mut tracker = arrow_ipc::writer::DictionaryTracker::new(true);
        let message = gen.schema_to_bytes_with_dictionary_tracker(
            schema,
            &mut tracker,
            &arrow_ipc::writer::IpcWriteOptions::default(),
        );
        let mut bytes = vec![0xff; 4];
        bytes.extend((message.ipc_message.len() as u32).to_le_bytes());
        bytes.extend(&message.ipc_message);
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn schema_info(entry: &[u8]) -> (i32, Option<serde_json::Value>) {
        let mut out: *mut c_char = ptr::null_mut();
        // SAFETY: valid slice and out-pointer.
        let rc = unsafe { ks_arrow_schema_info(entry.as_ptr(), entry.len(), &mut out) };
        if rc != KS_OK {
            return (rc, None);
        }
        // SAFETY: a library-owned string, freed below.
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        // SAFETY: returned by ks_arrow_schema_info.
        unsafe { ks_string_free(out) };
        (rc, Some(serde_json::from_str(&text).unwrap()))
    }

    fn encrypted_field(name: &str, original: Option<&str>) -> Field {
        let mut meta = std::collections::HashMap::from([(
            sdk::META_ENCRYPTION.to_string(),
            sdk::ENCRYPTION_V1.to_string(),
        )]);
        if let Some(t) = original {
            meta.insert(sdk::META_ORIGINAL_TYPE.to_string(), t.to_string());
        }
        Field::new(name, DataType::LargeBinary, true).with_metadata(meta)
    }

    #[test]
    fn arrow_schema_info_lists_encrypted_columns() {
        let schema = Schema::new(vec![
            Field::new("customer_id", DataType::Int64, false),
            encrypted_field("email", Some("Utf8")),
            encrypted_field("photo", None),
            Field::new("amount", DataType::Float64, true),
        ])
        .with_metadata(std::collections::HashMap::from([
            (sdk::META_TABLE.to_string(), "customers".to_string()),
            (sdk::META_SUBJECT.to_string(), "customer_id".to_string()),
        ]));
        let (rc, info) = schema_info(arrow_schema_entry(&schema).as_bytes());
        assert_eq!(rc, KS_OK);
        assert_eq!(
            info.unwrap(),
            serde_json::json!({
                "table": "customers",
                "subject": "customer_id",
                "columns": [
                    {"name": "email", "original_type": "Utf8"},
                    {"name": "photo", "original_type": null},
                ],
            })
        );
    }

    #[test]
    fn arrow_schema_info_without_keyshred_metadata() {
        let schema = Schema::new(vec![Field::new("a", DataType::Utf8, true)]);
        let (rc, info) = schema_info(arrow_schema_entry(&schema).as_bytes());
        assert_eq!(rc, KS_OK);
        assert_eq!(
            info.unwrap(),
            serde_json::json!({"table": null, "subject": null, "columns": []})
        );
    }

    #[test]
    fn arrow_schema_info_rejects_bad_input() {
        assert_eq!(schema_info(b"not base64!").0, KS_ERR_CONFIG);
        assert_eq!(schema_info(b"AAAA").0, KS_ERR_CONFIG);
        let mut field = encrypted_field("email", Some("Utf8"));
        field.metadata_mut().insert(sdk::META_ENCRYPTION, "v9");
        let entry = arrow_schema_entry(&Schema::new(vec![field]));
        assert_eq!(schema_info(entry.as_bytes()).0, KS_ERR_CONFIG);
        let entry = arrow_schema_entry(&Schema::new(vec![encrypted_field("e", Some("Int64"))]));
        assert_eq!(schema_info(entry.as_bytes()).0, KS_ERR_CONFIG);
        // SAFETY: a null out-pointer is rejected before use.
        let rc = unsafe { ks_arrow_schema_info(ptr::null(), 0, ptr::null_mut()) };
        assert_eq!(rc, KS_ERR_INVALID_ARGUMENT);
    }
}
