// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

//! C interface to KeyShred, built as `libkeyshred.a`.
//!
//! Used by the C++ DuckDB extension and any other C or C++ caller. The
//! matching header is `include/keyshred.h`. Every function returns a status
//! code (`KS_OK` = 0) and never unwinds a Rust panic across the boundary. The
//! caller owns all buffers.
//!
//! It exposes the encryption format (functions taking a raw DEK, for tests
//! and other implementations) and the SDK (`client` module: a client handle
//! with batch encrypt and decrypt, forget and legal holds), so that nothing
//! is reimplemented in C++. This is the only crate in the workspace that may
//! use `unsafe`; every block carries a `// SAFETY:` comment.

#![deny(unsafe_op_in_unsafe_fn)]

mod client;
pub use client::*;

use sdk::format::{self as core, Context, Dek, Error, KeyId, DEK_LEN, KEY_ID_LEN};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub const KS_OK: i32 = 0;
pub const KS_ERR_INVALID_ARGUMENT: i32 = 1;
pub const KS_ERR_BUFFER_TOO_SMALL: i32 = 2;
pub const KS_ERR_TOO_SHORT: i32 = 3;
pub const KS_ERR_UNSUPPORTED_VERSION: i32 = 4;
pub const KS_ERR_UNSUPPORTED_MODE: i32 = 5;
pub const KS_ERR_AUTHENTICATION_FAILED: i32 = 6;
pub const KS_ERR_RNG: i32 = 7;
pub const KS_ERR_INTERNAL: i32 = 99;

fn code(err: &Error) -> i32 {
    match err {
        Error::TooShort => KS_ERR_TOO_SHORT,
        Error::UnsupportedVersion(_) => KS_ERR_UNSUPPORTED_VERSION,
        Error::UnsupportedMode(_) => KS_ERR_UNSUPPORTED_MODE,
        Error::AuthenticationFailed => KS_ERR_AUTHENTICATION_FAILED,
        Error::Rng => KS_ERR_RNG,
    }
}

/// Borrow a (pointer, length) pair as a slice. A null pointer is allowed only
/// for an empty slice.
unsafe fn slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees `ptr` points to `len` readable bytes.
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

unsafe fn write_out(data: &[u8], out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32 {
    if out_len.is_null() {
        return KS_ERR_INVALID_ARGUMENT;
    }
    // SAFETY: checked non-null above; the caller provides a valid pointer.
    unsafe { *out_len = data.len() };
    if data.len() > out_cap {
        return KS_ERR_BUFFER_TOO_SMALL;
    }
    if !data.is_empty() {
        if out.is_null() {
            return KS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out` has room for `out_cap` >= data.len() bytes.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    }
    KS_OK
}

fn guarded(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(KS_ERR_INTERNAL)
}

/// Library version as a NUL-terminated string.
#[no_mangle]
pub extern "C" fn ks_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Ciphertext length for a plaintext of `plaintext_len` bytes.
#[no_mangle]
pub extern "C" fn ks_ciphertext_len(plaintext_len: usize) -> usize {
    core::ciphertext_len(plaintext_len)
}

/// Encrypt one value in randomised mode.
///
/// # Safety
/// `dek` must point to 32 bytes and `key_id` to 16 bytes. Each (pointer,
/// length) pair must describe readable memory. `out` must have room for
/// `out_cap` bytes and `out_len` must be writable.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn ks_encrypt(
    dek: *const u8,
    key_id: *const u8,
    table: *const u8,
    table_len: usize,
    column: *const u8,
    column_len: usize,
    subject_id: *const u8,
    subject_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded from this function's contract.
        let (Some(dek), Some(id), Some(table), Some(column), Some(subject), Some(pt)) = (unsafe {
            (
                slice(dek, DEK_LEN),
                slice(key_id, KEY_ID_LEN),
                slice(table, table_len),
                slice(column, column_len),
                slice(subject_id, subject_id_len),
                slice(plaintext, plaintext_len),
            )
        }) else {
            return KS_ERR_INVALID_ARGUMENT;
        };
        let dek = Dek::from_bytes(dek.try_into().expect("length checked"));
        let id = KeyId(id.try_into().expect("length checked"));
        let ctx = Context {
            table,
            column,
            subject_id: subject,
        };
        match core::encrypt(&dek, &id, &ctx, pt) {
            // SAFETY: forwarded from this function's contract.
            Ok(ct) => unsafe { write_out(&ct, out, out_cap, out_len) },
            Err(e) => code(&e),
        }
    })
}

/// Decrypt one value.
///
/// # Safety
/// Same rules as [`ks_encrypt`].
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn ks_decrypt(
    dek: *const u8,
    table: *const u8,
    table_len: usize,
    column: *const u8,
    column_len: usize,
    subject_id: *const u8,
    subject_id_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded from this function's contract.
        let (Some(dek), Some(table), Some(column), Some(subject), Some(ct)) = (unsafe {
            (
                slice(dek, DEK_LEN),
                slice(table, table_len),
                slice(column, column_len),
                slice(subject_id, subject_id_len),
                slice(ciphertext, ciphertext_len),
            )
        }) else {
            return KS_ERR_INVALID_ARGUMENT;
        };
        let dek = Dek::from_bytes(dek.try_into().expect("length checked"));
        let ctx = Context {
            table,
            column,
            subject_id: subject,
        };
        match core::decrypt(&dek, &ctx, ct) {
            // SAFETY: forwarded from this function's contract.
            Ok(pt) => unsafe { write_out(&pt, out, out_cap, out_len) },
            Err(e) => code(&e),
        }
    })
}

/// Copy the 16-byte key id of a ciphertext into `out`.
///
/// # Safety
/// `ciphertext` must describe readable memory and `out` must have room for 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn ks_key_id(
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded from this function's contract.
        let Some(ct) = (unsafe { slice(ciphertext, ciphertext_len) }) else {
            return KS_ERR_INVALID_ARGUMENT;
        };
        if out.is_null() {
            return KS_ERR_INVALID_ARGUMENT;
        }
        match core::key_id(ct) {
            Ok(id) => {
                // SAFETY: `out` has room for 16 bytes per the contract.
                unsafe { std::ptr::copy_nonoverlapping(id.0.as_ptr(), out, KEY_ID_LEN) };
                KS_OK
            }
            Err(e) => code(&e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_round_trip() {
        let dek = [9u8; DEK_LEN];
        let id = [3u8; KEY_ID_LEN];
        let (t, c, s, pt) = (b"customers", b"email", b"4711", b"ada@example.com");
        let mut ct = vec![0u8; ks_ciphertext_len(pt.len())];
        let mut n = 0usize;
        let rc = unsafe {
            ks_encrypt(
                dek.as_ptr(),
                id.as_ptr(),
                t.as_ptr(),
                t.len(),
                c.as_ptr(),
                c.len(),
                s.as_ptr(),
                s.len(),
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut n,
            )
        };
        assert_eq!(rc, KS_OK);
        assert_eq!(n, ct.len());

        let mut back = vec![0u8; ct.len()];
        let mut m = 0usize;
        let rc = unsafe {
            ks_decrypt(
                dek.as_ptr(),
                t.as_ptr(),
                t.len(),
                c.as_ptr(),
                c.len(),
                s.as_ptr(),
                s.len(),
                ct.as_ptr(),
                ct.len(),
                back.as_mut_ptr(),
                back.len(),
                &mut m,
            )
        };
        assert_eq!(rc, KS_OK);
        assert_eq!(&back[..m], pt);

        let mut got = [0u8; KEY_ID_LEN];
        assert_eq!(
            unsafe { ks_key_id(ct.as_ptr(), ct.len(), got.as_mut_ptr()) },
            KS_OK
        );
        assert_eq!(got, id);
    }

    /// The C header must declare the same constants as this crate.
    #[test]
    fn header_matches_rust_constants() {
        let header = include_str!("../include/keyshred.h");
        let expected = [
            ("KS_DEK_LEN", DEK_LEN as i32),
            ("KS_KEY_ID_LEN", KEY_ID_LEN as i32),
            ("KS_OK", KS_OK),
            ("KS_ERR_INVALID_ARGUMENT", KS_ERR_INVALID_ARGUMENT),
            ("KS_ERR_BUFFER_TOO_SMALL", KS_ERR_BUFFER_TOO_SMALL),
            ("KS_ERR_TOO_SHORT", KS_ERR_TOO_SHORT),
            ("KS_ERR_UNSUPPORTED_VERSION", KS_ERR_UNSUPPORTED_VERSION),
            ("KS_ERR_UNSUPPORTED_MODE", KS_ERR_UNSUPPORTED_MODE),
            ("KS_ERR_AUTHENTICATION_FAILED", KS_ERR_AUTHENTICATION_FAILED),
            ("KS_ERR_RNG", KS_ERR_RNG),
            ("KS_ERR_LEGAL_HOLD", KS_ERR_LEGAL_HOLD),
            ("KS_ERR_CONFIG", KS_ERR_CONFIG),
            ("KS_ERR_KEY_ACCESS", KS_ERR_KEY_ACCESS),
            ("KS_ERR_PARTIAL", KS_ERR_PARTIAL),
            ("KS_HOLD_CHANGED", KS_HOLD_CHANGED),
            ("KS_HOLD_UNCHANGED", KS_HOLD_UNCHANGED),
            ("KS_HOLD_CONFLICT", KS_HOLD_CONFLICT),
            ("KS_HOLD_FAILED", KS_HOLD_FAILED),
            ("KS_ERR_INTERNAL", KS_ERR_INTERNAL),
        ];
        for (name, value) in expected {
            let found = header.lines().find_map(|line| {
                let mut parts = line.split_whitespace();
                (parts.next() == Some("#define") && parts.next() == Some(name))
                    .then(|| parts.next())
                    .flatten()
                    .and_then(|v| v.parse::<i32>().ok())
            });
            assert_eq!(found, Some(value), "{name} in keyshred.h");
        }
    }

    #[test]
    fn small_buffer_reports_needed_size() {
        let dek = [9u8; DEK_LEN];
        let id = [3u8; KEY_ID_LEN];
        let mut n = 0usize;
        let mut tiny = [0u8; 4];
        let rc = unsafe {
            ks_encrypt(
                dek.as_ptr(),
                id.as_ptr(),
                b"t".as_ptr(),
                1,
                b"c".as_ptr(),
                1,
                b"s".as_ptr(),
                1,
                b"x".as_ptr(),
                1,
                tiny.as_mut_ptr(),
                tiny.len(),
                &mut n,
            )
        };
        assert_eq!(rc, KS_ERR_BUFFER_TOO_SMALL);
        assert_eq!(n, ks_ciphertext_len(1));
    }
}
