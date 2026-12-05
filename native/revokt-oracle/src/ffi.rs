// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//! The cdylib's exports for the Panama binding (spec §9.1 "Harness": differential oracles in process; #118). Each oracle
//! export takes one input as a pointer and a length and answers exactly what the CLI's pipe answers for it, from the same
//! code (`x509::reply`, `locate::reply`, `canon::answer`): a status code for the reply's status word, and in `out` and
//! `out_len` a buffer the library allocated holding the bytes after that word and its tab. For `canonical_json`'s `OK`
//! that is the canonical JSON itself, which the pipe writes base64; otherwise it is the rest of the pipe's line.
//! `revokt_oracle_free` releases the buffer.
//!
//! Every export runs under `catch_unwind`. A panic inside the upstream crate is the oracle's own `PANIC` reply
//! (`REVOKT_ORACLE_PANICKED`, with its message); one anywhere else in the export is also `REVOKT_ORACLE_PANICKED`, with
//! no buffer (`out` null, `out_len` 0), where the CLI would have died.

use std::ffi::c_int;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use crate::{canon, locate, x509};

/// `OK` (3a, `canonical_json`) or `LOCATED` (3b).
pub const REVOKT_ORACLE_OK: c_int = 0;
/// `ERR` (3a, `canonical_json`) or `NOT_LOCATED` (3b).
pub const REVOKT_ORACLE_REJECTED: c_int = 1;
/// `CANON` (3b only): the envelope is delimited, the TBS walk fails.
pub const REVOKT_ORACLE_CANON: c_int = 2;
/// `PANIC`: a caught panic.
pub const REVOKT_ORACLE_PANICKED: c_int = 3;
/// A null `out` or `out_len`, a null `input` with a non-zero length, or a length over `isize::MAX`. Nothing is written.
pub const REVOKT_ORACLE_INVALID_ARGUMENT: c_int = 4;

/// Version of the oracle ABI; bumped with every change to an exported function (CONTRIBUTING: oracles are spec'd).
#[no_mangle]
pub extern "C" fn revokt_oracle_abi_version() -> u32 {
    1
}

/// The code for a reply's status word.
fn code(status: &str) -> c_int {
    match status {
        "OK" | "LOCATED" => REVOKT_ORACLE_OK,
        "ERR" | "NOT_LOCATED" => REVOKT_ORACLE_REJECTED,
        "CANON" => REVOKT_ORACLE_CANON,
        "PANIC" => REVOKT_ORACLE_PANICKED,
        _ => panic!("no status word {status:?}"),
    }
}

/// A pipe reply line split at its status word: the word's code and the rest of the line.
fn parts(line: &str) -> (c_int, Vec<u8>) {
    let (status, rest) = line
        .split_once('\t')
        .unwrap_or_else(|| panic!("no tab in {line:?}"));
    (code(status), rest.as_bytes().to_vec())
}

/// Runs `answer` over the `len` bytes at `input` under `catch_unwind` and hands its bytes to the caller in `out` and
/// `out_len`.
///
/// # Safety
///
/// `input` is null or points to `len` readable bytes; `out` and `out_len` are null or writable and aligned.
unsafe fn export(
    input: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
    answer: impl FnOnce(&[u8]) -> (c_int, Vec<u8>),
) -> c_int {
    if out.is_null()
        || out_len.is_null()
        || (input.is_null() && len != 0)
        || len > isize::MAX as usize
    {
        return REVOKT_ORACLE_INVALID_ARGUMENT;
    }
    unsafe {
        *out = ptr::null_mut();
        *out_len = 0;
    }
    let bytes = match len {
        0 => &[][..],
        _ => unsafe { slice::from_raw_parts(input, len) },
    };
    match catch_unwind(AssertUnwindSafe(|| answer(bytes))) {
        Ok((code, body)) => {
            let body = body.into_boxed_slice();
            unsafe {
                *out_len = body.len();
                *out = Box::into_raw(body).cast::<u8>();
            }
            code
        }
        Err(_) => REVOKT_ORACLE_PANICKED,
    }
}

/// Oracle 3a (`x509-parser` 0.18.1) on one certificate: the `revokt-oracle x509` reply.
///
/// Returns `REVOKT_ORACLE_OK`, `_REJECTED`, `_PANICKED` or `_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `input` is null or points to `len` readable bytes; `out` and `out_len` are null or writable, aligned storage.
#[no_mangle]
pub unsafe extern "C" fn revokt_oracle_x509(
    input: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> c_int {
    unsafe { export(input, len, out, out_len, |der| parts(&x509::reply(der))) }
}

/// Oracle 3b (the §9.2 TLV locator) on one certificate: the `revokt-oracle locate` reply.
///
/// Returns `REVOKT_ORACLE_OK`, `_REJECTED`, `_CANON`, `_PANICKED` or `_INVALID_ARGUMENT`.
///
/// # Safety
///
/// As [`revokt_oracle_x509`].
#[no_mangle]
pub unsafe extern "C" fn revokt_oracle_locate(
    input: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> c_int {
    unsafe { export(input, len, out, out_len, |der| parts(&locate::reply(der))) }
}

/// `canonical_json` 0.7.0 on one JSON text (spec §7.1): the `revokt-oracle canonical-json` reply, the canonical JSON
/// itself for `OK`.
///
/// Returns `REVOKT_ORACLE_OK`, `_REJECTED`, `_PANICKED` or `_INVALID_ARGUMENT`.
///
/// # Safety
///
/// As [`revokt_oracle_x509`].
#[no_mangle]
pub unsafe extern "C" fn revokt_oracle_canonical_json(
    input: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> c_int {
    unsafe {
        export(input, len, out, out_len, |text| {
            let (status, body) = canon::answer(text);
            (code(status), body)
        })
    }
}

/// Frees a buffer an export wrote to `out`, given the length it wrote to `out_len`; null is a no-op.
///
/// # Safety
///
/// `buffer` is null or a buffer from an export, not yet freed, and `len` is the length the export wrote with it.
#[no_mangle]
pub unsafe extern "C" fn revokt_oracle_free(buffer: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buffer.is_null() {
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buffer, len)) });
        }
    }));
}

#[cfg(test)]
#[path = "test/ffi.rs"]
mod tests;
