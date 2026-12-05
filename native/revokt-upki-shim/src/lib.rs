// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//! The upki shim (spec §3 module table, test-plan.md §9.3): `revokt_upki_config_new/free` over upki's `Config`, and
//! `revokt_upki_check` over `RevocationCheckInput::new` + `Store::check`, for the CI-only `revokt-engine-upki`. Never
//! `upki_check_revocation`, which parses the leaf with webpki and resolves the issuer itself. Every result is one of
//! upki's `upki_result` codes: `Store::check`'s `Result` mapped exactly as `upki_check_revocation` maps it, errors
//! through upki's own `From<Error> for upki_result`; a panic is `UPKI_ERR_PANICKED` (`catch_unwind`).

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::slice;

use upki::ffi::upki_result;
use upki::revocation::{
    CertSerial, CtTimestamp, IssuerSpkiHash, RevocationCheckInput, RevocationStatus, Store,
};
use upki::{Config, Error};

/// An opaque handle over one upki `Config`, read from the TOML file `revokt_upki_config_new` was given.
pub struct revokt_upki_config(Config);

/// One SCT of the leaf: the CT log id and the timestamp, as upki's `CtTimestamp` holds them.
#[repr(C)]
pub struct revokt_upki_sct {
    /// The log id, the SHA-256 of the log's key.
    pub log_id: [u8; 32],
    /// The SCT timestamp in milliseconds (the RFC 6962 u64).
    pub timestamp: u64,
}

/// `f`'s result code, or `UPKI_ERR_PANICKED` when it panics, as upki's ffi.rs does.
fn guarded(f: impl FnOnce() -> upki_result) -> c_int {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(upki_result::UPKI_ERR_PANICKED) as c_int
}

/// Reads the upki configuration at `path` (a NUL-terminated UTF-8 path) and writes a new handle to `out`.
///
/// Returns `UPKI_OK`; `UPKI_ERR_NULL_POINTER` when `path` or `out` is null (never upki's default-path search);
/// `UPKI_ERR_CONFIG_PATH` when `path` is not UTF-8; or upki's code for a config it cannot read or decode.
///
/// # Safety
///
/// `path` is null or a NUL-terminated string; `out` is null or writable, aligned storage for a pointer.
#[no_mangle]
pub unsafe extern "C" fn revokt_upki_config_new(
    path: *const c_char,
    out: *mut *mut revokt_upki_config,
) -> c_int {
    guarded(|| {
        if path.is_null() || out.is_null() {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }
        let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str() else {
            return upki_result::UPKI_ERR_CONFIG_PATH;
        };
        match Config::from_file(Path::new(path)) {
            Ok(config) => {
                unsafe { *out = Box::into_raw(Box::new(revokt_upki_config(config))) };
                upki_result::UPKI_OK
            }
            Err(err) => err.into(),
        }
    })
}

/// Frees a handle from `revokt_upki_config_new`; null is a no-op.
///
/// # Safety
///
/// `config` is null or a handle from `revokt_upki_config_new` not yet freed.
#[no_mangle]
pub unsafe extern "C" fn revokt_upki_config_free(config: *mut revokt_upki_config) {
    guarded(|| {
        if !config.is_null() {
            drop(unsafe { Box::from_raw(config) });
        }
        upki_result::UPKI_OK
    });
}

/// Checks one certificate: `Store::check` over `RevocationCheckInput::new(serial, spki_hash, scts)`.
///
/// Returns `UPKI_REVOCATION_NOT_COVERED`, `_REVOKED` or `_NOT_REVOKED`; upki's code for a `Store::check` error
/// (`UPKI_ERR_REVOCATION_NO_DATA` among them); `UPKI_ERR_NULL_POINTER` for a null `config` or `spki_hash`, or a null
/// `serial` or `scts` with a non-zero length; `UPKI_ERR_PANICKED` for a panic.
///
/// # Safety
///
/// `config` is a live handle; `serial` points to `serial_len` bytes, `spki_hash` to 32 bytes and `scts` to `n`
/// values (`serial` and `scts` may be null when their length is 0).
#[no_mangle]
pub unsafe extern "C" fn revokt_upki_check(
    config: *const revokt_upki_config,
    serial: *const u8,
    serial_len: usize,
    spki_hash: *const u8,
    scts: *const revokt_upki_sct,
    n: usize,
) -> c_int {
    guarded(|| {
        if config.is_null()
            || spki_hash.is_null()
            || (serial.is_null() && serial_len != 0)
            || (scts.is_null() && n != 0)
        {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }
        let config = unsafe { &(*config).0 };
        let serial = match serial_len {
            0 => &[][..],
            _ => unsafe { slice::from_raw_parts(serial, serial_len) },
        };
        let mut hash = [0u8; 32];
        hash.copy_from_slice(unsafe { slice::from_raw_parts(spki_hash, 32) });
        let scts = match n {
            0 => &[][..],
            _ => unsafe { slice::from_raw_parts(scts, n) },
        };
        let input = RevocationCheckInput::new(
            CertSerial(serial.to_vec()),
            IssuerSpkiHash(hash),
            scts.iter()
                .map(|s| CtTimestamp {
                    log_id: s.log_id,
                    timestamp: s.timestamp,
                })
                .collect(),
        );
        // upki_check_revocation's mapping (upki v1.0.1 ffi.rs), line for line.
        match Store::from_config(config).check(&input) {
            Ok(status) => match status {
                RevocationStatus::NotCoveredByRevocationData => {
                    upki_result::UPKI_REVOCATION_NOT_COVERED
                }
                RevocationStatus::CertainlyRevoked => upki_result::UPKI_REVOCATION_REVOKED,
                RevocationStatus::NotRevoked => upki_result::UPKI_REVOCATION_NOT_REVOKED,
            },
            Err(err) => Error::Revocation(err).into(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::path::PathBuf;
    use std::ptr;

    /// A fresh directory under the system temp directory.
    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("revokt-upki-shim-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A handle over a config whose cache directory is `dir`, as revokt-engine-upki writes it.
    fn config(dir: &Path) -> *mut revokt_upki_config {
        let toml = dir.join("config.toml");
        fs::write(
            &toml,
            format!(
                "cache-dir = {:?}\n[revocation]\nfetch-url = \"https://upki.invalid/\"\n",
                dir.to_str().unwrap()
            ),
        )
        .unwrap();
        let path = CString::new(toml.to_str().unwrap()).unwrap();
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { revokt_upki_config_new(path.as_ptr(), &mut out) },
            0
        );
        assert!(!out.is_null());
        out
    }

    fn check(
        c: *const revokt_upki_config,
        serial: *const u8,
        serial_len: usize,
        hash: *const u8,
        scts: *const revokt_upki_sct,
        n: usize,
    ) -> c_int {
        unsafe { revokt_upki_check(c, serial, serial_len, hash, scts, n) }
    }

    #[test]
    fn a_panic_is_upki_err_panicked() {
        assert_eq!(guarded(|| panic!("forced")), 19);
        assert_eq!(guarded(|| upki_result::UPKI_REVOCATION_REVOKED), 2);
    }

    #[test]
    fn null_pointers_are_refused() {
        let mut out = ptr::null_mut();
        assert_eq!(unsafe { revokt_upki_config_new(ptr::null(), &mut out) }, 16);
        let path = CString::new("/nonexistent").unwrap();
        assert_eq!(
            unsafe { revokt_upki_config_new(path.as_ptr(), ptr::null_mut()) },
            16
        );
        let hash = [0u8; 32];
        assert_eq!(
            check(ptr::null(), ptr::null(), 0, hash.as_ptr(), ptr::null(), 0),
            16
        );
        let dir = temp("null");
        let c = config(&dir);
        assert_eq!(check(c, ptr::null(), 0, ptr::null(), ptr::null(), 0), 16);
        assert_eq!(check(c, ptr::null(), 1, hash.as_ptr(), ptr::null(), 0), 16);
        assert_eq!(check(c, ptr::null(), 0, hash.as_ptr(), ptr::null(), 1), 16);
        unsafe { revokt_upki_config_free(c) };
        unsafe { revokt_upki_config_free(ptr::null_mut()) };
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_errors_are_upki_codes() {
        let mut out = ptr::null_mut();
        let missing = CString::new("/nonexistent/revokt/config.toml").unwrap();
        assert_eq!(
            unsafe { revokt_upki_config_new(missing.as_ptr(), &mut out) },
            33
        );
        let dir = temp("decode");
        let toml = dir.join("config.toml");
        fs::write(&toml, "not toml = = =").unwrap();
        let path = CString::new(toml.to_str().unwrap()).unwrap();
        assert_eq!(
            unsafe { revokt_upki_config_new(path.as_ptr(), &mut out) },
            32
        );
        assert!(out.is_null());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_index_is_no_data_76_with_or_without_scts() {
        let dir = temp("nodata");
        let c = config(&dir);
        let hash = [0u8; 32];
        let serial = [1u8];
        let sct = revokt_upki_sct {
            log_id: [0u8; 32],
            timestamp: 1,
        };
        assert_eq!(check(c, serial.as_ptr(), 1, hash.as_ptr(), &sct, 1), 76);
        assert_eq!(
            check(c, serial.as_ptr(), 1, hash.as_ptr(), ptr::null(), 0),
            76
        );
        unsafe { revokt_upki_config_free(c) };
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_corrupt_index_is_index_decode_75() {
        let dir = temp("corrupt");
        fs::create_dir_all(dir.join("revocation")).unwrap();
        fs::write(dir.join("revocation").join("index.bin"), b"notanindex").unwrap();
        let c = config(&dir);
        let hash = [0u8; 32];
        assert_eq!(check(c, ptr::null(), 0, hash.as_ptr(), ptr::null(), 0), 75);
        unsafe { revokt_upki_config_free(c) };
        fs::remove_dir_all(&dir).unwrap();
    }
}
