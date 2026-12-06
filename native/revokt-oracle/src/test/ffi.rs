// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//! The cdylib's exports (#118): ABI version 1, each export's codes and buffer against the pipe's reply for the same
//! input, the argument checks, and a forced panic.
use super::*;
use crate::test_support::{certificate, certificate_with_tail};

type Export = unsafe extern "C" fn(*const u8, usize, *mut *mut u8, *mut usize) -> c_int;

/// `export` over `input` through its C signature: the code and a copy of the buffer, which is then freed.
fn call(export: Export, input: &[u8]) -> (c_int, Vec<u8>) {
    let mut out = ptr::null_mut();
    let mut out_len = usize::MAX;
    let code = unsafe { export(input.as_ptr(), input.len(), &mut out, &mut out_len) };
    assert!(!out.is_null(), "code {code} without a buffer");
    let body = unsafe { slice::from_raw_parts(out, out_len) }.to_vec();
    unsafe { revokt_oracle_free(out, out_len) };
    (code, body)
}

/// The reply line the pipe writes, rebuilt from an export's code and buffer as the Panama binding rebuilds it.
fn line(words: [&str; 4], (code, body): (c_int, Vec<u8>)) -> String {
    format!(
        "{}\t{}",
        words[code as usize],
        String::from_utf8(body).unwrap()
    )
}

const X509: [&str; 4] = ["OK", "ERR", "-", "PANIC"];
const LOCATE: [&str; 4] = ["LOCATED", "NOT_LOCATED", "CANON", "PANIC"];

/// A certificate both oracles accept, and inputs each rejects.
fn inputs() -> Vec<Vec<u8>> {
    vec![
        certificate(&[]),
        vec![],
        vec![0x30, 0x80],
        b"not a certificate".to_vec(),
        // A multi-octet tag after the SPKI: the TBS walk fails, so 3b answers CANON; 3a rejects it.
        certificate_with_tail(&[0x9f, 0x01, 0x00]),
    ]
}

#[test]
fn abi_version_is_one() {
    assert_eq!(revokt_oracle_abi_version(), 1);
}

#[test]
fn x509_answers_the_pipe_reply() {
    let codes: Vec<c_int> = inputs()
        .iter()
        .map(|der| {
            let answer = call(revokt_oracle_x509, der);
            let code = answer.0;
            assert_eq!(line(X509, answer), x509::reply(der));
            code
        })
        .collect();
    assert_eq!(codes, [REVOKT_ORACLE_OK, 1, 1, 1, 1]);
    assert_eq!(
        line(X509, call(revokt_oracle_x509, &[])),
        "ERR\tempty input"
    );
}

#[test]
fn locate_answers_the_pipe_reply() {
    let codes: Vec<c_int> = inputs()
        .iter()
        .map(|der| {
            let answer = call(revokt_oracle_locate, der);
            let code = answer.0;
            assert_eq!(line(LOCATE, answer), locate::reply(der));
            code
        })
        .collect();
    assert_eq!(codes, [REVOKT_ORACLE_OK, 1, 1, 1, REVOKT_ORACLE_CANON]);
    assert_eq!(
        line(LOCATE, call(revokt_oracle_locate, &[])),
        "NOT_LOCATED\tempty input"
    );
}

#[test]
fn canonical_json_returns_the_canonical_text_itself() {
    assert_eq!(
        call(
            revokt_oracle_canonical_json,
            b"{\"b\": 1, \"a\": [2.5, -0]}"
        ),
        (REVOKT_ORACLE_OK, b"{\"a\":[2.5E0,-0E0],\"b\":1}".to_vec())
    );
    // The pipe writes the same text base64; an error is the rest of the pipe's line.
    for text in [&b"[1,]"[..], b"", b"\"\\ud800\"", b"{\"a\":\n"] {
        let (code, body) = call(revokt_oracle_canonical_json, text);
        assert_eq!(code, REVOKT_ORACLE_REJECTED);
        assert_eq!(
            format!("ERR\t{}", String::from_utf8(body).unwrap()),
            canon::reply(text)
        );
    }
}

#[test]
fn a_panic_is_revokt_oracle_panicked_without_a_buffer() {
    let mut out = ptr::NonNull::<u8>::dangling().as_ptr();
    let mut out_len = 7;
    let input = [1u8];
    let code = unsafe {
        export(input.as_ptr(), 1, &mut out, &mut out_len, |_| {
            panic!("forced")
        })
    };
    assert_eq!(code, REVOKT_ORACLE_PANICKED);
    assert!(out.is_null());
    assert_eq!(out_len, 0);
    // An unknown status word is a panic inside the export too.
    let code = unsafe {
        export(input.as_ptr(), 1, &mut out, &mut out_len, |_| {
            parts("MAYBE\tx")
        })
    };
    assert_eq!(code, REVOKT_ORACLE_PANICKED);
}

#[test]
fn an_oracle_panic_reply_is_revokt_oracle_panicked_with_its_message() {
    assert_eq!(
        parts("PANIC\tlocator panic"),
        (REVOKT_ORACLE_PANICKED, b"locator panic".to_vec())
    );
    assert_eq!(code("PANIC"), REVOKT_ORACLE_PANICKED);
}

#[test]
fn bad_arguments_are_refused_and_nothing_is_written() {
    let input = [0x30u8];
    let mut out = ptr::NonNull::<u8>::dangling().as_ptr();
    let mut out_len = 7usize;
    for export in [
        revokt_oracle_x509 as Export,
        revokt_oracle_locate,
        revokt_oracle_canonical_json,
    ] {
        let refused = unsafe {
            [
                export(ptr::null(), 1, &mut out, &mut out_len),
                export(input.as_ptr(), 1, ptr::null_mut(), &mut out_len),
                export(input.as_ptr(), 1, &mut out, ptr::null_mut()),
                export(
                    input.as_ptr(),
                    isize::MAX as usize + 1,
                    &mut out,
                    &mut out_len,
                ),
            ]
        };
        assert_eq!(refused, [REVOKT_ORACLE_INVALID_ARGUMENT; 4]);
        assert_eq!(out, ptr::NonNull::<u8>::dangling().as_ptr());
        assert_eq!(out_len, 7);
        // A null input of length 0 is the empty input.
        let code = unsafe { export(ptr::null(), 0, &mut out, &mut out_len) };
        assert_eq!(code, REVOKT_ORACLE_REJECTED);
        unsafe { revokt_oracle_free(out, out_len) };
        out = ptr::NonNull::<u8>::dangling().as_ptr();
        out_len = 7;
    }
    unsafe { revokt_oracle_free(ptr::null_mut(), 0) };
}
