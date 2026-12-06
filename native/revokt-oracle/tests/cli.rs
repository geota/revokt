// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//! The cdylib's exports answer what the CLI's pipes answer (#118), on the committed inputs that need no JVM to build:
//! every canonical JSON input of `canonical-json.tsv` (whose recorded replies must match too) and the certificate
//! fixtures and parser fuzz inputs the replay corpus starts from. The Panama binding's own test compares the whole replay
//! corpus, which only the JVM builds (revokt-engine `OracleExportsTest`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::slice;

use base64::prelude::BASE64_STANDARD;
use base64::Engine;
use revokt_oracle::ffi::{
    revokt_oracle_canonical_json, revokt_oracle_free, revokt_oracle_locate, revokt_oracle_x509,
};

type Export = unsafe extern "C" fn(*const u8, usize, *mut *mut u8, *mut usize) -> i32;

fn resources() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../revokt-engine/src/jvmTest/resources/dev/revokt/engine")
}

/// The CLI's replies to `inputs` through `revokt-oracle <command>`, one line each.
fn cli(command: &str, inputs: &[Vec<u8>]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_revokt-oracle"))
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut text = String::new();
    for input in inputs {
        text += &BASE64_STANDARD.encode(input);
        text += "\n";
    }
    text += "##\n";
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()).unwrap());
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(output.status.success());
    let mut lines: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.pop().as_deref(), Some("##"));
    assert_eq!(lines.len(), inputs.len());
    lines
}

/// The export's reply to `input` as the pipe's line: the status word for its code, then its buffer, base64 for a
/// canonical JSON `OK`.
fn export(export: Export, words: [&str; 4], base64_ok: bool, input: &[u8]) -> String {
    let mut out = ptr::null_mut();
    let mut out_len = 0;
    let code = unsafe { export(input.as_ptr(), input.len(), &mut out, &mut out_len) };
    assert!((0..4).contains(&code), "code {code}");
    let body = unsafe { slice::from_raw_parts(out, out_len) }.to_vec();
    unsafe { revokt_oracle_free(out, out_len) };
    let rest = if code == 0 && base64_ok {
        BASE64_STANDARD.encode(body)
    } else {
        String::from_utf8(body).unwrap()
    };
    format!("{}\t{rest}", words[code as usize])
}

fn files(dir: &Path, out: &mut Vec<Vec<u8>>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_none_or(|e| e == "der") {
            out.push(fs::read(path).unwrap());
        }
    }
}

#[test]
fn the_canonical_json_export_answers_the_cli_and_the_recorded_replies() {
    let table = fs::read_to_string(resources().join("json/canonical-json.tsv")).unwrap();
    let rows: Vec<(Vec<u8>, String)> = table
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.splitn(3, '\t').collect();
            (BASE64_STANDARD.decode(f[1]).unwrap(), f[2].to_string())
        })
        .collect();
    assert!(rows.len() > 4000, "{} rows", rows.len());
    let inputs: Vec<Vec<u8>> = rows.iter().map(|r| r.0.clone()).collect();
    let replies = cli("canonical-json", &inputs);
    for ((input, recorded), reply) in rows.iter().zip(&replies) {
        let exported = export(
            revokt_oracle_canonical_json,
            ["OK", "ERR", "-", "PANIC"],
            true,
            input,
        );
        assert_eq!(&exported, reply, "{}", BASE64_STANDARD.encode(input));
        assert_eq!(&exported, recorded, "{}", BASE64_STANDARD.encode(input));
    }
}

#[test]
fn the_3a_and_3b_exports_answer_the_cli() {
    let mut inputs = vec![vec![]];
    files(&resources().join("parse/certs"), &mut inputs);
    files(
        &resources().join("parse/CertificateParserFuzzTestInputs"),
        &mut inputs,
    );
    assert!(inputs.len() > 50, "{} inputs", inputs.len());
    for (command, export_fn, words) in [
        (
            "x509",
            revokt_oracle_x509 as Export,
            ["OK", "ERR", "-", "PANIC"],
        ),
        (
            "locate",
            revokt_oracle_locate,
            ["LOCATED", "NOT_LOCATED", "CANON", "PANIC"],
        ),
    ] {
        let replies = cli(command, &inputs);
        for (input, reply) in inputs.iter().zip(&replies) {
            assert_eq!(
                &export(export_fn, words, false, input),
                reply,
                "{command} {}",
                BASE64_STANDARD.encode(input)
            );
        }
    }
}
