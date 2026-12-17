//! AES-KWP (`encrypt`/`decrypt … kwp`, spec §5.8; r2 only, so no c2 test to port) end to
//! end against the real `r2` binary: one piped REPL session (PlainIo, §11 D2) over the
//! MemoryProvider with the RFC 5649 section 6 vectors as hex, base64 and file input, a
//! multi-kilobyte file round trip, and the error panels. The mode has no parameter, so
//! the session never answers an IV prompt.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::path::{Path, PathBuf};

use assert_cmd::Command;

const KEK: &str = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8";
const PLAIN_20: &str = "c37b7e6492584340bed12207808941155068f738";
const WRAPPED_20: &str = "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a";
const PLAIN_7: &str = "466f7250617369";
const WRAPPED_7: &str = "afbeb0f07dfbf5419200f2ccb50bb24f";
/// WRAPPED_7 in standard base64.
const WRAPPED_7_B64: &str = "r76w8H379UGSAPLMtQuyTw==";

fn r2(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_r2"));
    cmd.env_clear()
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|v| ("LLVM_PROFILE_FILE", v)))
        // Windows: the crypto APIs behind OpenSSL's entropy source fail in a process without
        // %SystemRoot%
        .envs(std::env::var_os("SYSTEMROOT").map(|v| ("SYSTEMROOT", v)))
        .env("HOME", dir)
        .current_dir(dir);
    cmd
}

fn write_config(dir: &Path) -> PathBuf {
    let path = dir.join("r2.yaml");
    let text = format!(
        "app:\n  history_file: {}\n  log:\n    file: {}\nsofthsm:\n  autodetect: false\n",
        dir.join("history").display(),
        dir.join("r2.log").display(),
    );
    std::fs::write(&path, text).unwrap();
    path
}

/// Runs one piped session; returns stdout.
fn session(dir: &Path, lines: &[String]) -> String {
    let config = write_config(dir);
    let mut input = lines.join("\n");
    input.push('\n');
    let output = r2(dir)
        .arg("--config")
        .arg(&config)
        .write_stdin(input.into_bytes())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    String::from_utf8(output.stdout).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The lines of `out` that are exactly `line`.
fn count(out: &str, line: &str) -> usize {
    out.lines().filter(|l| *l == line).count()
}

#[test]
fn kwp_session_wraps_and_unwraps_the_rfc_vectors() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("wrapped.bin"), unhex(WRAPPED_20)).unwrap();
    let big: Vec<u8> = (0..2411usize).map(|i| (i * 11 + 5) as u8).collect();
    std::fs::write(dir.path().join("big.bin"), &big).unwrap();
    let out = session(
        dir.path(),
        &[
            format!("load mem aes {KEK} --label kek"),
            format!("encrypt mem:kek kwp {PLAIN_20}"),
            format!("encrypt mem:kek kwp {PLAIN_7}"),
            format!("decrypt mem:kek kwp {WRAPPED_7}"),
            // quoted: an unquoted token with `=` would read as name=value
            format!("decrypt mem:kek kwp \"b64:{WRAPPED_7_B64}\""),
            "decrypt mem:kek kwp --in wrapped.bin".to_owned(),
            "decrypt mem:kek kwp --in wrapped.bin --out plain.bin --outformat raw".to_owned(),
            "encrypt mem:kek kwp --in big.bin --out big.kwp --outformat raw".to_owned(),
            "decrypt mem:kek kwp --in big.kwp --out big.out --outformat raw".to_owned(),
            "ops mem".to_owned(),
            "exit".to_owned(),
        ],
    );
    assert!(out.contains("ciphertext — AES-KWP"), "{out}");
    assert!(out.contains("plaintext — AES-KWP"), "{out}");
    assert_eq!(count(&out, WRAPPED_20), 1, "{out}");
    assert_eq!(count(&out, WRAPPED_7), 1, "{out}");
    assert_eq!(count(&out, PLAIN_7), 2, "{out}"); // hex and base64 input
    assert_eq!(count(&out, PLAIN_20), 1, "{out}"); // file input
    assert!(!out.contains("error"), "{out}");
    // RFC 5649 fixes the initial value: nothing is asked for
    assert!(!out.contains("IV") && !out.contains("(random)"), "{out}");
    assert_eq!(
        std::fs::read(dir.path().join("plain.bin")).unwrap(),
        unhex(PLAIN_20)
    );
    let wrapped = std::fs::read(dir.path().join("big.kwp")).unwrap();
    assert_eq!(wrapped.len(), 2411usize.div_ceil(8) * 8 + 8);
    assert_eq!(std::fs::read(dir.path().join("big.out")).unwrap(), big);
    assert!(out.contains(" encrypt   kwp      AES-KWP "), "{out}");
    assert!(out.contains(" decrypt   kwp      AES-KWP "), "{out}");
}

#[test]
fn kwp_failures_are_errors_without_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let mut flipped = unhex(WRAPPED_20);
    flipped[9] ^= 0x10;
    let flipped: String = flipped.iter().map(|b| format!("{b:02x}")).collect();
    let mut wrong_key = unhex(KEK);
    wrong_key[0] ^= 1;
    let wrong_key: String = wrong_key.iter().map(|b| format!("{b:02x}")).collect();
    let out = session(
        dir.path(),
        &[
            format!("load mem aes {KEK} --label kek"),
            format!("load mem aes {wrong_key} --label wrong"),
            format!("decrypt mem:kek kwp {flipped}"),
            format!("decrypt mem:wrong kwp {WRAPPED_20}"),
            format!("decrypt mem:kek kwp {}", &WRAPPED_20[..40]), // 20 bytes
            format!("decrypt mem:kek kwp {}", &WRAPPED_20[..16]), // 8 bytes
            format!("decrypt mem:kek kwp {flipped} --out leak.bin --outformat raw"),
            "exit".to_owned(),
        ],
    );
    let integrity = "AES-KWP unwrap failed: integrity check failed (wrong key or altered data)";
    assert_eq!(out.matches(integrity).count(), 3, "{out}");
    // (the panel wraps this one after "got")
    assert!(
        out.contains("AES-KWP unwrap failed: the wrapped data must be a multiple of 8 bytes, got"),
        "{out}"
    );
    assert!(
        out.contains("AES-KWP unwrap failed: the wrapped data must be at least 16 bytes, got 8"),
        "{out}"
    );
    assert!(!out.contains("plaintext"), "{out}");
    assert!(!out.contains(PLAIN_20), "{out}");
    assert!(!dir.path().join("leak.bin").exists());
}
