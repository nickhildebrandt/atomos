// SPDX-License-Identifier: Apache-2.0

//! What `journalctl --verify` and `journalctl --header` say of a sealed
//! journal's files, as `atomos_vault::sealing` holds it to proof that each
//! is sealed (Q-439): every file named in the input's first line, a `PASS:`
//! line each and the line after it, and the compatible flags of a header.
//! What `journalctl` says of a file is shaped by the file, which whoever was
//! root on the machine could write.

use std::path::Path;

use atomos_vault::sealing::{sealed_continuously, verified};

/// One run: the first line the files, separated by spaces; the rest what
/// `journalctl` said, read both as a verification and as a header.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (named, said) = text.split_once('\n').unwrap_or((text, ""));
    let files: Vec<&Path> = named.split(' ').map(Path::new).collect();
    if let Err(unverified) = verified(said, &files) {
        let _ = unverified.to_string();
    }
    let _ = sealed_continuously(said);
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("judge_journal_verification: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
