// SPDX-License-Identifier: Apache-2.0

//! The list of the crates a program is built from, as `atomos build` reads
//! it beside each program it lays into an image (§7: every parser
//! boundary): each line a crate's name, version, SHA-256 and scope. A list
//! lies wherever a program is handed from: the reading ends in the crates
//! or in a message, never in a panic.
//!
//! Checksums: none.

/// One run: the bytes, read as a list where they are text.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = atomos_engine::sbom::crates::read(text);
    }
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
        eprintln!("read_crate_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
