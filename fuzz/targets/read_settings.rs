// SPDX-License-Identifier: Apache-2.0

//! The settings file: written by the installer on the target machine, read at
//! every boot and by the tools that check it (§7: every parser boundary).
//!
//! Checksums: none.

/// One run: read the file.
fn exercise(data: &[u8]) {
    if let Ok(written) = std::str::from_utf8(data) {
        let _ = atomos_settings::Settings::read(written);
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
        eprintln!("read_settings: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
