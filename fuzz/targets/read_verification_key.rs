// SPDX-License-Identifier: Apache-2.0

//! The journal's verification key as `atomos-keyring escrow` reads it from
//! the pipe `journalctl --setup-keys` prints it into (Q-439): the seed's
//! four groups of hexadecimal digits, the `/`, the first epoch and the
//! epoch's length -- then, where it is one, its epochs and the command that
//! verifies a journal with it. What comes through the pipe is whatever the
//! program at its other end printed.

use std::path::Path;

use atomos_vault::sealing::{VerificationKey, verification_command};

/// One run: the bytes as the line read from the pipe.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(key) = VerificationKey::read(text)
    {
        let _ = key.interval();
        let _ = key.sealed_from();
        let _ = verification_command(&key, &[Path::new("system.journal")]);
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
        eprintln!("read_verification_key: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
