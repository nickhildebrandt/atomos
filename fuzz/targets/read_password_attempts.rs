// SPDX-License-Identifier: Apache-2.0

//! The login daemon's file of failed attempts as atomos-password-policy's
//! throttle reads it (decision 0270; §7: every parser boundary). Any text
//! is read as each account's run or refused whole, never a panic; what is
//! read is written and read back the same; and the wait of any run is
//! within an hour.
//!
//! Checksums: none.

use atomos_password_policy::throttle::{self, LONGEST_WAIT};

/// One run: the bytes as the file's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(runs) = throttle::read(text) {
        let written = throttle::written(&runs);
        assert_eq!(throttle::read(&written).as_ref(), Some(&runs));
        for (_, run) in &runs {
            assert!(throttle::wait(run.failures) <= LONGEST_WAIT);
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_password_attempts: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
