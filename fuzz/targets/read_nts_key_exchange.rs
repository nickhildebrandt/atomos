// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-134. Technique: fuzz. Oracle: invariant.
//!
//! An NTS key exchange server's answer as `atomos-ntp` reads it (RFC 8915
//! section 4, decision 0153): an answer read whole is one the test for a
//! whole message finds whole at its very end.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_ntp::key_exchange::{complete, read};

    let whole = complete(data);
    if let Ok(response) = read(data) {
        assert_eq!(whole.ok(), Some(Some(data.len())), "{response:?}");
        assert!(response.cookies.len() <= 8);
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
        eprintln!("read_nts_key_exchange: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
