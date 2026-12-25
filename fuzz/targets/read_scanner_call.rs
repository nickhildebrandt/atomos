// SPDX-License-Identifier: Apache-2.0

//! What the scan service reads that is not a scanner's (§7: every parser
//! boundary; decision 0224): a call on its socket, from any app that may
//! connect, read into the request it is or refused; and the file of the
//! keys people confirmed for scanners, which it reads at every scan. The
//! first byte chooses which; what the keys' file reads is written again
//! and read back as itself.
//!
//! Checksums: none.

use atomos_scand::{interface, keys};

/// One run: the first byte picks the reader, the rest is its input.
fn exercise(data: &[u8]) {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    if which % 2 == 0 {
        let _ = interface::read(input);
        return;
    }
    let text = String::from_utf8_lossy(input);
    if let Ok(read) = keys::read(&text) {
        assert_eq!(
            keys::read(&read.text()),
            Ok(read),
            "the keys written read back"
        );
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
        eprintln!("read_scanner_call: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
