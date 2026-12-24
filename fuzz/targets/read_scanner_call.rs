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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
