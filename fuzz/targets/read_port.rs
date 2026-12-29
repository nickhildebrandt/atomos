// SPDX-License-Identifier: Apache-2.0

//! A port with its protocol, `tcp/443`, as the configuration's ports and a
//! claim's port field are read (§7: every parser boundary): read or refused,
//! never a panic; a port read is never port 0, and written reads again as
//! itself.
//!
//! Checksums: none.

use atomos_port::Port;

/// One run: the bytes read as a port, and a port read written and read again.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Some(port) = Port::read(&text) {
        let written = port.written();
        assert_eq!(Port::read(&written), Some(port), "{text:?} as {written:?}");
        assert!(text.starts_with(port.protocol.word()), "{text:?}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
