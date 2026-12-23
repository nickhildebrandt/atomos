// SPDX-License-Identifier: Apache-2.0

//! A port with its protocol, `tcp/443`, as the configuration's ports and a
//! claim's port field are read (§7: every parser boundary): read or refused,
//! never a panic; a port read is never port 0, and written reads again as
//! itself.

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
        eprintln!("read_port: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
