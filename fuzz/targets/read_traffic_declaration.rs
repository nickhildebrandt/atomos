// SPDX-License-Identifier: Apache-2.0

//! What a machine's claim of its wires declares of its traffic
//! (`traffic:encrypted`'s field, STD-SEC-59; §7: every parser boundary):
//! the ports it answers on, each with the protocol it answers in, how it
//! asks for names, the links it provides, the resolvers of its project it
//! asks and the zones it asks them for. What it reads is written again and
//! read back the same.
//!
//! Checksums: none.

use atomos_config::expectations::traffic::Declared;

/// One run: the bytes as a declaration, and what it reads as again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(declared) = Declared::read(text) {
        let written = declared.written();
        assert_eq!(
            Declared::read(&written).as_ref(),
            Ok(&declared),
            "{written:?} is not read back as it was written"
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
        eprintln!("read_traffic_declaration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
