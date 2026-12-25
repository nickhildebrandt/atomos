// SPDX-License-Identifier: Apache-2.0

//! Any text, as `atomos-composition` reads a composition record (decision
//! 0264, roadmap M15.60): the record's lines, the graph's canonical form
//! inside it, every node's and reason's text, and the vocabulary's checks
//! -- one owner for every file, one claimant for every object, each edge
//! one its derivation may draw. Never a panic; whatever is read is written
//! back as exactly the bytes it was read from, and its digest is the same
//! when read again. A seed is a small system of packages, a module's
//! resource and a file its owner ships and the resource writes.
//!
//! Checksums: none.

use atomos_composition::Composition;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(composition) = Composition::read(text) {
        let written = composition.canonical();
        assert_eq!(
            written, text,
            "a record read that is not its own canonical form"
        );
        let again = Composition::read(&written).map(|again| again.digest());
        assert_eq!(
            again.ok(),
            Some(composition.digest()),
            "one record, two digests"
        );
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
        eprintln!("read_composition: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
