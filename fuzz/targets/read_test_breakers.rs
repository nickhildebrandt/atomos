// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! The breakers file of a test image (Q-230; docs/boot/testd.md, "How each
//! claim is broken"), as the test daemon reads it for its breaking run: a
//! line a claim -- its id and `commands` with the scripts that break and
//! mend it, `stopped` or `stopped-alone` with its units and scripts, or
//! `wireguard-peer-removed` with the device and the peer's key, each with
//! the outcome its fault makes of the claim and either with `voter` after
//! it, or `refusing` with its scripts, outcome and the refusal it provokes,
//! or `unbreakable` and why -- each line read alone, `atomos_test_world::breakers::Line::read`.
//! The build writes it into the image, from modules anyone may write. Each
//! line reads as a breaker or is refused by the field that makes it none;
//! a breaker read is written by `Line::written` as one line, which reads
//! back as the same breaker.
//!
//! Its seeds are the document's three lines, a breaker that takes a voter,
//! units named twice, a line short of a script, `voter` written twice and a
//! way of breaking there is none of.
//!
//! Checksums: none.

use atomos_test_world::breakers::Line;

/// One run: the bytes as the breakers file, each line read alone.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for line in text.split('\n') {
        let Ok(read) = Line::read(line) else {
            continue;
        };
        let written = read.written();
        assert_eq!(
            written.matches('\n').count(),
            1,
            "a breaker written is one line: {written:?}"
        );
        assert_eq!(
            Line::read(written.trim_end_matches('\n')),
            Ok(read),
            "a breaker written reads back as another"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
