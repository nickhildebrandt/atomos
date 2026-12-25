// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-249, REQ-FORMAT-250. Technique: property. Oracle: invariant.
//!
//! The common `ar` archive, as the engine reads a Debian package's
//! container (§7: every parser boundary): the magic, each member's header
//! of sixty bytes, its contents and the line feed after odd ones.
//!
//! The reader answers or refuses, never panics, and stops; what it answers
//! is the input whole: each member a name of the common format -- not
//! empty, at most sixteen bytes, no slash, and no space or NUL, where GNU
//! `ar` ends a name and dpkg-deb does not -- and contents that lie in the
//! input, one header and its padded contents after another to the last
//! byte. A seed is a package dpkg-deb built, one GNU `ar` would write, and
//! one cut short.

use atomos_archive_read::ar;

fn exercise(data: &[u8]) {
    let Ok(members) = ar::read(data) else {
        return;
    };
    let mut laid = 8;
    for member in &members {
        assert!(
            !member.name.is_empty()
                && member.name.len() <= 16
                && !member
                    .name
                    .iter()
                    .any(|byte| matches!(byte, b'/' | b' ' | b'\0')),
            "a name the common format does not hold: {:?}",
            member.name
        );
        let at = laid + 60;
        assert_eq!(
            data.get(at..at + member.contents.len()),
            Some(member.contents),
            "contents not where their header puts them"
        );
        laid = at + member.contents.len() + member.contents.len() % 2;
    }
    assert_eq!(laid, data.len(), "members that are not the archive whole");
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
        eprintln!("read_ar: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
