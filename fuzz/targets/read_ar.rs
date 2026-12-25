// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-249, REQ-FORMAT-250, REQ-FORMAT-254. Technique: property. Oracle: invariant.
//!
//! The `ar` archive in both its dialects (§7: every parser boundary): the
//! common format as the engine reads a Debian package's container, and a
//! static library as its leak check reads one -- the magic, each member's
//! header of sixty bytes, its contents and the line feed after odd ones.
//!
//! The reader answers or refuses, never panics, and stops; what it answers
//! is the input whole: each member a name of its dialect -- in a package
//! not empty, at most sixteen bytes, no slash, and no space or NUL, where
//! GNU `ar` ends a name and dpkg-deb does not; in a static library that,
//! or one of GNU's tables or a place in its table of long names -- and
//! contents that lie in the input, one header and its padded contents
//! after another to the last byte, a static library's last line feed
//! alone left off. Whatever a package reads as, a static library reads
//! as too. A seed is a package dpkg-deb built, one GNU `ar` would write,
//! and one cut short.

use atomos_archive_read::ar;

/// Whether `name` is one a member of `dialect` may have.
fn held(name: &[u8], dialect: ar::Dialect) -> bool {
    let ordinary = !name.is_empty()
        && name.len() <= 16
        && !name.iter().any(|byte| matches!(byte, b'/' | b' ' | b'\0'));
    let gnu = matches!(name, b"/" | b"//" | b"/SYM64")
        || name
            .strip_prefix(b"/")
            .is_some_and(|place| !place.is_empty() && place.iter().all(u8::is_ascii_digit));
    ordinary || (dialect == ar::Dialect::StaticLibrary && gnu)
}

/// What `data` reads as in `dialect`, held to the input whole.
fn read(data: &[u8], dialect: ar::Dialect) -> Option<Vec<ar::Member<'_>>> {
    let members = ar::read(data, dialect).ok()?;
    let mut laid = 8;
    for member in &members {
        assert!(
            held(member.name, dialect),
            "a name {dialect:?} does not hold: {:?}",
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
    let unpadded_end = dialect == ar::Dialect::StaticLibrary
        && members
            .last()
            .is_some_and(|last| last.contents.len() % 2 == 1)
        && laid == data.len() + 1;
    assert!(
        laid == data.len() || unpadded_end,
        "members that are not the archive whole"
    );
    Some(members)
}

fn exercise(data: &[u8]) {
    let package = read(data, ar::Dialect::Debian);
    let library = read(data, ar::Dialect::StaticLibrary);
    if let Some(package) = package {
        assert_eq!(
            library,
            Some(package),
            "a package that does not read as the same static library"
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
        eprintln!("read_ar: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
