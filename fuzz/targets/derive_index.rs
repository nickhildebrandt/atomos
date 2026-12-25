// SPDX-License-Identifier: Apache-2.0

//! A `Packages` index, as the build reads one once it holds to the hash its
//! verified release file names (§7: every parser boundary): each package's
//! name, version, architecture, SHA-256 and file -- what every `.deb` the
//! pool keeps is held to -- derived into the table the cache keeps, which
//! has to read back as one whatever the index held.
//!
//! The reader answers or refuses, never panics, and stops; what it answers,
//! the catalogue reads. A seed is a stanza of Debian's own index, one with
//! every field the table keeps, and one cut short.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    if let Ok(table) = atomos_engine::index::derived(data) {
        let Ok(text) = std::str::from_utf8(&table) else {
            panic!("a derived table that is not text");
        };
        if let Err(error) = atomos_engine::index::Catalogue::of(
            text,
            "http://archive/debian",
            Some(atomos_engine::index::Component::Main),
        ) {
            panic!("a derived table the catalogue does not read: {error}");
        }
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
        eprintln!("derive_index: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
