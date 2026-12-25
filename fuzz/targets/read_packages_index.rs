// SPDX-License-Identifier: Apache-2.0

//! The archive's `Packages` index, once the hash its verified release file
//! names holds (§7: every parser boundary): each package's name, version,
//! architecture, file, SHA-256, size, source and whether it is essential, as
//! Debian's own formats read them; what the build derives from it is
//! `derive_index`'s.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! stanza of Debian's own index, two, and one cut short.
//!
//! Checksums: none.

use atomos_debian::{packages, source};

fn exercise(data: &[u8]) {
    let Ok(index) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = packages::read(index) else {
        return;
    };
    for package in &read {
        // Each fact is the one line its paragraph writes for it.
        let field = |name: &str| package.paragraph.get(name).and_then(|value| value.simple());
        for (name, fact) in [
            ("Package", package.name),
            ("Version", package.version),
            ("Architecture", package.architecture),
            ("Filename", package.filename),
            ("SHA256", package.sha256),
        ] {
            assert_eq!(
                field(name),
                Some(fact),
                "{name} is not the line its paragraph writes"
            );
        }
        assert_eq!(
            package.source,
            field("Source").and_then(|written| source::read(written).ok()),
            "Source is not the one its paragraph names"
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
        eprintln!("read_packages_index: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
