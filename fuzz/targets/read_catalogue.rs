// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-RESOURCE-17. Technique: fuzz. Oracle: invariant.
//!
//! Any text, as `atomos-composition` reads a catalogue of declared
//! resources (decision 0275, roadmap M3.136): its lines, every resource's
//! and provenance's term, every validated name and value in them, and the
//! order of the lines. Never a panic; whatever is read is written back as
//! exactly the bytes it was read from, and its digest is the same when read
//! again. A seed is a catalogue of every kind of resource, every variant of
//! their fields and an atom of each spelling the term quotes.
//!
//! Checksums: none.

use atomos_composition::Catalogue;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(catalogue) = Catalogue::read(text) {
        let written = catalogue.canonical();
        assert_eq!(
            written, text,
            "a catalogue read that is not its own canonical form"
        );
        let again = Catalogue::read(&written).map(|again| again.digest());
        assert_eq!(
            again.ok(),
            Some(catalogue.digest()),
            "one catalogue, two digests"
        );
        for declared in catalogue.declared() {
            let footprint = declared.resource.footprint();
            if let Some(identity) = declared.resource.identity() {
                assert!(
                    footprint
                        .claims
                        .iter()
                        .any(|claim| *claim.object() == identity.object),
                    "a resource that does not claim what it is identified by"
                );
            }
        }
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
        eprintln!("read_catalogue: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
