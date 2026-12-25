// SPDX-License-Identifier: Apache-2.0

//! A field of relationships (Debian Policy 7.1) and of virtual packages
//! provided (7.5), as the build reads `Depends` and `Provides` from the
//! archive's index and dpkg's status (§7: every parser boundary): the
//! alternatives, each package's architecture and version constraint, and
//! the version read as Policy 5.6.12 writes one. What reads, written again,
//! reads as the same relationships.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! field of each form Policy writes, and one cut short.
//!
//! Checksums: none.

use atomos_debian::{provides, relation};

fn exercise(data: &[u8]) {
    let Ok(field) = std::str::from_utf8(data) else {
        return;
    };
    let _ = provides::read(field);
    let Ok(relations) = relation::read(field) else {
        return;
    };
    for alternative in relations.iter().flat_map(|relation| &relation.alternatives) {
        let _ = alternative.allows(field);
        let _ = alternative.allows_provided(Some(field));
    }
    let written: Vec<String> = relations.iter().map(ToString::to_string).collect();
    match relation::read(&written.join(", ")) {
        Ok(again) => assert_eq!(
            again, relations,
            "relationships written that read as others"
        ),
        Err(error) => panic!(
            "relationships written that do not read: {}",
            atomos_error::said(&error)
        ),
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
        eprintln!("read_relations: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
