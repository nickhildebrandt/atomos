// SPDX-License-Identifier: Apache-2.0

//! A field of relationships (Debian Policy 7.1) and of virtual packages
//! provided (7.5), as the build reads `Depends` and `Provides` from the
//! archive's index and dpkg's status (§7: every parser boundary; decision
//! 0273): the alternatives, each package's architecture and version
//! constraint, and the version read as Policy 5.6.12 writes one. What
//! reads, written again, reads as the same relationships.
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
