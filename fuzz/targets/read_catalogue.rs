// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-RESOURCE-17. Technique: fuzz. Oracle: invariant.
//!
//! Any text, as `atomos-composition` reads a catalogue of declared
//! resources (decision 0275, roadmap M3.136): its lines, every resource's
//! and provenance's term, every validated name and value in them, and the
//! order of the lines. Never a panic; whatever is read is written back as
//! exactly the bytes it was read from, and its digest is the same when read
//! again. A refusal says no run of the text's letters and digits longer
//! than any word of the reader's own that mixes both (`LONGEST_OWN_WORD`)
//! -- in its message, said whole or by `Debug` (C-SECRET-1,
//! REQ-RESOURCE-85). A seed is a catalogue of every kind of resource, every
//! variant of their fields and an atom of each spelling the term quotes.
//!
//! Checksums: none.

use atomos_composition::Catalogue;
use atomos_testkit::withheld::run_said;

/// The longest run of letters and digits both that a refusal of the
/// catalogue says of its own -- a field's, a variant's or a type's name in
/// its path or its words (`sha256`, `u32`) --, past which a run it says is
/// the text's.
const LONGEST_OWN_WORD: usize = 8;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read = Catalogue::read(text);
    if let Err(refusal) = &read {
        for said in [atomos_error::said(refusal), format!("{refusal:?}")] {
            assert_eq!(
                run_said(text, &said, LONGEST_OWN_WORD),
                None,
                "a refusal says what the catalogue holds"
            );
        }
    }
    if let Ok(catalogue) = read {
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
