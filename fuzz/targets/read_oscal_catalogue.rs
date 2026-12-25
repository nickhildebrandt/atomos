// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-COMPLIANCE-7, REQ-COMPLIANCE-8. Technique: fuzz. Oracle: invariant.
//!
//! What the Grundschutz++ catalogue's pin reads a framework's requirements
//! from (roadmap M14.30) -- §7: every parser boundary: an OSCAL catalogue's
//! JSON, its metadata, groups nested in groups, controls and their
//! enhancements, properties in OSCAL's namespace and in a publisher's. The
//! BSI writes it, or whoever stands between the BSI and the pin; the
//! reading ends in a catalogue or in an error.
//!
//! A catalogue read has controls of unique OSCAL tokens, each
//! enhancement's parent read before it, and a version of OSCAL 1.
//!
//! Class: P.

/// One run: the bytes as the catalogue's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(catalogue) = atomos_oscal::catalogue::read(text) else {
        return;
    };
    assert_eq!(
        catalogue.metadata.oscal_version.split('.').next(),
        Some("1")
    );
    let mut seen = std::collections::HashSet::new();
    for (index, control) in catalogue.controls.iter().enumerate() {
        assert!(seen.insert(control.id.as_str()), "{} twice", control.id);
        assert!(!control.id.is_empty());
        if let Some(parent) = control.parent {
            assert!(parent < index, "{} before its parent", control.id);
        }
        let _ = control.property("label");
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
        eprintln!("read_oscal_catalogue: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
