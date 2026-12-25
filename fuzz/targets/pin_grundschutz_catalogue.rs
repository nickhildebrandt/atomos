// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-COMPLIANCE-4, REQ-COMPLIANCE-10. Technique: fuzz. Oracle: invariant.
//!
//! What the Grundschutz++ catalogue's pin admits as a release of it
//! (roadmap M14.30) -- §7: every parser boundary: the bytes fetched at a
//! commit of the BSI's repository, read as an OSCAL catalogue, and each
//! requirement's label and UUID taken from its properties. The BSI writes
//! it, or whoever stands between the BSI and the pin; the reading ends in a
//! release or in a refusal.
//!
//! A release read is named by the bytes' SHA-256, holds versions that
//! are printable ASCII words, and each requirement by a label of the
//! catalogue's form and a lower-case UUID, neither shared with another;
//! its pin names no requirement, no row holds to it but in its order, and
//! the requirements no row maps are its requirements less those mapped.
//!
//! Class: P.

/// The commit every input is read at.
const COMMIT: &str = "91e640d02c7297417fa2bdee15b0b6084416e964";

/// One run: the bytes as the document fetched at [`COMMIT`].
fn exercise(data: &[u8]) {
    let Ok(pinned) = atomos_compliance::grundschutz::Pinned::of(COMMIT, data) else {
        return;
    };
    assert_eq!(pinned.commit, COMMIT);
    assert_eq!(
        pinned.sha256,
        hex::encode(atomos_cryptography::digest::sha256(data))
    );
    for version in [&pinned.version, &pinned.oscal_version] {
        assert!(!version.is_empty() && version.bytes().all(|byte| byte.is_ascii_graphic()));
    }
    let mut labels = std::collections::HashSet::new();
    let mut uuids = std::collections::HashSet::new();
    for (label, uuid) in &pinned.requirements {
        assert!(labels.insert(label.as_str()), "{label} twice");
        assert!(uuids.insert(uuid.as_str()), "{uuid} twice");
        assert!(label.starts_with(|first: char| first.is_ascii_uppercase()));
        assert!(
            label
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'.')
        );
        assert_eq!(uuid.len(), 36);
        assert!(!uuid.bytes().any(|byte| byte.is_ascii_uppercase()));
    }
    let pin = atomos_compliance::grundschutz::written(&pinned);
    assert!(pin.contains(&pinned.sha256));
    assert!(!pin.contains("Requirement {"));
    let rows = atomos_compliance::grundschutz::ROWS;
    if let Ok(held) = atomos_compliance::grundschutz::held(&pinned, rows) {
        assert_eq!(held.mapped + held.unmapped, pinned.requirements.len());
    }
    assert_eq!(
        atomos_compliance::grundschutz::held(&pinned, &[]),
        Ok(atomos_compliance::grundschutz::Held {
            mapped: 0,
            unmapped: pinned.requirements.len()
        })
    );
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
        eprintln!("pin_grundschutz_catalogue: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
