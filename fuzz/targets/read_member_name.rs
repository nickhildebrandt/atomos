// SPDX-License-Identifier: Apache-2.0

//! Verifies: M12.117, REQ-SIGN-201. Technique: fuzz. Oracle: invariant.
//!
//! An archive's member's name, read by the one checked name of
//! `atomos_archive::name` -- in both its forms, and below a release's one
//! top directory -- which every extractor of atomos holds: the Archive
//! Manager's listing and extraction, an OCI layer applied, a release's
//! content pin and its unpacking, a toolchain's tarball (§7: every parser
//! boundary; decision 0135 §7 as amended 2026-12-27). The name comes from
//! whoever wrote the archive.
//!
//! The reading ends in a name or a refusal, never in a panic; a name taken
//! has no component that is empty, `.` or `..`, and none with a zero byte,
//! and reads back as itself in either form and as its folder's child; what
//! the canonical form takes the normalised form takes alike; and the
//! input's lines, read as a release's members below their one top
//! directory, each lie below it as the line, read alone, says. The two
//! forms are the normalised, as tar extracts a name, and the canonical, as
//! `git archive` writes one.
//!
//! Its seeds are the tests' hostile names: `..` and `.` parts, an absolute
//! name, a zero byte, an empty name, a second top directory, look-alikes
//! of `.` and `/`, and names at the bounds.
//!
//! Checksums: none.

use atomos_archive::name::{Bounds, Form, Name};

/// Whether `name` holds no component that climbs, vanishes or ends a file
/// name.
fn safe(name: &Name) -> bool {
    name.components().all(|component| {
        !component.is_empty() && component != b"." && component != b".." && !component.contains(&0)
    })
}

/// One run: the input as one name in both forms, and its lines as a
/// release's members.
fn exercise(data: &[u8]) {
    for form in [Form::Normalised, Form::Canonical] {
        if let Ok(name) = Name::read(data, form, Bounds::default()) {
            assert!(safe(&name), "a name taken is safe");
            for again in [Form::Normalised, Form::Canonical] {
                assert_eq!(
                    Name::read(name.as_bytes(), again, Bounds::default()).as_ref(),
                    Ok(&name),
                    "a name taken reads back as itself"
                );
            }
            assert_eq!(
                name.parent().child(name.last()).as_ref(),
                Ok(&name),
                "a name is its folder's child"
            );
        }
    }
    if let Ok(canonical) = Name::read(data, Form::Canonical, Bounds::default()) {
        assert_eq!(
            Name::read(data, Form::Normalised, Bounds::default()),
            Ok(canonical),
            "what the canonical form takes the normalised form takes alike"
        );
    }
    let mut top = None;
    for line in data.split(|byte| *byte == b'\n') {
        let Ok(below) = Name::read_below_top(line, &mut top) else {
            continue;
        };
        assert!(safe(&below), "a name below the top is safe");
        let read = Name::read(line, Form::Canonical, Bounds::default());
        let named = top.as_ref().map(Name::as_bytes).unwrap_or_default();
        let mut whole = named.to_vec();
        if !below.is_root() {
            whole.push(b'/');
            whole.extend_from_slice(below.as_bytes());
        }
        assert_eq!(
            read.as_ref().map(Name::as_bytes),
            Ok(whole.as_slice()),
            "a member lies below the top as its name says"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
