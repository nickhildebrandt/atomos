// SPDX-License-Identifier: Apache-2.0

//! The record of what each file a machine copies was copied from, as the
//! test daemon reads it from the test's layer (§7: every parser boundary,
//! roadmap M3.227): `atomos test` writes it from a project anybody may
//! write, and the reading ends in places or in a message, never in a
//! panic; each place read is written back as a line that reads as itself.
//!
//! Checksums: none.

/// One run: the record, and each place read written and read again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(places) = atomos_test_world::sources::read(text) {
        for place in places {
            let written = atomos_test_world::sources::written(&place);
            assert_eq!(atomos_test_world::sources::read(&written), Ok(vec![place]));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
