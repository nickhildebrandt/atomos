// SPDX-License-Identifier: Apache-2.0

//! The world file `atomos test` hands the prober, read as the build and the
//! prober read it (§7: every parser boundary): a project anybody may write
//! says what goes into it, and the reading ends in lines or in a message,
//! never in a panic.
//!
//! Checksums: none.

/// One run: the world, and each line's fields held to its kind.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(lines) = atomos_test_world::read(text) {
        for line in lines {
            assert_eq!(line.fields.len(), line.kind.fields());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
