// SPDX-License-Identifier: Apache-2.0

//! A claims file's tests of steps read as `atomos test` reads them to ask
//! and do them (`docs/boot/testd.md`, "The file it reads"; decision 0277 §3;
//! §7: every parser boundary): the file read into claims by their one
//! reader, then each test's steps, numbered from one after its id, or a
//! refusal -- never a panic.
//!
//! Checksums: none.

use atomos_test_world::{claim, steps};

/// One run: the bytes read as a claims file.
fn exercise(data: &[u8]) {
    let (claims, _) = claim::read(&String::from_utf8_lossy(data));
    if let Ok(tests) = steps::read(&claims) {
        for test in tests {
            assert!(!test.steps.is_empty(), "{}", test.id);
            for (index, step) in test.steps.iter().enumerate() {
                assert_eq!(step.id(), format!("{}/{}", test.id, index + 1));
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
