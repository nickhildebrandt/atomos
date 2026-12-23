// SPDX-License-Identifier: Apache-2.0

//! A claims file's tests of steps read as `atomos test` reads them to ask
//! and do them (`docs/boot/testd.md`, "The file it reads"; decision 0277 §3;
//! §7: every parser boundary): each test's steps, numbered from one after
//! its id, or a refusal -- never a panic.
//!
//! Checksums: none.

use atomos_test_world::steps::read;

/// One run: the bytes read as a claims file, its claims' tests of steps
/// read from what the claims' reader takes of it.
fn exercise(data: &[u8]) {
    let (claims, _) = atomos_test_world::claim::read(&String::from_utf8_lossy(data));
    if let Ok(tests) = read(&claims) {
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
