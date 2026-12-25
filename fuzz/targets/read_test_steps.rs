// SPDX-License-Identifier: Apache-2.0

//! A claims file's tests of steps read as `atomos test` reads them to ask
//! and do them (`docs/boot/testd.md`, "The file it reads"; decision 0277 §3;
//! §7: every parser boundary): each test's steps, numbered from one after
//! its id, or a refusal -- never a panic.

use atomos_test_world::steps::read;

/// One run: the bytes read as a claims file.
fn exercise(data: &[u8]) {
    let claims = String::from_utf8_lossy(data);
    if let Ok(tests) = read(&claims) {
        for test in tests {
            assert!(!test.steps.is_empty(), "{}", test.id);
            for (index, step) in test.steps.iter().enumerate() {
                assert_eq!(step.id(), format!("{}/{}", test.id, index + 1));
            }
        }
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
        eprintln!("read_test_steps: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
