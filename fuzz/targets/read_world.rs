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
        eprintln!("read_world: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
