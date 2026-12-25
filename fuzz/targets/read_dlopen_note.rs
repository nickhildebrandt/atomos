// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-2. Technique: property. Oracle: invariant.
//!
//! A dlopen note's description as `atomos_image::elf::dlopen::read` reads it:
//! the JSON array of the libraries a program or a library loads itself,
//! each with its feature, its priority and its alternatives (UAPI.12) --
//! what the build reads of every binary that carries one, for the edges it
//! draws to them (roadmap M15.62). Whatever the bytes hold -- no JSON, an
//! entry of another shape, a soname that is a path --, the reading ends in
//! the libraries or in a message, never in a panic, and never in an entry
//! that names no library.
//!
//! Checksums: none.

/// One run: the input read as a note's description.
fn exercise(data: &[u8]) {
    match atomos_image::elf::dlopen::read(data) {
        Ok(entries) => {
            for entry in entries {
                assert!(!entry.sonames.is_empty());
                assert!(
                    entry
                        .sonames
                        .iter()
                        .all(|name| !name.is_empty() && !name.contains('/'))
                );
                let _ = entry.priority.word();
            }
        }
        Err(error) => {
            let _ = error.to_string();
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
        eprintln!("read_dlopen_note: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
