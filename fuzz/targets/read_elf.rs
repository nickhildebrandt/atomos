// SPDX-License-Identifier: Apache-2.0

//! A program or a library as `atomos_image::elf` reads it: what it needs to
//! be started, whether it keeps LLVM's coverage counters, and how it was
//! linked to be hard to exploit, its property note among it -- what the
//! build reads of every program it lays into an image and of each library
//! out of a package that one needs (§7: every parser boundary). Whatever the
//! bytes hold -- headers that point past their end, a count of sections the
//! first header says, names past their table -- the reading ends in a program
//! or in a message, never in a panic.
//!
//! Checksums: none.

/// One run: the input read as a program, and asked whether it is measured
/// and how it is hardened -- which a program read says the same of as
/// anything else.
fn exercise(data: &[u8]) {
    let measured = atomos_image::elf::measured(data);
    let hardening = atomos_image::elf::hardening(data);
    match atomos_image::elf::read(data) {
        Ok(program) => {
            assert!(
                program
                    .interpreter
                    .as_deref()
                    .is_none_or(|loader| loader.starts_with('/'))
            );
            assert!(
                program
                    .needed
                    .iter()
                    .all(|name| !name.is_empty() && !name.contains('/'))
            );
        }
        Err(error) => {
            let _ = error.to_string();
            // What is no program is no measured one either, nor a hardened
            // one, said alike.
            assert_eq!(measured, Err(error));
            assert_eq!(hardening, Err(error));
        }
    }
    if let Err(error) = measured {
        let _ = error.to_string();
    }
    if let Err(error) = hardening {
        let _ = error.to_string();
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
        eprintln!("read_elf: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
