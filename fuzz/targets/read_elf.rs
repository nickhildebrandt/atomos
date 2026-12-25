// SPDX-License-Identifier: Apache-2.0

//! A program or a library as `atomos_image::elf` reads it: what it needs to
//! be started, whether it keeps LLVM's coverage counters, and how it was
//! linked to be hard to exploit, its property note among it, and a
//! library's soname -- what the build reads of every program it lays into an
//! image, of each library out of a package that one needs, and of every
//! library the linker's cache names (§7: every parser boundary). Whatever the
//! bytes hold -- headers that point past their end, a count of sections the
//! first header says, names past their table -- the reading ends in a program
//! or in a message, never in a panic.

/// One run: the input read as a program, and asked whether it is measured,
/// how it is hardened and the name it is asked for by as a library -- the
/// last by its header and dynamic section alone, as the loader's cache
/// reads one, so it refuses alike only what its header refuses.
fn exercise(data: &[u8]) {
    use atomos_image::elf::Error;

    let measured = atomos_image::elf::measured(data);
    let hardening = atomos_image::elf::hardening(data);
    let soname = atomos_image::elf::soname(data);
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
            if matches!(
                error,
                Error::Short
                    | Error::NotElf
                    | Error::BigEndian
                    | Error::NotProgram
                    | Error::HeaderCut
            ) {
                assert_eq!(soname, Err(error));
            }
        }
    }
    // A library's own name is a file's name, as each it needs is.
    match soname {
        Ok(name) => assert!(name.is_none_or(|name| !name.is_empty() && !name.contains('/'))),
        Err(error) => {
            let _ = error.to_string();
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
