// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-3, REQ-IMAGE-324, REQ-BUILD-703. Technique: property. Oracle: invariant.
//!
//! A program or a library as `atomos_image::elf` reads it: what it asks of
//! the loader, the libraries it loads itself by its dlopen notes, its
//! dynamic symbols and their versions, whether it keeps LLVM's coverage
//! counters, how it was linked to be hard to exploit, its property note
//! among it, whether it is a library or a program, a library's interface
//! to a linker, and what its `.comment` section says made it -- what the
//! build reads of every program it lays into an image and of each library
//! one needs, and what a recipe's artefact's interface digest reads of a
//! library (§7: every parser boundary). Whatever the
//! bytes hold -- headers that point past their end, a count of sections the
//! first header says, names past their table, a hash table's chain that
//! never ends, versions that name one another -- the reading ends in an
//! answer or in a message, never in a panic.

/// One run: the input read as a program, and asked whether it is measured,
/// how it is hardened, what it loads itself, what its symbols are and what
/// made it -- which a program read says the same of as anything else.
fn exercise(data: &[u8]) {
    let measured = atomos_image::elf::measured(data);
    let hardening = atomos_image::elf::hardening(data);
    let dlopen = atomos_image::elf::dlopen(data);
    let symbols = atomos_image::elf::symbols(data);
    let comments = atomos_image::elf::comments(data);
    let library = atomos_image::elf::library(data);
    let interface = atomos_image::elf::interface(data);
    // An artefact holding it has an interface digest, a function of it,
    // whatever it is: a library read whole or anything else held whole.
    let mut artefact = atomos_recipe::artefact::Artefact::new();
    artefact.insert(
        "usr/lib/libfuzzed.so",
        atomos_recipe::artefact::Content::File {
            mode: 0o644,
            bytes: data.to_vec(),
        },
    );
    assert_eq!(artefact.interface(), artefact.clone().interface());
    // A library's interface is a function of it, and its text one text;
    // a program has none.
    if let Ok(Some(read)) = &interface {
        assert_eq!(library, Ok(true));
        assert_eq!(read.canonical(), read.clone().canonical());
    }
    if library == Ok(false) {
        assert_eq!(interface, Ok(None));
    }
    match atomos_image::elf::read(data) {
        Ok(program) => {
            assert!(
                program
                    .interpreter
                    .as_deref()
                    .is_none_or(|loader| loader.starts_with('/'))
            );
            let file = |name: &String| !name.is_empty() && !name.contains('/');
            assert!(program.needed.iter().all(file));
            assert!(program.soname.iter().all(file));
            // The loader reads no DT_RPATH beside a DT_RUNPATH.
            assert!(program.runpath.is_none() || program.rpath.is_none());
        }
        Err(error) => {
            let _ = error.to_string();
            // What is no program is no measured one either, nor a hardened
            // one, nor one with notes or symbols, said alike.
            assert_eq!(measured, Err(error));
            assert_eq!(hardening, Err(error));
            assert_eq!(dlopen, Err(error));
            assert_eq!(symbols, Err(error));
            assert_eq!(library, Err(error));
            assert_eq!(interface, Err(error));
            // An object file (`ET_REL`, little-endian) is no program, but
            // says what made it all the same.
            if data.get(16..18) != Some(&[1, 0][..]) {
                assert_eq!(comments, Err(error));
            }
        }
    }
    if let Ok(entries) = dlopen {
        assert!(entries.iter().all(|entry| !entry.sonames.is_empty()));
    }
    if let Err(error) = symbols {
        let _ = error.to_string();
    }
    if let Err(error) = measured {
        let _ = error.to_string();
    }
    if let Err(error) = hardening {
        let _ = error.to_string();
    }
    match comments {
        // Each a string the section holds between its NULs, none empty.
        Ok(strings) => assert!(
            strings
                .iter()
                .all(|each| !each.is_empty() && !each.contains('\0'))
        ),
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
        eprintln!("read_elf: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
