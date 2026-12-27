// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-3, REQ-IMAGE-351. Technique: property. Oracle: invariant.
//!
//! A program or a library as `atomos_elf` reads it: what it asks of
//! the loader, the libraries it loads itself by its dlopen notes, its
//! dynamic symbols and their versions, whether it keeps LLVM's coverage
//! counters, how it was linked to be hard to exploit, its property note
//! among it, and every protection it was built with, the stack protector's
//! symbol among them -- what the build reads of every program it lays into
//! an image and of each library one needs, and the `package` stage of
//! every program a release ships (§7: every parser boundary). Whatever the
//! bytes hold -- headers that point past their end, a count of sections the
//! first header says, names past their table, a hash table's chain that
//! never ends, versions that name one another -- the reading ends in an
//! answer or in a message, never in a panic.

/// One run: the input read as a program, and asked whether it is measured,
/// how it is hardened, what it loads itself and what its symbols are --
/// which a program read says the same of as anything else.
fn exercise(data: &[u8]) {
    let measured = atomos_elf::measured(data);
    let hardening = atomos_elf::hardening(data);
    let dlopen = atomos_elf::dlopen(data);
    let symbols = atomos_elf::symbols(data);
    let protections = atomos_elf::protections(data);
    match atomos_elf::read(data) {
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
        }
    }
    // Every protection is what the loader reads and what the symbols say,
    // read by the same two readers: an answer where both answer, else the
    // first one's message -- never a protection taken from what is unread.
    match (&hardening, &symbols) {
        (Ok(linked), Ok(taken)) => {
            let read = protections.unwrap_or_else(|error| panic!("both read, yet {error}"));
            assert_eq!(read.linked, *linked);
            assert_eq!(read.stack_protector, taken.protect_the_stack());
            let lacking = read.lacking(&atomos_elf::Protection::ALL);
            for each in atomos_elf::Protection::ALL {
                assert_eq!(lacking.contains(&each), !read.holds(each));
            }
        }
        (Err(error), _) | (Ok(_), Err(error)) => assert_eq!(protections, Err(*error)),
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
