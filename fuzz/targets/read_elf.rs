// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-3, REQ-IMAGE-324, REQ-IMAGE-351, REQ-BUILD-703, REQ-BUILD-795. Technique: property. Oracle: invariant.
//!
//! A program or a library as `atomos_elf` reads it: what it asks of the
//! loader, the libraries it loads itself by its dlopen notes, its dynamic
//! symbols and their versions, whether it keeps LLVM's coverage counters,
//! how it was linked to be hard to exploit, its property note among it,
//! every protection it was built with, the stack protector's symbol among
//! them, whether it is a library or a program, a library's interface to a
//! linker, whether its header alone says a relocatable object (of either
//! class and byte order), what its `.comment` section says made it, and its
//! variadic functions as its debugging information describes them -- what
//! the build reads of every program it lays into an image and of each
//! library one needs, what a recipe's artefact's interface digest reads of
//! a library, what the recipe runner holds a build's functions to, and
//! what the `package` stage reads of every program a release ships (§7:
//! every parser boundary). Whatever the bytes hold -- headers that point
//! past their end, a count of sections the first header says, names past
//! their table, a hash table's chain that never ends, versions that name
//! one another, a file type no reader reads, debugging entries that name
//! one another or a form no producer writes -- the reading ends in an
//! answer or in a message, never in a panic; and what `read` refuses, every
//! reader refuses for its reason, judged once. Among its seeds,
//! `variadic-looped` and `variadic-object` are a static program and an
//! object file Clang 19 compiled with `-g` and `-fstack-clash-protection`,
//! a variadic function's frame of 40 KiB probed in a loop, the object's
//! debugging information relocated as it is read.
//!
//! Checksums: none.

/// One run: the input read as a program, and asked whether it is measured,
/// how it is hardened, what it loads itself, what its symbols are, what
/// made it and which of its functions are variadic -- which a program read
/// says the same of as anything else.
fn exercise(data: &[u8]) {
    let measured = atomos_elf::measured(data);
    let hardening = atomos_elf::hardening(data);
    let dlopen = atomos_elf::dlopen(data);
    let symbols = atomos_elf::symbols(data);
    let protections = atomos_elf::protections(data);
    let comments = atomos_elf::comments(data);
    let library = atomos_elf::library(data);
    let interface = atomos_elf::interface(data);
    let variadic = atomos_elf::variadic(data);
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
            assert_eq!(library, Err(error));
            assert_eq!(interface, Err(error));
            // An object file (`ET_REL`, little-endian, as its bytes say,
            // never as what `read` said of it) is no program, but says what
            // made it, its sections and its variadic functions all the
            // same; whatever else is no program is none to them either,
            // for the same reason.
            let object_file = data.get(16..18) == Some(&[1, 0][..]);
            if error == atomos_elf::Error::NotProgram {
                assert!(object_file, "no program, and no object file");
            } else {
                assert_eq!(comments, Err(error));
                assert_eq!(atomos_elf::section(data, b".comment"), Err(error));
                assert_eq!(variadic.as_ref().err(), Some(&error));
            }
        }
    }
    // Whether it is a relocatable object, of either class and byte order,
    // is said by its file header alone; such an object that is ELF64,
    // little-endian, whole to its header and of x86-64 is no program to any
    // reader, and no program or library any reader reads is one.
    let relocatable = atomos_elf::is_relocatable(data);
    assert_eq!(
        relocatable,
        atomos_elf::is_relocatable(&data[..data.len().min(atomos_elf::HEADER)])
    );
    if relocatable
        && data.len() >= atomos_elf::HEADER
        && data.get(4..6) == Some(&[2, 1][..])
        && data.get(18..20) == Some(&[62, 0][..])
    {
        assert_eq!(library, Err(atomos_elf::Error::NotProgram));
    }
    if library.is_ok() {
        assert!(
            !relocatable,
            "a library or a program is no relocatable object"
        );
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
    match variadic {
        // Each function's prologue read whatever its code holds.
        Ok(functions) => {
            for function in &functions {
                let _ = function.exposed();
            }
        }
        // Code refused as undescribed has no `.debug_info` to describe it.
        Err(atomos_elf::Error::Undescribed) => {
            assert_eq!(atomos_elf::section(data, b".debug_info"), Ok(None));
        }
        Err(error) => {
            let _ = error.to_string();
        }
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
