// SPDX-License-Identifier: Apache-2.0

//! The one reader of ELF held to the one writer of a test's ELF files
//! (`atomos_testkit::elf`): what the reader reads of any file the writer
//! wrote is what was written -- the sections by their names, of an object,
//! a program and a library, numbered either way, and what a program or a
//! library asks of the loader.

use atomos_testkit::elf::{Builder, SHT_NOBITS, SHT_PROGBITS};
use proptest::prelude::*;

/// The writer that begins an object of `kind`: a relocatable object, a
/// program linked statically, or a library linked dynamically.
fn begun(kind: u8) -> Builder {
    match kind {
        0 => Builder::relocatable(),
        1 => {
            let mut program = Builder::new();
            program.file_type(2).statically_linked();
            program
        }
        _ => Builder::new(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-IMAGE-325. Technique: property. Oracle: relation.
    /// Every section written is found by its name as it was written: the
    /// first of its name that holds bytes, whatever the file's type and its
    /// sections' numbering.
    #[test]
    fn every_section_written_is_found_as_it_was_written(
        sections in proptest::collection::vec(
            ("[.a-z_]{1,10}", any::<bool>(), proptest::collection::vec(any::<u8>(), 0..48)),
            0..8,
        ),
        kind in 0u8..3,
        extended in any::<bool>(),
    ) {
        // The table of names the writer lays itself is no section of the
        // test's: none of them is named as it is.
        prop_assume!(sections.iter().all(|(name, ..)| name != ".shstrtab"));
        let mut built = begun(kind);
        for (name, empty, bytes) in &sections {
            built.section(name, if *empty { SHT_NOBITS } else { SHT_PROGBITS }, bytes);
        }
        if extended {
            built.extended_numbering();
        }
        let binary = built.bytes();
        for (name, ..) in &sections {
            let written = sections
                .iter()
                .find(|(each, empty, _)| each == name && !empty)
                .map(|(.., bytes)| bytes.as_slice());
            prop_assert_eq!(atomos_elf::section(&binary, name.as_bytes()), Ok(written));
        }
    }

    /// Verifies: REQ-IMAGE-1. Technique: property. Oracle: relation.
    /// What a program or a library asks of the loader -- its interpreter,
    /// its own name, the libraries it needs in their order, where it looks
    /// -- is read as it was written, a `DT_RPATH` beside a `DT_RUNPATH`
    /// read as the loader reads it: not at all.
    #[test]
    fn what_a_binary_asks_of_the_loader_is_read_as_it_was_written(
        interpreter in proptest::option::of("/[a-z0-9._/-]{1,24}"),
        soname in proptest::option::of("[a-z][a-z0-9.+_-]{0,15}"),
        needed in proptest::collection::vec("[a-z][a-z0-9.+_-]{0,15}", 0..6),
        runpath in proptest::option::of(proptest::collection::vec("/[a-z$]{1,8}", 0..4)),
        rpath in proptest::option::of(proptest::collection::vec("/[a-z$]{1,8}", 0..4)),
        program in any::<bool>(),
        page in 0u64..0x1000,
    ) {
        // Loaded at any page, as a program linked without `-pie` is at
        // 0x400000: every table's address is not its offset in the file.
        let mut built = Builder::new();
        built.load_at(page * 0x1000);
        if program {
            built.file_type(2);
        }
        if let Some(path) = &interpreter {
            built.interpreter(path);
        }
        if let Some(name) = &soname {
            built.named(14, name);
        }
        for library in &needed {
            built.named(1, library);
        }
        if let Some(directories) = &runpath {
            built.named(29, &directories.join(":"));
        }
        if let Some(directories) = &rpath {
            built.named(15, &directories.join(":"));
        }
        let read = atomos_elf::read(&built.bytes());
        prop_assert_eq!(
            read,
            Ok(atomos_elf::Object {
                rpath: rpath.filter(|_| runpath.is_none()),
                interpreter,
                soname,
                needed,
                runpath,
            })
        );
    }
}
