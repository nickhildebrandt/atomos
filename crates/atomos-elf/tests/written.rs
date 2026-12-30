// SPDX-License-Identifier: Apache-2.0

//! The one reader of ELF held to the one writer of a test's ELF files
//! (`atomos_testkit::elf`): what the reader reads of any file the writer
//! wrote is what was written -- the sections by their names, of an object,
//! a program and a library, numbered either way, and what a program or a
//! library asks of the loader -- and what it refuses of any file the writer
//! wrote and a fault broke, every reader refuses alike.

use atomos_elf::Error;
use atomos_testkit::elf::{Builder, SHT_NOBITS, SHT_PROGBITS};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{Config, TestError, TestRunner};

/// What each reader of the crate but [`atomos_elf::read`] answers of
/// `binary`, by its name: whether it refused it, and why.
fn answers(binary: &[u8]) -> Vec<(&'static str, Result<(), Error>)> {
    vec![
        ("measured", atomos_elf::measured(binary).map(drop)),
        ("hardening", atomos_elf::hardening(binary).map(drop)),
        ("dlopen", atomos_elf::dlopen(binary).map(drop)),
        ("build_id", atomos_elf::build_id(binary).map(drop)),
        ("symbols", atomos_elf::symbols(binary).map(drop)),
        ("library", atomos_elf::library(binary).map(drop)),
        ("interface", atomos_elf::interface(binary).map(drop)),
        ("comments", atomos_elf::comments(binary).map(drop)),
        (
            "section",
            atomos_elf::section(binary, b".comment").map(drop),
        ),
        ("go_build", atomos_elf::go_build(binary).map(drop)),
    ]
}

/// What [`atomos_elf::read`] answers of `binary`: whether it refused it,
/// and why.
fn read(binary: &[u8]) -> Result<(), Error> {
    atomos_elf::read(binary).map(drop)
}

/// The readers whose answer of `binary` is not the one `read` judged it
/// to (`read`'s answer): where `read` refuses it, every reader refuses it
/// for its reason -- but an object file, as its bytes say (`ET_REL`,
/// never as `read` said), which no reader of a program or a library reads
/// and [`atomos_elf::comments`], [`atomos_elf::section`] and
/// [`atomos_elf::go_build`] read by its
/// sections; and `read` itself where it says no program of a file whose
/// bytes say no object file.
fn apart(
    binary: &[u8],
    read: Result<(), Error>,
    answers: &[(&'static str, Result<(), Error>)],
) -> Vec<&'static str> {
    let Err(judged) = read else {
        return Vec::new();
    };
    let object_file = binary.get(16..18) == Some(&[1, 0][..]);
    let mut apart = Vec::new();
    if judged == Error::NotProgram && !object_file {
        apart.push("read");
    }
    apart.extend(
        answers
            .iter()
            .filter(|(name, answer)| {
                let by_sections = matches!(*name, "comments" | "section" | "go_build");
                !(judged == Error::NotProgram && object_file && by_sections)
                    && *answer != Err(judged)
            })
            .map(|(name, _)| *name),
    );
    apart
}

/// A file as the writer writes it, of each kind -- a relocatable object, a
/// program linked statically, a library that names its loader, needs a
/// library and carries a dlopen note and a build ID -- each saying what
/// made it.
fn written(kind: u8) -> Vec<u8> {
    let mut built = begun(kind);
    built.comment("GCC: (GNU) 16.2.0");
    if kind == 2 {
        built
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .named(14, "liba.so.1")
            .named(1, "libc.so.6")
            .note(b"FDO", 0x407c_0c0a, b"[{\"soname\":[\"libz.so.1\"]}]\0")
            .note(b"GNU", 3, &[0x5a; 20]);
    }
    built.bytes()
}

/// `binary` broken by `faults`, each a byte written at a place (the file
/// header's and the program headers' first, where `near` says so,
/// anywhere else), its file type written over where `file_type` says one,
/// and cut where `cut` says, anywhere in it.
fn broken(
    mut binary: Vec<u8>,
    faults: &[(bool, usize, u8)],
    file_type: Option<u16>,
    cut: Option<Index>,
) -> Vec<u8> {
    if let Some(kind) = file_type {
        binary[0x10..0x12].copy_from_slice(&kind.to_le_bytes());
    }
    for (near, at, byte) in faults {
        let reach = if *near { 0x40 + 3 * 56 } else { binary.len() };
        let at = at % reach.min(binary.len());
        binary[at] = *byte;
    }
    if let Some(cut) = cut {
        binary.truncate(cut.index(binary.len()));
    }
    binary
}

/// Files of each kind the writer wrote ([`written`]), each broken by up to
/// three faults, a file type of any number and a cut anywhere
/// ([`broken`]).
fn broken_files() -> impl Strategy<Value = Vec<u8>> {
    (
        0u8..3,
        proptest::collection::vec((any::<bool>(), any::<usize>(), any::<u8>()), 0..4),
        proptest::option::of(any::<u16>()),
        proptest::option::of(any::<Index>()),
    )
        .prop_map(|(kind, faults, file_type, cut)| broken(written(kind), &faults, file_type, cut))
}

/// [`atomos_elf::measured`] with a check of the file type of its own put
/// back before it, as `read` judged the type before the file was judged
/// once (roadmap M15.146): anything but a program or a library ELF64 is no
/// program.
fn measured_judging_its_own_type(binary: &[u8]) -> Result<(), Error> {
    let elf64 = binary.starts_with(b"\x7fELF\x02\x01") && binary.len() >= 64;
    if elf64 && !(2..=3).contains(&u16::from_le_bytes([binary[0x10], binary[0x11]])) {
        return Err(Error::NotProgram);
    }
    atomos_elf::measured(binary).map(drop)
}

/// [`answers`], `measured`'s by [`measured_judging_its_own_type`].
fn answers_judging_a_type_twice(binary: &[u8]) -> Vec<(&'static str, Result<(), Error>)> {
    let mut answers = answers(binary);
    for (name, answer) in &mut answers {
        if *name == "measured" {
            *answer = measured_judging_its_own_type(binary);
        }
    }
    answers
}

/// Verifies: REQ-IMAGE-1. Technique: fault-injection. Oracle: relation.
/// The breaker of the property below: a reader that judges the file's type
/// itself, `measured` with a check of its own put back, is told apart by
/// the property's relation over the property's own files, and on a file of
/// a type no reader reads, as the fuzz find roadmap M15.146 mends, where
/// none of the readers as they are is; where the type is a program's, the
/// breaker reads as `measured` does.
#[test]
fn a_reader_that_judges_the_file_type_itself_is_told_apart() {
    let whole = Builder::new().bytes();
    assert_eq!(
        measured_judging_its_own_type(&whole),
        atomos_elf::measured(&whole).map(drop)
    );
    let mut file = whole;
    file[0x10..0x12].copy_from_slice(&0x4141u16.to_le_bytes());
    assert_eq!(
        apart(&file, read(&file), &answers(&file)),
        Vec::<&str>::new()
    );
    assert_eq!(
        apart(&file, read(&file), &answers_judging_a_type_twice(&file)),
        ["measured"]
    );
    let mut runner = TestRunner::new(Config {
        // The breaker's failing cases are what it is to find, never cases
        // to keep for a later run.
        failure_persistence: None,
        ..atomos_testkit::properties::configuration()
    });
    let found = runner.run(&broken_files(), |binary| {
        prop_assert_eq!(
            apart(
                &binary,
                read(&binary),
                &answers_judging_a_type_twice(&binary)
            ),
            Vec::<&str>::new()
        );
        Ok(())
    });
    assert!(matches!(found, Err(TestError::Fail(..))), "{found:?}");
}

/// [`atomos_elf::read`] with its check of the file type before the file
/// was judged once put back in front of it (roadmap M15.146): anything but
/// a program or a library ELF64 is no program, a core and a file of a type
/// no reader reads among them.
fn read_judging_its_own_type(binary: &[u8]) -> Result<(), Error> {
    let elf64 = binary.starts_with(b"\x7fELF\x02\x01") && binary.len() >= 64;
    if elf64 && !(2..=3).contains(&u16::from_le_bytes([binary[0x10], binary[0x11]])) {
        return Err(Error::NotProgram);
    }
    read(binary)
}

/// Verifies: REQ-IMAGE-1. Technique: fault-injection. Oracle: relation.
/// The second breaker of the property below: `read` that judges the file's
/// type itself again, as it did before the fuzz find roadmap M15.146 mends,
/// is told apart by the property's relation over the property's own files:
/// on a file of a type no reader reads it says no program of what its
/// bytes say is no object file, and every reader is apart from it, the
/// readers of sections among them, which an object file's exemption, read
/// from the bytes and never from `read`'s answer, does not hide; where the
/// type is a program's, the breaker reads as `read` does.
#[test]
fn a_read_that_judges_the_file_type_itself_is_told_apart() {
    let whole = Builder::new().bytes();
    assert_eq!(read_judging_its_own_type(&whole), read(&whole));
    let mut file = whole;
    file[0x10..0x12].copy_from_slice(&0x4141u16.to_le_bytes());
    assert_eq!(
        apart(&file, read_judging_its_own_type(&file), &answers(&file)),
        [
            "read",
            "measured",
            "hardening",
            "dlopen",
            "build_id",
            "symbols",
            "library",
            "interface",
            "comments",
            "section",
            "go_build"
        ]
    );
    let mut runner = TestRunner::new(Config {
        // The breaker's failing cases are what it is to find, never cases
        // to keep for a later run.
        failure_persistence: None,
        ..atomos_testkit::properties::configuration()
    });
    let found = runner.run(&broken_files(), |binary| {
        prop_assert_eq!(
            apart(
                &binary,
                read_judging_its_own_type(&binary),
                &answers(&binary)
            ),
            Vec::<&str>::new()
        );
        Ok(())
    });
    assert!(matches!(found, Err(TestError::Fail(..))), "{found:?}");
}

/// `binary` written into a directory of the test's own and opened: the
/// directory, which holds it while it is read, and the file.
fn on_its_disk(binary: &[u8]) -> (tempfile::TempDir, std::fs::File) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-elf-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let path = directory.path().join("binary");
    std::fs::write(&path, binary).expect("written");
    let file = std::fs::File::open(&path).expect("opened");
    (directory, file)
}

/// An answer of a file on its disk in the terms of its bytes in memory:
/// what it answered, or why it refused; a place of it that could not be
/// read, which no file a test wrote has, fails the test.
fn in_memory_terms<T>(answer: Result<T, atomos_elf::Unanswered>) -> Result<T, Error> {
    answer.map_err(|error| match error {
        atomos_elf::Unanswered::Elf(error) => error,
        atomos_elf::Unanswered::Unread(error) => panic!("{}", atomos_error::said(&error)),
    })
}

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
    /// Verifies: REQ-IMAGE-1, REQ-IMAGE-324, REQ-IMAGE-325. Technique: property, fault-injection. Oracle: relation.
    /// Whatever a fault makes of a file the writer wrote -- a file type no
    /// reader reads, headers past the file, a cut anywhere -- what `read`
    /// refuses, every reader refuses for the same reason (the fuzz target
    /// `read_elf`'s lines held in the crate): the file is judged once, and
    /// every reader begins with that judgement.
    #[test]
    fn what_read_refuses_every_reader_refuses_for_its_reason(binary in broken_files()) {
        prop_assert_eq!(apart(&binary, read(&binary), &answers(&binary)), Vec::<&str>::new());
    }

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

    /// Verifies: REQ-IMAGE-382. Technique: property, fault-injection. Oracle: relation.
    /// Held to the bytes in memory, which every reader reads alike: whatever a
    /// fault makes of a file the writer wrote, the file on its disk answers for
    /// its build ID and its sections as its bytes in memory do, what they
    /// refuse refused for the same reason: one code path reads both
    /// (`atomos_elf::OnDisk`).
    #[test]
    fn a_file_on_disk_answers_as_its_bytes_in_memory(binary in broken_files()) {
        let (_directory, file) = on_its_disk(&binary);
        let on_disk = atomos_elf::OnDisk::new(&file).expect("its length");
        prop_assert_eq!(
            in_memory_terms(on_disk.build_id()),
            atomos_elf::build_id(&binary)
        );
        for name in [&b".comment"[..], b".shstrtab", b"__llvm_covfun"] {
            prop_assert_eq!(
                in_memory_terms(on_disk.section(name)),
                atomos_elf::section(&binary, name)
            );
        }
    }

    /// Verifies: REQ-IMAGE-381. Technique: property. Oracle: relation.
    /// A program's or a library's build ID is the description of the first note
    /// of GNU's of the type `NT_GNU_BUILD_ID` written, among notes of any owner
    /// and type before and after it, each in a segment of its own; none where
    /// none was written -- as LLVM's profiling runtime finds the build ID it
    /// names a profile's program by.
    #[test]
    fn a_build_id_is_the_first_gnu_build_id_note_written(
        notes in proptest::collection::vec(
            (
                prop_oneof![Just(&b"GNU"[..]), Just(&b"FDO"[..]), Just(&b"Go"[..])],
                0u32..6,
                proptest::collection::vec(any::<u8>(), 0..40),
            ),
            0..6,
        ),
        kind in 1u8..3,
    ) {
        let mut built = begun(kind);
        for (owner, kind, description) in &notes {
            built.note(owner, *kind, description);
        }
        let written = notes
            .iter()
            .find(|(owner, kind, _)| *owner == b"GNU" && *kind == 3)
            .map(|(.., description)| description.as_slice());
        let binary = built.bytes();
        prop_assert_eq!(atomos_elf::build_id(&binary), Ok(written));
    }
}
