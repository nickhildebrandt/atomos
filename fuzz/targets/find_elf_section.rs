// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-325. Technique: property. Oracle: invariant.
//!
//! A section by its name as `atomos_elf::section` finds it, through an ELF
//! file's section headers: a kernel module's `.modinfo`, which the kernel
//! step reads of every module of the image's kernel (roadmap M15.71), and
//! LLVM's counters, which make a program one built for measuring (roadmap
//! M0.101) -- of a relocatable object as much as of a program or a library
//! (§7: every parser boundary). Whatever the bytes hold -- section headers
//! past their end, a count or a table of names the first header says, a
//! name past its table, a section's bytes past the file -- the finding ends
//! in the section's bytes, in none, or in a message, never in a panic; the
//! bytes found are the file's own; and where the section headers read for
//! [`atomos_elf::measured`], only a section's bytes past the file are left
//! to refuse. Its seeds are module objects at the format's margins, Linux
//! 7.3's own `dm-verity`, and two programs: one keeping LLVM's counters, one
//! whose sections are numbered as extended.

/// The names asked for: a module's, LLVM's counters', the table of names'
/// own, and one of a loaded program's.
const NAMES: [&[u8]; 4] = [b".modinfo", b"__llvm_prf_cnts", b".shstrtab", b".text"];

/// One run: the input asked for each of the names' sections.
fn exercise(data: &[u8]) {
    let measured = atomos_elf::measured(data);
    let whole = data.as_ptr_range();
    for name in NAMES {
        match atomos_elf::section(data, name) {
            Ok(Some(bytes)) => {
                let found = bytes.as_ptr_range();
                assert!(whole.start <= found.start && found.end <= whole.end);
            }
            Ok(None) => {}
            Err(error) => {
                let _ = error.to_string();
                if measured.is_ok() {
                    assert_eq!(error, atomos_elf::Error::SectionOutside);
                }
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
        eprintln!("find_elf_section: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
