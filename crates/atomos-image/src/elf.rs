// SPDX-License-Identifier: Apache-2.0

//! What a program needs to be started: its loader and its libraries, as its
//! ELF headers say them (the System V ABI, and its x86-64 supplement).
//!
//! Every program atomos puts into an image is linked dynamically against
//! Debian's libraries ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)).
//! What it needs comes from the image itself, and `atomos-init`, which runs
//! before the image is mounted, carries it in the initramfs. Both are worked
//! out from this: the program's interpreter (`PT_INTERP`), and the names in
//! its dynamic section's `DT_NEEDED` entries.
//!
//! And, asked of one program apart ([`measured`]), whether it keeps LLVM's
//! coverage counters, which its section headers say: a program built for
//! measuring does, and an image whose `atomos-init` does is a measured image,
//! which keeps every count its programs make where the machine's measurement
//! reads it (roadmap M0.101). One built to ship never does. [`read`] reads
//! no section header: the loader uses none, and a library out of a package
//! is read as the loader reads it.
//!
//! A parser of somebody's bytes -- a library out of a package -- and so a pure
//! function that refuses every way of running out of them.

/// What a program asks for to be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The loader it names, by its absolute path; `None` for a program that
    /// needs none.
    pub interpreter: Option<String>,
    /// The libraries it needs, by the names its dynamic section gives them, in
    /// its order.
    pub needed: Vec<String>,
}

/// The section LLVM keeps a program's coverage counters in, on ELF.
pub const COUNTERS: &str = "__llvm_prf_cnts";

/// Why bytes are not a program for this machine that [`read`] can read: each
/// a sentence about "it", for a message that names the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer bytes than ELF's identification.
    #[error("it is too short to be a binary")]
    Short,
    /// No ELF magic.
    #[error("it is not an ELF binary")]
    NotElf,
    /// A 32-bit binary.
    #[error("it is not a 64-bit binary")]
    Not64Bit,
    /// A big-endian binary.
    #[error("it is not a little-endian binary")]
    BigEndian,
    /// An object file or a core dump.
    #[error("it is not a program: an object file, or a core dump")]
    NotProgram,
    /// The file header is cut short.
    #[error("its header stops in the middle")]
    HeaderCut,
    /// A binary for another machine.
    #[error("it is not a binary for x86-64")]
    NotX86_64,
    /// The program headers point past the file.
    #[error("its program headers are outside the file")]
    HeadersOutside,
    /// The interpreter's name points past the file.
    #[error("its interpreter's name is outside the file")]
    InterpreterOutside,
    /// The interpreter is named by a relative path, or not in UTF-8.
    #[error("its interpreter is not named by an absolute path")]
    InterpreterRelative,
    /// The dynamic section points past the file.
    #[error("its dynamic section is outside the file")]
    DynamicOutside,
    /// The dynamic section is cut short.
    #[error("its dynamic section stops in the middle")]
    DynamicCut,
    /// Libraries are needed, and no table names them.
    #[error("it needs libraries and has no table of their names")]
    NamesMissing,
    /// The table of names is in no segment that is loaded.
    #[error("its table of names is in no segment it loads")]
    NamesUnloaded,
    /// The table of names points past the file.
    #[error("its table of names is outside the file")]
    NamesOutside,
    /// A library is named by something that is not a file's name.
    #[error("a library it needs is not named by a file's name")]
    LibraryUnnamed,
    /// The section headers point past the file ([`measured`]).
    #[error("its section headers are outside the file")]
    SectionsOutside,
    /// The names of its sections point past the file ([`measured`]).
    #[error("the names of its sections are outside the file")]
    SectionNamesOutside,
    /// Section headers of another size than ELF64's ([`measured`]).
    #[error("its section headers are not 64 bytes each")]
    SectionHeaderSize,
}

/// Program header types.
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

/// Dynamic section tags.
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;

/// What a program needs, or why `binary` is not a program for this machine
/// that this can read.
///
/// # Errors
///
/// [`Error`]: what is wrong with it, for a message that names the file.
pub fn read(binary: &[u8]) -> Result<Program, Error> {
    let magic = binary.get(..4).ok_or(Error::Short)?;
    if magic != b"\x7fELF" {
        return Err(Error::NotElf);
    }
    if binary.get(4) != Some(&2) {
        return Err(Error::Not64Bit);
    }
    if binary.get(5) != Some(&1) {
        return Err(Error::BigEndian);
    }
    match u16_at(binary, 0x10) {
        // A position-independent program and a shared library are both of
        // the second kind; an object file or a core is neither.
        Some(2 | 3) => {}
        Some(_) => return Err(Error::NotProgram),
        None => return Err(Error::HeaderCut),
    }
    if u16_at(binary, 0x12) != Some(62) {
        return Err(Error::NotX86_64);
    }

    let headers = program_headers(binary)?;
    let interpreter = headers
        .iter()
        .find(|header| header.kind == PT_INTERP)
        .map(|header| {
            let bytes =
                slice(binary, header.offset, header.size).ok_or(Error::InterpreterOutside)?;
            let name = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
            std::str::from_utf8(name)
                .ok()
                .filter(|name| name.starts_with('/'))
                .map(str::to_owned)
                .ok_or(Error::InterpreterRelative)
        })
        .transpose()?;

    let Some(dynamic) = headers.iter().find(|header| header.kind == PT_DYNAMIC) else {
        // A static program: nothing to load.
        return Ok(Program {
            interpreter,
            needed: Vec::new(),
        });
    };
    let section = slice(binary, dynamic.offset, dynamic.size).ok_or(Error::DynamicOutside)?;
    let mut needed = Vec::new();
    let (mut table, mut table_size) = (None, None);
    for entry in section.as_chunks::<16>().0 {
        let tag = u64_at(entry, 0).ok_or(Error::DynamicCut)?;
        let value = u64_at(entry, 8).ok_or(Error::DynamicCut)?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => needed.push(value),
            DT_STRTAB => table = Some(value),
            DT_STRSZ => table_size = Some(value),
            _ => {}
        }
    }
    if needed.is_empty() {
        return Ok(Program {
            interpreter,
            needed: Vec::new(),
        });
    }
    let (Some(table), Some(table_size)) = (table, table_size) else {
        return Err(Error::NamesMissing);
    };
    // The table is named by its address when loaded: where that is in the
    // file, the segment that loads it says.
    let at = headers
        .iter()
        .filter(|header| header.kind == PT_LOAD)
        .find(|header| {
            table >= header.address
                && table
                    .checked_add(table_size)
                    .is_some_and(|end| end <= header.address.saturating_add(header.size))
        })
        .and_then(|header| header.offset.checked_add(table - header.address))
        .ok_or(Error::NamesUnloaded)?;
    let strings = slice(binary, at, table_size).ok_or(Error::NamesOutside)?;
    let names = needed
        .into_iter()
        .map(|offset| {
            let start = usize::try_from(offset)
                .ok()
                .filter(|start| *start < strings.len())?;
            let name = strings[start..].split(|byte| *byte == 0).next()?;
            std::str::from_utf8(name)
                .ok()
                .filter(|name| !name.is_empty() && !name.contains('/'))
                .map(str::to_owned)
        })
        .collect::<Option<Vec<String>>>()
        .ok_or(Error::LibraryUnnamed)?;
    Ok(Program {
        interpreter,
        needed: names,
    })
}

/// Whether `binary`, a program [`read`] reads, keeps LLVM's coverage
/// counters: a section named [`COUNTERS`], which a program built with
/// `-C instrument-coverage` carries and no other.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::SectionsOutside`], [`Error::SectionHeaderSize`] or
/// [`Error::SectionNamesOutside`] for section headers that cannot be read.
pub fn measured(binary: &[u8]) -> Result<bool, Error> {
    read(binary)?;
    Ok(sections(binary)?
        .iter()
        .any(|name| name.as_slice() == COUNTERS.as_bytes()))
}

/// The name of every section, as the table of section names says it: none
/// for a binary that has no section headers, as a stripped-down one may not.
/// Where the file header cannot hold their count or the table's index --
/// 0xff00 sections and more -- the first section's header holds each, as
/// the System V ABI has it.
///
/// # Errors
///
/// [`Error::SectionsOutside`] for headers past the file,
/// [`Error::SectionHeaderSize`] for headers of another size than ELF64's,
/// and [`Error::SectionNamesOutside`] for a table of names, or a name, past
/// its section.
fn sections(binary: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let offset = u64_at(binary, 0x28).ok_or(Error::HeaderCut)?;
    let size = u64::from(u16_at(binary, 0x3a).ok_or(Error::HeaderCut)?);
    let mut count = u64::from(u16_at(binary, 0x3c).ok_or(Error::HeaderCut)?);
    let mut names_index = u32::from(u16_at(binary, 0x3e).ok_or(Error::HeaderCut)?);
    if offset == 0 {
        return Ok(Vec::new());
    }
    // Every header ELF64's size: of none, a count from the first one's
    // would be read again and again at one place.
    if size != 64 {
        return Err(Error::SectionHeaderSize);
    }
    let first = section_header(binary, offset, size, 0)?;
    if count == 0 {
        count = first.size;
    }
    if names_index == SHN_XINDEX {
        names_index = first.link;
    }
    // Sections without a table of their names (SHN_UNDEF): none is named
    // anything, LLVM's counters' section neither.
    if names_index == 0 {
        return Ok(Vec::new());
    }
    let headers = (0..count)
        .map(|index| section_header(binary, offset, size, index))
        .collect::<Result<Vec<SectionHeader>, Error>>()?;
    let names = usize::try_from(names_index)
        .ok()
        .and_then(|index| headers.get(index))
        .and_then(|header| slice(binary, header.offset, header.size))
        .ok_or(Error::SectionNamesOutside)?;
    headers
        .iter()
        .map(|header| {
            let start = usize::try_from(header.name)
                .ok()
                .filter(|start| *start < names.len())
                .ok_or(Error::SectionNamesOutside)?;
            Ok(names[start..]
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default()
                .to_vec())
        })
        .collect()
}

/// The file header's index of the table of section names that says the
/// first section's header holds it instead.
const SHN_XINDEX: u32 = 0xffff;

/// A section header: its name, as an offset into the table of names, where
/// in the file the section lies and how long it is, and the field another
/// section is named by.
struct SectionHeader {
    name: u32,
    offset: u64,
    size: u64,
    link: u32,
}

/// The section header at `index` of the table at `offset`, each `size`
/// bytes.
///
/// # Errors
///
/// [`Error::SectionsOutside`]: it lies past the file.
fn section_header(
    binary: &[u8],
    offset: u64,
    size: u64,
    index: u64,
) -> Result<SectionHeader, Error> {
    let outside = Error::SectionsOutside;
    let at = index
        .checked_mul(size)
        .and_then(|from| offset.checked_add(from))
        .and_then(|at| usize::try_from(at).ok())
        .ok_or(outside)?;
    let header = binary
        .get(at..at.checked_add(64).ok_or(outside)?)
        .ok_or(outside)?;
    Ok(SectionHeader {
        name: u32_at(header, 0).ok_or(outside)?,
        offset: u64_at(header, 24).ok_or(outside)?,
        size: u64_at(header, 32).ok_or(outside)?,
        link: u32_at(header, 40).ok_or(outside)?,
    })
}

/// A program header: what it is, where in the file, where in memory, and how
/// much of it the file holds.
struct Header {
    kind: u32,
    offset: u64,
    address: u64,
    size: u64,
}

fn program_headers(binary: &[u8]) -> Result<Vec<Header>, Error> {
    let stops = Error::HeaderCut;
    let offset = u64_at(binary, 0x20).ok_or(stops)?;
    let size = u64::from(u16_at(binary, 0x36).ok_or(stops)?);
    let count = u64::from(u16_at(binary, 0x38).ok_or(stops)?);
    let outside = Error::HeadersOutside;
    (0..count)
        .map(|index| {
            let at = index
                .checked_mul(size)
                .and_then(|from| offset.checked_add(from))
                .and_then(|at| usize::try_from(at).ok())
                .ok_or(outside)?;
            let header = binary
                .get(at..at.checked_add(56).ok_or(outside)?)
                .ok_or(outside)?;
            Ok(Header {
                kind: u32_at(header, 0).ok_or(outside)?,
                offset: u64_at(header, 8).ok_or(outside)?,
                address: u64_at(header, 16).ok_or(outside)?,
                size: u64_at(header, 32).ok_or(outside)?,
            })
        })
        .collect()
}

fn slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    bytes.get(start..end)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::{COUNTERS, Error, Program, measured, read};

    /// A minimal ELF program: the header, the program headers given, and
    /// then `tail` at offset 0x200.
    fn elf(headers: &[(u32, u64, u64, u64)], tail: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 0x200];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out[0x38..0x3a].copy_from_slice(&u16::try_from(headers.len()).unwrap_or(0).to_le_bytes());
        for (index, (kind, offset, address, size)) in headers.iter().enumerate() {
            let at = 0x40 + index * 56;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            out[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
            out[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        }
        out.extend_from_slice(tail);
        out
    }

    fn dynamic(entries: &[(u64, u64)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|(tag, value)| [tag.to_le_bytes(), value.to_le_bytes()].concat())
            .collect()
    }

    #[test]
    fn a_dynamic_program_says_its_loader_and_its_libraries() {
        // At 0x200: the interpreter's name; at 0x240 the names; at 0x280 the
        // dynamic section. One segment loads all of it at 0x10000.
        let mut tail = vec![0u8; 0x100];
        let interpreter = b"/lib64/ld-linux-x86-64.so.2\0";
        tail[..interpreter.len()].copy_from_slice(interpreter);
        let names = b"\0libgcc_s.so.1\0libc.so.6\0";
        tail[0x40..0x40 + names.len()].copy_from_slice(names);
        let section = dynamic(&[
            (1, 1),
            (1, 15),
            (5, 0x10240),
            (10, names.len() as u64),
            (0, 0),
        ]);
        tail[0x80..0x80 + section.len()].copy_from_slice(&section);
        let binary = elf(
            &[
                (3, 0x200, 0x10200, interpreter.len() as u64),
                (1, 0x200, 0x10200, 0x100),
                (2, 0x280, 0x10280, section.len() as u64),
            ],
            &tail,
        );
        assert_eq!(
            read(&binary),
            Ok(Program {
                interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_owned()),
                needed: vec!["libgcc_s.so.1".to_owned(), "libc.so.6".to_owned()],
            })
        );
    }

    #[test]
    fn a_static_program_needs_nothing() {
        assert_eq!(
            read(&elf(&[(1, 0, 0, 0x200)], &[])),
            Ok(Program {
                interpreter: None,
                needed: Vec::new(),
            })
        );
    }

    /// `binary` given section headers at its end, one each of `names`, and
    /// the table of their names as the section `names_at` of them; `count`
    /// and `index` are what the file header says of them, the first
    /// header's size and link field set to `first`'s.
    fn sectioned(
        mut binary: Vec<u8>,
        names: &[&str],
        (count, index, names_at): (u16, u16, usize),
        first: (u64, u32),
    ) -> Vec<u8> {
        let table: Vec<u8> = names
            .iter()
            .flat_map(|name| [name.as_bytes(), b"\0"].concat())
            .collect();
        let table_at = binary.len() as u64;
        binary.extend_from_slice(&table);
        let headers_at = binary.len() as u64;
        let mut offset = 0u32;
        for (at, name) in names.iter().enumerate() {
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(&offset.to_le_bytes());
            if at == names_at {
                header[24..32].copy_from_slice(&table_at.to_le_bytes());
                header[32..40].copy_from_slice(&(table.len() as u64).to_le_bytes());
            }
            if at == 0 {
                header[32..40].copy_from_slice(&first.0.to_le_bytes());
                header[40..44].copy_from_slice(&first.1.to_le_bytes());
            }
            binary.extend_from_slice(&header);
            offset += u32::try_from(name.len() + 1).unwrap_or(u32::MAX);
        }
        binary[0x28..0x30].copy_from_slice(&headers_at.to_le_bytes());
        binary[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        binary[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
        binary[0x3e..0x40].copy_from_slice(&index.to_le_bytes());
        binary
    }

    #[test]
    fn a_program_that_keeps_llvm_s_counters_is_measured_and_one_that_does_not_is_not() {
        let program = || elf(&[(1, 0, 0, 0x200)], &[]);
        let asked = |names: &[&str]| measured(&sectioned(program(), names, (3, 1, 1), (0, 0)));
        assert_eq!(asked(&["", ".shstrtab", COUNTERS]), Ok(true));
        assert_eq!(asked(&["", ".shstrtab", ".text"]), Ok(false));
        // A name that only begins as the counters' does is another section.
        assert_eq!(asked(&["", ".shstrtab", "__llvm_prf_cntsx"]), Ok(false));
        // Without section headers, as a program stripped of them is.
        assert_eq!(measured(&program()), Ok(false));
        // And what is no program is said as read says it.
        assert_eq!(measured(b"MZ"), read(b"MZ").map(|_| false));
    }

    #[test]
    fn more_sections_than_the_file_header_holds_are_counted_by_the_first_header() {
        // A count of none and the index SHN_XINDEX in the file header: the
        // first header holds three, and the table's index, 2.
        let binary = sectioned(
            elf(&[(1, 0, 0, 0x200)], &[]),
            &["", COUNTERS, ".shstrtab"],
            (0, 0xffff, 2),
            (3, 2),
        );
        assert_eq!(measured(&binary), Ok(true));
    }

    #[test]
    fn sections_without_a_table_of_names_name_nothing_and_are_read() {
        // SHN_UNDEF in the file header: the sections are there, their names
        // are not, and the program is read as one without LLVM's counters.
        let binary = sectioned(
            elf(&[(1, 0, 0, 0x200)], &[]),
            &["", COUNTERS, ".shstrtab"],
            (3, 0, 2),
            (0, 0),
        );
        assert_eq!(measured(&binary), Ok(false));
    }

    #[test]
    fn section_headers_and_names_outside_the_file_are_refused() {
        let program = || elf(&[(1, 0, 0, 0x200)], &[]);
        let names = ["", ".shstrtab", COUNTERS];
        // The headers' start moved past the end of the file.
        let mut past = sectioned(program(), &names, (3, 1, 1), (0, 0));
        past[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(measured(&past), Err(Error::SectionsOutside));
        // One header more than the file holds.
        let more = sectioned(program(), &names, (4, 1, 1), (0, 0));
        assert_eq!(measured(&more), Err(Error::SectionsOutside));
        // The table of names said to be a section there is not.
        let unnamed = sectioned(program(), &names, (3, 7, 1), (0, 0));
        assert_eq!(measured(&unnamed), Err(Error::SectionNamesOutside));
        // A name past the end of its table.
        let mut long = sectioned(program(), &names, (3, 1, 1), (0, 0));
        let at = long.len() - 64;
        long[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(measured(&long), Err(Error::SectionNamesOutside));
        // Headers that say they are of no size, which would be read at one
        // place for as many as the first header counts.
        let mut sizeless = sectioned(program(), &names, (0, 1, 1), (u64::MAX, 0));
        sizeless[0x3a..0x3c].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(measured(&sizeless), Err(Error::SectionHeaderSize));
        // Every truncation is an answer, never a panic.
        let whole = sectioned(program(), &names, (3, 1, 1), (0, 0));
        for length in 0..whole.len() {
            let _ = measured(&whole[..length]);
        }
        // And none of it is read's to refuse: the loader reads no section
        // header, and neither does read, of a library out of a package or
        // of a program (the review of M0.101).
        for broken in [&past, &more, &unnamed, &long, &sizeless] {
            assert_eq!(read(broken), read(&program()));
        }
    }

    #[test]
    fn what_is_not_a_program_for_this_machine_says_so() {
        let said = |binary: &[u8]| read(binary).map_err(|error| atomos_journal::said(&error));
        assert_eq!(
            said(b"#!/bin/sh\n"),
            Err("it is not an ELF binary".to_owned())
        );
        assert_eq!(
            said(b"\x7fE"),
            Err("it is too short to be a binary".to_owned())
        );
        let mut arm = elf(&[], &[]);
        arm[0x12] = 183;
        assert_eq!(said(&arm), Err("it is not a binary for x86-64".to_owned()));
        let mut object = elf(&[], &[]);
        object[0x10] = 1;
        assert!(said(&object).is_err_and(|why| why.contains("object file")));
    }

    #[test]
    fn nothing_outside_the_file_is_read() {
        // An interpreter, a dynamic section and a table of names each pointing
        // past the end: refused, never read.
        assert!(read(&elf(&[(3, 0x1_0000, 0, 8)], &[])).is_err());
        assert!(read(&elf(&[(2, 0x1_0000, 0, 32)], &[])).is_err());
        let section = dynamic(&[(1, 0), (5, 0x9_0000), (10, 8), (0, 0)]);
        assert!(read(&elf(&[(2, 0x200, 0, section.len() as u64)], &section)).is_err());
        // Every truncation of a good program is an answer, never a panic.
        let mut tail = vec![0u8; 0x80];
        let section = dynamic(&[(0, 0)]);
        tail[..section.len()].copy_from_slice(&section);
        let whole = elf(&[(2, 0x200, 0, section.len() as u64)], &tail);
        for length in 0..whole.len() {
            let _ = read(&whole[..length]);
        }
    }
}
