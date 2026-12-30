// SPDX-License-Identifier: Apache-2.0

//! The section headers of an ELF file (the System V gABI, "Sections"): each
//! section's name, type, place in the file and size, and the table of their
//! names. Where the file header cannot hold their count or the table's
//! index -- 0xff00 sections and more --, the first section's header holds
//! each (`SHN_XINDEX`), as the gABI has it.
//!
//! The loader reads none of this, and nothing that asks what the loader
//! reads does ([`crate::read`] and the rest): a program stripped of its
//! section headers starts as the whole one. What only a section says is
//! read here: a kernel module's `.modinfo`, which the kernel's `modpost`
//! writes and `modinfo(8)` reads, LLVM's coverage counters, which make a
//! program one built for measuring, and what a linker reads of a shared
//! library through them -- each section's alignment and where its dynamic
//! tables lie ([`crate::interface()`]) -- and every section of a
//! relocatable object for another machine, which a loader of its own
//! reads whole: the XDP ingress program's BPF object
//! ([`crate::relocatable`]).

use super::Error;
use super::dynamic::{u16_at, u32_at, u64_at};
use super::image::Image;

/// The file header's index of the table of section names that says the
/// first section's header holds it instead.
const SHN_XINDEX: u32 = 0xffff;

/// The type of the first section header, which stands for no section
/// (`SHT_NULL`): its other fields say nothing of bytes in the file -- the
/// first one's size and link count the others where the file header
/// cannot.
const SHT_NULL: u32 = 0;

/// A section's type that holds no bytes in the file (`SHT_NOBITS`), as
/// `.bss` does.
pub(super) const SHT_NOBITS: u32 = 8;

/// A section's flag that says its bytes are compressed (`SHF_COMPRESSED`):
/// a header of their compression (`Elf64_Chdr`) and the compressed stream,
/// never the section's contents themselves.
pub(super) const SHF_COMPRESSED: u64 = 0x800;

/// One section, as its header says it (the System V gABI, "Sections"):
/// its name, out of the table of names, its type, its flags, the two
/// fields another section is named by, and its bytes in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    /// Its name (`sh_name`), up to its NUL, as the table of names holds
    /// it: bytes, as the gABI names a section by.
    pub name: &'a [u8],
    /// Its type (`sh_type`): `SHT_PROGBITS`, `SHT_SYMTAB` and the rest.
    pub kind: u32,
    /// Its flags (`sh_flags`): `SHF_WRITE`, `SHF_ALLOC`, `SHF_EXECINSTR`
    /// and the rest.
    pub flags: u64,
    /// The section it is linked to (`sh_link`), as its type reads it: of
    /// a symbol table, the table of its symbols' names.
    pub link: u32,
    /// What its type says more (`sh_info`): of relocations, the section
    /// they change.
    pub info: u32,
    /// The address its bytes are loaded at (`sh_addr`): 0 for a section
    /// that is not loaded, as no section of a relocatable object is.
    pub address: u64,
    /// Its bytes in the file: empty for a section that holds none there
    /// (`SHT_NULL`, `SHT_NOBITS`); `None` where its header places them
    /// past the file.
    pub bytes: Option<&'a [u8]>,
}

/// One section by its name, as [`sections`] reads it: its header's fields
/// and where in the file its bytes lie and how many, which are read only
/// where a reader asks for them ([`Named::read`]) -- so that a file on
/// its disk is read for the section asked for alone.
pub(super) struct Named<'a> {
    pub(super) name: &'a [u8],
    pub(super) kind: u32,
    pub(super) flags: u64,
    link: u32,
    info: u32,
    address: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
}

impl<'a> Named<'a> {
    /// The section with its bytes out of `image`, the file it was named
    /// in: none of them for a section that holds none in the file.
    pub(super) fn read(&self, image: Image<'a>) -> Section<'a> {
        // None of the file's bytes, at its start: a slice of the file
        // still, as every section's bytes are.
        let bytes = if self.kind == SHT_NULL || self.kind == SHT_NOBITS {
            image.slice(0, 0)
        } else {
            image.slice(self.offset, self.size)
        };
        Section {
            name: self.name,
            kind: self.kind,
            flags: self.flags,
            link: self.link,
            info: self.info,
            address: self.address,
            bytes,
        }
    }
}

/// A section header: its name, as an offset into the table of names, its
/// type, its flags, its address, where in the file the section lies and
/// how long it is, the two fields another section is named by, and its
/// alignment (`sh_addralign`).
#[derive(Clone, Copy)]
pub(super) struct Header {
    name: u32,
    pub(super) kind: u32,
    flags: u64,
    pub(super) address: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) link: u32,
    info: u32,
    pub(super) alignment: u64,
}

/// Every section header of `image`, an ELF64 file whose file header is
/// whole, in their order, and the index of the section that holds their
/// names (0 for none): none for a file that has no section headers, as a
/// stripped-down one may not.
///
/// # Errors
///
/// [`Error::HeaderCut`] for a file header cut short,
/// [`Error::SectionsOutside`] for headers past the file, and
/// [`Error::SectionHeaderSize`] for headers of another size than ELF64's.
pub(super) fn headers(image: Image<'_>) -> Result<Option<(Vec<Header>, u32)>, Error> {
    let file = image.slice(0, 64).ok_or(Error::HeaderCut)?;
    let offset = u64_at(file, 0x28).ok_or(Error::HeaderCut)?;
    let size = u64::from(u16_at(file, 0x3a).ok_or(Error::HeaderCut)?);
    let mut count = u64::from(u16_at(file, 0x3c).ok_or(Error::HeaderCut)?);
    let mut names = u32::from(u16_at(file, 0x3e).ok_or(Error::HeaderCut)?);
    if offset == 0 {
        return Ok(None);
    }
    // Every header ELF64's size: of none, a count from the first one's
    // would be read again and again at one place.
    if size != 64 {
        return Err(Error::SectionHeaderSize);
    }
    let outside = Error::SectionsOutside;
    let first = header(image.slice(offset, size).ok_or(outside)?)?;
    if count == 0 {
        count = first.size;
    }
    if names == SHN_XINDEX {
        names = first.link;
    }
    // The table read as one place: it is outside the file where any of its
    // headers is.
    let table = count
        .checked_mul(size)
        .and_then(|length| image.slice(offset, length))
        .ok_or(outside)?;
    (table.as_chunks::<64>().0.iter())
        .map(|each| header(each.as_slice()))
        .collect::<Result<Vec<Header>, Error>>()
        .map(|headers| Some((headers, names)))
}

/// Every section of `image`, an ELF64 file whose file header is whole, in
/// the order of their headers: none for a file that has no section
/// headers, as a stripped-down one may not, and none for sections without
/// a table of their names (`SHN_UNDEF`), which name nothing. A name ends
/// at the first NUL of the table at or after its start, or at the table's
/// end: each end is found among the table's NULs, counted once, so that
/// however many names point into one long string the reading stays
/// linear in the file.
///
/// # Errors
///
/// As [`headers`], and [`Error::SectionNamesOutside`] for a table of
/// names, or a name, past its section.
pub(super) fn sections(image: Image<'_>) -> Result<Vec<Named<'_>>, Error> {
    let Some((headers, names_index)) = headers(image)? else {
        return Ok(Vec::new());
    };
    // Sections without a table of their names (SHN_UNDEF): none is named
    // anything, and none can be asked for by its name.
    if names_index == 0 {
        return Ok(Vec::new());
    }
    let names = usize::try_from(names_index)
        .ok()
        .and_then(|index| headers.get(index))
        .and_then(|header| image.slice(header.offset, header.size))
        .ok_or(Error::SectionNamesOutside)?;
    let ends: Vec<usize> = names
        .iter()
        .enumerate()
        .filter_map(|(at, byte)| (*byte == 0).then_some(at))
        .collect();
    headers
        .iter()
        .map(|header| {
            let start = usize::try_from(header.name)
                .ok()
                .filter(|start| *start < names.len())
                .ok_or(Error::SectionNamesOutside)?;
            let end = ends
                .get(ends.partition_point(|end| *end < start))
                .copied()
                .unwrap_or(names.len());
            Ok(Named {
                name: &names[start..end],
                kind: header.kind,
                flags: header.flags,
                link: header.link,
                info: header.info,
                address: header.address,
                offset: header.offset,
                size: header.size,
            })
        })
        .collect()
}

/// The section header `bytes`, 64 of them.
///
/// # Errors
///
/// [`Error::SectionsOutside`]: fewer bytes than a header's.
fn header(bytes: &[u8]) -> Result<Header, Error> {
    let outside = Error::SectionsOutside;
    Ok(Header {
        name: u32_at(bytes, 0).ok_or(outside)?,
        kind: u32_at(bytes, 4).ok_or(outside)?,
        flags: u64_at(bytes, 8).ok_or(outside)?,
        address: u64_at(bytes, 16).ok_or(outside)?,
        offset: u64_at(bytes, 24).ok_or(outside)?,
        size: u64_at(bytes, 32).ok_or(outside)?,
        link: u32_at(bytes, 40).ok_or(outside)?,
        info: u32_at(bytes, 44).ok_or(outside)?,
        alignment: u64_at(bytes, 48).ok_or(outside)?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_testkit::elf::{Builder, SHT_NOBITS, SHT_PROGBITS as PROGBITS};

    use crate::{Error, MAGIC, Section, is_elf, relocatable, section};

    /// A section's name, kind, flags, link, information and bytes.
    type Fields<'a> = (&'a [u8], u32, u64, u32, u32, Option<&'a [u8]>);

    /// A relocatable object holding `sections`, each a name, a type and its
    /// bytes, as the one writer of a test's ELF files lays them.
    fn object(sections: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut object = Builder::relocatable();
        for (name, kind, bytes) in sections {
            object.section(name, *kind, bytes);
        }
        object.bytes()
    }

    /// Where the section headers begin, as the file header says it.
    fn headers(binary: &[u8]) -> usize {
        usize::try_from(u64::from_le_bytes(
            binary[0x28..0x30].try_into().expect("eight bytes"),
        ))
        .expect("an offset")
    }

    /// `binary` with `bytes` written at `at`.
    fn with(binary: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
        let mut changed = binary.to_vec();
        changed[at..at + bytes.len()].copy_from_slice(bytes);
        changed
    }

    /// Verifies: REQ-IMAGE-325. Technique: partition. Oracle: specification.
    /// A section is found by its name in a relocatable object, a program
    /// linked statically and a library alike; a name no section has, none.
    #[test]
    fn a_section_is_found_by_its_name_in_an_object_a_program_and_a_library() {
        let mut program = Builder::new();
        program.file_type(2).statically_linked();
        let mut library = Builder::new();
        library.named(14, "liba.so.1");
        for mut built in [Builder::relocatable(), program, library] {
            built.section(".text", PROGBITS, b"\x0f\x05").section(
                ".modinfo",
                PROGBITS,
                b"name=a\0",
            );
            let binary = built.bytes();
            assert_eq!(section(&binary, b".modinfo"), Ok(Some(&b"name=a\0"[..])));
            assert_eq!(section(&binary, b".text"), Ok(Some(&b"\x0f\x05"[..])));
            assert_eq!(
                section(&binary, b".shstrtab"),
                Ok(Some(&b"\0.text\0.modinfo\0.shstrtab\0"[..]))
            );
            assert_eq!(section(&binary, b".data"), Ok(None));
            // A name that only begins as one asked for is another section's.
            assert_eq!(section(&binary, b".mod"), Ok(None));
        }
    }

    /// Verifies: REQ-IMAGE-325. Technique: partition. Oracle: specification.
    /// Of two sections of one name, the first that holds bytes in the file
    /// is the one found: one of `SHT_NOBITS` before it is passed by.
    #[test]
    fn the_first_section_of_a_name_that_holds_bytes_is_the_one_found() {
        let empty = object(&[
            (".modinfo", SHT_NOBITS, b"bss"),
            (".modinfo", PROGBITS, b"first"),
            (".modinfo", PROGBITS, b"second"),
        ]);
        assert_eq!(section(&empty, b".modinfo"), Ok(Some(&b"first"[..])));
        let only_empty = object(&[(".modinfo", SHT_NOBITS, b"bss")]);
        assert_eq!(section(&only_empty, b".modinfo"), Ok(None));
        // A section of no bytes is found, holding none.
        let none = object(&[(".modinfo", PROGBITS, b"")]);
        assert_eq!(section(&none, b".modinfo"), Ok(Some(&b""[..])));
    }

    /// Verifies: REQ-IMAGE-325. Technique: boundary. Oracle: specification.
    /// Sections numbered as those of an object of more than 65,279 sections
    /// are counted, and their names found, by the first section header; a file
    /// without section headers, or without a table of their names, has no
    /// section to find.
    #[test]
    fn sections_numbered_as_extended_are_counted_by_the_first_header() {
        let mut extended = Builder::relocatable();
        extended
            .section(".modinfo", PROGBITS, b"name=a\0")
            .extended_numbering();
        let extended = extended.bytes();
        assert_eq!(extended[0x3c..0x40], [0, 0, 0xff, 0xff]);
        assert_eq!(section(&extended, b".modinfo"), Ok(Some(&b"name=a\0"[..])));
        let plain = object(&[(".modinfo", PROGBITS, b"name=a\0")]);
        // No section headers at all, as a stripped-down file may have.
        assert_eq!(section(&with(&plain, 0x28, &[0; 8]), b".modinfo"), Ok(None));
        // SHN_UNDEF for the table of names: no section is named anything.
        assert_eq!(section(&with(&plain, 0x3e, &[0, 0]), b".modinfo"), Ok(None));
        // A count of none in the file header and of none in the first
        // header: the table of names it says is a section that is not there.
        assert_eq!(
            section(&with(&plain, 0x3c, &[0, 0]), b".modinfo"),
            Err(Error::SectionNamesOutside)
        );
    }

    /// Verifies: REQ-IMAGE-325. Technique: boundary. Oracle: specification.
    /// What is no object, a program or a library, and section headers, a
    /// table of names, a name or a section's bytes that point past the
    /// file, are refused, each for what it is; and every truncation is an
    /// answer, never a panic.
    #[test]
    fn what_is_no_object_or_whose_sections_cannot_be_read_is_refused() {
        let module = object(&[(".modinfo", PROGBITS, b"name=a\0")]);
        let first = headers(&module) + 64;
        for (binary, why) in [
            // A core dump, and a file of no type.
            (with(&module, 0x10, &[4, 0]), Error::NotObject),
            (with(&module, 0x10, &[0, 0]), Error::NotObject),
            (with(&module, 0x12, &[183, 0]), Error::NotX86_64),
            (module[..0x30].to_vec(), Error::HeaderCut),
            (with(&module, 0x3a, &[32, 0]), Error::SectionHeaderSize),
            (with(&module, 0x28, &[0xff; 8]), Error::SectionsOutside),
            // One header more than the file holds.
            (with(&module, 0x3c, &[4, 0]), Error::SectionsOutside),
            // The table of names said to be a section past the count.
            (with(&module, 0x3e, &[7, 0]), Error::SectionNamesOutside),
            // A name past the end of its table.
            (
                with(&module, first, &[0xff, 0xff, 0, 0]),
                Error::SectionNamesOutside,
            ),
            // The section's bytes past the file, and past every address.
            (
                with(&module, first + 0x20, &[0xff; 8]),
                Error::SectionOutside,
            ),
            (
                with(&module, first + 0x18, &[0xff; 8]),
                Error::SectionOutside,
            ),
        ] {
            assert_eq!(section(&binary, b".modinfo"), Err(why));
        }
        for length in 0..module.len() {
            let _ = section(&module[..length], b".modinfo");
        }
    }

    /// `EM_BPF`, the machine of the XDP ingress program's object.
    const BPF: u16 = 247;

    /// A relocatable object holding `sections` for BPF, of ELF's version
    /// 1 in its identification and its header, as clang writes one.
    fn bpf(sections: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let built = object(sections);
        let versioned = with(&with(&built, 6, &[1]), 0x14, &1u32.to_le_bytes());
        with(&versioned, 0x12, &BPF.to_le_bytes())
    }

    /// Verifies: REQ-IMAGE-325, REQ-FIREWALL-153. Technique: partition.
    /// Oracle: specification (the gABI's section header).
    /// A relocatable object for the machine asked for is read whole: every
    /// section in the order of its header -- the first, empty one too --
    /// with its name, type, flags, link and info, and its bytes, none for a
    /// section of `SHT_NOBITS` or `SHT_NULL`.
    #[test]
    fn a_relocatable_object_s_sections_are_read_whole_with_their_fields_and_bytes() {
        let plain = bpf(&[
            (".text", PROGBITS, b"\x95\0\0\0\0\0\0\0"),
            (".bss", SHT_NOBITS, b"0123"),
        ]);
        let text = headers(&plain) + 64;
        // `.text` executable and allocated, linked to the third section,
        // saying the second.
        let fielded = with(
            &with(
                &with(&plain, text + 8, &6u64.to_le_bytes()),
                text + 40,
                &3u32.to_le_bytes(),
            ),
            text + 44,
            &2u32.to_le_bytes(),
        );
        let sections = relocatable(&fielded, BPF).expect("an object");
        let fields: Vec<Fields<'_>> = sections
            .iter()
            .map(|each| {
                (
                    each.name, each.kind, each.flags, each.link, each.info, each.bytes,
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                (&b""[..], 0, 0, 0, 0, Some(&b""[..])),
                (
                    &b".text"[..],
                    PROGBITS,
                    6,
                    3,
                    2,
                    Some(&b"\x95\0\0\0\0\0\0\0"[..])
                ),
                (&b".bss"[..], SHT_NOBITS, 0, 0, 0, Some(&b""[..])),
                (
                    &b".shstrtab"[..],
                    3,
                    0,
                    0,
                    0,
                    Some(&b"\0.text\0.bss\0.shstrtab\0"[..])
                ),
            ]
        );
        assert_eq!(
            sections[1],
            Section {
                name: &b".text"[..],
                kind: PROGBITS,
                flags: 6,
                link: 3,
                info: 2,
                address: 0,
                bytes: Some(&b"\x95\0\0\0\0\0\0\0"[..]),
            }
        );
        // No section headers, as a stripped-down object: no section.
        assert_eq!(
            relocatable(&with(&plain, 0x28, &[0; 8]), BPF),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-IMAGE-325, REQ-FIREWALL-153. Technique: boundary.
    /// Oracle: specification (the gABI's identification and file header).
    /// What is no ELF64 little-endian relocatable object of ELF's version 1
    /// for the machine asked for, and an object whose sections cannot be
    /// read, are refused, each for what it is; every truncation is an
    /// answer, never a panic.
    #[test]
    fn what_is_no_relocatable_object_for_the_machine_is_refused_for_what_it_is() {
        let object = bpf(&[(".text", PROGBITS, b"\x95\0\0\0\0\0\0\0")]);
        let first = headers(&object) + 64;
        for (binary, why) in [
            (object[..3].to_vec(), Error::Short),
            (with(&object, 0, b"\x7fELG"), Error::NotElf),
            (object[..0x3f].to_vec(), Error::HeaderCut),
            (with(&object, 4, &[1]), Error::Not64Bit),
            (with(&object, 5, &[2]), Error::BigEndian),
            (with(&object, 0x10, &[2, 0]), Error::NotRelocatable),
            (with(&object, 0x10, &[3, 0]), Error::NotRelocatable),
            (with(&object, 6, &[0]), Error::NotCurrentVersion),
            (
                with(&object, 0x14, &2u32.to_le_bytes()),
                Error::NotCurrentVersion,
            ),
            (
                with(&object, 0x12, &62u16.to_le_bytes()),
                Error::OtherMachine,
            ),
            (with(&object, 0x3a, &[32, 0]), Error::SectionHeaderSize),
            (with(&object, 0x28, &[0xff; 8]), Error::SectionsOutside),
            (with(&object, 0x3e, &[7, 0]), Error::SectionNamesOutside),
            (
                with(&object, first + 0x20, &[0xff; 8]),
                Error::SectionOutside,
            ),
        ] {
            assert_eq!(relocatable(&binary, BPF), Err(why), "{why}");
        }
        // The object for x86-64 the writer makes, asked as one for BPF.
        let x86 = with(&object, 0x12, &62u16.to_le_bytes());
        assert_eq!(relocatable(&x86, 62).map(|sections| sections.len()), Ok(3));
        for length in 0..object.len() {
            let _ = relocatable(&object[..length], BPF);
        }
    }

    /// Verifies: REQ-IMAGE-325. Technique: boundary. Oracle: specification.
    /// A name is its table's bytes from its start to the next NUL, or to the
    /// table's end where none follows: the last name's NUL made another
    /// byte, that name runs to the end of the table.
    #[test]
    fn a_name_without_its_nul_runs_to_the_end_of_its_table() {
        let module = object(&[(".modinfo", PROGBITS, b"name=a\0")]);
        // The table of names is the last section: its bytes' last is the
        // NUL after `.shstrtab`.
        let table = headers(&module) + 2 * 64;
        let at = |field: usize| {
            usize::try_from(u64::from_le_bytes(
                module[table + field..table + field + 8]
                    .try_into()
                    .expect("eight bytes"),
            ))
            .expect("a place")
        };
        let last = at(0x18) + at(0x20) - 1;
        assert_eq!(module[last], 0);
        let unended = with(&module, last, b"x");
        assert_eq!(
            section(&unended, b".shstrtabx"),
            Ok(Some(&b"\0.modinfo\0.shstrtabx"[..]))
        );
        assert_eq!(section(&unended, b".modinfo"), Ok(Some(&b"name=a\0"[..])));
    }

    /// Verifies: REQ-IMAGE-1. Technique: partition. Oracle: specification
    /// (the gABI's `ELFMAG`).
    /// Bytes begin as an ELF file by `\x7fELF` alone, whatever follows: a
    /// program, a relocatable object, BPF's object and the magic alone do;
    /// a script, a static library, a Windows program, three bytes of the
    /// four and nothing do not -- the files the build's readers sort by
    /// their first bytes.
    #[test]
    fn bytes_begin_as_an_elf_file_by_its_magic_alone() {
        assert_eq!(&MAGIC, b"\x7fELF");
        let mut program = Builder::new();
        program.file_type(2).statically_linked();
        for elf in [
            program.bytes(),
            object(&[(".modinfo", PROGBITS, b"name=a\0")]),
            bpf(&[]),
            MAGIC.to_vec(),
        ] {
            assert!(is_elf(&elf));
        }
        for other in [
            &b"#!/bin/sh\n"[..],
            b"!<arch>\n",
            b"MZ\x90\0",
            b"\x7fEL",
            b"\x7felf",
            b"",
        ] {
            assert!(!is_elf(other), "{other:?}");
        }
    }

    /// Verifies: REQ-IMAGE-325. Technique: partition. Oracle: specification.
    /// By the section's flags, held to the gABI's `SHF_COMPRESSED`, whose
    /// section's bytes are a compression header and a stream: a section whose
    /// bytes are compressed is refused, never handed on as what it holds; one
    /// of any other flags is found as it is.
    #[test]
    fn a_compressed_section_is_refused_and_other_flags_are_read_past() {
        let module = object(&[(".modinfo", PROGBITS, b"name=a\0")]);
        let flags = headers(&module) + 64 + 8;
        // SHF_ALLOC and SHF_MERGE | SHF_STRINGS, as a loaded section and a
        // section of strings carry them.
        for other in [0x2u8, 0x30] {
            assert_eq!(
                section(&with(&module, flags, &[other]), b".modinfo"),
                Ok(Some(&b"name=a\0"[..]))
            );
        }
        assert_eq!(
            section(&with(&module, flags + 1, &[0x08]), b".modinfo"),
            Err(Error::SectionCompressed)
        );
    }
}
