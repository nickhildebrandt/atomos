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
//! tables lie ([`crate::interface()`]).

use super::Error;
use super::dynamic::{slice, u16_at, u32_at, u64_at};

/// The file header's index of the table of section names that says the
/// first section's header holds it instead.
const SHN_XINDEX: u32 = 0xffff;

/// A section's type that holds no bytes in the file (`SHT_NOBITS`), as
/// `.bss` does.
pub(super) const SHT_NOBITS: u32 = 8;

/// One section, as its header says it: its name, out of the table of
/// names, its type, and where in the file its bytes lie and how many.
pub(super) struct Section<'a> {
    pub(super) name: &'a [u8],
    pub(super) kind: u32,
    pub(super) offset: u64,
    pub(super) size: u64,
}

/// A section header: its name, as an offset into the table of names, its
/// type, its address, where in the file the section lies and how long it
/// is, the field another section is named by, and its alignment
/// (`sh_addralign`).
#[derive(Clone, Copy)]
pub(super) struct Header {
    name: u32,
    pub(super) kind: u32,
    pub(super) address: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) link: u32,
    pub(super) alignment: u64,
}

/// Every section header of `binary`, an ELF64 file whose file header is
/// whole, in their order, and the index of the section that holds their
/// names (0 for none): none for a file that has no section headers, as a
/// stripped-down one may not.
///
/// # Errors
///
/// [`Error::HeaderCut`] for a file header cut short,
/// [`Error::SectionsOutside`] for headers past the file, and
/// [`Error::SectionHeaderSize`] for headers of another size than ELF64's.
pub(super) fn headers(binary: &[u8]) -> Result<Option<(Vec<Header>, u32)>, Error> {
    let offset = u64_at(binary, 0x28).ok_or(Error::HeaderCut)?;
    let size = u64::from(u16_at(binary, 0x3a).ok_or(Error::HeaderCut)?);
    let mut count = u64::from(u16_at(binary, 0x3c).ok_or(Error::HeaderCut)?);
    let mut names = u32::from(u16_at(binary, 0x3e).ok_or(Error::HeaderCut)?);
    if offset == 0 {
        return Ok(None);
    }
    // Every header ELF64's size: of none, a count from the first one's
    // would be read again and again at one place.
    if size != 64 {
        return Err(Error::SectionHeaderSize);
    }
    let first = header(binary, offset, size, 0)?;
    if count == 0 {
        count = first.size;
    }
    if names == SHN_XINDEX {
        names = first.link;
    }
    let headers = (0..count)
        .map(|index| header(binary, offset, size, index))
        .collect::<Result<Vec<Header>, Error>>()?;
    Ok(Some((headers, names)))
}

/// Every section of `binary`, an ELF64 file whose file header is whole, in
/// the order of their headers: none for a file that has no section
/// headers, as a stripped-down one may not, and none for sections without
/// a table of their names (`SHN_UNDEF`), which name nothing.
///
/// # Errors
///
/// As [`headers`], and [`Error::SectionNamesOutside`] for a table of
/// names, or a name, past its section.
pub(super) fn sections(binary: &[u8]) -> Result<Vec<Section<'_>>, Error> {
    let Some((headers, names_index)) = headers(binary)? else {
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
        .and_then(|header| slice(binary, header.offset, header.size))
        .ok_or(Error::SectionNamesOutside)?;
    headers
        .iter()
        .map(|header| {
            let start = usize::try_from(header.name)
                .ok()
                .filter(|start| *start < names.len())
                .ok_or(Error::SectionNamesOutside)?;
            Ok(Section {
                name: names[start..]
                    .split(|byte| *byte == 0)
                    .next()
                    .unwrap_or_default(),
                kind: header.kind,
                offset: header.offset,
                size: header.size,
            })
        })
        .collect()
}

/// The section header at `index` of the table at `offset`, each `size`
/// bytes.
///
/// # Errors
///
/// [`Error::SectionsOutside`]: it lies past the file.
fn header(binary: &[u8], offset: u64, size: u64, index: u64) -> Result<Header, Error> {
    let outside = Error::SectionsOutside;
    let at = index
        .checked_mul(size)
        .and_then(|from| offset.checked_add(from))
        .and_then(|at| usize::try_from(at).ok())
        .ok_or(outside)?;
    let header = binary
        .get(at..at.checked_add(64).ok_or(outside)?)
        .ok_or(outside)?;
    Ok(Header {
        name: u32_at(header, 0).ok_or(outside)?,
        kind: u32_at(header, 4).ok_or(outside)?,
        address: u64_at(header, 16).ok_or(outside)?,
        offset: u64_at(header, 24).ok_or(outside)?,
        size: u64_at(header, 32).ok_or(outside)?,
        link: u32_at(header, 40).ok_or(outside)?,
        alignment: u64_at(header, 48).ok_or(outside)?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_testkit::elf::{Builder, SHT_NOBITS, SHT_PROGBITS as PROGBITS};

    use crate::{Error, section};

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
}
