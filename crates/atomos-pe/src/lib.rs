// SPDX-License-Identifier: Apache-2.0

//! The one reader of a PE image's headers atomos has, as Microsoft's PE
//! format specification lays them out: the DOS header and where it says
//! the PE signature is, the COFF file header, the optional header -- PE32
//! or PE32+ -- with its data directories, and the section table with each
//! section's data.
//!
//! Every part the headers name is held to the input before anything is
//! read of it, so that what [`read`] gives lies inside the input, every
//! offset and every section's data, and what does not is an [`Error`]
//! naming the part -- never a value made up where the bytes ran out. A
//! section's data is where the file holds it ([`read`]), or where the
//! firmware loaded it ([`loaded`]): the build reads a UKI as a file, and
//! atomos's own stub reads the same UKI as the firmware loaded and verified
//! it, by this one reader and its one model of the UKI's sections
//! ([`uki`]), so that the PCR 11 the build predicts is the one the stub
//! measures. A UKI's sections, what an Authenticode signature covers and
//! the kernel the stub loads are read through it, each with only its own
//! format's rules on top: the bytes are somebody's -- a stub out of a
//! package, an image handed to `atomos test` or to the installer.
//!
//! Without the standard library: the stub runs before any system does
//! (CONTRIBUTING.md §2, "Crates without the standard library").
//!
//! ```
//! use atomos_pe::{self as pe, Error, Part};
//!
//! // "MZ" and nothing after it: the DOS header stops before it says where
//! // the PE signature is.
//! assert_eq!(
//!     pe::read(b"MZ"),
//!     Err(Error::Short { part: Part::DosHeader, at: 0x3C })
//! );
//! assert_eq!(pe::read(b"#!/bin/sh"), Err(Error::NoDosHeader));
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod uki;

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

/// What every image begins with, the DOS header's `e_magic`.
const DOS_MAGIC: &[u8; 2] = b"MZ";

/// Where the DOS header says the PE signature is (`e_lfanew`): "At
/// location 0x3c" (the specification's "MS-DOS Stub (Image Only)").
const SIGNATURE_POINTER: usize = 0x3C;

/// The PE signature, "PE" and two null bytes ("Signature (Image Only)").
const SIGNATURE: &[u8; 4] = b"PE\0\0";

/// The COFF file header's fields used here, by their offsets in it ("COFF
/// File Header (Object and Image)").
const MACHINE: usize = 0;
/// `SizeOfOptionalHeader`, in the COFF file header.
const SIZE_OF_OPTIONAL_HEADER: usize = 16;
/// `Characteristics`, the COFF file header's last field.
const CHARACTERISTICS: usize = 18;

/// `NumberOfSections`, at this offset in the COFF file header: what a
/// writer that adds sections sets.
pub const NUMBER_OF_SECTIONS: usize = 2;

/// The COFF file header's length.
const FILE_HEADER_SIZE: usize = 20;

/// `SizeOfInitializedData`, at this offset in the optional header, PE32
/// and PE32+ alike ("Optional Header Standard Fields (Image Only)").
pub const SIZE_OF_INITIALISED_DATA: usize = 8;

/// `AddressOfEntryPoint`, at this offset in the optional header, PE32 and
/// PE32+ alike: where the program starts, from the image's base.
const ADDRESS_OF_ENTRY_POINT: usize = 16;

/// `DllCharacteristics`, at this offset in the optional header, PE32 and
/// PE32+ alike ("Optional Header Windows-Specific Fields").
const DLL_CHARACTERISTICS: usize = 70;

/// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` of [`OptionalHeader::dll_characteristics`]:
/// "Image is NX compatible" -- it runs where its data is not executable.
pub const NX_COMPATIBLE: u16 = 0x0100;

/// `IMAGE_SCN_MEM_EXECUTE` of [`Section::characteristics`]: "The section
/// can be executed as code" ("Section Flags").
pub const EXECUTABLE: u32 = 0x2000_0000;

/// `IMAGE_SCN_MEM_WRITE` of [`Section::characteristics`]: "The section can
/// be written to".
pub const WRITABLE: u32 = 0x8000_0000;

/// `SectionAlignment`, in the optional header ("Optional Header
/// Windows-Specific Fields (Image Only)").
const SECTION_ALIGNMENT: usize = 32;

/// `FileAlignment`, in the optional header.
const FILE_ALIGNMENT: usize = 36;

/// `SizeOfImage`, at this offset in the optional header, PE32 and PE32+
/// alike.
pub const SIZE_OF_IMAGE: usize = 56;

/// `SizeOfHeaders`, in the optional header.
const SIZE_OF_HEADERS: usize = 60;

/// `CheckSum`, at this offset in the optional header, PE32 and PE32+
/// alike: what an Authenticode signature does not cover, and a writer sets
/// last.
pub const CHECKSUM: usize = 64;

/// The certificate table's index among the data directories ("Optional
/// Header Data Directories (Image Only)"): the one directory whose address
/// is a file offset, not an address in memory.
pub const CERTIFICATE_TABLE: usize = 4;

/// One data directory's length: its address and its size.
const DIRECTORY_SIZE: usize = 8;

/// One section header's length ("Section Table (Section Headers)").
pub const SECTION_HEADER_SIZE: usize = 40;

/// A PE image's headers, as [`read`] found them: every offset in it lies
/// inside the input it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers<'a> {
    /// The COFF file header.
    pub file_header: FileHeader,
    /// The optional header and its data directories.
    pub optional_header: OptionalHeader,
    /// The section table, in its order.
    pub sections: Vec<Section<'a>>,
}

impl Headers<'_> {
    /// Where the section table begins: right after the optional header,
    /// as long as the file header says it is.
    #[must_use]
    pub fn section_table(&self) -> usize {
        self.optional_header.at + usize::from(self.file_header.size_of_optional_header)
    }

    /// Where the section table ends: the first byte past its last entry.
    #[must_use]
    pub fn section_table_end(&self) -> usize {
        self.section_table() + self.sections.len() * SECTION_HEADER_SIZE
    }
}

/// The COFF file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHeader {
    /// Where it is in the input: right after the PE signature.
    pub at: usize,
    /// `Machine`: the processor the image is for (`0x8664`, x86-64).
    pub machine: u16,
    /// `NumberOfSections`: how many entries the section table has.
    pub number_of_sections: u16,
    /// `SizeOfOptionalHeader`: the optional header's length, its data
    /// directories included.
    pub size_of_optional_header: u16,
    /// `Characteristics`: what kind of image it is.
    pub characteristics: u16,
}

/// The two shapes of an optional header, by its magic number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `0x10b`: 32-bit addresses.
    Pe32,
    /// `0x20b`: 64-bit addresses, as a UKI and its stub have.
    Pe32Plus,
}

impl Kind {
    /// The kind a magic number names.
    fn of(magic: u16) -> Option<Self> {
        match magic {
            0x10B => Some(Self::Pe32),
            0x20B => Some(Self::Pe32Plus),
            _ => None,
        }
    }

    /// How long its fields before the data directories are, its count of
    /// them the last: 96 bytes for PE32, 112 for PE32+, the wider fields
    /// of PE32+ between ("Optional Header (Image Only)").
    #[must_use]
    pub fn fields(self) -> usize {
        match self {
            Self::Pe32 => 96,
            Self::Pe32Plus => 112,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Pe32 => "PE32",
            Self::Pe32Plus => "PE32+",
        })
    }
}

/// The optional header: the fields read of it, by the specification's
/// names, and its data directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalHeader {
    /// Where it is in the input: right after the COFF file header.
    pub at: usize,
    /// PE32 or PE32+.
    pub kind: Kind,
    /// `SizeOfInitializedData`: what the sections of initialised data
    /// hold, together.
    pub size_of_initialised_data: u32,
    /// `AddressOfEntryPoint`: where the program starts, from the image's
    /// base.
    pub address_of_entry_point: u32,
    /// `DllCharacteristics`: how the image may be loaded -- [`NX_COMPATIBLE`]
    /// among them.
    pub dll_characteristics: u16,
    /// `SectionAlignment`: what each section is aligned to in memory.
    pub section_alignment: u32,
    /// `FileAlignment`: what each section's data is aligned to in the file.
    pub file_alignment: u32,
    /// `SizeOfImage`: how much memory the image takes loaded.
    pub size_of_image: u32,
    /// `SizeOfHeaders`: how long the headers are, the section table's
    /// included, rounded up to the file alignment.
    pub size_of_headers: u32,
    /// `CheckSum`: the image's checksum, at [`CHECKSUM`].
    pub checksum: u32,
    /// The data directories, as many as `NumberOfRvaAndSizes` says.
    pub directories: Vec<Directory>,
}

/// One data directory: an address and a size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directory {
    /// Where the entry itself is in the input, inside the optional header.
    pub at: usize,
    /// `VirtualAddress`: where what it describes is loaded -- for the
    /// certificate table a file offset instead.
    pub virtual_address: u32,
    /// `Size`: how long it is.
    pub size: u32,
}

/// One entry of the section table, with the data it says the file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    /// Where the entry is in the input.
    pub at: usize,
    /// `Name`: eight bytes, padded with nulls.
    pub name: [u8; 8],
    /// `VirtualSize`: how long the section is loaded.
    pub virtual_size: u32,
    /// `VirtualAddress`: where it is loaded, from the image's base.
    pub virtual_address: u32,
    /// `SizeOfRawData`: how much of it the file holds.
    pub size_of_raw_data: u32,
    /// `PointerToRawData`: where in the file that is.
    pub pointer_to_raw_data: u32,
    /// `Characteristics`: what the section is -- [`EXECUTABLE`],
    /// [`WRITABLE`] among its flags.
    pub characteristics: u32,
    /// Its bytes: as [`read`] reads a file, the `SizeOfRawData` the file
    /// holds from `PointerToRawData`; as [`loaded`] reads a loaded image,
    /// the `VirtualSize` loaded at `VirtualAddress` -- none of a section
    /// the loaded program may write.
    pub data: &'a [u8],
}

impl Section<'_> {
    /// Where in the file its data is, as [`read`] read it.
    #[must_use]
    pub fn range(&self) -> Range<usize> {
        let start = self.pointer_to_raw_data as usize;
        start..start + self.data.len()
    }
}

/// A part of the headers, as an error names the one cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The DOS header, up to where it says the PE signature is.
    DosHeader,
    /// The COFF file header.
    FileHeader,
    /// The optional header, as long as the file header says it is.
    OptionalHeader,
    /// The section table.
    SectionTable,
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DosHeader => "DOS header",
            Self::FileHeader => "COFF file header",
            Self::OptionalHeader => "optional header",
            Self::SectionTable => "section table",
        })
    }
}

atomos_error::error! {
    /// Why bytes are no PE image whose headers can be read: each a sentence
    /// about "it", for a message that names the file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A part of the headers runs past the end of the input.
        #[error("its {part} is cut short at byte {at}")]
        Short {
            /// The part.
            part: Part,
            /// Where what was read of it begins: a field, the optional header,
            /// a section header.
            at: usize,
        },

        /// It does not begin with "MZ".
        #[error("no DOS header: it does not begin with \"MZ\"")]
        NoDosHeader,

        /// The DOS header points past the end for the PE signature.
        #[error(
            "its DOS header points past its end for the PE signature, at byte {at}: the file is \
         truncated, or it is no PE image"
        )]
        SignatureOutside {
            /// Where it points.
            at: usize,
        },

        /// No PE signature where the DOS header points.
        #[error("no PE signature where its DOS header points, at byte {at}")]
        NoSignature {
            /// Where it points.
            at: usize,
        },

        /// An optional header of neither kind.
        #[error("an optional header of kind {magic:#x}, neither PE32's 0x10b nor PE32+'s 0x20b")]
        UnknownKind {
            /// Its magic number.
            magic: u16,
        },

        /// The file header gives the optional header fewer bytes than its own
        /// fields take.
        #[error(
            "its {kind} optional header is {size} bytes long by its file header, fewer than the \
         {} its own fields take",
            kind.fields()
        )]
        OptionalHeaderSmall {
            /// Its kind.
            kind: Kind,
            /// The length the file header gives it.
            size: u16,
        },

        /// More data directories than the optional header has room for.
        #[error(
            "its optional header says it has {count} data directories, and is long enough for {room}"
        )]
        DirectoriesBeyond {
            /// `NumberOfRvaAndSizes`.
            count: u32,
            /// How many fit in the optional header.
            room: usize,
        },

        /// A section's data runs past the end of the input.
        #[error(
            "section {index} runs past the file: its data ends at byte {end}, past the end of the \
         file, which has {length} bytes: it was cut short"
        )]
        SectionOutside {
            /// The section's index in the table, from nought.
            index: usize,
            /// Where its data ends.
            end: u64,
            /// The input's length.
            length: usize,
        },

        /// A section loaded past the end of the loaded image.
        #[error(
            "section {index} is loaded past the image: it ends at byte {end} from the image's base, \
         and the image the firmware loaded is {size} bytes"
        )]
        LoadedOutside {
            /// The section's index in the table, from nought.
            index: usize,
            /// Where it ends, loaded.
            end: u64,
            /// The loaded image's size.
            size: usize,
        },
    }
}

/// The headers of the PE image `input`, a file: each section's data where
/// the file holds it.
///
/// # Errors
///
/// [`Error`], naming the part of the headers that is not there or does not
/// fit the input.
pub fn read(input: &[u8]) -> Result<Headers<'_>, Error> {
    headers(input, |index, section| {
        let end = u64::from(section.pointer_to_raw_data) + u64::from(section.size_of_raw_data);
        input
            .get(section.pointer_to_raw_data as usize..)
            .and_then(|rest| rest.get(..section.size_of_raw_data as usize))
            .ok_or(Error::SectionOutside {
                index,
                end,
                length: input.len(),
            })
    })
}

/// The headers of a PE image as the firmware loaded it: `headers_at_base`,
/// its headers as loaded at the image's base, and `size`, the loaded
/// image's `SizeOfImage`, with each section's data the `VirtualSize` bytes
/// `memory` gives of where it is loaded, from the image's base -- the
/// loaded image is never one slice here, since the program reading it is
/// part of it and writes its own sections. A section the loaded program may
/// write ([`WRITABLE`]) is given no data and `memory` is not asked for it:
/// its bytes change under whoever reads them.
///
/// # Errors
///
/// [`Error`], naming the part of the headers that is not there, and
/// [`Error::LoadedOutside`] for a section loaded past `size` or one
/// `memory` does not give.
pub fn loaded<'a>(
    headers_at_base: &'a [u8],
    size: usize,
    mut memory: impl FnMut(Range<usize>) -> Option<&'a [u8]>,
) -> Result<Headers<'a>, Error> {
    headers(headers_at_base, |index, section| {
        if section.characteristics & WRITABLE != 0 {
            return Ok(&[]);
        }
        let start = section.virtual_address as usize;
        let end = u64::from(section.virtual_address) + u64::from(section.virtual_size);
        let outside = Error::LoadedOutside { index, end, size };
        let range = start
            ..start
                .checked_add(section.virtual_size as usize)
                .ok_or(outside)?;
        if range.end > size {
            return Err(outside);
        }
        memory(range).ok_or(outside)
    })
}

/// One entry of a section table as it is written, before its data is
/// found.
#[derive(Debug, Clone, Copy)]
struct Entry {
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    virtual_size: u32,
    virtual_address: u32,
    characteristics: u32,
}

/// The headers of the PE image whose headers begin `input`, each section's
/// data as `data` finds it by the section's index and entry.
fn headers<'a>(
    input: &'a [u8],
    mut data: impl FnMut(usize, &Entry) -> Result<&'a [u8], Error>,
) -> Result<Headers<'a>, Error> {
    match input.first_chunk::<2>() {
        Some(magic) if magic == DOS_MAGIC => {}
        Some(_) => return Err(Error::NoDosHeader),
        None => {
            return Err(Error::Short {
                part: Part::DosHeader,
                at: 0,
            });
        }
    }
    let signature = u32_at(input, SIGNATURE_POINTER, Part::DosHeader)? as usize;
    match input.get(signature..).and_then(<[u8]>::first_chunk::<4>) {
        Some(found) if found == SIGNATURE => {}
        Some(_) => return Err(Error::NoSignature { at: signature }),
        None => return Err(Error::SignatureOutside { at: signature }),
    }
    let file_header = file_header(input, signature + SIGNATURE.len())?;
    let optional_header = optional_header(input, &file_header)?;
    let table = optional_header.at + usize::from(file_header.size_of_optional_header);
    let mut sections = Vec::new();
    for index in 0..usize::from(file_header.number_of_sections) {
        sections.push(section(input, table, index, &mut data)?);
    }
    Ok(Headers {
        file_header,
        optional_header,
        sections,
    })
}

/// The COFF file header at `at`, each field read where it is, so that one
/// cut short is named where it stops.
fn file_header(input: &[u8], at: usize) -> Result<FileHeader, Error> {
    let field = |offset: usize| u16_at(input, at + offset, Part::FileHeader);
    Ok(FileHeader {
        at,
        machine: field(MACHINE)?,
        number_of_sections: field(NUMBER_OF_SECTIONS)?,
        size_of_optional_header: field(SIZE_OF_OPTIONAL_HEADER)?,
        characteristics: field(CHARACTERISTICS)?,
    })
}

/// The optional header after `file_header`: held whole to the input, then
/// to its own fields, then to its data directories -- "the
/// `SizeOfOptionalHeader` field ... must be used to validate that a data
/// directory entry lies entirely within the optional header" ("Optional
/// Header (Image Only)").
fn optional_header(input: &[u8], file_header: &FileHeader) -> Result<OptionalHeader, Error> {
    let at = file_header.at + FILE_HEADER_SIZE;
    let size = file_header.size_of_optional_header;
    let magic = u16_at(input, at, Part::OptionalHeader)?;
    let kind = Kind::of(magic).ok_or(Error::UnknownKind { magic })?;
    let header = input.get(at..at + usize::from(size)).ok_or(Error::Short {
        part: Part::OptionalHeader,
        at,
    })?;
    let small = Error::OptionalHeaderSmall { kind, size };
    // The fields both kinds have at the same places, then the count of
    // data directories, which PE32+'s wider fields put sixteen bytes later.
    let (fields, after) = header.split_first_chunk::<96>().ok_or(small)?;
    let (count, directories) = match kind {
        Kind::Pe32 => (u32_in(fields, 92), after),
        Kind::Pe32Plus => {
            let (wide, directories) = after.split_first_chunk::<16>().ok_or(small)?;
            (u32_in(wide, 12), directories)
        }
    };
    let (entries, _) = directories.as_chunks::<DIRECTORY_SIZE>();
    if count as usize > entries.len() {
        return Err(Error::DirectoriesBeyond {
            count,
            room: entries.len(),
        });
    }
    let first = at + kind.fields();
    Ok(OptionalHeader {
        at,
        kind,
        size_of_initialised_data: u32_in(fields, SIZE_OF_INITIALISED_DATA),
        address_of_entry_point: u32_in(fields, ADDRESS_OF_ENTRY_POINT),
        dll_characteristics: u16::from_le_bytes([
            fields[DLL_CHARACTERISTICS],
            fields[DLL_CHARACTERISTICS + 1],
        ]),
        section_alignment: u32_in(fields, SECTION_ALIGNMENT),
        file_alignment: u32_in(fields, FILE_ALIGNMENT),
        size_of_image: u32_in(fields, SIZE_OF_IMAGE),
        size_of_headers: u32_in(fields, SIZE_OF_HEADERS),
        checksum: u32_in(fields, CHECKSUM),
        directories: entries
            .iter()
            .take(count as usize)
            .enumerate()
            .map(|(index, entry)| Directory {
                at: first + index * DIRECTORY_SIZE,
                virtual_address: u32_in(entry, 0),
                size: u32_in(entry, 4),
            })
            .collect(),
    })
}

/// The `index`th entry of the section table at `table`, and its data as
/// `data` finds it.
fn section<'a>(
    input: &'a [u8],
    table: usize,
    index: usize,
    data: &mut impl FnMut(usize, &Entry) -> Result<&'a [u8], Error>,
) -> Result<Section<'a>, Error> {
    let at = table + index * SECTION_HEADER_SIZE;
    let entry = input
        .get(at..)
        .and_then(<[u8]>::first_chunk::<SECTION_HEADER_SIZE>)
        .ok_or(Error::Short {
            part: Part::SectionTable,
            at,
        })?;
    let mut name = [0; 8];
    name.copy_from_slice(&entry[..8]);
    let written = Entry {
        virtual_size: u32_in(entry, 8),
        virtual_address: u32_in(entry, 12),
        size_of_raw_data: u32_in(entry, 16),
        pointer_to_raw_data: u32_in(entry, 20),
        characteristics: u32_in(entry, 36),
    };
    Ok(Section {
        at,
        name,
        virtual_size: written.virtual_size,
        virtual_address: written.virtual_address,
        size_of_raw_data: written.size_of_raw_data,
        pointer_to_raw_data: written.pointer_to_raw_data,
        characteristics: written.characteristics,
        data: data(index, &written)?,
    })
}

/// The little-endian 16 bits at `at` of `input`, a field of `part`.
fn u16_at(input: &[u8], at: usize, part: Part) -> Result<u16, Error> {
    input
        .get(at..)
        .and_then(<[u8]>::first_chunk)
        .map(|bytes| u16::from_le_bytes(*bytes))
        .ok_or(Error::Short { part, at })
}

/// The little-endian 32 bits at `at` of `input`, a field of `part`.
fn u32_at(input: &[u8], at: usize, part: Part) -> Result<u32, Error> {
    input
        .get(at..)
        .and_then(<[u8]>::first_chunk)
        .map(|bytes| u32::from_le_bytes(*bytes))
        .ok_or(Error::Short { part, at })
}

/// The little-endian 32 bits at `at` of a part already held whole: `at` is
/// one of the specification's offsets in it, four bytes before its end at
/// the latest.
fn u32_in<const N: usize>(bytes: &[u8; N], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
