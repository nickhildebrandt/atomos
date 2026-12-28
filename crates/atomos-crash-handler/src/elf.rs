// SPDX-License-Identifier: Apache-2.0

//! Of a program's or a library's file, what names its build and numbers its
//! instructions: the GNU build identifier (the note `NT_GNU_BUILD_ID` of
//! the owner `GNU`, which `ld --build-id` writes, a digest of the linked
//! file) and the loadable segments, by which an offset in the file becomes
//! the address the file's own headers and its debugging information number
//! it by (the System V ABI's "Program Header", elf(5)).
//!
//! The file is the crashed process's user's to write -- a program in a home
//! directory -- so it is read as any input is: a 64-bit little-endian ELF
//! file alone (x86-64's), a header and every length held to the file's own
//! bounds and to small limits of the handler's ([`HEADERS`], [`NOTES`]),
//! read at offsets with nothing mapped, and the handler holds no capability
//! by then (`crate::process`).

use std::io;

/// The most program headers read: real programs have about a dozen.
pub const HEADERS: u16 = 64;

/// The most bytes of one note segment read: a build identifier's note is
/// 36 bytes, and the notes beside it a few hundred.
pub const NOTES: u64 = 64 * 1024;

/// The longest build identifier taken, in bytes: `ld` writes 20 (SHA-1) or
/// 16 (MD5); `--build-id=0x...` any length.
const LONGEST_IDENTIFIER: usize = 64;

/// `PT_LOAD`.
const LOAD: u32 = 1;

/// `PT_NOTE`.
const NOTE: u32 = 4;

/// `NT_GNU_BUILD_ID`.
const BUILD_ID: u32 = 3;

/// A program header's size in a 64-bit file.
const HEADER: usize = 56;

/// Where bytes are read from at an offset: a file, or a test's bytes.
pub trait Source {
    /// Fills `buffer` from `offset`.
    ///
    /// # Errors
    ///
    /// Where the bytes are not there to be read.
    fn read_exact_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), io::Error>;
}

impl Source for std::fs::File {
    fn read_exact_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), io::Error> {
        std::os::unix::fs::FileExt::read_exact_at(self, buffer, offset)
    }
}

impl Source for [u8] {
    fn read_exact_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), io::Error> {
        let part = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(buffer.len())?))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buffer.copy_from_slice(part);
        Ok(())
    }
}

/// One loadable segment: where it lies in the file and at what address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Load {
    /// Where its bytes begin in the file (`p_offset`).
    pub offset: u64,
    /// The address its headers number its first byte by (`p_vaddr`).
    pub address: u64,
    /// How many of its bytes the file holds (`p_filesz`).
    pub size: u64,
}

/// What the handler reads of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The build identifier, in lower-case hexadecimal, where the file has
    /// one.
    pub build_id: Option<String>,
    /// Its loadable segments, in the order of its headers.
    pub loads: Vec<Load>,
}

impl Image {
    /// The address the file's headers number the byte at `offset` by:
    /// within the loadable segment whose bytes in the file hold it.
    #[must_use]
    pub fn address(&self, offset: u64) -> Option<u64> {
        self.loads
            .iter()
            .find(|load| load.offset <= offset && offset - load.offset < load.size)
            .and_then(|load| load.address.checked_add(offset - load.offset))
    }
}

/// Why a file is not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its bytes could not be read where its headers point.
    #[error("the file could not be read where its headers point")]
    Read(#[source] io::Error),
    /// Not a 64-bit little-endian ELF file.
    #[error("the file is no 64-bit little-endian ELF file")]
    NotElf,
    /// Program headers not of the 64-bit size, or more than are read.
    #[error("the file's program headers are {count} of {size} bytes, not up to {HEADERS} of 56")]
    Headers {
        /// How many it says.
        count: u16,
        /// How large it says each is.
        size: u16,
    },
}

/// What `source`, a file, says of its build and its segments.
///
/// # Errors
///
/// [`Error`] for a file that is no 64-bit little-endian ELF file, whose
/// program headers are not of the 64-bit size or more than [`HEADERS`], or
/// whose bytes are not where its headers say. A note that does not read is
/// passed over, as no build identifier.
pub fn read(source: &(impl Source + ?Sized)) -> Result<Image, Error> {
    let mut header = [0_u8; 64];
    source.read_exact_at(&mut header, 0).map_err(Error::Read)?;
    // The magic, `ELFCLASS64`, `ELFDATA2LSB`.
    if header[..6] != *b"\x7fELF\x02\x01" {
        return Err(Error::NotElf);
    }
    let table = u64_at(&header, 0x20);
    let (size, count) = (u16_at(&header, 0x36), u16_at(&header, 0x38));
    if usize::from(size) != HEADER || count > HEADERS {
        return Err(Error::Headers { count, size });
    }
    let mut headers = vec![0_u8; HEADER * usize::from(count)];
    source
        .read_exact_at(&mut headers, table)
        .map_err(Error::Read)?;
    let mut image = Image {
        build_id: None,
        loads: Vec::new(),
    };
    for header in headers.as_chunks::<HEADER>().0 {
        let (kind, offset, address, size) = (
            u32_at(header, 0),
            u64_at(header, 8),
            u64_at(header, 16),
            u64_at(header, 32),
        );
        match kind {
            LOAD => image.loads.push(Load {
                offset,
                address,
                size,
            }),
            NOTE if image.build_id.is_none() => {
                let mut notes = vec![0_u8; usize::try_from(size.min(NOTES)).unwrap_or(0)];
                source
                    .read_exact_at(&mut notes, offset)
                    .map_err(Error::Read)?;
                image.build_id = build_id(&notes, u64_at(header, 48));
            }
            _ => {}
        }
    }
    Ok(image)
}

/// The build identifier among `notes`, a note segment aligned to `align`
/// (4, or 8 where the segment says so): each note's name and description
/// padded to it.
fn build_id(notes: &[u8], align: u64) -> Option<String> {
    let align = if align == 8 { 8 } else { 4 };
    let mut rest = notes;
    while rest.len() >= 12 {
        let (name, description, kind) = (
            usize::try_from(u32_at(rest, 0)).ok()?,
            usize::try_from(u32_at(rest, 4)).ok()?,
            u32_at(rest, 8),
        );
        let named = padded(12, name, align)?;
        let end = padded(named, description, align)?;
        let note = rest.get(..end)?;
        let (owner, identifier) = (
            note.get(12..12 + name)?,
            note.get(named..named + description)?,
        );
        if kind == BUILD_ID
            && owner == b"GNU\0"
            && (1..=LONGEST_IDENTIFIER).contains(&identifier.len())
        {
            return Some(hex::encode(identifier));
        }
        rest = &rest[end..];
    }
    None
}

/// `at` plus `length` rounded up to `align`.
fn padded(at: usize, length: usize, align: usize) -> Option<usize> {
    at.checked_add(length)?.checked_next_multiple_of(align)
}

/// The two bytes at `at`, little-endian; zero where they are not there.
fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .and_then(|part| part.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

/// The four bytes at `at`, little-endian; zero where they are not there.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|part| part.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

/// The eight bytes at `at`, little-endian; zero where they are not there.
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .and_then(|part| part.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, HEADERS, Image, Load, read};

    /// A note: its name and description each padded to `align`.
    fn note(name: &[u8], kind: u32, description: &[u8], align: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [name.len(), description.len()] {
            bytes.extend(u32::try_from(word).expect("short").to_le_bytes());
        }
        bytes.extend(kind.to_le_bytes());
        for part in [name, description] {
            bytes.extend(part);
            bytes.resize(bytes.len().next_multiple_of(align), 0);
        }
        bytes
    }

    /// A program header of `kind`.
    fn header(kind: u32, offset: u64, address: u64, size: u64, align: u64) -> Vec<u8> {
        let mut bytes = kind.to_le_bytes().to_vec();
        bytes.extend(5_u32.to_le_bytes());
        for word in [offset, address, address, size, size, align] {
            bytes.extend(word.to_le_bytes());
        }
        bytes
    }

    /// A 64-bit little-endian ELF file of `headers`, written after its
    /// header, with `body` after them at offset 0x200.
    fn file(headers: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
        let mut bytes = b"\x7fELF\x02\x01\x01".to_vec();
        bytes.resize(0x20, 0);
        bytes.extend(64_u64.to_le_bytes());
        bytes.resize(0x36, 0);
        bytes.extend(56_u16.to_le_bytes());
        bytes.extend(u16::try_from(headers.len()).expect("few").to_le_bytes());
        bytes.resize(64, 0);
        for header in headers {
            bytes.extend(header);
        }
        bytes.resize(0x200, 0);
        bytes.extend(body);
        bytes
    }

    #[test]
    fn a_program_s_build_identifier_and_its_segments_are_read() {
        let notes = [
            note(b"GNU\0", 5, &[0; 16], 4),
            note(b"Go\0", 3, &[0xee; 4], 4),
            note(b"GNU\0", 3, &[0xab, 0x01, 0xcd, 0xef], 4),
        ]
        .concat();
        let bytes = file(
            &[
                header(6, 64, 64, 112, 8),
                header(1, 0, 0, 0x1000, 0x1000),
                header(1, 0x1000, 0x2000, 0x500, 0x1000),
                header(
                    4,
                    0x200,
                    0x200,
                    u64::try_from(notes.len()).expect("short"),
                    4,
                ),
            ],
            &notes,
        );
        let image = read(bytes.as_slice()).expect("read");
        assert_eq!(image.build_id.as_deref(), Some("ab01cdef"));
        assert_eq!(image.address(0x10), Some(0x10));
        assert_eq!(image.address(0x1010), Some(0x2010));
        assert_eq!(image.address(0x1500), None);
    }

    #[test]
    fn a_note_segment_aligned_to_eight_is_read_by_its_padding() {
        let notes = [
            note(b"GNU\0", 5, &[1; 12], 8),
            note(b"GNU\0", 3, &[7; 20], 8),
        ]
        .concat();
        let bytes = file(
            &[header(
                4,
                0x200,
                0,
                u64::try_from(notes.len()).expect("short"),
                8,
            )],
            &notes,
        );
        assert_eq!(
            read(bytes.as_slice()).expect("read").build_id,
            Some("07".repeat(20))
        );
    }

    #[test]
    fn a_file_without_a_build_identifier_or_a_note_that_does_not_read_has_none() {
        for notes in [
            note(b"GNU\0", 3, &[], 4),
            note(b"GNU\0", 3, &[1; 65], 4),
            note(b"GNU\0", 1, &[1; 20], 4),
            note(b"GNU\0", 3, &[1; 20], 4)[..20].to_vec(),
            vec![0xff; 12],
            Vec::new(),
        ] {
            let bytes = file(
                &[header(
                    4,
                    0x200,
                    0,
                    u64::try_from(notes.len()).expect("short"),
                    4,
                )],
                &notes,
            );
            assert_eq!(read(bytes.as_slice()).expect("read").build_id, None);
        }
        assert_eq!(
            read(file(&[], &[]).as_slice()).expect("read"),
            Image {
                build_id: None,
                loads: Vec::<Load>::new(),
            }
        );
    }

    #[test]
    fn what_is_no_64_bit_little_endian_elf_file_is_refused() {
        assert!(matches!(read(b"short".as_slice()), Err(Error::Read(_))));
        let mut big_endian = file(&[], &[]);
        big_endian[5] = 2;
        assert!(matches!(read(big_endian.as_slice()), Err(Error::NotElf)));
        let mut too_many = file(&[], &[]);
        too_many[0x38..0x3a].copy_from_slice(&(HEADERS + 1).to_le_bytes());
        let refused = read(too_many.as_slice()).expect_err("refused");
        assert!(matches!(
            refused,
            Error::Headers {
                count: 65,
                size: 56
            }
        ));
        assert!(refused.to_string().contains("65 of 56 bytes"));
        let mut odd = file(&[], &[]);
        odd[0x36..0x38].copy_from_slice(&32_u16.to_le_bytes());
        assert!(matches!(
            read(odd.as_slice()),
            Err(Error::Headers { size: 32, .. })
        ));
        let mut beyond = file(&[header(4, 0x200, 0, 16, 4)], &[]);
        beyond.truncate(0x200);
        assert!(matches!(read(beyond.as_slice()), Err(Error::Read(_))));
        let mut lost = file(&[header(1, 0, 0, 1, 1)], &[]);
        lost[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(read(lost.as_slice()), Err(Error::Read(_))));
    }

    #[test]
    fn a_file_on_disk_is_read_as_its_bytes_are() {
        let program = std::fs::File::open("/proc/self/exe").expect("the test's own program");
        let image = read(&program).expect("an ELF file");
        assert!(
            image
                .build_id
                .as_ref()
                .is_some_and(|identifier| identifier.len() >= 32)
        );
        // Its text, at least, is loaded: the offset of the file's first
        // byte has an address.
        assert!(image.address(0).is_some(), "{image:?}");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let mut elf = file(&[header(4, 0x200, 0, 512, 4), header(1, 0, 0, 4096, 8)], &[]);
            elf.extend(&bytes);
            let _ = read(bytes.as_slice());
            if let Ok(image) = read(elf.as_slice()) {
                prop_assert!(image.build_id.is_none_or(|identifier| identifier.len() <= 128));
            }
        }
    }
}
