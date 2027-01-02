// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-323. Technique: property. Oracle: invariant.
//!
//! A PE image's headers as `atomos_pe` reads them for the UKI and its
//! Authenticode signature, and as atomos's own stub reads the UKI the
//! firmware loaded (§7: every parser boundary): the DOS header,
//! the PE signature, the COFF file header, the optional header -- PE32 or
//! PE32+ -- its data directories, and the section table with each
//! section's data. Whatever the bytes say -- a pointer past the end, a
//! count of directories or sections the headers do not hold, a section's
//! data past the file -- the reading ends in headers whose every offset
//! lies inside the input, each field the bytes at its place, or in an
//! error, never in a panic or a value made up where the bytes ran out.
//! Read as the firmware loaded it (`pe::loaded`, the input standing for the
//! loaded image's memory), each section's data is the memory at its
//! address, a section the program writes has none, and nothing lies past
//! the image's size.
//!
//! Checksums: none: the optional header's `CheckSum` is read as a
//! number, never checked.

use atomos_pe as pe;

/// The little-endian 32 bits at `at`, which the headers read hold inside
/// the input.
fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes"))
}

/// One run: the input read as a PE image's headers.
fn exercise(data: &[u8]) {
    match pe::read(data) {
        Ok(headers) => {
            let file = headers.file_header;
            assert_eq!(&data[file.at - 4..file.at], b"PE\0\0");
            assert_eq!(u32_at(data, 0x3C) as usize + 4, file.at);
            let optional = &headers.optional_header;
            let end = optional.at + usize::from(file.size_of_optional_header);
            assert!(end <= data.len());
            assert_eq!(u32_at(data, optional.at + pe::CHECKSUM), optional.checksum);
            for directory in &optional.directories {
                assert!(directory.at + 8 <= end);
                assert_eq!(u32_at(data, directory.at), directory.virtual_address);
                assert_eq!(u32_at(data, directory.at + 4), directory.size);
            }
            assert!(headers.section_table_end() <= data.len());
            assert_eq!(headers.sections.len(), usize::from(file.number_of_sections));
            for section in &headers.sections {
                assert_eq!(u32_at(data, section.at + 20), section.pointer_to_raw_data);
                assert_eq!(section.data, &data[section.range()]);
            }
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
    loaded(data);
}

/// The input read as a loaded image's memory, its size the input's.
fn loaded(data: &[u8]) {
    let headers = data.get(..data.len().min(4096)).unwrap_or_default();
    match pe::loaded(headers, data.len(), |range| data.get(range)) {
        Ok(loaded) => {
            for section in &loaded.sections {
                if section.characteristics & pe::WRITABLE != 0 {
                    assert!(section.data.is_empty());
                    continue;
                }
                let start = section.virtual_address as usize;
                assert_eq!(section.data, &data[start..start + section.data.len()]);
            }
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
