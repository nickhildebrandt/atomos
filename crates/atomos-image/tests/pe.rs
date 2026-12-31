// SPDX-License-Identifier: Apache-2.0

//! The one PE header reader, `atomos_boot_disk::pe`, held to Microsoft's PE
//! format specification ("PE Format", learn.microsoft.com, the sections each
//! test names): images laid out here at the offsets the specification gives,
//! read back field for field; one image for each way the headers can fail
//! to fit their file, each refused by name; any bytes at all, read inside
//! themselves or refused; and Debian's own stub, a UKI made on it and that
//! UKI signed, held to what GNU objdump reads of them.

mod common;

use atomos_boot_disk::pe::{self, Error, Kind, Part};

use common::{put16, put32, u32_at};

/// Where the fixtures' DOS header says the PE signature is.
const SIGNATURE: usize = 0x80;
/// The COFF file header, after the four bytes of the signature.
const FILE_HEADER: usize = SIGNATURE + 4;
/// The optional header, after the twenty bytes of the file header.
const OPTIONAL: usize = FILE_HEADER + 20;
/// Where the fixtures' headers end and the first section's data begins.
const HEADERS: usize = 0x400;
/// The fixtures' file alignment.
const FILE_ALIGNMENT: usize = 0x200;

/// The little-endian `u16` at `at`.
fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}

/// `value`, an offset or a size of the fixtures, as the headers' 32 bits.
fn narrowed(value: usize) -> u32 {
    u32::try_from(value).expect("small")
}

/// The fields before the data directories: "Optional Header (Image Only)",
/// 96 bytes for PE32 and 112 for PE32+.
fn fields(kind: Kind) -> usize {
    match kind {
        Kind::Pe32 => 96,
        Kind::Pe32Plus => 112,
    }
}

/// An image of `kind` as the specification lays one out: a DOS header
/// whose 0x3c points at the signature ("MS-DOS Stub (Image Only)"), the
/// file header ("COFF File Header"), the optional header with its sixteen
/// data directories, the base relocations' the fifth's neighbour, and a
/// section table ("Section Table (Section Headers)") of `sections`, each
/// one file alignment of its own byte from `HEADERS` on.
fn image(kind: Kind, sections: &[&[u8; 8]]) -> Vec<u8> {
    let size = fields(kind) + 16 * 8;
    let mut bytes = vec![0; HEADERS + sections.len() * FILE_ALIGNMENT];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3C, narrowed(SIGNATURE));
    bytes[SIGNATURE..SIGNATURE + 4].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, FILE_HEADER, 0x8664);
    put16(
        &mut bytes,
        FILE_HEADER + 2,
        u16::try_from(sections.len()).expect("few"),
    );
    put16(
        &mut bytes,
        FILE_HEADER + 16,
        u16::try_from(size).expect("small"),
    );
    put16(&mut bytes, FILE_HEADER + 18, 0x022E);
    put16(
        &mut bytes,
        OPTIONAL,
        match kind {
            Kind::Pe32 => 0x10B,
            Kind::Pe32Plus => 0x20B,
        },
    );
    put32(
        &mut bytes,
        OPTIONAL + 8,
        narrowed(sections.len() * FILE_ALIGNMENT),
    );
    put32(&mut bytes, OPTIONAL + 32, 0x1000);
    put32(&mut bytes, OPTIONAL + 36, narrowed(FILE_ALIGNMENT));
    put32(
        &mut bytes,
        OPTIONAL + 56,
        narrowed(0x1000 * (sections.len() + 1)),
    );
    put32(&mut bytes, OPTIONAL + 60, narrowed(HEADERS));
    put32(&mut bytes, OPTIONAL + 64, 0x1234_5678);
    put32(&mut bytes, OPTIONAL + fields(kind) - 4, 16);
    let relocations = OPTIONAL + fields(kind) + 5 * 8;
    put32(&mut bytes, relocations, 0x9000);
    put32(&mut bytes, relocations + 4, 0x88);
    let table = OPTIONAL + size;
    for (index, name) in sections.iter().enumerate() {
        let entry = table + index * 40;
        let data = HEADERS + index * FILE_ALIGNMENT;
        bytes[entry..entry + 8].copy_from_slice(*name);
        put32(&mut bytes, entry + 8, 0x100 + narrowed(index));
        put32(&mut bytes, entry + 12, narrowed(0x1000 * (index + 1)));
        put32(&mut bytes, entry + 16, narrowed(FILE_ALIGNMENT));
        put32(&mut bytes, entry + 20, narrowed(data));
        bytes[data..data + FILE_ALIGNMENT].fill(0xA0 + u8::try_from(index).expect("few"));
    }
    bytes
}

/// Where `kind`'s section table begins in [`image`].
fn table(kind: Kind) -> usize {
    OPTIONAL + fields(kind) + 16 * 8
}

/// Verifies: REQ-IMAGE-323. Technique: partition. Oracle: specification.
/// A PE32+ image's headers are read at the specification's offsets: the
/// file header's fields, the optional header's ("Optional Header
/// Windows-Specific Fields": `SectionAlignment` at 32, `FileAlignment` at 36,
/// `SizeOfImage` at 56, `SizeOfHeaders` at 60, `CheckSum` at 64,
/// `NumberOfRvaAndSizes` at 108), its sixteen directories from 112, and each
/// section's entry and the data it names.
#[test]
fn a_pe32_plus_image_is_read_at_the_specification_s_offsets() {
    let bytes = image(Kind::Pe32Plus, &[b".text\0\0\0", b".sbat\0\0\0"]);
    let headers = pe::read(&bytes).expect("an image");
    let file = headers.file_header;
    assert_eq!(
        (file.at, file.machine, file.number_of_sections),
        (FILE_HEADER, 0x8664, 2)
    );
    assert_eq!(
        (file.size_of_optional_header, file.characteristics),
        (240, 0x022E)
    );
    let optional = &headers.optional_header;
    assert_eq!((optional.at, optional.kind), (OPTIONAL, Kind::Pe32Plus));
    assert_eq!(
        (
            optional.size_of_initialised_data,
            optional.section_alignment,
            optional.file_alignment,
            optional.size_of_image,
            optional.size_of_headers,
            optional.checksum,
        ),
        (0x400, 0x1000, 0x200, 0x3000, 0x400, 0x1234_5678)
    );
    assert_eq!(optional.directories.len(), 16);
    assert_eq!(
        optional.directories[4].at,
        OPTIONAL + 112 + 32,
        "the certificate table's"
    );
    let relocations = optional.directories[5];
    assert_eq!(
        (
            relocations.at,
            relocations.virtual_address,
            relocations.size
        ),
        (OPTIONAL + 152, 0x9000, 0x88)
    );
    assert_eq!(headers.section_table(), OPTIONAL + 240);
    assert_eq!(headers.section_table_end(), OPTIONAL + 240 + 80);
    let sbat = headers.sections[1];
    assert_eq!((sbat.at, &sbat.name), (OPTIONAL + 280, b".sbat\0\0\0"));
    assert_eq!(
        (
            sbat.virtual_size,
            sbat.virtual_address,
            sbat.size_of_raw_data,
            sbat.pointer_to_raw_data
        ),
        (0x101, 0x2000, 0x200, 0x600)
    );
    assert_eq!(sbat.range(), 0x600..0x800);
    assert_eq!(sbat.data, &[0xA1; 0x200][..]);
}

/// Verifies: REQ-IMAGE-323. Technique: partition. Oracle: specification.
/// A PE32 image's count of data directories is at 92 and they begin at 96
/// ("Optional Header (Image Only)": `BaseOfData` makes its standard fields
/// four bytes longer, and its four wider fields of PE32+ are half as wide).
#[test]
fn a_pe32_image_s_data_directories_begin_sixteen_bytes_earlier() {
    let bytes = image(Kind::Pe32, &[b".text\0\0\0"]);
    let headers = pe::read(&bytes).expect("an image");
    assert_eq!(headers.optional_header.kind, Kind::Pe32);
    assert_eq!(headers.file_header.size_of_optional_header, 224);
    assert_eq!(headers.optional_header.directories.len(), 16);
    assert_eq!(
        headers.optional_header.directories[4].at,
        OPTIONAL + 96 + 32
    );
    assert_eq!(
        headers.optional_header.directories[5].virtual_address,
        0x9000
    );
    assert_eq!(headers.section_table(), table(Kind::Pe32));
    assert_eq!(headers.sections[0].data, &[0xA0; 0x200][..]);
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// A file that stops in the DOS header before the four bytes at 0x3c that
/// say where the PE signature is, or before the two of "MZ", is refused
/// naming where it stops.
#[test]
fn a_dos_header_cut_short_is_refused_naming_where_it_stops() {
    let bytes = image(Kind::Pe32Plus, &[]);
    assert_eq!(
        pe::read(&bytes[..0x3F]),
        Err(Error::Short {
            part: Part::DosHeader,
            at: 0x3C
        })
    );
    assert_eq!(
        pe::read(&bytes[..1]),
        Err(Error::Short {
            part: Part::DosHeader,
            at: 0
        })
    );
    let said = pe::read(&bytes[..0x3E]).expect_err("cut short").to_string();
    assert_eq!(said, "its DOS header is cut short at byte 60");
}

/// Verifies: REQ-IMAGE-323. Technique: partition. Oracle: specification.
/// What does not begin with "MZ" has no DOS header.
#[test]
fn what_does_not_begin_with_mz_has_no_dos_header() {
    let mut bytes = image(Kind::Pe32Plus, &[]);
    bytes[1] = b'z';
    assert_eq!(pe::read(&bytes), Err(Error::NoDosHeader));
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// A DOS header whose `e_lfanew` points at or within four bytes of the
/// file's end leaves no room for the signature, and is refused; four bytes
/// before the end there is room.
#[test]
fn a_signature_pointer_past_the_end_is_refused() {
    let bytes = image(Kind::Pe32Plus, &[]);
    for at in [bytes.len() - 3, bytes.len(), 0xFFFF_FFFF] {
        let mut pointed = bytes.clone();
        put32(&mut pointed, 0x3C, narrowed(at));
        assert_eq!(pe::read(&pointed), Err(Error::SignatureOutside { at }));
    }
    let mut last = bytes.clone();
    let at = bytes.len() - 4;
    put32(&mut last, 0x3C, narrowed(at));
    last[at..].copy_from_slice(b"PE\0\0");
    assert_eq!(
        pe::read(&last),
        Err(Error::Short {
            part: Part::FileHeader,
            at: at + 4
        }),
        "the signature read, the file header not there"
    );
}

/// Verifies: REQ-IMAGE-323. Technique: partition. Oracle: specification.
/// Where the DOS header points, "PE" and two null bytes or no image.
#[test]
fn no_pe_signature_where_the_dos_header_points_is_refused() {
    let mut bytes = image(Kind::Pe32Plus, &[]);
    bytes[SIGNATURE + 3] = 1;
    assert_eq!(pe::read(&bytes), Err(Error::NoSignature { at: SIGNATURE }));
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// A file that stops in the COFF file header is refused at the field it
/// stops in: `SizeOfOptionalHeader` at 16, Characteristics at 18.
#[test]
fn a_file_header_cut_short_is_refused_at_the_field_it_stops_in() {
    let bytes = image(Kind::Pe32Plus, &[]);
    for (end, field) in [(FILE_HEADER + 17, 16), (FILE_HEADER + 19, 18)] {
        assert_eq!(
            pe::read(&bytes[..end]),
            Err(Error::Short {
                part: Part::FileHeader,
                at: FILE_HEADER + field
            })
        );
    }
}

/// Verifies: REQ-IMAGE-323. Technique: partition. Oracle: specification.
/// An optional header's magic is 0x10b or 0x20b ("Optional Header (Image
/// Only)"); one of neither is refused naming it, and one cut short before
/// it as the optional header.
#[test]
fn an_optional_header_of_neither_kind_is_refused() {
    let mut bytes = image(Kind::Pe32Plus, &[]);
    put16(&mut bytes, OPTIONAL, 0x107);
    assert_eq!(pe::read(&bytes), Err(Error::UnknownKind { magic: 0x107 }));
    assert_eq!(
        pe::read(&bytes[..=OPTIONAL]),
        Err(Error::Short {
            part: Part::OptionalHeader,
            at: OPTIONAL
        })
    );
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// An optional header the file holds fewer bytes of than its own size
/// field, `SizeOfOptionalHeader`, says is refused; one that ends the file
/// exactly is read.
#[test]
fn an_optional_header_shorter_than_its_own_size_field_is_refused() {
    let mut bytes = image(Kind::Pe32Plus, &[]);
    let end = OPTIONAL + 240;
    assert_eq!(
        pe::read(&bytes[..end - 1]),
        Err(Error::Short {
            part: Part::OptionalHeader,
            at: OPTIONAL
        })
    );
    bytes.truncate(end);
    let headers = pe::read(&bytes).expect("it ends the file");
    assert_eq!(headers.sections.len(), 0);
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// A size field shorter than the fields the optional header's kind has --
/// 112 bytes for PE32+, up to `NumberOfRvaAndSizes`; 96 for PE32 -- is
/// refused; one of exactly them, with no directories, is read.
#[test]
fn an_optional_header_too_small_for_its_own_fields_is_refused() {
    for (kind, needs) in [(Kind::Pe32Plus, 112), (Kind::Pe32, 96)] {
        let mut bytes = image(kind, &[]);
        put32(&mut bytes, OPTIONAL + needs - 4, 0);
        for size in [needs - 1, 95] {
            put16(
                &mut bytes,
                FILE_HEADER + 16,
                u16::try_from(size).expect("small"),
            );
            assert_eq!(
                pe::read(&bytes),
                Err(Error::OptionalHeaderSmall {
                    kind,
                    size: u16::try_from(size).expect("small")
                }),
                "{kind}, {size}"
            );
        }
        put16(
            &mut bytes,
            FILE_HEADER + 16,
            u16::try_from(needs).expect("small"),
        );
        let headers = pe::read(&bytes).expect("its fields alone");
        assert_eq!(headers.optional_header.directories.len(), 0, "{kind}");
    }
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// "`SizeOfOptionalHeader` ... must be used to validate that a data
/// directory entry lies entirely within the optional header": a count of
/// seventeen where the header holds sixteen is refused.
#[test]
fn a_data_directory_count_beyond_the_header_is_refused() {
    let mut bytes = image(Kind::Pe32Plus, &[]);
    put32(&mut bytes, OPTIONAL + 108, 17);
    assert_eq!(
        pe::read(&bytes),
        Err(Error::DirectoriesBeyond {
            count: 17,
            room: 16
        })
    );
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// A count of sections whose table runs past the file is refused at the
/// first entry the file does not hold whole, forty bytes each.
#[test]
fn a_section_table_past_the_end_is_refused() {
    let mut bytes = image(Kind::Pe32Plus, &[]);
    bytes.truncate(HEADERS);
    put16(&mut bytes, FILE_HEADER + 2, u16::MAX);
    let table = table(Kind::Pe32Plus);
    let whole = (HEADERS - table) / 40;
    assert_eq!(
        pe::read(&bytes),
        Err(Error::Short {
            part: Part::SectionTable,
            at: table + whole * 40
        })
    );
    // As many as the headers hold whole are read: their entries are empty.
    put16(
        &mut bytes,
        FILE_HEADER + 2,
        u16::try_from(whole).expect("few"),
    );
    assert_eq!(pe::read(&bytes).expect("read").sections.len(), whole);
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
/// A section whose `PointerToRawData` and `SizeOfRawData` reach a byte past the
/// file is refused, naming it; one that ends the file is read, and so is
/// one that holds nothing in it.
#[test]
fn a_section_whose_data_runs_past_the_end_is_refused() {
    let bytes = image(Kind::Pe32Plus, &[b".text\0\0\0", b".data\0\0\0"]);
    let length = bytes.len();
    let error = pe::read(&bytes[..length - 1]).expect_err("cut short");
    assert_eq!(
        error,
        Error::SectionOutside {
            index: 1,
            end: 0x800,
            length: length - 1
        }
    );
    let said = atomos_error::said(&error);
    assert!(said.contains("past the end of the file"), "{said}");
    let mut empty = bytes.clone();
    let entry = table(Kind::Pe32Plus) + 40;
    put32(&mut empty, entry + 16, 0);
    put32(&mut empty, entry + 20, 0);
    let headers = pe::read(&empty[..HEADERS + FILE_ALIGNMENT]).expect("nothing in the file");
    assert_eq!(headers.sections[1].data, &[] as &[u8]);
    let mut far = bytes;
    put32(&mut far, entry + 20, u32::MAX);
    assert!(matches!(
        pe::read(&far),
        Err(Error::SectionOutside { index: 1, .. })
    ));
}

/// Verifies: REQ-IMAGE-323. Technique: partition. Oracle: specification.
/// Each refusal is a sentence naming the part of the headers and the byte
/// where it fails, or what it found there -- the kind of optional header by
/// the specification's name for it.
#[test]
fn each_refusal_is_said_naming_the_part_and_where() {
    let short = |part| Error::Short { part, at: 7 }.to_string();
    assert_eq!(
        short(Part::DosHeader),
        "its DOS header is cut short at byte 7"
    );
    assert_eq!(
        short(Part::FileHeader),
        "its COFF file header is cut short at byte 7"
    );
    assert_eq!(
        short(Part::OptionalHeader),
        "its optional header is cut short at byte 7"
    );
    assert_eq!(
        short(Part::SectionTable),
        "its section table is cut short at byte 7"
    );
    for (kind, size, said) in [
        (
            Kind::Pe32Plus,
            111,
            "its PE32+ optional header is 111 bytes long by its file header, fewer than the 112 its own fields take",
        ),
        (
            Kind::Pe32,
            95,
            "its PE32 optional header is 95 bytes long by its file header, fewer than the 96 its own fields take",
        ),
    ] {
        assert_eq!(Error::OptionalHeaderSmall { kind, size }.to_string(), said);
    }
    assert_eq!(
        Error::DirectoriesBeyond {
            count: 17,
            room: 16
        }
        .to_string(),
        "its optional header says it has 17 data directories, and is long enough for 16"
    );
    assert_eq!(
        Error::UnknownKind { magic: 0x107 }.to_string(),
        "an optional header of kind 0x107, neither PE32's 0x10b nor PE32+'s 0x20b"
    );
    assert_eq!(
        Error::NoSignature { at: 0x80 }.to_string(),
        "no PE signature where its DOS header points, at byte 128"
    );
    assert!(
        Error::SignatureOutside { at: 0x80 }
            .to_string()
            .contains("past its end for the PE signature, at byte 128")
    );
    assert_eq!(
        Error::NoDosHeader.to_string(),
        "no DOS header: it does not begin with \"MZ\""
    );
}

/// What any read of `bytes` must keep: every offset of headers read inside
/// the bytes, every field the bytes at its offset (no value made up), and
/// each section's data the bytes its entry names.
fn holds(bytes: &[u8], headers: &pe::Headers<'_>) {
    let file = headers.file_header;
    assert!(file.at >= 4 && file.at + 20 <= bytes.len());
    assert_eq!(&bytes[file.at - 4..file.at], b"PE\0\0");
    assert_eq!(u32_at(bytes, 0x3C) as usize, file.at - 4);
    assert_eq!(u16_at(bytes, file.at + 2), file.number_of_sections);
    assert_eq!(u16_at(bytes, file.at + 16), file.size_of_optional_header);
    let optional = &headers.optional_header;
    let end = optional.at + usize::from(file.size_of_optional_header);
    assert!(optional.at == file.at + 20 && end <= bytes.len());
    assert_eq!(u32_at(bytes, optional.at + 60), optional.size_of_headers);
    assert_eq!(u32_at(bytes, optional.at + 64), optional.checksum);
    for directory in &optional.directories {
        assert!(directory.at >= optional.at + fields(optional.kind) && directory.at + 8 <= end);
        assert_eq!(u32_at(bytes, directory.at), directory.virtual_address);
        assert_eq!(u32_at(bytes, directory.at + 4), directory.size);
    }
    assert!(headers.section_table_end() <= bytes.len());
    assert_eq!(headers.sections.len(), usize::from(file.number_of_sections));
    for section in &headers.sections {
        assert_eq!(u32_at(bytes, section.at + 20), section.pointer_to_raw_data);
        assert_eq!(u32_at(bytes, section.at + 16), section.size_of_raw_data);
        assert_eq!(section.data, &bytes[section.range()]);
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-IMAGE-323. Technique: property. Oracle: invariant.
    /// Any bytes are read inside themselves or refused, never a panic.
    #[test]
    fn any_bytes_are_read_inside_themselves_or_refused(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..1024),
    ) {
        if let Ok(headers) = pe::read(&bytes) {
            holds(&bytes, &headers);
        }
    }

    /// Verifies: REQ-IMAGE-323. Technique: property. Oracle: invariant.
    /// An image with any of its header bytes changed and cut anywhere --
    /// the counts, sizes and pointers the headers hold among them -- is
    /// read inside itself or refused, never a panic.
    #[test]
    fn an_image_changed_and_cut_is_read_inside_itself_or_refused(
        changes in proptest::collection::vec((0usize..0x200, proptest::num::u8::ANY), 0..8),
        plus in proptest::bool::ANY,
        cut in 0usize..0x800,
    ) {
        let kind = if plus { Kind::Pe32Plus } else { Kind::Pe32 };
        let mut bytes = image(kind, &[b".text\0\0\0", b".sbat\0\0\0"]);
        for (at, byte) in changes {
            bytes[at] = byte;
        }
        bytes.truncate(cut);
        if let Ok(headers) = pe::read(&bytes) {
            holds(&bytes, &headers);
        }
    }
}

/// What objdump says of a PE image: the text of `objdump -p -h`.
fn objdump(path: &std::path::Path) -> String {
    let out = atomos_testkit::run::command("objdump")
        .arg("-p")
        .arg("-h")
        .arg(path)
        .output()
        .expect("objdump is installed; the mechanism stage checks for it");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("text")
}

/// The hexadecimal number objdump gives `key` on a line of its own.
fn said(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next() != Some(key) {
                return None;
            }
            words.next().map(|value| value.trim_start_matches("0x"))
        })
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .unwrap_or_else(|| panic!("objdump says no {key}:\n{text}"))
}

/// What `headers` say of each field objdump prints, as objdump prints it.
fn agreed(text: &str, headers: &pe::Headers<'_>) {
    let optional = &headers.optional_header;
    assert_eq!(
        text.lines()
            .find_map(|line| line.strip_prefix("Magic"))
            .map(str::trim),
        Some(match optional.kind {
            Kind::Pe32 => "010b\t(PE32)",
            Kind::Pe32Plus => "020b\t(PE32+)",
        })
    );
    assert_eq!(
        said(text, "Characteristics"),
        u64::from(headers.file_header.characteristics)
    );
    for (key, value) in [
        ("SizeOfInitializedData", optional.size_of_initialised_data),
        ("SectionAlignment", optional.section_alignment),
        ("FileAlignment", optional.file_alignment),
        ("SizeOfImage", optional.size_of_image),
        ("SizeOfHeaders", optional.size_of_headers),
        ("CheckSum", optional.checksum),
    ] {
        assert_eq!(said(text, key), u64::from(value), "{key}");
    }
    assert_eq!(
        said(text, "NumberOfRvaAndSizes"),
        optional.directories.len() as u64
    );
    let directories: Vec<(u64, u64)> = text
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["Entry", _, address, size, ..] => Some((
                    u64::from_str_radix(address, 16).ok()?,
                    u64::from_str_radix(size, 16).ok()?,
                )),
                _ => None,
            }
        })
        .collect();
    let ours: Vec<(u64, u64)> = optional
        .directories
        .iter()
        .map(|directory| {
            (
                u64::from(directory.virtual_address),
                u64::from(directory.size),
            )
        })
        .collect();
    assert_eq!(directories, ours, "the data directories");
    // The section table: objdump's address is the image's base and the
    // section's, its size what is loaded of what the file holds.
    let base = said(text, "ImageBase");
    let sections: Vec<(String, u64, u64, u64)> = text
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                [index, name, size, address, _, offset, alignment]
                    if index.parse::<usize>().is_ok() && alignment.starts_with("2**") =>
                {
                    Some((
                        (*name).to_owned(),
                        u64::from_str_radix(size, 16).ok()?,
                        u64::from_str_radix(address, 16).ok()? - base,
                        u64::from_str_radix(offset, 16).ok()?,
                    ))
                }
                _ => None,
            }
        })
        .collect();
    let ours: Vec<(String, u64, u64, u64)> = headers
        .sections
        .iter()
        .map(|section| {
            let end = section.name.iter().position(|byte| *byte == 0).unwrap_or(8);
            (
                String::from_utf8_lossy(&section.name[..end]).into_owned(),
                u64::from(section.virtual_size.min(section.size_of_raw_data)),
                u64::from(section.virtual_address),
                u64::from(section.pointer_to_raw_data),
            )
        })
        .collect();
    assert_eq!(sections, ours, "the section table");
}

/// Verifies: REQ-IMAGE-323. Technique: differential. Oracle: reference.
/// What the reader says of Debian's own stub (systemd-boot-efi 257), of a
/// UKI made on it and of that UKI signed -- the file header's
/// characteristics, the optional header's kind, sizes, alignments and
/// checksum, every data directory, the certificate table's among them, and
/// every section's name, size, address and place in the file -- is what
/// GNU objdump reads of them. Held to: binutils' objdump.
#[test]
#[ignore = "an oracle: needs objdump, and the mechanism stage runs it"]
fn objdump_and_the_pe_reader_agree_on_debian_s_stub_a_uki_and_its_signature() {
    use atomos_boot_disk::uki::{self, Payload, Section};
    let stub = std::fs::read("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        .expect("systemd-boot-efi's stub");
    let (mut made, open) = uki::open(
        &stub,
        &[
            Payload {
                section: Section::OsRelease,
                data: b"ID=atomos\n",
            },
            Payload {
                section: Section::Cmdline,
                data: b"quiet",
            },
        ],
        Section::Initrd,
        &[],
    )
    .expect("laid out on the stub");
    made.extend_from_slice(&[0x5A; 3000]);
    let made = open.close(made).expect("a UKI");
    let signed = atomos_image::authenticode::unsigned(made.clone())
        .expect("signable")
        .signed(b"a SignedData, in the real thing")
        .expect("fits");
    let place = common::place("objdump");
    for (name, bytes) in [
        ("stub.efi", &stub),
        ("uki.efi", &made),
        ("signed.efi", &signed),
    ] {
        let path = place.path().join(name);
        std::fs::write(&path, bytes).expect("written");
        let headers = pe::read(bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        agreed(&objdump(&path), &headers);
    }
    let table = pe::read(&signed)
        .expect("signed")
        .optional_header
        .directories[4];
    assert_eq!(
        table.virtual_address as usize + table.size as usize,
        signed.len(),
        "the signature's table, which objdump read too, ends the file"
    );
}
