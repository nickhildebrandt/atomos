// SPDX-License-Identifier: Apache-2.0

//! Assembling a Unified Kernel Image.
//!
//! The fixtures are built here rather than read from disk. A test that needs
//! systemd's stub installed is a test that skips on half the machines that run
//! it, and §10 is clear about what a skip costs. Building the PE in the test
//! also means the awkward cases — a stub with no room in its header, a 32-bit
//! one, a truncated one — can exist at all; they are not shapes you can
//! reasonably keep a binary around for.
//!
//! The real stub is exercised where the claim is about firmware rather than
//! about bytes: the QEMU acceptance tests, which boot the result. One file of
//! it is read here: the seed of the fuzz target `read_uki` laid out on
//! Debian's stub, committed with the corpus and held to the package's file
//! by its digest, from which the stub is given back where it is not
//! installed.

mod common;

use atomos_boot_disk::uki::{
    Error, MAX_IMAGE_SIZE, Payload, Profile, Section, carried, carried_in, open, profiles, stub_of,
};
use atomos_image::pcr;

use common::{put16, put32};

/// What a build makes of these: every payload but the last laid out by
/// `open`, the last appended where it was opened, and the headers finished --
/// the one way a UKI is made.
fn assemble(stub: &[u8], payloads: &[Payload<'_>]) -> Result<Vec<u8>, Error> {
    let (last, before) = payloads
        .split_last()
        .expect("a test hands over at least one");
    let (mut image, open) = open(stub, before, last.section, &[])?;
    image.extend_from_slice(last.data);
    open.close(image)
}

/// A minimal but genuine PE32+ image: DOS stub, PE signature, COFF header,
/// optional header, and a section table with room to spare.
struct Stub {
    bytes: Vec<u8>,
}

const PE_OFFSET: usize = 0x80;
const COFF: usize = PE_OFFSET + 4;
const OPTIONAL: usize = COFF + 20;
const OPTIONAL_SIZE: usize = 240;
const SECTION_TABLE: usize = OPTIONAL + OPTIONAL_SIZE;
const FILE_ALIGNMENT: u32 = 512;
const SECTION_ALIGNMENT: u32 = 4096;

impl Stub {
    /// `capacity` is how many section entries the headers leave room for: the
    /// first section's data begins right after that many, which is exactly how
    /// a linker decides it.
    ///
    /// A section's data has to start on a file-alignment boundary, so not
    /// every capacity is one a real linker could produce. Asking for one that
    /// is not fails here rather than quietly rounding up -- the first version
    /// of this fixture did round up, and the test that wanted a full header
    /// table got one with room for twelve more sections and passed for the
    /// wrong reason.
    fn new(sections: u16, capacity: u32) -> Self {
        let headers = u32::try_from(SECTION_TABLE).unwrap() + capacity * 40;
        assert_eq!(
            headers % FILE_ALIGNMENT,
            0,
            "a capacity of {capacity} puts the first section's data at {headers}, which is \
             not a multiple of the file alignment. Usable capacities here are 3, 67, 131, ..."
        );

        let mut bytes = vec![0u8; headers as usize];
        bytes[0..2].copy_from_slice(b"MZ");
        put32(&mut bytes, 0x3C, u32::try_from(PE_OFFSET).unwrap());
        bytes[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
        put16(&mut bytes, COFF + 2, sections);
        put16(&mut bytes, COFF + 16, u16::try_from(OPTIONAL_SIZE).unwrap());
        put16(&mut bytes, OPTIONAL, 0x20B);
        put32(&mut bytes, OPTIONAL + 32, SECTION_ALIGNMENT);
        put32(&mut bytes, OPTIONAL + 36, FILE_ALIGNMENT);
        put32(&mut bytes, OPTIONAL + 60, headers);
        // NumberOfRvaAndSizes: the sixteen data directories a linker writes,
        // the certificate table's among them and empty, as Debian's stub
        // has them.
        put32(&mut bytes, OPTIONAL + 108, 16);

        let mut virtual_address = SECTION_ALIGNMENT;
        let mut offset = headers;
        for index in 0..u32::from(sections) {
            let entry = SECTION_TABLE + (index as usize) * 40;
            bytes[entry..entry + 6].copy_from_slice(b".text\0");
            put32(&mut bytes, entry + 8, 100);
            put32(&mut bytes, entry + 12, virtual_address);
            put32(&mut bytes, entry + 16, FILE_ALIGNMENT);
            put32(&mut bytes, entry + 20, offset);
            virtual_address += SECTION_ALIGNMENT;
            offset += FILE_ALIGNMENT;
        }
        bytes.resize(offset as usize, 0x5A);
        put32(&mut bytes, OPTIONAL + 56, virtual_address);
        // SizeOfInitializedData, as a linker counts it: what the sections
        // hold. Zero would be a header a reader of the wrong field agrees with.
        put32(
            &mut bytes,
            OPTIONAL + 8,
            u32::from(sections) * FILE_ALIGNMENT,
        );
        Self { bytes }
    }
}

fn get16(buffer: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(buffer[offset..offset + 2].try_into().unwrap())
}

fn get32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap())
}

/// Read a section back the way a loader would: by name, from the table,
/// without knowing how it got there.
fn read_section(image: &[u8], name: &str) -> Option<Vec<u8>> {
    let count = get16(image, COFF + 2);
    for index in 0..usize::from(count) {
        let entry = SECTION_TABLE + index * 40;
        let found = String::from_utf8_lossy(&image[entry..entry + 8])
            .trim_end_matches('\0')
            .to_owned();
        if found != name {
            continue;
        }
        let size = get32(image, entry + 8) as usize;
        let offset = get32(image, entry + 20) as usize;
        return Some(image[offset..offset + size].to_vec());
    }
    None
}

fn payloads<'a>() -> Vec<Payload<'a>> {
    vec![
        Payload {
            section: Section::OsRelease,
            data: b"ID=atomos\n",
        },
        Payload {
            section: Section::Cmdline,
            data: b"quiet atomos.upper_size=80%",
        },
        Payload {
            section: Section::Linux,
            data: &[0xAA; 3000],
        },
    ]
}

#[test]
fn every_payload_comes_back_out_byte_for_byte() {
    let stub = Stub::new(3, 67);
    let image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");

    assert_eq!(
        read_section(&image, ".osrel").as_deref(),
        Some(&b"ID=atomos\n"[..])
    );
    assert_eq!(
        read_section(&image, ".cmdline").as_deref(),
        Some(&b"quiet atomos.upper_size=80%"[..])
    );
    assert_eq!(read_section(&image, ".linux"), Some(vec![0xAA; 3000]));
}

#[test]
fn the_sections_the_stub_already_had_are_untouched() {
    let stub = Stub::new(3, 67);
    let image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");

    // Everything from the end of the section table to the end of the stub:
    // its own sections' data, which nothing here has any business changing.
    let after_table = SECTION_TABLE + 6 * 40;
    assert_eq!(
        image[after_table..stub.bytes.len()],
        stub.bytes[after_table..],
        "the stub's own bytes must survive verbatim under the new sections"
    );
}

#[test]
fn the_header_agrees_with_the_table_it_describes() {
    let stub = Stub::new(3, 67);
    let image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");

    assert_eq!(get16(&image, COFF + 2), 6, "three sections were added");

    let size_of_image = get32(&image, OPTIONAL + 56);
    let mut furthest = 0;
    for index in 0..6usize {
        let entry = SECTION_TABLE + index * 40;
        furthest = furthest.max(get32(&image, entry + 12) + get32(&image, entry + 8));
    }
    assert!(
        furthest <= size_of_image,
        "SizeOfImage {size_of_image:#x} does not cover the last section, which ends at \
         {furthest:#x}; the loader would map less than the table describes"
    );

    // The initialised data the header counts grows by exactly what the new
    // sections hold, and each of them says it is read-only data -- not code,
    // and nothing the loader may write.
    let added: u32 = (3..6usize)
        .map(|index| get32(&image, SECTION_TABLE + index * 40 + 16))
        .sum();
    assert_eq!(
        get32(&image, OPTIONAL + 8),
        get32(&stub.bytes, OPTIONAL + 8) + added,
        "SizeOfInitializedData disagrees with the sections"
    );
    for index in 3..6usize {
        assert_eq!(
            get32(&image, SECTION_TABLE + index * 40 + 36),
            0x4000_0040,
            "section {index} is not initialised, read-only data"
        );
    }
}

#[test]
fn every_section_starts_where_the_alignment_says_it_does() {
    let stub = Stub::new(3, 67);
    let image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");
    for index in 3..6usize {
        let entry = SECTION_TABLE + index * 40;
        assert_eq!(get32(&image, entry + 12) % SECTION_ALIGNMENT, 0);
        assert_eq!(get32(&image, entry + 20) % FILE_ALIGNMENT, 0);
    }
}

#[test]
fn the_padding_between_sections_is_zero_rather_than_whatever_was_there() {
    // What lands in an alignment gap is not cosmetic: it goes into a signed
    // image, and anything but zero is bytes nobody chose to put there.
    let stub = Stub::new(1, 67);
    let image = assemble(
        &stub.bytes,
        &[Payload {
            section: Section::Cmdline,
            data: b"quiet",
        }],
    )
    .expect("a well-formed stub");

    let entry = SECTION_TABLE + 40;
    let offset = get32(&image, entry + 20) as usize;
    let raw = get32(&image, entry + 16) as usize;
    assert!(
        image[offset + 5..offset + raw].iter().all(|&b| b == 0),
        "the alignment gap carries something other than zeroes"
    );
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    // §13. Two separate runs, because a length, a timestamp or an address
    // leaking into the output would show up here and nowhere else.
    let stub = Stub::new(3, 67);
    let first = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");
    let second = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");
    assert_eq!(first, second);
}

#[test]
fn the_checksum_is_the_one_a_signing_tool_would_compute() {
    // An oracle written from the specification rather than from the
    // implementation: a ones-complement sum over 16-bit words with the field
    // itself read as zero, plus the file length.
    let stub = Stub::new(3, 67);
    let image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");

    let stored = get32(&image, OPTIONAL + 64);
    let mut zeroed = image.clone();
    put32(&mut zeroed, OPTIONAL + 64, 0);

    let mut sum: u32 = 0;
    for pair in zeroed.chunks(2) {
        let word = match pair {
            [low, high] => u32::from(u16::from_le_bytes([*low, *high])),
            [low] => u32::from(*low),
            _ => unreachable!("chunks(2) yields one or two bytes"),
        };
        sum = (sum & 0xFFFF) + word + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    let expected = sum.wrapping_add(u32::try_from(zeroed.len()).unwrap());

    assert_eq!(
        stored, expected,
        "a stale checksum works everywhere until it meets the one implementation \
         that verifies it"
    );
}

#[test]
fn the_checksum_of_a_large_image_is_the_one_a_signing_tool_would_compute() {
    // Megabytes of words near the top of the range, so that the sum carries
    // over and over: the carry is brought back once at the end rather than
    // after every word, and has to come out the same.
    let stub = Stub::new(3, 67);
    let large: Vec<u8> = (0..3u32 << 20)
        .map(|index| {
            if index % 7 == 0 {
                index.to_le_bytes()[1]
            } else {
                0xFF
            }
        })
        .collect();
    let image = assemble(
        &stub.bytes,
        &[Payload {
            section: Section::Initrd,
            data: &large,
        }],
    )
    .expect("a well-formed stub");

    let stored = get32(&image, OPTIONAL + 64);
    let mut zeroed = image.clone();
    put32(&mut zeroed, OPTIONAL + 64, 0);
    let mut sum: u32 = 0;
    for pair in zeroed.chunks(2) {
        let word = u32::from(u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        sum = (sum & 0xFFFF) + word + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    assert_eq!(
        stored,
        sum.wrapping_add(u32::try_from(zeroed.len()).unwrap())
    );
}

#[test]
fn a_section_written_in_place_is_the_section_assembled_whole() {
    // The initramfs is written into the image where it stays: what comes out
    // has to be the image the same payloads give when they are all in hand.
    let stub = Stub::new(3, 67);
    let initrd = [0x5A; 1234];
    let mut whole = payloads();
    whole.push(Payload {
        section: Section::Initrd,
        data: &initrd,
    });
    let expected = assemble(&stub.bytes, &whole).expect("a well-formed stub");

    let (mut image, open) =
        open(&stub.bytes, &payloads(), Section::Initrd, &[]).expect("a well-formed stub");
    image.extend_from_slice(&initrd);
    assert_eq!(open.close(image).expect("closed"), expected);
}

#[test]
fn a_section_written_in_place_cannot_be_one_given_already() {
    let stub = Stub::new(3, 67);
    let error = open(&stub.bytes, &payloads(), Section::Linux, &[]).expect_err("given twice");
    assert!(
        matches!(error, Error::Duplicate(".linux")),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_stub_whose_headers_are_full_says_so_in_those_terms() {
    // Capacity is decided when the stub is linked, so the message has to say
    // that smaller payloads will not help.
    let stub = Stub::new(3, 3);
    let error = assemble(&stub.bytes, &payloads()).expect_err("no room for three more");
    let Error::NoHeaderRoom {
        capacity,
        used,
        wanted,
    } = error
    else {
        panic!("expected NoHeaderRoom, got {}", atomos_error::said(&error));
    };
    assert_eq!((capacity, used, wanted), (3, 3, 3));
    assert!(
        error.to_string().contains("property of the stub"),
        "the message must say what will not help: {}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_same_section_twice_is_refused_rather_than_written_twice() {
    let stub = Stub::new(1, 67);
    let error = assemble(
        &stub.bytes,
        &[
            Payload {
                section: Section::Cmdline,
                data: b"quiet",
            },
            Payload {
                section: Section::Cmdline,
                data: b"loud",
            },
        ],
    )
    .expect_err("two command lines");
    assert!(
        matches!(error, Error::Duplicate(".cmdline")),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn something_that_is_not_a_pe_binary_says_which_part_was_wrong() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"not an executable at all".to_vec(), "MZ"),
        (
            {
                let mut bytes = Stub::new(1, 67).bytes;
                bytes[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"XX\0\0");
                bytes
            },
            "PE signature",
        ),
        (
            {
                let mut bytes = Stub::new(1, 67).bytes;
                put16(&mut bytes, OPTIONAL, 0x10B);
                bytes
            },
            "PE32+",
        ),
        (
            // Valid up to and including the pointer to the PE header, which
            // then points past the end. A file can be a plausible PE for
            // sixty-four bytes and nothing after that.
            Stub::new(1, 67).bytes[..0x40].to_vec(),
            "truncated",
        ),
    ];

    for (input, expected) in cases {
        let error = assemble(
            &input,
            &[Payload {
                section: Section::Cmdline,
                data: b"quiet",
            }],
        )
        .expect_err("not a usable stub");
        assert!(
            error.to_string().contains(expected),
            "expected the message to mention {expected:?}, got: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn an_alignment_of_zero_is_refused_rather_than_divided_by() {
    let mut bytes = Stub::new(1, 67).bytes;
    put32(&mut bytes, OPTIONAL + 32, 0);
    let error = assemble(
        &bytes,
        &[Payload {
            section: Section::Cmdline,
            data: b"quiet",
        }],
    )
    .expect_err("an alignment of zero");
    assert!(
        error.to_string().contains("a SectionAlignment of zero"),
        "{}",
        atomos_error::said(&error)
    );
}

/// The one payload a test of a stub's bounds lays on it.
const QUIET: &[Payload<'static>] = &[Payload {
    section: Section::Cmdline,
    data: b"quiet",
}];

/// Verifies: REQ-IMAGE-377. Technique: boundary. Oracle: reference.
#[test]
fn a_stub_s_file_alignment_is_the_pe_format_s_a_power_of_two_from_512_bytes_to_64_kib() {
    // What the file is padded to before each section added: a stub's header
    // of 2 GiB had two gibibytes of zeros written before the first section,
    // an allocation the stub asked for.
    for (alignment, said) in [
        (0, "a FileAlignment of 0 bytes"),
        (256, "a FileAlignment of 256 bytes"),
        (768, "a FileAlignment of 768 bytes"),
        (128 << 10, "a FileAlignment of 131072 bytes"),
        (1 << 31, "a FileAlignment of 2147483648 bytes"),
    ] {
        let mut bytes = Stub::new(1, 67).bytes;
        put32(&mut bytes, OPTIONAL + 36, alignment);
        let error = assemble(&bytes, QUIET).expect_err("past the PE format's alignments");
        let why = atomos_error::said(&error);
        assert!(why.contains(said), "{why}");
        assert!(why.contains("from 512 bytes to 64 KiB"), "{why}");
    }
    // At each bound, a stub: its sections added on the alignment it says.
    for alignment in [512, 64 << 10] {
        let mut bytes = Stub::new(1, 67).bytes;
        put32(&mut bytes, OPTIONAL + 36, alignment);
        let image = assemble(&bytes, QUIET).expect("an alignment of the PE format's");
        let added = SECTION_TABLE + 40;
        assert_eq!(get32(&image, added + 20) % alignment, 0, "{alignment}");
        assert_eq!(carried(&image, Section::Cmdline).expect("laid"), b"quiet");
    }
}

/// Verifies: REQ-IMAGE-377. Technique: boundary. Oracle: reference.
#[test]
fn a_stub_whose_headers_say_they_are_longer_than_it_is_is_refused_rather_than_padded() {
    // The headers are what the file begins with; a stub that says they run
    // past it was cut short, and taking it at its word padded it out to
    // gigabytes where its header said so.
    let mut bytes = Stub::new(1, 67).bytes;
    let length = u32::try_from(bytes.len()).expect("small");
    put32(&mut bytes, OPTIONAL + 60, length);
    assemble(&bytes, QUIET).expect("headers as long as the stub");
    put32(&mut bytes, OPTIONAL + 60, length + 1);
    let error = assemble(&bytes, QUIET).expect_err("headers past the stub");
    let why = atomos_error::said(&error);
    assert!(
        why.contains(&format!(
            "its SizeOfHeaders says its headers are {} bytes long, and it has {length} bytes in all",
            length + 1
        )),
        "{why}"
    );
}

/// Verifies: REQ-IMAGE-378. Technique: partition. Oracle: invariant.
#[test]
fn the_sections_added_begin_past_the_stub_s_headers_whatever_its_sections_say() {
    // A stub whose sections hold nothing, in the file or loaded, the first
    // pointing inside its headers, before the end of its own section table:
    // the sections added began where it pointed, the table cut there and
    // their entries written past the image's end, and loaded at nought,
    // over the headers. Twenty entries, all but the first nothing at all,
    // and the headers alone.
    let mut bytes = Stub::new(20, 67).bytes;
    let headers = get32(&bytes, OPTIONAL + 60) as usize;
    bytes.truncate(headers);
    let first = SECTION_TABLE;
    let inside = u32::try_from(first + 24).expect("small");
    for field in [8, 12, 16] {
        put32(&mut bytes, first + field, 0);
    }
    put32(&mut bytes, first + 20, inside);
    bytes[first + 40..first + 20 * 40].fill(0);
    let image = assemble(&bytes, QUIET).expect("a stub whose data is past its headers");
    let added = first + 20 * 40;
    assert_eq!(&image[added..added + 8], b".cmdline");
    assert_eq!(get32(&image, added + 20) as usize, headers);
    assert_eq!(get32(&image, added + 12), SECTION_ALIGNMENT);
    assert_eq!(carried(&image, Section::Cmdline).expect("laid"), b"quiet");
}

#[test]
fn the_size_limit_is_the_one_a_pe_image_s_offsets_impose() {
    // Deliberately not exercised by building an oversized image: that would
    // mean allocating four gigabytes on every commit to prove an inequality.
    // What is checked is the constant, because it is the part that could be
    // wrong -- a limit written as 4 GiB rather than 4 GiB minus one byte is
    // off by exactly the file that fails.
    assert_eq!(MAX_IMAGE_SIZE, 4 * 1024 * 1024 * 1024 - 1);
    assert_eq!(MAX_IMAGE_SIZE, u64::from(u32::MAX));
}

#[test]
fn a_section_name_cannot_be_misspelled() {
    // Not a test of behaviour but of the shape of the interface: the names are
    // an enumeration, so the compiler refuses what the firmware would merely
    // ignore. A new variant fails here until its name is written down.
    let names: Vec<&str> = [
        Section::Linux,
        Section::Initrd,
        Section::Cmdline,
        Section::OsRelease,
        Section::Uname,
        Section::Claims,
        Section::Networks,
        Section::World,
    ]
    .iter()
    .map(|section| section.word())
    .collect();
    assert_eq!(
        names[..5],
        [".linux", ".initrd", ".cmdline", ".osrel", ".uname"],
        "these are the names the UEFI stub looks for; they are not ours to change"
    );
    // And ours, which the stub does not look for and `atomos test` does.
    assert_eq!(names[5..], [".claims", ".nets", ".world"]);
    for name in names {
        assert!(name.len() <= 8, "{name} does not fit a PE section name");
    }
}

#[test]
fn what_a_stub_carries_past_its_last_section_is_refused_rather_than_cut_off() {
    // A certificate table sits there in a signed stub, and the first new
    // section would have gone over it, leaving the security directory
    // pointing into a payload.
    let mut signed = Stub::new(1, 67).bytes;
    signed.extend_from_slice(&[0x30; 64]);
    let error = assemble(&signed, &payloads()).expect_err("it would be cut off");
    assert!(
        error.to_string().contains("64 bytes past its last section"),
        "{}",
        atomos_error::said(&error)
    );

    // Zero padding is nothing to lose.
    let mut padded = Stub::new(1, 67).bytes;
    padded.extend_from_slice(&[0; 512]);
    assemble(&padded, &payloads()).expect("the padding goes");
}

#[test]
fn a_stub_no_real_one_resembles_is_refused_rather_than_added_up_past_four_gigabytes() {
    // A section that ends near the top of a u32 was added to and aligned
    // without a check, and in a release build that wraps.
    let mut far = Stub::new(1, 67).bytes;
    put32(&mut far, SECTION_TABLE + 12, 0xFFFF_F000);
    let error = assemble(&far, &payloads()).expect_err("refused");
    assert!(
        error.to_string().contains("ends past"),
        "{}",
        atomos_error::said(&error)
    );

    let mut huge = Stub::new(1, 67).bytes;
    huge.resize(17 << 20, 0);
    let error = assemble(&huge, &payloads()).expect_err("refused");
    assert!(
        error.to_string().contains("not a stub"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_stub_cut_short_after_its_headers_is_refused_rather_than_padded() {
    // From a damaged layer, say: the headers whole, the code gone. Padded with
    // zeros it builds, and the firmware jumps into the zeros.
    let mut cut = Stub::new(1, 67).bytes;
    let keep = cut.len() - 1;
    cut.truncate(keep);
    let error = assemble(&cut, &payloads()).expect_err("refused");
    assert!(
        error.to_string().contains("cut short"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn what_an_image_carries_is_read_back_out_of_it_exactly() {
    // What `atomos test` does with an image it was handed: each section as
    // it was put in, not as the file pads it.
    let image = assemble(
        &Stub::new(3, 67).bytes,
        &[
            Payload {
                section: Section::Claims,
                data: b"area:facet\t2\thostname:4\tfile-equals\t/etc/hostname\tgw\n",
            },
            Payload {
                section: Section::Networks,
                data: b"",
            },
            Payload {
                section: Section::Linux,
                data: &[0xAA; 3000],
            },
        ],
    )
    .expect("assembled");
    assert_eq!(
        carried(&image, Section::Claims).expect("there"),
        b"area:facet\t2\thostname:4\tfile-equals\t/etc/hostname\tgw\n"
    );
    assert_eq!(carried(&image, Section::Networks).expect("there"), b"");
    assert_eq!(
        carried(&image, Section::Linux).expect("there"),
        &[0xAA; 3000]
    );
    // Not there, and said so by name.
    let Err(Error::Missing(name)) = carried(&image, Section::World) else {
        panic!("a section the image does not carry");
    };
    assert_eq!(name, ".world");
}

#[test]
fn the_fallback_path_is_atomos_s_where_it_holds_a_uki_of_atomos_s_or_atomos_s_loader() {
    // Decision 0061: what `atomos install --beside` writes the fallback path
    // by, and what both it and `atomos test` decide a boot entry by.
    use atomos_image::disk::owns_the_fallback;
    let claiming = assemble(
        &Stub::new(3, 67).bytes,
        &[Payload {
            section: Section::Claims,
            data: b"[]",
        }],
    )
    .expect("assembled");
    assert!(
        owns_the_fallback(Some(&claiming), None),
        "a UKI of atomos's"
    );
    let loader = b"MZ, systemd-boot";
    assert!(
        owns_the_fallback(Some(loader), Some(loader)),
        "the loader an earlier installation put under EFI/atomos/ too"
    );
    assert!(!owns_the_fallback(Some(b"MZ, theirs"), Some(loader)));
    assert!(!owns_the_fallback(Some(b"MZ, theirs"), None));
    assert!(
        !owns_the_fallback(None, Some(loader)),
        "nothing is nobody's"
    );
}

#[test]
fn what_is_not_an_image_or_not_all_of_one_is_refused_rather_than_read() {
    let image = assemble(&Stub::new(3, 67).bytes, &payloads()).expect("assembled");
    // Cut short in the middle of the kernel.
    let cut = &image[..image.len() - 100];
    let Err(Error::Unreadable(why)) = carried(cut, Section::Linux) else {
        panic!("a section past the end");
    };
    assert!(why.contains("past the end"), "{why}");
    for nothing in [&b""[..], b"MZ", b"not an image at all, only words"] {
        assert!(
            matches!(carried(nothing, Section::Claims), Err(Error::Unreadable(_))),
            "{nothing:?}"
        );
    }
    // An MZ header that points at something other than a PE header.
    let pe = usize::try_from(u32::from_le_bytes(
        image[0x3C..0x40].try_into().expect("four bytes"),
    ))
    .expect("an offset");
    let mut elsewhere = image.clone();
    elsewhere[pe..pe + 4].copy_from_slice(b"NE\0\0");
    let Err(Error::Unreadable(why)) = carried(&elsewhere, Section::Linux) else {
        panic!("no PE header");
    };
    assert!(why.contains("no PE signature"), "{why}");
    // Cut short inside the section's own header, after its name.
    let name = image
        .windows(8)
        .position(|window| window == b".linux\0\0")
        .expect("the section table names the kernel");
    let Err(Error::Unreadable(why)) = carried(&image[..name + 12], Section::Linux) else {
        panic!("a section header cut short");
    };
    assert!(why.contains("cut short"), "{why}");
}

#[test]
fn the_stub_comes_back_out_and_makes_the_same_image_again() {
    // What a test image is made from (Q-184): the stub a UKI was made from,
    // taken back out of it, and the same payloads laid out again on it, are
    // the same bytes.
    let stub = Stub::new(3, 67);
    let image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");
    let recovered = stub_of(&image).expect("its stub");
    assert_eq!(recovered, stub.bytes, "the stub, byte for byte");
    assert_eq!(
        assemble(&recovered, &payloads()).expect("made again"),
        image
    );
}

#[test]
fn a_signature_does_not_come_back_with_the_stub() {
    // A signed image carries its certificate table past its last section,
    // named in the fifth data directory: none of it is the stub's.
    let stub = Stub::new(3, 67);
    let mut image = assemble(&stub.bytes, &payloads()).expect("a well-formed stub");
    let table = u32::try_from(image.len()).expect("small");
    image.extend_from_slice(&[0x30; 64]);
    put32(&mut image, OPTIONAL + 144, table);
    put32(&mut image, OPTIONAL + 148, 64);
    assert_eq!(stub_of(&image).expect("its stub"), stub.bytes);
}

#[test]
fn what_is_no_uki_has_no_stub_to_give() {
    let stub = Stub::new(3, 67);
    assert!(matches!(stub_of(b"#!/bin/sh"), Err(Error::Unreadable(_))));
    let Err(Error::Unreadable(why)) = stub_of(&stub.bytes) else {
        panic!("a stub alone is no UKI");
    };
    assert!(why.contains("no section a UKI carries"), "{why}");
    // A section of the stub's after the UKI's own: not a UKI this made.
    let mut image = assemble(&stub.bytes, &payloads()).expect("assembled");
    let last = SECTION_TABLE + (usize::from(get16(&image, COFF + 2)) - 1) * 40;
    image[last..last + 8].copy_from_slice(b".text\0\0\0");
    let Err(Error::Unreadable(why)) = stub_of(&image) else {
        panic!("refused");
    };
    assert!(why.contains("after the UKI's own"), "{why}");
    // A 32-bit image is no image of a stub this module takes.
    let mut narrow = assemble(&stub.bytes, &payloads()).expect("assembled");
    put16(&mut narrow, OPTIONAL, 0x10B);
    let Err(Error::Unreadable(why)) = stub_of(&narrow) else {
        panic!("refused");
    };
    assert!(why.contains("64-bit"), "{why}");
    // And every way of cutting the headers short is an answer.
    let whole = assemble(&stub.bytes, &payloads()).expect("assembled");
    for length in 0..1024 {
        let _ = stub_of(&whole[..length]);
    }
}

/// Verifies: REQ-BOOT-125. Technique: partition. Oracle: specification.
/// A stub whose optional header counts four data directories has no entry
/// for a certificate table: it comes back out of the UKI byte for byte all
/// the same, the four as they were.
#[test]
fn a_stub_without_a_certificate_table_s_entry_comes_back_out_the_same() {
    let mut stub = Stub::new(3, 67).bytes;
    put32(&mut stub, OPTIONAL + 108, 4);
    put32(&mut stub, OPTIONAL + 112 + 24, 0x9000);
    let image = assemble(&stub, &payloads()).expect("a well-formed stub");
    assert_eq!(stub_of(&image).expect("its stub"), stub);
}

/// Verifies: REQ-BOOT-125. Technique: partition. Oracle: specification.
/// A UKI whose first section of its own says its data begins inside the
/// headers -- at the section table, which its stub would be cut short of --
/// gives no stub back, rather than one whose headers are cut off.
#[test]
fn a_uki_whose_first_own_section_begins_inside_its_headers_has_no_stub_to_give() {
    let stub = Stub::new(3, 67);
    let mut image = assemble(&stub.bytes, &payloads()).expect("assembled");
    let first = SECTION_TABLE + 3 * 40;
    put32(
        &mut image,
        first + 20,
        u32::try_from(SECTION_TABLE).expect("small"),
    );
    let Err(Error::Unreadable(why)) = stub_of(&image) else {
        panic!("refused");
    };
    assert!(why.contains("begins inside its headers"), "{why}");
}

// --- Authenticode (Q-137) ---------------------------------------------------

/// A stub with `sections` and room for three entries in its headers,
/// its certificate table empty.
fn signable(sections: u16) -> Vec<u8> {
    Stub::new(sections, 3).bytes
}

#[test]
fn a_signature_covers_all_but_the_checksum_and_the_certificate_entry() {
    use atomos_image::authenticode::unsigned;
    let image = signable(2);
    let covered: Vec<u8> = unsigned(image.clone())
        .expect("signable")
        .covered()
        .flatten()
        .copied()
        .collect();
    // Every byte but those twelve, the file being a multiple of eight.
    assert_eq!(covered.len(), image.len() - 12);
    let changed = |at: usize| {
        let mut other = image.clone();
        other[at] ^= 0xff;
        unsigned(other)
            .expect("signable")
            .covered()
            .flatten()
            .copied()
            .collect::<Vec<u8>>()
            != covered
    };
    // The checksum is not covered; the certificate entry is not either,
    // and any byte written there says the image is signed already.
    assert!(!changed(OPTIONAL + 64), "the checksum is not covered");
    assert!(changed(SECTION_TABLE + 1), "a header is: a section's name");
    assert!(changed(image.len() - 1), "and a section's byte is");
}

#[test]
fn what_follows_the_sections_is_covered_padded_and_the_table_after_it() {
    use atomos_image::authenticode::unsigned;
    let mut image = signable(1);
    let sections_end = image.len();
    image.extend_from_slice(b"tail");
    let unsigned = unsigned(image).expect("signable");
    let last = unsigned.covered().last().expect("a range").to_vec();
    assert_eq!(last, b"tail\0\0\0\0", "padded to eight");
    let signature = b"a DER SignedData, in the real thing";
    let signed = unsigned.signed(signature).expect("fits");
    let at = sections_end + 8;
    assert_eq!(signed.len() % 8, 0);
    let entry = OPTIONAL + 112 + 32;
    assert_eq!(get32(&signed, entry) as usize, at, "where the table is");
    let length = 8 + signature.len();
    assert_eq!(
        get32(&signed, entry + 4) as usize,
        length.next_multiple_of(8)
    );
    assert_eq!(get32(&signed, at) as usize, length);
    assert_eq!(
        (get16(&signed, at + 4), get16(&signed, at + 6)),
        (0x0200, 0x0002)
    );
    assert_eq!(&signed[at + 8..at + 8 + signature.len()], signature);
    // Signed once, whole: a second signature is refused.
    assert!(matches!(
        atomos_image::authenticode::unsigned(signed),
        Err(atomos_image::authenticode::Error::Signed)
    ));
}

#[test]
fn a_signed_image_reads_apart_into_what_was_signed_and_its_signature() {
    use atomos_image::authenticode::{Error as Refused, signed, unsigned};
    let mut image = signable(1);
    image.extend_from_slice(b"tail");
    let covered = |image: &[u8]| {
        unsigned(image.to_vec())
            .expect("signable")
            .covered()
            .flatten()
            .copied()
            .collect::<Vec<u8>>()
    };
    let before = covered(&image);
    let signature = b"a DER SignedData, in the real thing";
    let whole = unsigned(image.clone())
        .expect("signable")
        .signed(signature)
        .expect("fits");
    let (apart, found) = signed(&whole).expect("signed");
    assert_eq!(found, signature);
    assert_eq!(
        apart.covered().flatten().copied().collect::<Vec<u8>>(),
        before,
        "what the signature covers, as it was signed"
    );
    // Unsigned, no image, or a table that is not the file's end or holds
    // no SignedData.
    assert!(matches!(signed(&image), Err(Refused::Unsigned)));
    assert!(matches!(signed(b"no image"), Err(Refused::NotAnImage(_))));
    let at = image.len().next_multiple_of(8);
    let entry = OPTIONAL + 112 + 32;
    let mut longer = whole.clone();
    longer.extend_from_slice(&[0; 8]);
    let mut kind = whole.clone();
    put16(&mut kind, at + 6, 0x0001);
    let mut short = whole.clone();
    put32(&mut short, at, 4);
    let mut past = whole.clone();
    put32(&mut past, entry, u32::MAX - 4);
    let mut cut = whole.clone();
    cut.truncate(entry + 6);
    let mut tiny = whole.clone();
    put32(&mut tiny, entry + 4, 4);
    put32(
        &mut tiny,
        entry,
        u32::try_from(whole.len() - 4).expect("small"),
    );
    for (case, said) in [
        (longer, "not the file's end"),
        (kind, "no PKCS #7 SignedData"),
        (short, "no PKCS #7 SignedData"),
        (past, "not the file's end"),
        (tiny, "not the file's end"),
    ] {
        let error = signed(&case).expect_err("refused");
        assert!(
            error.to_string().contains(said),
            "{said}: {}",
            atomos_error::said(&error)
        );
    }
    let error = signed(&cut).expect_err("refused");
    assert!(
        matches!(error, Refused::NotAnImage(_)),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_image_whose_headers_do_not_describe_it_is_no_image_to_sign() {
    use atomos_image::authenticode::{Error as Refused, unsigned};
    let image = signable(1);
    let altered = |at: usize, value: u32| {
        let mut other = image.clone();
        put32(&mut other, at, value);
        other
    };
    let mut cut = image.clone();
    cut.truncate(0x3E);
    let mut magic = image.clone();
    put16(&mut magic, OPTIONAL, 0x999);
    for (case, said) in [
        (b"not an image".to_vec(), "no DOS header"),
        (cut, "cut short at byte 60"),
        (altered(0x3C, 0x40), "no PE signature"),
        (magic, "an optional header of kind 0x999"),
        (altered(OPTIONAL + 108, 4), "no data-directory entry"),
        (
            altered(OPTIONAL + 60, 0x10_0000),
            "headers that do not hold the section table",
        ),
        (
            altered(SECTION_TABLE + 20, 0x10_0000),
            "section 0 runs past the file",
        ),
        // Found by fuzzing (read_authenticode): bytes covered as headers and
        // as a section, the checksum among them, which signing rewrites.
        (
            altered(SECTION_TABLE + 20, 0),
            "section 0's bytes begin inside the headers",
        ),
    ] {
        match unsigned(case) {
            Err(Refused::NotAnImage(why)) => assert!(why.contains(said), "{said}: {why}"),
            other => panic!("{said}: {other:?}"),
        }
    }
    // A section with nothing in the file is no range of it.
    let empty = altered(SECTION_TABLE + 16, 0);
    assert!(unsigned(empty).is_ok());
    // Cut short before the COFF header's count of sections.
    let mut early = image.clone();
    early.truncate(OPTIONAL - 18);
    match unsigned(early) {
        Err(Refused::NotAnImage(why)) => {
            assert!(
                why.contains(&format!("cut short at byte {}", OPTIONAL - 18)),
                "{why}"
            );
        }
        other => panic!("cut before the COFF header: {other:?}"),
    }
}

#[test]
fn a_32_bit_optional_header_has_its_directories_sixteen_bytes_earlier() {
    use atomos_image::authenticode::{Error as Refused, unsigned};
    // The same stub, its optional header marked PE32: the count of data
    // directories is read at 92 and they start at 96, not at 108 and 112.
    let mut image = signable(1);
    put16(&mut image, OPTIONAL, 0x10B);
    put32(&mut image, OPTIONAL + 92, 16);
    let covered = |image: &[u8]| {
        unsigned(image.to_vec())
            .expect("signable")
            .covered()
            .flatten()
            .copied()
            .collect::<Vec<u8>>()
    };
    let whole = covered(&image);
    assert_eq!(whole.len(), image.len() - 12);
    // Where a PE32+ image has its certificate entry, a PE32 image has an
    // ordinary header byte, covered like any other ...
    let mut other = image.clone();
    other[OPTIONAL + 112 + 32] ^= 0xff;
    assert_ne!(covered(&other), whole, "PE32+'s entry is covered here");
    // ... and its own entry is sixteen bytes earlier.
    let mut entry = image.clone();
    put32(&mut entry, OPTIONAL + 96 + 32, 1);
    assert!(matches!(unsigned(entry), Err(Refused::Signed)));
    // Signed, it reads apart by that entry, as it was signed.
    let signed = unsigned(image.clone())
        .expect("signable")
        .signed(b"a SignedData")
        .expect("fits");
    let (apart, found) = atomos_image::authenticode::signed(&signed).expect("signed");
    assert_eq!(found, b"a SignedData");
    assert_eq!(
        apart.covered().flatten().copied().collect::<Vec<u8>>(),
        whole
    );
    put32(&mut image, OPTIONAL + 92, 4);
    match unsigned(image) {
        Err(Refused::NotAnImage(why)) => assert!(why.contains("no data-directory entry"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// An image signed with `signature`, and where its certificate table and
/// that table's data-directory entry are.
fn signed_with(signature: &[u8]) -> (Vec<u8>, usize, usize) {
    let mut image = signable(1);
    image.extend_from_slice(b"tail");
    let table = image.len().next_multiple_of(8);
    let whole = atomos_image::authenticode::unsigned(image)
        .expect("signable")
        .signed(signature)
        .expect("fits");
    (whole, table, OPTIONAL + 112 + 32)
}

/// What `signed` says of `image`, which it is to refuse as no image.
fn refused_as(image: &[u8]) -> String {
    match atomos_image::authenticode::signed(image) {
        Err(atomos_image::authenticode::Error::NotAnImage(why)) => why,
        other => panic!("refused as no image: {other:?}"),
    }
}

/// Verifies: REQ-SIGN-200. Technique: boundary. Oracle: specification.
/// A certificate table whose directory entry says it runs a byte past the
/// file's end, or stops a byte short of it, is refused: the table is what
/// follows the image (the PE format's "The Attribute Certificate Table
/// (Image Only)"); the one that ends the file is read.
#[test]
fn a_certificate_table_that_is_not_the_file_s_end_is_refused() {
    let (whole, _, entry) = signed_with(b"a SignedData");
    atomos_image::authenticode::signed(&whole).expect("the file's end");
    for size in [get32(&whole, entry + 4) + 1, get32(&whole, entry + 4) - 1] {
        let mut other = whole.clone();
        put32(&mut other, entry + 4, size);
        let why = refused_as(&other);
        assert!(why.contains("not the file's end"), "{size}: {why}");
    }
}

/// Verifies: REQ-SIGN-200. Technique: boundary. Oracle: specification.
/// A certificate table four bytes off the quadword the PE format aligns it
/// to ("a set of contiguous, quadword-aligned attribute certificate
/// entries"), though it ends the file, is refused.
#[test]
fn a_certificate_table_not_aligned_to_eight_bytes_is_refused() {
    let (whole, table, entry) = signed_with(b"a SignedData");
    let mut other = whole.clone();
    put32(&mut other, entry, u32::try_from(table + 4).expect("small"));
    put32(
        &mut other,
        entry + 4,
        u32::try_from(whole.len() - table - 4).expect("small"),
    );
    let why = refused_as(&other);
    assert!(why.contains("not aligned to eight bytes"), "{why}");
}

/// Verifies: REQ-SIGN-200. Technique: partition. Oracle: specification.
/// A certificate table that begins inside the headers -- eight bytes in,
/// in the DOS header, holding a `WIN_CERTIFICATE` of revision 2.0 and of
/// `SignedData`, and running to the file's end -- is refused, rather than
/// the image before it cut short of its own directory entry.
#[test]
fn a_certificate_table_inside_the_headers_is_refused_rather_than_cut_into() {
    let (mut whole, _, entry) = signed_with(b"a SignedData");
    put32(&mut whole, 8, 8);
    put16(&mut whole, 12, 0x0200);
    put16(&mut whole, 14, 0x0002);
    put32(&mut whole, entry, 8);
    let size = u32::try_from(whole.len() - 8).expect("small");
    put32(&mut whole, entry + 4, size);
    let why = refused_as(&whole);
    assert!(why.contains("begins inside the image's headers"), "{why}");
}

/// Verifies: REQ-SIGN-200. Technique: boundary. Oracle: specification.
/// A `WIN_CERTIFICATE` whose `dwLength` is shorter than its own eight
/// bytes, or longer than the table, holds no `SignedData`; one as long as
/// the table holds all of it.
#[test]
fn a_certificate_whose_length_is_outside_its_table_holds_no_signed_data() {
    // Twelve bytes, eight of header: a length of 20, padded to 24.
    let (whole, table, entry) = signed_with(b"a SignedData");
    let size = get32(&whole, entry + 4);
    for length in [7, size + 1] {
        let mut other = whole.clone();
        put32(&mut other, table, length);
        let why = refused_as(&other);
        assert!(why.contains("no PKCS #7 SignedData"), "{length}: {why}");
    }
    let mut padded = whole.clone();
    put32(&mut padded, table, size);
    let (_, found) = atomos_image::authenticode::signed(&padded).expect("signed");
    assert_eq!(found.len(), size as usize - 8, "the padding with it");
}

/// Verifies: REQ-SIGN-200. Technique: boundary. Oracle: specification.
/// The bytes that pad a `WIN_CERTIFICATE` to eight are zeros (the PE
/// format: "padded with zeros, from the end of bCertificate to the next
/// quadword boundary"): an image with any one of its four other than zero
/// is refused, as Windows' `EnableCertPaddingCheck` refuses it
/// (CVE-2013-3900), for the signature covers none of them; with all four
/// zero it is read.
#[test]
fn a_certificate_padded_with_other_bytes_than_zeros_is_refused() {
    let (whole, table, entry) = signed_with(b"a SignedData");
    assert_eq!(
        (get32(&whole, table), get32(&whole, entry + 4)),
        (20, 24),
        "a length of 20, padded to 24"
    );
    atomos_image::authenticode::signed(&whole).expect("padded with zeros");
    for at in table + 20..table + 24 {
        let mut other = whole.clone();
        other[at] = 0x01;
        let why = refused_as(&other);
        assert!(why.contains("other bytes than zeros"), "{at}: {why}");
    }
}

/// Verifies: REQ-SIGN-200. Technique: partition. Oracle: specification.
/// Bytes after the one certificate inside its table -- a second
/// `WIN_CERTIFICATE` of `SignedData`, the table's size grown to hold it, as
/// a second signer's tool appends one -- are refused: the image is signed
/// once, whole, and its signature covers none of them.
#[test]
fn bytes_after_the_certificate_inside_its_table_are_refused() {
    let (mut whole, _, entry) = signed_with(b"a SignedData");
    whole.extend_from_slice(&20_u32.to_le_bytes());
    whole.extend_from_slice(&0x0200_u16.to_le_bytes());
    whole.extend_from_slice(&0x0002_u16.to_le_bytes());
    whole.extend_from_slice(b"another one\0\0\0\0\0");
    put32(&mut whole, entry + 4, 48);
    let why = refused_as(&whole);
    assert!(
        why.contains("more or less than its one certificate"),
        "{why}"
    );
}

/// Verifies: REQ-SIGN-200. Technique: boundary. Oracle: specification.
/// A table whose size is its certificate's `dwLength` rounded up to eight
/// is read (the tests above); one a quadword larger, of zeros alone, and
/// one of the `dwLength` unrounded, the file ending there, are refused:
/// the format sums the entries' lengths, each "rounded up to an 8-byte
/// multiple", to the table's size.
#[test]
fn a_table_other_than_its_certificate_rounded_to_eight_bytes_is_refused() {
    let (whole, _, entry) = signed_with(b"a SignedData");
    let mut larger = whole.clone();
    larger.extend_from_slice(&[0; 8]);
    put32(&mut larger, entry + 4, 32);
    let mut unrounded = whole.clone();
    unrounded.truncate(whole.len() - 4);
    put32(&mut unrounded, entry + 4, 20);
    for (case, image) in [("larger", larger), ("unrounded", unrounded)] {
        let why = refused_as(&image);
        assert!(
            why.contains("more or less than its one certificate"),
            "{case}: {why}"
        );
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-200. Technique: property. Oracle: invariant.
    /// Whatever is changed in a signed image's certificate table -- its
    /// `dwLength`, any of its bytes, bytes added after it with the table's
    /// size grown to hold them -- an image the reader takes has no byte
    /// that is not accounted for: signed again from what it was read apart
    /// into, the image it covers and the signature, it is the same file but
    /// for its checksum, which no signature covers and the writer makes
    /// right.
    #[test]
    fn a_signed_image_read_apart_is_the_file_its_parts_sign_again(
        signature in proptest::collection::vec(proptest::num::u8::ANY, 0..24),
        length in proptest::option::weighted(0.25, 0_u32..64),
        changes in proptest::collection::vec((0_usize..64, proptest::num::u8::ANY), 0..3),
        added in proptest::option::weighted(
            0.25,
            proptest::collection::vec(proptest::num::u8::ANY, 1..12),
        ),
    ) {
        let (mut image, table, entry) = signed_with(&signature);
        if let Some(length) = length {
            put32(&mut image, table, length);
        }
        image.extend_from_slice(&added.unwrap_or_default());
        let size = u32::try_from(image.len() - table).expect("small");
        put32(&mut image, entry + 4, size);
        for (at, value) in changes {
            let at = table + at % (image.len() - table);
            image[at] = value;
        }
        if let Ok((apart, found)) = atomos_image::authenticode::signed(&image) {
            let again = apart.signed(found).expect("no larger than it was");
            let checksum = OPTIONAL + 64;
            proptest::prop_assert_eq!(again.len(), image.len());
            proptest::prop_assert_eq!(&again[..checksum], &image[..checksum]);
            proptest::prop_assert_eq!(&again[checksum + 4..], &image[checksum + 4..]);
        }
    }
}

// --- what the stub will measure (decision 0065) -------------------------

/// `pcr` extended with `event`, as a TPM extends the SHA-256 bank.
fn extended(pcr: [u8; 32], event: &[u8]) -> [u8; 32] {
    let mut hasher = atomos_cryptography::digest::Hashing::standard(
        atomos_cryptography::digest::Standard::TpmExtend,
    );
    hasher.update(&pcr);
    hasher.update(&atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::TcgPcClientEvent,
        event,
    ));
    hasher.finish()
}

/// The magic Debian's systemd-boot-efi 257.13 stub carries in `.sdmagic`.
const DEBIAN_MAGIC: &[u8] = b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####";

/// A stub whose sections are `sections`, each named, holding its data, and
/// loaded as the size given.
fn stub_holding(sections: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut stub = Stub::new(u16::try_from(sections.len()).expect("few"), 67).bytes;
    for (index, (word, data, loaded)) in sections.iter().enumerate() {
        let entry = SECTION_TABLE + index * 40;
        let mut name = [0u8; 8];
        name[..word.len()].copy_from_slice(word.as_bytes());
        stub[entry..entry + 8].copy_from_slice(&name);
        put32(&mut stub, entry + 8, *loaded);
        let at = get32(&stub, entry + 20) as usize;
        stub[at..at + data.len()].copy_from_slice(data);
    }
    stub
}

/// A stub of systemd 257's that says so, its own `.sbat` holding `sbat`,
/// loaded as `loaded` bytes.
fn stub_with(sbat: &[u8], loaded: u32) -> Vec<u8> {
    stub_holding(&[(".sdmagic", DEBIAN_MAGIC, 51), (".sbat", sbat, loaded)])
}

/// Verifies: REQ-BOOT-117, REQ-BOOT-262. Technique: partition. Oracle: specification.
#[test]
fn pcr_11_is_every_section_the_stub_knows_in_its_order_the_stub_s_own_among_them() {
    // The stub's `.sbat` is measured, its `.sdmagic` is not; the UKI's own
    // in the stub's order, whatever order the file has them in; `.pcrsig`
    // and what the stub does not know -- the claims -- never.
    let stub = stub_with(b"sbat,1,SBAT\n", 12);
    let image = assemble(
        &stub,
        &[
            Payload {
                section: Section::Claims,
                data: b"the claims",
            },
            Payload {
                section: Section::PcrSignature,
                data: b"{}",
            },
            Payload {
                section: Section::Cmdline,
                data: b"quiet",
            },
            Payload {
                section: Section::PcrPublicKey,
                data: b"a key",
            },
            Payload {
                section: Section::Linux,
                data: b"a kernel",
            },
            Payload {
                section: Section::Initrd,
                data: b"an archive",
            },
        ],
    )
    .expect("an image");
    let mut expected = [0u8; 32];
    for (word, data) in [
        (".linux", b"a kernel".as_slice()),
        (".cmdline", b"quiet"),
        (".initrd", b"an archive"),
        (".sbat", b"sbat,1,SBAT\n"),
        (".pcrpkey", b"a key"),
    ] {
        expected = extended(expected, format!("{word}\0").as_bytes());
        expected = extended(expected, data);
    }
    assert_eq!(
        pcr::measured(&image, pcr::SYSTEM_PROFILE).expect("measured"),
        expected
    );
    // The signature is not measured, so the image signed and unsigned
    // measure the same.
    let unsigned = assemble(
        &stub,
        &[
            Payload {
                section: Section::Claims,
                data: b"other claims",
            },
            Payload {
                section: Section::Cmdline,
                data: b"quiet",
            },
            Payload {
                section: Section::PcrPublicKey,
                data: b"a key",
            },
            Payload {
                section: Section::Linux,
                data: b"a kernel",
            },
            Payload {
                section: Section::Initrd,
                data: b"an archive",
            },
        ],
    )
    .expect("an image");
    assert_eq!(
        pcr::measured(&unsigned, pcr::SYSTEM_PROFILE).expect("measured"),
        expected
    );
    // And the policy signed is the policy of PCR 11 then, and in the
    // `ready` phase the policy of it with `sysinit` and `ready` measured.
    assert_eq!(
        pcr::policy_of(&image, pcr::Phase::Moment).expect("measured"),
        pcr::policy(&expected)
    );
    assert_eq!(
        pcr::policy_of(&image, pcr::Phase::Ready).expect("measured"),
        pcr::policy(&pcr::after(&expected, &pcr::READY_PATH))
    );
}

#[test]
fn a_section_empty_loaded_is_passed_over_as_the_stub_passes_it_over() {
    // systemd 257's `PE_SECTION_VECTOR_IS_SET` is a size loaded that is not
    // nought: a `.splash` of nought bytes loaded, whatever the file holds of
    // it, is measured as no section -- name and all.
    let with_an_empty_splash = stub_holding(&[
        (".sdmagic", DEBIAN_MAGIC, 51),
        (".splash", b"a picture", 0),
        (".sbat", b"sbat,1\n", 7),
    ]);
    let without = stub_with(b"sbat,1\n", 7);
    let kernel = [Payload {
        section: Section::Linux,
        data: b"a kernel",
    }];
    assert_eq!(
        pcr::measured(
            &assemble(&with_an_empty_splash, &kernel).expect("an image"),
            pcr::SYSTEM_PROFILE
        )
        .expect("measured"),
        pcr::measured(
            &assemble(&without, &kernel).expect("an image"),
            pcr::SYSTEM_PROFILE
        )
        .expect("measured"),
    );
    // Loaded as a byte, it is measured.
    let with_a_splash = stub_holding(&[
        (".sdmagic", DEBIAN_MAGIC, 51),
        (".splash", b"a picture", 1),
        (".sbat", b"sbat,1\n", 7),
    ]);
    assert_ne!(
        pcr::measured(
            &assemble(&with_a_splash, &kernel).expect("an image"),
            pcr::SYSTEM_PROFILE
        )
        .expect("measured"),
        pcr::measured(
            &assemble(&without, &kernel).expect("an image"),
            pcr::SYSTEM_PROFILE
        )
        .expect("measured"),
    );
}

#[test]
fn a_stub_of_another_systemd_or_of_none_is_refused_naming_what_it_is() {
    // Another release measures other sections -- 258 adds `.efifw` -- and a
    // policy signed for the wrong ones opens nothing.
    let kernel = [Payload {
        section: Section::Linux,
        data: b"a kernel",
    }];
    let refused = |stub: &[u8]| match pcr::measured(
        &assemble(stub, &kernel).expect("an image"),
        pcr::SYSTEM_PROFILE,
    ) {
        Err(error @ pcr::Error::Stub { .. }) => error.to_string(),
        other => panic!("measured: {other:?}"),
    };
    let said = refused(&stub_holding(&[(
        ".sdmagic",
        b"#### LoaderInfo: systemd-stub 258.1-1 ####",
        41,
    )]));
    assert!(
        said.contains("systemd-stub 258.1-1") && said.contains("systemd 257's"),
        "{said}"
    );
    let said = refused(&stub_holding(&[(".sbat", b"sbat,1\n", 7)]));
    assert!(said.contains("carries no .sdmagic"), "{said}");
    let said = refused(&stub_holding(&[(
        ".sdmagic",
        b"#### LoaderInfo: systemd-boot 257.13 ####",
        41,
    )]));
    assert!(said.contains("names no systemd-stub"), "{said}");
}

/// Verifies: REQ-BOOT-256. Technique: partition -- a stub naming Debian's
/// release of systemd 257, upstream's 263 and a release candidate of 261,
/// a stub naming another program, one with no `.sdmagic`, and a UKI laid
/// out on Debian's stub; and a file that is no PE image. Oracle: the
/// stub's own `.sdmagic`, `#### LoaderInfo: systemd-stub <version> ####`
/// (src/boot/meson.build of systemd), the release its number before the
/// first character that is no digit.
#[test]
fn a_stub_s_release_is_the_number_its_own_magic_names() {
    for (magic, release) in [
        (DEBIAN_MAGIC, Some(257)),
        (
            b"#### LoaderInfo: systemd-stub 263 ####".as_slice(),
            Some(263),
        ),
        (b"#### LoaderInfo: systemd-stub 261~rc2 ####", Some(261)),
        (b"#### LoaderInfo: systemd-boot 263 ####", None),
        (b"#### LoaderInfo: systemd-stub v263 ####", None),
    ] {
        let loaded = u32::try_from(magic.len()).expect("short");
        assert_eq!(
            pcr::stub_release(&stub_holding(&[(".sdmagic", magic, loaded)])).expect("a stub"),
            release,
            "{}",
            String::from_utf8_lossy(magic)
        );
    }
    assert_eq!(
        pcr::stub_release(&stub_holding(&[(".sbat", b"sbat,1\n", 7)])).expect("a stub"),
        None
    );
    let kernel = [Payload {
        section: Section::Linux,
        data: b"a kernel",
    }];
    let image = assemble(&stub_with(b"sbat,1\n", 7), &kernel).expect("an image");
    assert_eq!(pcr::stub_release(&image).expect("a UKI"), Some(257));
    assert!(matches!(
        pcr::stub_release(b"no PE image"),
        Err(atomos_boot_disk::uki::Error::Unreadable(_))
    ));
}

#[test]
fn a_measured_section_larger_loaded_than_stored_is_refused_naming_it() {
    // The stub would measure noughts the file does not hold: no image of
    // atomos's has such a section, and none is signed as if it had not.
    let stub = stub_with(b"sbat", 600);
    let image = assemble(
        &stub,
        &[Payload {
            section: Section::Linux,
            data: b"a kernel",
        }],
    )
    .expect("an image");
    let Err(pcr::Error::Padded {
        word,
        loaded,
        stored,
    }) = pcr::measured(&image, pcr::SYSTEM_PROFILE)
    else {
        panic!("measured");
    };
    assert_eq!((word, loaded, stored), (".sbat", 600, 512));
    let said = pcr::measured(&image, pcr::SYSTEM_PROFILE)
        .expect_err("refused")
        .to_string();
    assert!(said.contains(".sbat") && said.contains("600"), "{said}");
}

#[test]
fn what_is_no_image_is_not_measured() {
    for bytes in [b"".as_slice(), b"#!/bin/sh\n", b"MZ"] {
        assert!(matches!(
            pcr::measured(bytes, pcr::SYSTEM_PROFILE),
            Err(pcr::Error::Uki(Error::Unreadable(_)))
        ));
        assert!(pcr::policy_of(bytes, pcr::Phase::Moment).is_err());
        assert!(pcr::policy_of(bytes, pcr::Phase::Ready).is_err());
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the bytes, what the stub would measure of them is worked
    /// out or refused, never a panic: the section table is read as anyone's.
    #[test]
    fn any_bytes_are_measured_or_refused(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
        let _ = pcr::policy_of(&bytes, pcr::Phase::Moment);
    }

    /// A UKI's section table cut short anywhere is measured or refused.
    #[test]
    fn an_image_cut_short_is_measured_or_refused(cut in 0usize..4096) {
        let stub = stub_with(b"sbat,1\n", 7);
        let image = assemble(
            &stub,
            &[Payload {
                section: Section::Linux,
                data: b"a kernel",
            }],
        )
        .expect("an image");
        let _ = pcr::measured(&image[..cut.min(image.len())], pcr::SYSTEM_PROFILE);
    }
}

// --- profiles (systemd 257's multi-profile UKI; roadmap M8.24) -------------

/// The base of a profiled image: the payloads a build lays out, the
/// initramfs last.
fn base<'a>() -> Vec<Payload<'a>> {
    vec![
        Payload {
            section: Section::OsRelease,
            data: b"ID=atomos\n",
        },
        Payload {
            section: Section::Cmdline,
            data: b"quiet",
        },
        Payload {
            section: Section::PcrPublicKey,
            data: b"a key",
        },
        Payload {
            section: Section::Linux,
            data: b"a kernel",
        },
    ]
}

/// `profiles` laid out after the base and its initramfs, on `stub`.
fn profiled(stub: &[u8], profiles: &[Profile<'_>]) -> Result<Vec<u8>, Error> {
    let (mut image, open) = open(stub, &base(), Section::Initrd, profiles)?;
    image.extend_from_slice(b"an archive");
    open.close(image)
}

/// The names of `image`'s sections in its table's order.
fn names(image: &[u8]) -> Vec<String> {
    (0..usize::from(get16(image, COFF + 2)))
        .map(|index| {
            let entry = SECTION_TABLE + index * 40;
            String::from_utf8_lossy(&image[entry..entry + 8])
                .trim_end_matches('\0')
                .to_owned()
        })
        .collect()
}

/// The system's profile, carrying the signature, and Setup's, its command
/// line, as every image of a build's carries them.
const SIGNED: &[Payload<'static>] = &[Payload {
    section: Section::PcrSignature,
    data: b"{\"sha256\":[]}",
}];
const SETUP: &[Payload<'static>] = &[Payload {
    section: Section::Cmdline,
    data: b"quiet systemd.unit=atomos-setup.target",
}];

fn system_and_setup() -> [Profile<'static>; 2] {
    [
        Profile {
            metadata: b"ID=system\n",
            sections: SIGNED,
        },
        Profile {
            metadata: b"ID=setup\nTITLE=atomos Setup\n",
            sections: SETUP,
        },
    ]
}

#[test]
fn profiles_follow_the_base_each_its_profile_then_its_own_sections() {
    let stub = stub_with(b"sbat,1,SBAT\n", 12);
    let image = profiled(&stub, &system_and_setup()).expect("an image");
    // The base -- the stub's own, the build's, the initramfs -- before the
    // first `.profile`, as the stub reads the base.
    assert_eq!(
        names(&image),
        [
            ".sdmagic", ".sbat", ".osrel", ".cmdline", ".pcrpkey", ".linux", ".initrd", ".profile",
            ".pcrsig", ".profile", ".cmdline"
        ]
    );
    assert_eq!(profiles(&image).expect("read"), 2);
    // Each profile sees its own sections and the base's others.
    assert_eq!(
        carried(&image, Section::Cmdline).expect("the base's"),
        b"quiet"
    );
    assert_eq!(
        carried_in(&image, Section::Cmdline, 1).expect("Setup's"),
        b"quiet systemd.unit=atomos-setup.target"
    );
    assert_eq!(
        carried_in(&image, Section::Profile, 1).expect("Setup's"),
        b"ID=setup\nTITLE=atomos Setup\n"
    );
    assert_eq!(
        carried(&image, Section::Profile).expect("the system's"),
        b"ID=system\n"
    );
    assert_eq!(
        carried_in(&image, Section::Linux, 1).expect("the base's"),
        b"a kernel"
    );
    // The signature is the system's alone: Setup is handed none.
    assert_eq!(
        carried(&image, Section::PcrSignature).expect("the system's"),
        b"{\"sha256\":[]}"
    );
    assert!(matches!(
        carried_in(&image, Section::PcrSignature, 1),
        Err(Error::Missing(".pcrsig"))
    ));
    // A profile the image does not carry, said with how many it does.
    let error = carried_in(&image, Section::Cmdline, 2).expect_err("two profiles");
    assert!(matches!(
        error,
        Error::NoProfile {
            asked: 2,
            carried: 2
        }
    ));
    assert_eq!(
        atomos_error::said(&error),
        "uki: the image carries no profile 2, counted from nought; it carries 2 in all"
    );
}

#[test]
fn an_image_without_profiles_is_its_base_alone_profile_nought() {
    let stub = stub_with(b"sbat,1,SBAT\n", 12);
    let image = profiled(&stub, &[]).expect("an image");
    assert_eq!(profiles(&image).expect("read"), 1);
    assert_eq!(
        carried_in(&image, Section::Cmdline, 0).expect("the base's"),
        b"quiet"
    );
    assert!(matches!(
        carried_in(&image, Section::Cmdline, 1),
        Err(Error::NoProfile {
            asked: 1,
            carried: 1
        })
    ));
    assert!(matches!(profiles(b"MZ"), Err(Error::Unreadable(_))));
}

#[test]
fn a_profile_is_given_whole_and_each_section_once_within_it() {
    let stub = Stub::new(3, 67);
    let refused = |payloads: &[Payload<'_>], last: Section, profiles: &[Profile<'_>]| {
        open(&stub.bytes, payloads, last, profiles).expect_err("refused")
    };
    let profile = |sections| Profile {
        metadata: b"ID=x\n",
        sections,
    };
    let lone = [Payload {
        section: Section::Profile,
        data: b"ID=x\n",
    }];
    // `.profile` as a payload of the base, as its last, or within a profile.
    for error in [
        refused(&lone, Section::Initrd, &[]),
        refused(&[], Section::Profile, &[]),
        refused(&[], Section::Initrd, &[profile(&lone)]),
    ] {
        let said = atomos_error::said(&error);
        assert!(matches!(error, Error::Misplaced), "{said}");
        assert!(said.contains("given whole"), "{said}");
    }
    // A section twice within one profile.
    let twice = [
        Payload {
            section: Section::Cmdline,
            data: b"a",
        },
        Payload {
            section: Section::Cmdline,
            data: b"b",
        },
    ];
    assert!(matches!(
        refused(&[], Section::Initrd, &[profile(&twice)]),
        Error::Duplicate(".cmdline")
    ));
    // The same section in the base and in a profile, and in two profiles,
    // is what a profile is for.
    let own = [Payload {
        section: Section::Cmdline,
        data: b"b",
    }];
    let profiles = [profile(&own), profile(&own)];
    let (mut image, opened) = open(&stub.bytes, &base(), Section::Initrd, &profiles)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    image.extend_from_slice(b"an archive");
    let image = opened.close(image).expect("closed");
    assert_eq!(
        carried_in(&image, Section::Cmdline, 1).expect("its own"),
        b"b"
    );
}

/// Verifies: REQ-BOOT-256. Technique: partition, with its breaker -- a
/// `.profile` of `ID=` alone, of `ID=` and `TITLE=`, of nothing, and of a
/// comment or an empty line, which say nothing; one
/// that names a `TOFU=` token, the first or the second profile; one with a
/// key the stub knows besides, `NAME=`; and a line with no `=`. Oracle:
/// systemd 263's stub (src/boot/tofu.c@v263: a `.profile`'s `TOFU=` has it
/// trust unsigned add-ons on first use) and the UKI specification's
/// `.profile`, of which atomos writes `ID=` and `TITLE=` alone: the writer
/// lays the first three and refuses the rest, naming the profile and the
/// key.
#[test]
fn a_profile_says_its_id_and_title_alone_and_a_tofu_token_is_refused() {
    let stub = Stub::new(3, 67);
    let opened = |metadata: [&[u8]; 2]| {
        let profiles = metadata.map(|metadata| Profile {
            metadata,
            sections: &[],
        });
        open(&stub.bytes, &base(), Section::Initrd, &profiles).map(|_| ())
    };
    for laid in [
        [b"ID=system\n".as_slice(), b"ID=setup\nTITLE=atomos Setup\n"],
        [b"ID=system".as_slice(), b""],
        [b"# says nothing of itself\n".as_slice(), b"ID=setup\n\n"],
    ] {
        assert!(opened(laid).is_ok(), "{laid:?}");
    }
    for (refused, profile, key) in [
        (
            [b"ID=system\nTOFU=0123abcd\n".as_slice(), b"ID=setup\n"],
            0,
            "TOFU=",
        ),
        (
            [b"ID=system\n".as_slice(), b"TOFU=0123abcd\nID=setup\n"],
            1,
            "TOFU=",
        ),
        (
            [b"ID=system\n".as_slice(), b"ID=setup\nNAME=x\n"],
            1,
            "NAME=",
        ),
        (
            [b"ID=system\n".as_slice(), b"ID=setup\nloose\n"],
            1,
            "loose",
        ),
    ] {
        let error = opened(refused).expect_err("refused");
        let said = atomos_error::said(&error);
        assert!(
            matches!(&error, Error::ProfileSays { profile: p, key: k } if *p == profile && k == key),
            "{said}"
        );
        assert!(
            said.starts_with(&format!("uki: profile {profile}'s .profile says {key}, ")),
            "{said}"
        );
    }
}

#[test]
fn every_profile_s_section_needs_room_in_the_stub_s_headers() {
    // Three entries' room: the stub's three, none left -- and with 67 the
    // base and two profiles fit.
    let full = Stub::new(3, 3);
    let Err(Error::NoHeaderRoom { wanted, .. }) = profiled(&full.bytes, &system_and_setup()) else {
        panic!("no room");
    };
    // The base's four and the initramfs, each profile's `.profile` and its
    // one section.
    assert_eq!(wanted, 5 + 4);
}

#[test]
fn a_profile_s_bytes_count_against_the_image_s_size() {
    // Declared: a profile's description and its sections are bytes of the
    // image as the base's are.
    let stub = Stub::new(3, 67);
    let large = vec![0u8; usize::try_from(MAX_IMAGE_SIZE).expect("small") / 2 + 1];
    let sections = [Payload {
        section: Section::Cmdline,
        data: &large,
    }];
    let profiles = [
        Profile {
            metadata: b"ID=a\n",
            sections: &sections,
        },
        Profile {
            metadata: b"ID=b\n",
            sections: &sections,
        },
    ];
    assert!(matches!(
        open(&stub.bytes, &[], Section::Initrd, &profiles),
        Err(Error::TooLarge { .. })
    ));
}

#[test]
fn a_profiled_image_gives_back_its_stub_and_is_made_again_the_same() {
    let stub = Stub::new(3, 67);
    let image = profiled(&stub.bytes, &system_and_setup()).expect("an image");
    let recovered = stub_of(&image).expect("its stub");
    assert_eq!(recovered, stub.bytes);
    assert_eq!(
        profiled(&recovered, &system_and_setup()).expect("made again"),
        image
    );
}

#[test]
fn each_profile_measures_its_own_pcr_11_the_base_s_others_with_it() {
    // systemd 257's stub, started in a profile: every section it measures
    // in its order -- the profile's own where it carries one, its
    // `.profile` among them, the base's for the rest -- and `.pcrsig`
    // never. So Setup's PCR 11 is no value the system's policy signed.
    let stub = stub_with(b"sbat,1,SBAT\n", 12);
    let image = profiled(&stub, &system_and_setup()).expect("an image");
    let measured = |cmdline: &[u8], profile: &[u8]| {
        let mut expected = [0u8; 32];
        for (word, data) in [
            (".linux", b"a kernel".as_slice()),
            (".osrel", b"ID=atomos\n"),
            (".cmdline", cmdline),
            (".initrd", b"an archive"),
            (".sbat", b"sbat,1,SBAT\n"),
            (".pcrpkey", b"a key"),
            (".profile", profile),
        ] {
            expected = extended(expected, format!("{word}\0").as_bytes());
            expected = extended(expected, data);
        }
        expected
    };
    let system = pcr::measured(&image, pcr::SYSTEM_PROFILE).expect("measured");
    let setup = pcr::measured(&image, pcr::SETUP_PROFILE).expect("measured");
    assert_eq!(system, measured(b"quiet", b"ID=system\n"));
    assert_eq!(
        setup,
        measured(
            b"quiet systemd.unit=atomos-setup.target",
            b"ID=setup\nTITLE=atomos Setup\n"
        )
    );
    assert_ne!(system, setup);
    // The policy is the system's, whatever profiles the image carries.
    assert_eq!(
        pcr::policy_of(&image, pcr::Phase::Moment).expect("measured"),
        pcr::policy(&system)
    );
    // A profile the image does not carry is measured by nobody.
    assert!(matches!(
        pcr::measured(&image, 2),
        Err(pcr::Error::Uki(Error::NoProfile { asked: 2, .. }))
    ));
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_profile_sees_its_own_line_and_measures_apart_from_any_other(
        lines in proptest::collection::vec("[a-z=._ ]{1,24}", 1..5),
    ) {
        // Any number of profiles, each with a command line of its own: each
        // sees its own, the base's kernel, and a PCR 11 another profile has
        // only where its line and description are the other's.
        let stub = stub_with(b"sbat,1,SBAT\n", 12);
        let metadata: Vec<String> = (0..lines.len()).map(|n| format!("ID=p{n}\n")).collect();
        let sections: Vec<[Payload<'_>; 1]> = lines
            .iter()
            .map(|line| [Payload { section: Section::Cmdline, data: line.as_bytes() }])
            .collect();
        let given: Vec<Profile<'_>> = metadata
            .iter()
            .zip(&sections)
            .map(|(metadata, sections)| Profile {
                metadata: metadata.as_bytes(),
                sections,
            })
            .collect();
        let image = profiled(&stub, &given).expect("an image");
        proptest::prop_assert_eq!(
            profiles(&image).expect("read"),
            u32::try_from(lines.len()).expect("few")
        );
        let mut seen = std::collections::BTreeSet::new();
        for (number, line) in lines.iter().enumerate() {
            let number = u32::try_from(number).expect("few");
            proptest::prop_assert_eq!(
                carried_in(&image, Section::Cmdline, number).expect("its own"),
                line.as_bytes()
            );
            proptest::prop_assert_eq!(
                carried_in(&image, Section::Linux, number).expect("the base's"),
                b"a kernel"
            );
            proptest::prop_assert!(seen.insert(pcr::measured(&image, number).expect("measured")));
        }
    }
}

/// `image` as [`atomos_boot_disk::uki::menu_part`] reads it, a part at a time:
/// the part, and how many bytes were asked for.
fn read_for_the_menu(image: &[u8]) -> (Vec<u8>, usize) {
    let mut asked = 0;
    let length = u64::try_from(image.len()).expect("a length");
    let part = atomos_boot_disk::uki::menu_part(length, |at, into: &mut [u8]| {
        let at = usize::try_from(at).expect("an offset");
        asked += into.len();
        into.copy_from_slice(&image[at..at + into.len()]);
        Ok::<(), std::convert::Infallible>(())
    });
    (part.expect("read"), asked)
}

/// A UKI of `release` whose stub's PE header is where `pe` says -- past
/// the first page, where the headers of a UKI are read first -- and whose
/// kernel, `.linux`, is `kernel`.
fn a_uki_headed_at(pe: usize, release: &str, kernel: &[u8]) -> Vec<u8> {
    let headers = (pe + 1024).next_multiple_of(512);
    let mut stub = vec![0u8; headers];
    stub[0..2].copy_from_slice(b"MZ");
    stub[0x3C..0x40].copy_from_slice(&u32::try_from(pe).expect("an offset").to_le_bytes());
    stub[pe..pe + 4].copy_from_slice(b"PE\0\0");
    stub[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    stub[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes());
    stub[pe + 24..pe + 26].copy_from_slice(&0x20Bu16.to_le_bytes());
    stub[pe + 56..pe + 60].copy_from_slice(&4096u32.to_le_bytes());
    stub[pe + 60..pe + 64].copy_from_slice(&512u32.to_le_bytes());
    stub[pe + 84..pe + 88].copy_from_slice(&u32::try_from(headers).expect("a size").to_le_bytes());
    let payloads = [
        Payload {
            section: Section::OsRelease,
            data: release.as_bytes(),
        },
        Payload {
            section: Section::Linux,
            data: kernel,
        },
    ];
    let (image, open) = atomos_boot_disk::uki::open(&stub, &payloads, Section::Cmdline, &[])
        .expect("a stub with room");
    open.close(image).expect("closed")
}

/// Verifies: REQ-BOOT-216. Technique: metamorphic. Oracle: relation.
#[test]
fn what_the_menu_reads_of_a_uki_alone_makes_the_entries_the_whole_uki_makes() {
    // Roadmap M9.84, the review's finding 6: a disk's UKIs are read for the
    // menu without being held whole -- their headers, section tables,
    // `.osrel`s and `.profile`s alone -- and make the same entries.
    use atomos_image::boot_entries::of_uki;
    use atomos_testkit::uki::{profiled, release_of, sectioned};
    let release = release_of("20261227t0800z");
    let kernel = vec![7u8; 1 << 20];
    let linux = [Payload {
        section: Section::Linux,
        data: &kernel,
    }];
    let large = sectioned(&release, &linux, (Section::Initrd, &kernel));
    let profiles = profiled(
        &release,
        "line",
        &[
            ("ID=system\n", None),
            (
                "ID=setup\nTITLE=atomos Setup\n",
                Some("NAME=setup\nID=atomos\n"),
            ),
        ],
    );
    let far = a_uki_headed_at(4088, &release, &kernel);
    for (image, most) in [(&large, 8192), (&profiles, 8192), (&far, 16_384)] {
        let (part, asked) = read_for_the_menu(image);
        let whole = of_uki("atomos_20261227t0800z.efi", image);
        assert_ne!(whole, []);
        assert_eq!(of_uki("atomos_20261227t0800z.efi", &part), whole);
        assert!(asked <= most, "{asked} bytes asked of {}", image.len());
    }
    // An `.osrel` the file holds less of than its table says: no entry, as
    // of the whole file.
    let mut cut = large.clone();
    let pointer = 128 + 24 + 240 + 20;
    cut[pointer..pointer + 4]
        .copy_from_slice(&u32::try_from(large.len()).expect("a size").to_le_bytes());
    let (part, _) = read_for_the_menu(&cut);
    assert_eq!(of_uki("atomos_1.efi", &cut), []);
    assert_eq!(of_uki("atomos_1.efi", &part), []);
    // Every other section: held as holding nothing where the file holds it
    // whole, the initrd's size in the file and where it is nought; pointed
    // past the end where it does not, the kernel's, so that the part is no
    // UKI the menu reads, as the whole file is none.
    let table = 128 + 24 + 240;
    let count = usize::from(u16::from_le_bytes([large[128 + 6], large[128 + 7]]));
    let entry_of = |section: Section| {
        (0..count)
            .map(|index| table + index * 40)
            .find(|entry| large[*entry..*entry + 8].starts_with(section.word().as_bytes()))
            .expect("in the table")
    };
    let word = |image: &[u8], at: usize| {
        u32::from_le_bytes(image[at..at + 4].try_into().expect("four bytes"))
    };
    let (initrd, linux) = (entry_of(Section::Initrd), entry_of(Section::Linux));
    let (part, _) = read_for_the_menu(&large);
    assert_eq!((word(&part, initrd + 16), word(&part, initrd + 20)), (0, 0));
    let mut cut = large.clone();
    cut[linux + 20..linux + 24]
        .copy_from_slice(&u32::try_from(large.len()).expect("a size").to_le_bytes());
    let (part, _) = read_for_the_menu(&cut);
    assert_eq!(word(&part, linux + 20), u32::MAX);
    assert_eq!(of_uki("atomos_1.efi", &cut), []);
    assert_eq!(of_uki("atomos_1.efi", &part), []);
    // A file cut short in its section table: the whole of it, as it is no
    // PE image.
    let short = &large[..table + 40 + 10];
    assert_eq!(read_for_the_menu(short), (short.to_vec(), short.len()));
    assert_eq!(of_uki("atomos_1.efi", short), []);
    // No PE image: as much of its start as is read first, or the whole of a
    // shorter one -- a header that points past the file read to its end.
    let mut pointing_past = vec![0u8; 5000];
    pointing_past[0..2].copy_from_slice(b"MZ");
    pointing_past[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert_eq!(
        read_for_the_menu(&pointing_past),
        (pointing_past.clone(), 5000)
    );
    assert_eq!(read_for_the_menu(b"not a UKI"), (b"not a UKI".to_vec(), 9));
}

// --- the seeds of `read_uki` (C-FUZZ-2) -------------------------------------

/// The UKI the seeds of the fuzz target `read_uki` are cut from and altered:
/// what a build lays out -- [`base`], its initramfs and [`system_and_setup`]
/// -- on the tests' own stub of systemd 257, [`stub_with`], eleven sections
/// in all.
fn writer_s_uki() -> Vec<u8> {
    profiled(&stub_with(b"sbat,1,SBAT\n", 12), &system_and_setup()).expect("laid out")
}

/// The one seed of `read_uki` on a stub of others: what a build lays out on
/// Debian's own, systemd-boot-efi 257.13-1~deb13u1's `linuxx64.efi.stub`,
/// laid out by the writer on a build VM, which holds that stub; held here
/// to be that, where the stub is not. The file, its digest, its licence and
/// where its source is are its row of `fuzz/provenance.tsv`.
const ON_DEBIAN_S_STUB: &[u8] = include_bytes!("../../../fuzz/corpus/read_uki/debian-stub-uki");

/// The table of the files of others the committed seeds carry.
const PROVENANCE: &str = include_str!("../../../fuzz/provenance.tsv");

/// `read_uki`'s corpus.
fn read_uki_corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_uki")
}

/// `bytes`, a seed of `read_uki` named `file`, held to the corpus, or with
/// `ATOMOS_BLESS=1` written there.
fn read_uki_seed(file: &str, bytes: &[u8]) {
    atomos_testkit::golden::held(read_uki_corpus().join(file), bytes);
}

/// The row of [`PROVENANCE`] of the file of others `read_uki`'s seeds
/// carry, by its columns: the seeds, the file, its SHA-256, its size, its
/// licence, where the licence is stated, and where its source is.
fn debian_s_stub_row() -> [&'static str; 7] {
    let rows: Vec<[&str; 7]> = PROVENANCE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let columns: Vec<&str> = line.split('\t').collect();
            columns
                .try_into()
                .unwrap_or_else(|_| panic!("seven columns: {line}"))
        })
        .filter(|row: &[&str; 7]| row[0].starts_with("read_uki/"))
        .collect();
    let [row] = rows.as_slice() else {
        panic!("one file of others in read_uki's seeds, not {}", rows.len());
    };
    *row
}

/// The sections of `uki`, each a seed of it cut where that section's data
/// begins -- the section and every one after it past the file --, and one
/// cut in the section table, its first entry in half: every section's data
/// is after the table, so a cut further in is the first section's past the
/// file. Each refused by the PE reader where it was cut.
fn cut_at_each_section_s_bound(uki: &[u8]) -> Vec<(String, Vec<u8>)> {
    use atomos_boot_disk::pe::{self, Part};
    let headers = pe::read(uki).expect("a PE image");
    let first = headers.section_table();
    let cut = &uki[..first + 20];
    assert_eq!(
        pe::read(cut),
        Err(pe::Error::Short {
            part: Part::SectionTable,
            at: first
        })
    );
    assert!(matches!(
        carried(cut, Section::Cmdline),
        Err(Error::Unreadable(_))
    ));
    let mut seeds = vec![("cut-in-the-section-table".to_owned(), cut.to_vec())];
    for (index, section) in headers.sections.iter().enumerate() {
        let cut = &uki[..section.pointer_to_raw_data as usize];
        assert!(
            matches!(pe::read(cut), Err(pe::Error::SectionOutside { index: at, .. }) if at == index),
            "section {index}"
        );
        let end = section.name.iter().position(|byte| *byte == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&section.name[1..end]).into_owned();
        seeds.push((
            format!("cut-where-section-{index:02}-{name}-begins"),
            cut.to_vec(),
        ));
    }
    seeds
}

/// `uki` with one field of its headers past what the file or the format
/// holds, each a seed named for it and read as the readers read it.
fn past_its_bounds(uki: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    use atomos_boot_disk::pe;
    let headers = pe::read(uki).expect("a PE image");
    let entry = |word: &str| {
        headers
            .sections
            .iter()
            .find(|section| section.name.starts_with(word.as_bytes()))
            .unwrap_or_else(|| panic!("{word}"))
    };
    let altered = |at: usize, value: u32| {
        let mut bytes = uki.to_vec();
        put32(&mut bytes, at, value);
        bytes
    };
    let length = u32::try_from(uki.len()).expect("small");
    let stub_length = u32::try_from(stub_of(uki).expect("a stub").len()).expect("small");
    let optional = headers.optional_header.at;
    let (initrd, cmdline, linux) = (entry(".initrd"), entry(".cmdline"), entry(".linux"));
    let osrel = entry(".osrel");
    // Laid out again on the stub it gives back, as `atomos test` lays it.
    let laid_again = |bytes: &[u8]| {
        open(&stub_of(bytes).expect("a stub"), &[], Section::Initrd, &[])
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
    };
    let mut seeds = Vec::new();

    // The initramfs one byte past the file.
    let past = altered(initrd.at + 16, length - initrd.pointer_to_raw_data + 1);
    assert!(matches!(
        carried(&past, Section::Cmdline),
        Err(Error::Unreadable(_))
    ));
    seeds.push(("section-past-the-file", past));

    // The command line larger loaded than the file stores: what is stored.
    let loaded = altered(cmdline.at + 8, 1 << 16);
    assert_eq!(
        carried(&loaded, Section::Cmdline).expect("stored").len(),
        cmdline.size_of_raw_data as usize
    );
    seeds.push(("loaded-larger-than-stored", loaded));

    // The `.osrel`'s data over the section table: read as it is, and no stub
    // to give back, its first section of a UKI's begun inside its headers.
    let table = u32::try_from(headers.section_table()).expect("small");
    let over = altered(osrel.at + 20, table);
    let read = carried(&over, Section::OsRelease).expect("read");
    assert_eq!(read, &uki[table as usize..][..read.len()]);
    assert!(
        matches!(stub_of(&over), Err(Error::Unreadable(why)) if why.contains("inside its headers"))
    );
    seeds.push(("data-over-the-section-table", over));

    // The command line where the kernel is: two sections over the same bytes.
    let overlapping = altered(cmdline.at + 20, linux.pointer_to_raw_data);
    assert_eq!(
        carried(&overlapping, Section::Cmdline).expect("read"),
        &linux.data[..cmdline.virtual_size as usize]
    );
    seeds.push(("sections-overlapping", overlapping));

    // Headers a byte longer than the stub, and a file alignment of 2 GiB:
    // read, and no stub to lay out.
    let headers_past = altered(optional + 60, stub_length + 1);
    carried(&headers_past, Section::Cmdline).expect("read");
    let why = laid_again(&headers_past).expect_err("headers past the stub");
    assert!(
        why.contains("its SizeOfHeaders says its headers are"),
        "{why}"
    );
    seeds.push(("headers-past-the-stub", headers_past));
    let aligned = altered(optional + 36, 1 << 31);
    carried(&aligned, Section::Cmdline).expect("read");
    let why = laid_again(&aligned).expect_err("an alignment of 2 GiB");
    assert!(why.contains("a FileAlignment of 2147483648 bytes"), "{why}");
    seeds.push(("file-alignment-of-2-gib", aligned));
    seeds
}

/// Verifies: REQ-IMAGE-378. Technique: scenario. Oracle: invariant.
#[test]
fn read_uki_s_seeds_are_the_writer_s_uki_on_the_tests_stub_and_on_debian_s() {
    // Laid out again with what a build lays out, each is its seed: the
    // writer's UKI, not a file somebody edited -- Debian's with the stub it
    // gives back, which the provenance's test holds to the package's --
    // every section added after the stub's headers and its sections, in
    // the file and loaded. Held to the seed, or with `ATOMOS_BLESS=1`
    // written as it.
    use atomos_boot_disk::pe;
    let debian_s = stub_of(ON_DEBIAN_S_STUB).expect("a UKI's stub");
    let tests = stub_with(b"sbat,1,SBAT\n", 12);
    for (file, stub, uki) in [
        (
            "debian-stub-uki",
            &debian_s,
            profiled(&debian_s, &system_and_setup()).expect("laid out"),
        ),
        ("the-writer-s-uki", &tests, writer_s_uki()),
    ] {
        let own = pe::read(stub).expect("a PE image");
        let mapped = own.optional_header.size_of_image;
        let read = pe::read(&uki).expect("a PE image");
        for added in &read.sections[own.sections.len()..] {
            assert!(added.pointer_to_raw_data as usize >= stub.len(), "{file}");
            assert!(added.virtual_address >= mapped, "{file}");
        }
        read_uki_seed(file, &uki);
    }
}

/// Verifies: REQ-IMAGE-379. Technique: partition. Oracle: reference.
#[test]
fn the_seeds_that_carry_debian_s_stub_are_the_ones_its_provenance_names() {
    // The stub the seed gives back is the package's file, by its size and
    // SHA-256; its licence's text is the repository's; and the seeds that
    // hold any of its code or read-only data are the row's, every one.
    use atomos_boot_disk::pe;
    let [seeds, _, sha256, size, licence, _, source] = debian_s_stub_row();
    let stub = stub_of(ON_DEBIAN_S_STUB).expect("a UKI's stub");
    assert_eq!(stub.len().to_string(), size);
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&stub)),
        sha256
    );
    let licences = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../LICENSES");
    assert!(
        licences.join(format!("{licence}.txt")).is_file(),
        "{licence}"
    );
    assert!(
        source.starts_with("https://snapshot.debian.org/"),
        "{source}"
    );
    // A window of 512 bytes at every 4 KiB of its code and read-only data,
    // none of them all zeros: a seed holding any one of them carries it, cut
    // or altered where it may.
    let headers = pe::read(&stub).expect("a PE image");
    let probes: Vec<&[u8]> = headers
        .sections
        .iter()
        .filter(|section| [*b".text\0\0\0", *b".rodata\0"].contains(&section.name))
        .flat_map(|section| section.data.as_chunks::<4096>().0)
        .map(|block| &block[..512])
        .filter(|window| window.iter().any(|byte| *byte != 0))
        .collect();
    assert!(probes.len() > 10, "{} windows", probes.len());
    let mut carrying = std::collections::BTreeSet::new();
    for listed in std::fs::read_dir(read_uki_corpus()).expect("the corpus") {
        let path = listed.expect("listed").path();
        let bytes = std::fs::read(&path).expect("a seed");
        let holds = |probe: &[u8]| bytes.windows(probe.len()).any(|window| window == probe);
        if probes.iter().any(|probe| holds(probe)) {
            let name = path.file_name().expect("a name").to_string_lossy();
            carrying.insert(format!("read_uki/{name}"));
        }
    }
    let named: std::collections::BTreeSet<String> = seeds.split(',').map(str::to_owned).collect();
    assert_eq!(carrying, named);
}

/// Verifies: REQ-IMAGE-323. Technique: boundary. Oracle: specification.
#[test]
fn read_uki_s_seeds_are_its_uki_cut_at_each_section_s_bound() {
    let uki = writer_s_uki();
    let seeds = cut_at_each_section_s_bound(&uki);
    assert_eq!(
        seeds.len(),
        12,
        "the table, the stub's two, the base's five, two profiles' four"
    );
    for (file, bytes) in seeds {
        read_uki_seed(&file, &bytes);
    }
}

/// Verifies: REQ-IMAGE-323, REQ-IMAGE-377. Technique: boundary.
/// Oracle: specification, reference.
#[test]
fn read_uki_s_seeds_are_its_uki_with_sizes_and_places_past_its_bounds() {
    for (file, bytes) in past_its_bounds(&writer_s_uki()) {
        read_uki_seed(file, &bytes);
    }
}

/// Verifies: REQ-BOOT-15. Technique: partition. Oracle: specification.
#[test]
fn read_uki_s_seed_holds_a_profile_s_own_section_where_the_base_s_of_its_name_lies() {
    // Setup's command line entered as the base's is, over the same bytes:
    // each profile sees it, the base's and Setup's one place, and a reader
    // that told a profile's own section from the base's by where it lies
    // took the one for the other.
    use atomos_boot_disk::pe;
    let mut uki = writer_s_uki();
    let headers = pe::read(&uki).expect("a PE image");
    let of_setup = headers.sections.last().expect("Setup's command line");
    let base_s = headers
        .sections
        .iter()
        .find(|section| &section.name == b".cmdline")
        .expect("the base's command line");
    assert_ne!(of_setup.at, base_s.at);
    let (from, to) = (base_s.at, of_setup.at);
    uki.copy_within(from..from + 40, to);
    assert_eq!(profiles(&uki).expect("read"), 2);
    let base = carried(&uki, Section::Cmdline).expect("the base's");
    let setup = carried_in(&uki, Section::Cmdline, 1).expect("Setup's");
    assert_eq!(base, b"quiet");
    assert_eq!(base.as_ptr_range(), setup.as_ptr_range());
    read_uki_seed(
        "a-profile-s-own-section-where-the-base-s-of-its-name-lies",
        &uki,
    );
}

/// Verifies: REQ-BOOT-11, REQ-BOOT-12. Technique: partition.
/// Oracle: specification.
#[test]
fn read_uki_s_seeds_are_its_uki_whose_stub_given_back_is_refused_or_bare() {
    // What the first campaign's inputs reached and the seeds above did not:
    // the stub given back refused, or laid out again and refused, and a
    // stub with no certificate table to clear.
    use atomos_boot_disk::pe;
    let uki = writer_s_uki();
    let headers = pe::read(&uki).expect("a PE image");
    let optional = headers.optional_header.at;
    let entry = |word: &[u8; 8]| {
        headers
            .sections
            .iter()
            .find(|section| &section.name == word)
            .unwrap_or_else(|| panic!("{word:?}"))
            .at
    };
    let laid = |bytes: &[u8]| {
        let stub = stub_of(bytes).expect("a stub");
        assemble(
            &stub,
            &[
                Payload {
                    section: Section::Cmdline,
                    data: b"quiet",
                },
                Payload {
                    section: Section::Initrd,
                    data: b"an archive",
                },
            ],
        )
    };

    // A section of the stub's name after the UKI's own: no stub to give back.
    let mut after = uki.clone();
    let last = headers.sections.last().expect("a section").at;
    after[last..last + 8].copy_from_slice(b".text\0\0\0");
    assert!(
        matches!(stub_of(&after), Err(Error::Unreadable(why)) if why.contains("a section of the stub's after the UKI's own"))
    );
    read_uki_seed("a-stub-s-section-after-the-uki-s-own", &after);

    // The stub's `.sbat` said to hold nothing in the file: its bytes lie past
    // the stub's last section, which laying it out again would cut off.
    let mut tail = uki.clone();
    put32(&mut tail, entry(b".sbat\0\0\0") + 16, 0);
    let why = atomos_error::said(&laid(&tail).expect_err("bytes past its last section"));
    assert!(why.contains("bytes past its last section"), "{why}");
    read_uki_seed("bytes-past-the-stub-s-last-section", &tail);

    // A section alignment of 2 GiB: the first section added loaded at 2 GiB,
    // the second at 4 GiB, past what a PE image's addresses say.
    let mut aligned = uki.clone();
    put32(&mut aligned, optional + 32, 1 << 31);
    assert!(matches!(
        laid(&aligned),
        Err(Error::TooLargeLoaded { size }) if size == 1 << 32
    ));
    read_uki_seed("section-alignment-of-2-gib", &aligned);
    // Of 512 MiB: a build's base and initramfs laid out, the seventh section
    // -- the system's signature, a profile's -- loaded at 3.5 GiB and ending
    // at 4 GiB.
    let mut aligned = writer_s_uki();
    put32(&mut aligned, optional + 32, 1 << 29);
    let stub = stub_of(&aligned).expect("a stub");
    assert!(matches!(
        profiled(&stub, &system_and_setup()),
        Err(Error::TooLargeLoaded { size }) if size == 1 << 32
    ));
    read_uki_seed("section-alignment-of-512-mib", &aligned);

    // Four data directories, the certificate table not among them: the stub
    // given back with none to clear.
    let mut bare = uki;
    put32(&mut bare, optional + 108, 4);
    let stub = stub_of(&bare).expect("a stub");
    let read = pe::read(&stub).expect("a PE image");
    assert_eq!(read.optional_header.directories.len(), 4);
    laid(&bare).expect("laid out again");
    read_uki_seed("no-certificate-table", &bare);
}
