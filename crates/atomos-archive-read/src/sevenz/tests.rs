// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The 7z reader against archives laid out byte by byte here, as
//! `7zFormat.txt` lays them out: each refusal of a header, a folder or an
//! entry met as itself, the bounds at and one past their limits, and the
//! data decoded once per folder. The archives 7-Zip writes, with every
//! coder, are the integration tests' (`tests/sevenz.rs`).

use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use super::header::id;
use super::{Archive, Error, Kind, read, unix_seconds};
use crate::limits::Limits;

/// A number as 7z writes it, in as few bytes as it takes: `extra` bytes
/// after the first, whose leading ones count them.
fn number(value: u64) -> Vec<u8> {
    for extra in 0..8_usize {
        if value < 1 << (7 * extra + 7) {
            let mask = !(0xff_u8 >> extra);
            let high = u8::try_from(value >> (8 * extra)).expect("below the mask");
            let mut out = vec![mask | high];
            out.extend_from_slice(&value.to_le_bytes()[..extra]);
            return out;
        }
    }
    let mut out = vec![0xff];
    out.extend(value.to_le_bytes());
    out
}

/// One coder of a folder laid out: its identifier, its properties, and
/// its inputs where it takes other than one.
struct Coder<'a> {
    id: &'a [u8],
    properties: &'a [u8],
    inputs: u64,
}

/// A coder of one input.
const fn coder<'a>(id: &'a [u8], properties: &'a [u8]) -> Coder<'a> {
    Coder {
        id,
        properties,
        inputs: 1,
    }
}

/// The Copy coder.
const COPY: Coder<'static> = coder(&[0x00], &[]);

/// A folder laid out: its coders, its bindings (input, output), its packed
/// inputs where it has more than one, and its coders' sizes.
struct Folder<'a> {
    coders: Vec<Coder<'a>>,
    bindings: Vec<(u64, u64)>,
    packed: Vec<u64>,
    sizes: Vec<u64>,
}

impl Folder<'_> {
    /// The folder's bytes, in `kFolder`'s list.
    fn bytes(&self) -> Vec<u8> {
        let mut out = number(self.coders.len() as u64);
        for coder in &self.coders {
            let mut flags = u8::try_from(coder.id.len()).expect("an identifier's length");
            if coder.inputs != 1 {
                flags |= 0x10;
            }
            if !coder.properties.is_empty() {
                flags |= 0x20;
            }
            out.push(flags);
            out.extend_from_slice(coder.id);
            if coder.inputs != 1 {
                out.extend(number(coder.inputs));
                out.extend(number(1));
            }
            if !coder.properties.is_empty() {
                out.extend(number(coder.properties.len() as u64));
                out.extend_from_slice(coder.properties);
            }
        }
        for (input, output) in &self.bindings {
            out.extend(number(*input));
            out.extend(number(*output));
        }
        if self.packed.len() > 1 {
            for input in &self.packed {
                out.extend(number(*input));
            }
        }
        out
    }
}

/// The streams' information: packed streams of `packed` sizes, `folders`
/// with their CRC-32s, and each folder's substreams' sizes and CRC-32s.
fn streams(
    packed: &[u64],
    folders: &[(Folder<'_>, Option<u32>)],
    substreams: &[Vec<(u64, u32)>],
) -> Vec<u8> {
    streams_at(0, packed, folders, substreams)
}

/// [`streams`], the packed streams `position` bytes after the signature
/// header.
fn streams_at(
    position: u64,
    packed: &[u64],
    folders: &[(Folder<'_>, Option<u32>)],
    substreams: &[Vec<(u64, u32)>],
) -> Vec<u8> {
    let mut out = vec![id::PACK_INFO];
    out.extend(number(position));
    out.extend(number(packed.len() as u64));
    out.push(id::SIZE);
    for size in packed {
        out.extend(number(*size));
    }
    out.push(id::END);
    out.push(id::UNPACK_INFO);
    out.push(id::FOLDER);
    out.extend(number(folders.len() as u64));
    out.push(0);
    for (folder, _) in folders {
        out.extend(folder.bytes());
    }
    out.push(id::UNPACK_SIZES);
    for (folder, _) in folders {
        for size in &folder.sizes {
            out.extend(number(*size));
        }
    }
    if folders.iter().any(|(_, crc)| crc.is_some()) {
        out.push(id::CRC);
        out.push(1);
        for (_, crc) in folders {
            out.extend(crc.unwrap_or(0).to_le_bytes());
        }
    }
    out.push(id::END);
    if !substreams.is_empty() {
        out.push(id::SUBSTREAMS);
        out.push(id::UNPACK_STREAMS);
        for streams in substreams {
            out.extend(number(streams.len() as u64));
        }
        out.push(id::SIZE);
        for streams in substreams {
            for (size, _) in streams.iter().take(streams.len().saturating_sub(1)) {
                out.extend(number(*size));
            }
        }
        // A folder of one substream whose own CRC-32 is stated has it for
        // its substream.
        out.push(id::CRC);
        out.push(1);
        for (streams, (_, folder_crc)) in substreams.iter().zip(folders) {
            if streams.len() == 1 && folder_crc.is_some() {
                continue;
            }
            for (_, crc) in streams {
                out.extend(crc.to_le_bytes());
            }
        }
        out.push(id::END);
    }
    out.push(id::END);
    out
}

/// A file laid out in `kFilesInfo`.
#[derive(Clone)]
struct Item<'a> {
    name: &'a str,
    /// Its data, where it has a stream.
    stream: bool,
    /// Of no stream: an empty file rather than a folder.
    empty_file: bool,
    anti: bool,
    attributes: Option<u32>,
    modified: Option<u64>,
}

/// A file with data.
const fn with_data(name: &str) -> Item<'_> {
    Item {
        name,
        stream: true,
        empty_file: false,
        anti: false,
        attributes: None,
        modified: None,
    }
}

/// A vector of bits, the first the highest of its byte.
fn bits(set: impl Iterator<Item = bool>) -> Vec<u8> {
    let set: Vec<bool> = set.collect();
    let mut out = vec![0_u8; set.len().div_ceil(8)];
    for (place, bit) in set.iter().enumerate() {
        if *bit {
            out[place / 8] |= 0x80 >> (place % 8);
        }
    }
    out
}

/// The files' information.
fn files(files: &[Item<'_>]) -> Vec<u8> {
    let mut out = vec![id::FILES];
    out.extend(number(files.len() as u64));
    let property = |out: &mut Vec<u8>, id: u8, bytes: Vec<u8>| {
        out.push(id);
        out.extend(number(bytes.len() as u64));
        out.extend(bytes);
    };
    if files.iter().any(|file| !file.stream) {
        property(
            &mut out,
            id::EMPTY_STREAM,
            bits(files.iter().map(|file| !file.stream)),
        );
        let empties = || files.iter().filter(|file| !file.stream);
        property(
            &mut out,
            id::EMPTY_FILE,
            bits(empties().map(|file| file.empty_file)),
        );
        if empties().any(|file| file.anti) {
            property(&mut out, id::ANTI, bits(empties().map(|file| file.anti)));
        }
    }
    let mut names = vec![0];
    for file in files {
        for unit in file.name.encode_utf16().chain([0]) {
            names.extend(unit.to_le_bytes());
        }
    }
    property(&mut out, id::NAME, names);
    if files.iter().any(|file| file.modified.is_some()) {
        let mut times = vec![0];
        times.extend(bits(files.iter().map(|file| file.modified.is_some())));
        times.push(0);
        for time in files.iter().filter_map(|file| file.modified) {
            times.extend(time.to_le_bytes());
        }
        property(&mut out, id::MODIFIED, times);
    }
    if files.iter().any(|file| file.attributes.is_some()) {
        let mut attributes = vec![0];
        attributes.extend(bits(files.iter().map(|file| file.attributes.is_some())));
        attributes.push(0);
        for value in files.iter().filter_map(|file| file.attributes) {
            attributes.extend(value.to_le_bytes());
        }
        property(&mut out, id::ATTRIBUTES, attributes);
    }
    // 7-Zip's padding, `kDummy`, passed over.
    property(&mut out, 0x19, vec![0, 0]);
    out.push(id::END);
    out
}

/// A whole archive: its packed streams' bytes, and the header after them,
/// with the signature header pointing to it.
fn laid_out(packed: &[u8], header: &[u8]) -> Vec<u8> {
    let mut start = Vec::new();
    start.extend((packed.len() as u64).to_le_bytes());
    start.extend((header.len() as u64).to_le_bytes());
    start.extend(atomos_checksum::IEEE.checksum(header).to_le_bytes());
    let mut out = vec![b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4];
    out.extend(atomos_checksum::IEEE.checksum(&start).to_le_bytes());
    out.extend(start);
    out.extend_from_slice(packed);
    out.extend_from_slice(header);
    out
}

/// A header of `streams` and `files`.
fn header(streams: &[u8], files_info: &[u8]) -> Vec<u8> {
    let mut out = vec![id::HEADER, id::MAIN_STREAMS];
    out.extend_from_slice(streams);
    out.extend_from_slice(files_info);
    out.push(id::END);
    out
}

/// The CRC-32 of `bytes`.
fn crc(bytes: &[u8]) -> u32 {
    atomos_checksum::IEEE.checksum(bytes)
}

/// An archive of one Copy folder, solid, holding `contents` as files named
/// by their place.
fn copied(contents: &[&[u8]]) -> Vec<u8> {
    let packed: Vec<u8> = contents.concat();
    let size = packed.len() as u64;
    let substreams: Vec<(u64, u32)> = contents
        .iter()
        .map(|content| (content.len() as u64, crc(content)))
        .collect();
    let names: Vec<String> = (0..contents.len())
        .map(|place| format!("f{place}"))
        .collect();
    let files_info: Vec<Item<'_>> = names.iter().map(|name| with_data(name)).collect();
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![size],
    };
    laid_out(
        &packed,
        &header(
            &streams(&[size], &[(folder, None)], &[substreams]),
            &files(&files_info),
        ),
    )
}

/// What `archive` reads to, held to `limits`.
fn read_with(archive: &[u8], limits: &Limits) -> Result<Archive, Error> {
    read(&mut Cursor::new(archive), limits)
}

/// Every entry's data of `bytes`, extracted at once.
fn extracted(bytes: &[u8], archive: &Archive) -> Result<Vec<Vec<u8>>, Error> {
    let all: Vec<usize> = (0..archive.entries.len()).collect();
    let mut out = vec![Vec::new(); all.len()];
    archive.extract(&mut Cursor::new(bytes), &all, |number, data| {
        data.read_to_end(&mut out[number])?;
        Ok::<(), Error>(())
    })?;
    Ok(out)
}

/// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification
/// (`7zFormat.txt`: a Copy folder of three substreams).
#[test]
fn a_solid_copy_folder_is_listed_and_extracted_entry_by_entry() {
    let bytes = copied(&[b"one", b"", b"three"]);
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    let names: Vec<&str> = archive
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["f0", "f1", "f2"]);
    assert_eq!(archive.entries[2].size, 5);
    assert_eq!(archive.entries[2].crc, Some(crc(b"three")));
    assert_eq!(archive.entries[2].packed, None, "a solid folder packs many");
    assert_eq!(
        extracted(&bytes, &archive).expect("extracted"),
        [b"one".to_vec(), Vec::new(), b"three".to_vec()]
    );
    // One entry alone, the ones before it decoded through.
    let mut alone = Vec::new();
    archive
        .extract(&mut Cursor::new(&bytes), &[2], |_, data| {
            data.read_to_end(&mut alone)?;
            Ok::<(), Error>(())
        })
        .expect("extracted");
    assert_eq!(alone, b"three");
}

/// An archive's reader that counts the bytes read of it.
struct Counted<'a> {
    inner: Cursor<&'a [u8]>,
    read: &'a Cell<u64>,
}

impl Read for Counted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.read.set(self.read.get() + read as u64);
        Ok(read)
    }
}

impl Seek for Counted<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

/// Verifies: M12.29 (desktop-unification §5.4 item 5: a solid folder is
/// decoded once). Technique: state transition. Oracle: specification.
#[test]
fn a_solid_folder_is_read_once_for_all_its_entries_and_no_further_than_the_last_asked() {
    let contents: Vec<Vec<u8>> = (0..50_u8).map(|byte| vec![byte; 4096]).collect();
    let slices: Vec<&[u8]> = contents.iter().map(Vec::as_slice).collect();
    let bytes = copied(&slices);
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    let count = Cell::new(0);
    let mut source = Counted {
        inner: Cursor::new(&bytes),
        read: &count,
    };
    let all: Vec<usize> = (0..50).collect();
    archive
        .extract(&mut source, &all, |_, data| {
            io::copy(data, &mut io::sink())?;
            Ok::<(), Error>(())
        })
        .expect("extracted");
    let packed = 50 * 4096;
    assert_eq!(count.get(), packed, "each packed byte read once");
    count.set(0);
    archive
        .extract(&mut source, &[0, 9], |_, data| {
            io::copy(data, &mut io::sink())?;
            Ok::<(), Error>(())
        })
        .expect("extracted");
    assert_eq!(count.get(), 10 * 4096, "decoded as far as the last asked");
}

/// Verifies: REQ-SEC-12. Technique: partition (each refusal of the
/// signature header). Oracle: specification.
#[test]
fn a_signature_header_is_held_to_its_signature_its_version_and_its_crc() {
    let bytes = copied(&[b"data"]);
    let refused = |bytes: &[u8]| read_with(bytes, &Limits::default()).expect_err("refused");
    assert!(matches!(refused(b"PK\x03\x04 and more"), Error::Signature));
    assert!(matches!(refused(b"7z"), Error::Signature));
    assert!(matches!(
        refused(&bytes[..20]),
        Error::Outside("signature header")
    ));
    let mut version = bytes.clone();
    version[6] = 1;
    assert!(matches!(
        refused(&version),
        Error::Version { major: 1, minor: 4 }
    ));
    let mut start = bytes.clone();
    start[12] ^= 1;
    assert!(matches!(refused(&start), Error::Checksum("start header")));
    let mut next = bytes.clone();
    let last = next.len() - 1;
    next[last] ^= 1;
    assert!(matches!(refused(&next), Error::Checksum("next header")));
    // An archive of nothing: no next header at all.
    let empty = laid_out(&[], &[]);
    let read = read_with(&empty, &Limits::default()).expect("empty");
    assert_eq!(read.entries.len(), 0);
    assert_eq!(
        extracted(&empty, &read).expect("nothing"),
        Vec::<Vec<u8>>::new()
    );
}

/// Verifies: REQ-SEC-12. Technique: breaker (a header pointing outside the
/// file). Oracle: specification.
#[test]
fn a_header_or_a_packed_stream_said_to_lie_outside_the_file_is_refused_as_itself() {
    // The next header one byte past the file's end.
    let packed = b"data";
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let head = header(
        &streams(&[4], &[(folder, None)], &[vec![(4, crc(packed))]]),
        &files(&[with_data("a")]),
    );
    let mut bytes = laid_out(packed, &head);
    let mut start = Vec::new();
    start.extend(5_u64.to_le_bytes());
    start.extend((head.len() as u64).to_le_bytes());
    start.extend(crc(&head).to_le_bytes());
    bytes[12..32].copy_from_slice(&start);
    let sum = crc(&bytes[12..32]);
    bytes[8..12].copy_from_slice(&sum.to_le_bytes());
    assert!(matches!(
        read_with(&bytes, &Limits::default()),
        Err(Error::Outside("next header"))
    ));
    // A packed stream past the end: 4 bytes said to be 400.
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let head = header(
        &streams(&[400], &[(folder, None)], &[vec![(4, crc(packed))]]),
        &files(&[with_data("a")]),
    );
    assert!(matches!(
        read_with(&laid_out(packed, &head), &Limits::default()),
        Err(Error::Outside("a packed stream"))
    ));
}

/// The archive of `folder` over `packed`, one file of `size` bytes and the
/// CRC-32 of `content`.
fn one_folder(folder: Folder<'_>, packed: &[u64], data: &[u8], content: &[u8]) -> Vec<u8> {
    let size = content.len() as u64;
    laid_out(
        data,
        &header(
            &streams(packed, &[(folder, None)], &[vec![(size, crc(content))]]),
            &files(&[with_data("a")]),
        ),
    )
}

/// Verifies: REQ-SEC-12. Technique: breaker (a coder cycle in bind pairs).
/// Oracle: specification (a folder's coders are a tree from its output).
#[test]
fn coders_bound_in_a_circle_are_refused_as_a_cycle() {
    // Coder 0 takes its own output; coder 1's is the folder's.
    let itself = Folder {
        coders: vec![COPY, COPY],
        bindings: vec![(0, 0)],
        packed: vec![1],
        sizes: vec![4, 4],
    };
    assert!(matches!(
        read_with(
            &one_folder(itself, &[4], b"data", b"data"),
            &Limits::default()
        ),
        Err(Error::Cycle)
    ));
    // Coders 0 and 1 take each other's outputs; coder 2's is the folder's.
    let circle = Folder {
        coders: vec![COPY, COPY, COPY],
        bindings: vec![(0, 1), (1, 0)],
        packed: vec![2],
        sizes: vec![4, 4, 4],
    };
    assert!(matches!(
        read_with(
            &one_folder(circle, &[4], b"data", b"data"),
            &Limits::default()
        ),
        Err(Error::Cycle)
    ));
    // Two coders in a chain: a tree.
    let chain = Folder {
        coders: vec![COPY, COPY],
        bindings: vec![(0, 1)],
        packed: vec![1],
        sizes: vec![4, 4],
    };
    let bytes = one_folder(chain, &[4], b"data", b"data");
    let archive = read_with(&bytes, &Limits::default()).expect("a tree");
    assert_eq!(
        extracted(&bytes, &archive).expect("data"),
        [b"data".to_vec()]
    );
    // An output bound twice.
    let twice = Folder {
        coders: vec![COPY, COPY, COPY],
        bindings: vec![(0, 1), (1, 1)],
        packed: vec![2],
        sizes: vec![4, 4, 4],
    };
    assert!(matches!(
        read_with(
            &one_folder(twice, &[4], b"data", b"data"),
            &Limits::default()
        ),
        Err(Error::Malformed("a stream bound twice"))
    ));
}

/// Verifies: REQ-SEC-12. Technique: breaker (a folder whose unpack size
/// lies). Oracle: specification (an entry's data is the size its header
/// states).
#[test]
fn a_folder_whose_unpack_size_lies_is_refused_as_itself() {
    // The folder says 6 bytes; its packed stream holds 4.
    let longer = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![6],
    };
    let bytes = one_folder(longer, &[4], b"data", b"data\0\0");
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    let refused = extracted(&bytes, &archive).expect_err("short");
    assert!(
        matches!(&refused, Error::Contents { why, .. } if why.contains("ends before")),
        "{}",
        atomos_error::said(&refused)
    );
    // The folder says 3 bytes; its packed stream holds 4.
    let shorter = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![3],
    };
    let bytes = one_folder(shorter, &[4], b"data", b"dat");
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    let refused = extracted(&bytes, &archive).expect_err("long");
    assert!(
        matches!(&refused, Error::Data { .. }),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("decodes to more than"),
        "{}",
        atomos_error::said(&refused)
    );
    // Substreams said to be larger than their folder.
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let head = header(
        &streams(&[4], &[(folder, None)], &[vec![(5, 0), (0, 0)]]),
        &files(&[with_data("a"), with_data("b")]),
    );
    assert!(matches!(
        read_with(&laid_out(b"data", &head), &Limits::default()),
        Err(Error::Malformed("substreams larger than their folder"))
    ));
}

/// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification (an
/// entry's data is held to its CRC-32).
#[test]
fn an_entry_whose_data_is_not_its_crc_is_refused_as_itself() {
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let bytes = laid_out(
        b"data",
        &header(
            &streams(&[4], &[(folder, None)], &[vec![(4, crc(b"date"))]]),
            &files(&[with_data("a")]),
        ),
    );
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    let refused = extracted(&bytes, &archive).expect_err("its CRC-32");
    assert!(
        matches!(&refused, Error::Contents { why, .. } if why.contains("CRC-32")),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: REQ-SEC-12. Technique: boundary (each bound at its limit and
/// one past). Oracle: specification ([`Limits`]).
#[test]
fn entries_names_sizes_and_ratios_are_held_to_their_bounds_at_and_one_past() {
    let bytes = copied(&[b"abcd", b"ef"]);
    let at = |limits: Limits| read_with(&bytes, &limits);
    assert!(
        at(Limits {
            entries: 2,
            ..Limits::default()
        })
        .is_ok()
    );
    assert!(matches!(
        at(Limits {
            entries: 1,
            ..Limits::default()
        }),
        Err(Error::Entries { limit: 1 })
    ));
    assert!(
        at(Limits {
            name_bytes: 2,
            ..Limits::default()
        })
        .is_ok()
    );
    assert!(matches!(
        at(Limits {
            name_bytes: 1,
            ..Limits::default()
        }),
        Err(Error::Name { limit: 1 })
    ));
    assert!(
        at(Limits {
            entry_bytes: 4,
            ..Limits::default()
        })
        .is_ok()
    );
    assert!(matches!(
        at(Limits {
            entry_bytes: 3,
            ..Limits::default()
        }),
        Err(Error::Large { limit: 3, .. })
    ));
    assert!(
        at(Limits {
            expanded_bytes: 6,
            ..Limits::default()
        })
        .is_ok()
    );
    assert!(matches!(
        at(Limits {
            expanded_bytes: 5,
            ..Limits::default()
        }),
        Err(Error::Expanded { limit: 5 })
    ));
    let header_length = bytes.len() as u64 - 32 - 6;
    assert!(
        at(Limits {
            metadata_bytes: header_length,
            ..Limits::default()
        })
        .is_ok()
    );
    assert!(matches!(
        at(Limits {
            metadata_bytes: header_length - 1,
            ..Limits::default()
        }),
        Err(Error::Metadata { .. })
    ));
}

/// Verifies: REQ-SEC-12. Technique: boundary (the ratio at its limit and
/// one past; entries counted as substreams). Oracle: specification
/// ([`Limits`]).
#[test]
fn a_folder_s_ratio_and_its_substreams_are_held_to_their_bounds() {
    // A folder of 6 bytes packed in 2: a ratio of 3.
    let folder = Folder {
        coders: vec![COPY, COPY],
        bindings: vec![(0, 1)],
        packed: vec![1],
        sizes: vec![6, 2],
    };
    let ratio = one_folder(folder, &[2], b"ab", b"abcdef");
    assert!(
        read_with(
            &ratio,
            &Limits {
                ratio: 3,
                ..Limits::default()
            }
        )
        .is_ok()
    );
    assert!(matches!(
        read_with(
            &ratio,
            &Limits {
                ratio: 2,
                ..Limits::default()
            }
        ),
        Err(Error::Ratio { limit: 2 })
    ));
    // Entries counted before their data is placed: substreams too.
    let many = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![0],
    };
    let head = header(
        &streams(&[0], &[(many, None)], &[vec![(0, 0); 3]]),
        &files(&[with_data("a"), with_data("b"), with_data("c")]),
    );
    assert!(matches!(
        read_with(
            &laid_out(&[], &head),
            &Limits {
                entries: 2,
                ..Limits::default()
            }
        ),
        Err(Error::Entries { limit: 2 })
    ));
}

/// Verifies: REQ-SEC-12. Technique: partition (each kind). Oracle:
/// specification (`kEmptyStream`, `kEmptyFile`, `kAnti`, the Unix
/// extension of the attributes).
#[test]
fn folders_empty_files_anti_items_and_links_are_told_apart() {
    let target = b"target";
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![6],
    };
    let link = Item {
        attributes: Some(0x8000 | (0o120_777 << 16)),
        modified: Some(116_444_736_000_000_000 + 25_000_000),
        ..with_data("link")
    };
    let entries = [
        Item {
            stream: false,
            attributes: Some(0x10),
            ..with_data("folder")
        },
        Item {
            stream: false,
            empty_file: true,
            attributes: Some(0x8000 | (0o100_640 << 16)),
            ..with_data("empty")
        },
        Item {
            stream: false,
            anti: true,
            ..with_data("gone")
        },
        link,
    ];
    let bytes = laid_out(
        target,
        &header(
            &streams(
                &[6],
                &[(folder, Some(crc(target)))],
                &[vec![(6, crc(target))]],
            ),
            &files(&entries),
        ),
    );
    let read = read_with(&bytes, &Limits::default()).expect("read");
    let kinds: Vec<Kind> = read.entries.iter().map(|entry| entry.kind).collect();
    assert_eq!(
        kinds,
        [Kind::Directory, Kind::File, Kind::Anti, Kind::SymbolicLink]
    );
    assert_eq!(read.entries[1].unix_mode(), Some(0o640));
    assert_eq!(read.entries[0].unix_mode(), None, "no Unix extension");
    assert_eq!(read.entries[3].modified_unix(), Some(2));
    assert_eq!(read.entries[3].packed, Some(6), "a folder of one entry");
    assert_eq!(read.entries[3].crc, Some(crc(target)), "the folder's own");
    assert_eq!(
        extracted(&bytes, &read).expect("data"),
        [Vec::new(), Vec::new(), Vec::new(), target.to_vec()]
    );
    assert_eq!(unix_seconds(0), -11_644_473_600);
}

/// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification
/// (entries are asked for by their numbers, rising).
#[test]
fn entries_asked_for_out_of_order_or_past_the_archive_are_refused() {
    let bytes = copied(&[b"a", b"b"]);
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    let asked = |wanted: &[usize]| {
        archive.extract(&mut Cursor::new(&bytes), wanted, |_, _| Ok::<(), Error>(()))
    };
    assert!(asked(&[0, 1]).is_ok());
    assert!(matches!(asked(&[1, 0]), Err(Error::Asked)));
    assert!(matches!(asked(&[1, 1]), Err(Error::Asked)));
    assert!(matches!(asked(&[2]), Err(Error::Asked)));
}

/// Verifies: REQ-SEC-12, REQ-SEC-13. Technique: partition (each method
/// refused, each property refused) and boundary (the coders' memory at its
/// limit and one past). Oracle: specification (`Methods.txt`).
#[test]
fn a_folder_s_methods_properties_and_memory_are_refused_by_name() {
    let refusal = |coder: Coder<'_>| {
        let folder = Folder {
            coders: vec![coder],
            bindings: Vec::new(),
            packed: vec![0],
            sizes: vec![4],
        };
        let bytes = one_folder(folder, &[4], b"data", b"data");
        let archive = read_with(&bytes, &Limits::default()).expect("listed");
        extracted(&bytes, &archive).expect_err("refused")
    };
    assert!(
        matches!(refusal(coder(&[4, 1, 9], &[])), Error::Unsupported(name) if name == "Deflate64")
    );
    assert!(
        matches!(refusal(coder(&[4, 1, 0x0c], &[])), Error::Unsupported(name) if name == "the method 0x4010C")
    );
    assert!(matches!(refusal(coder(&[0x21], &[])), Error::Properties(name) if name == "LZMA2"));
    // LZMA2's dictionary byte past 40, and PPMd's memory below 2 KiB.
    assert!(matches!(refusal(coder(&[0x21], &[41])), Error::Properties(name) if name == "LZMA2"));
    assert!(
        matches!(refusal(coder(&[3, 4, 1], &[6, 0, 4, 0, 0])), Error::Properties(name) if name == "PPMd")
    );
    // Zstandard: a frame of one raw block of the four bytes.
    let zstd = Folder {
        coders: vec![coder(&[4, 0xf7, 0x11, 1], &[])],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let frame = [
        0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x04, 0x21, 0x00, 0x00, b'd', b'a', b't', b'a',
    ];
    let bytes = one_folder(zstd, &[13], &frame, b"data");
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    assert_eq!(
        extracted(&bytes, &archive).expect("decoded"),
        [b"data".to_vec()]
    );
    assert!(
        matches!(refusal(coder(&[3, 1, 1], &[0x5d])), Error::Properties(name) if name == "LZMA")
    );
    assert!(
        matches!(refusal(coder(&[3, 4, 1], &[1, 0, 0, 1, 0])), Error::Properties(name) if name == "PPMd")
    );
    assert!(matches!(refusal(coder(&[3], &[])), Error::Properties(name) if name == "Delta"));
    // LZMA2's dictionary of 1 MiB, cut to the 4 bytes it decodes to: 4 KiB.
    let lzma2 = |memory| {
        let folder = Folder {
            coders: vec![coder(&[0x21], &[18])],
            bindings: Vec::new(),
            packed: vec![0],
            sizes: vec![4],
        };
        let bytes = one_folder(folder, &[4], b"data", b"data");
        let archive = read_with(
            &bytes,
            &Limits {
                memory,
                ..Limits::default()
            },
        )
        .expect("listed");
        extracted(&bytes, &archive).expect_err("no LZMA2 stream")
    };
    assert!(matches!(lzma2(4095), Error::Memory { limit: 4095 }));
    // At its memory it decodes: the four bytes, no LZMA2 stream, are
    // liblzma's to refuse.
    let at = atomos_error::said(&lzma2(4096));
    assert!(at.contains("the raw LZMA2 stream does not decode"), "{at}");
    // 7z's AES: the entry said encrypted, its data refused.
    let folder = Folder {
        coders: vec![coder(&[6, 0xf1, 7, 1], &[])],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let bytes = one_folder(folder, &[4], b"data", b"data");
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    assert!(archive.entries[0].encrypted);
    assert!(matches!(extracted(&bytes, &archive), Err(Error::Encrypted)));
}

/// The header `inner` packed by a folder of `method` of its own, after
/// `packed`.
fn encoded(packed: &[u8], inner: &[u8], folder_crc: Option<u32>, method: &[u8]) -> Vec<u8> {
    let size = inner.len() as u64;
    let folder = Folder {
        coders: vec![coder(method, &[])],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![size],
    };
    let mut head = vec![id::ENCODED_HEADER];
    head.extend(streams_at(
        packed.len() as u64,
        &[size],
        &[(folder, folder_crc)],
        &[],
    ));
    let mut data = packed.to_vec();
    data.extend_from_slice(inner);
    laid_out(&data, &head)
}

/// Verifies: REQ-SEC-12. Technique: partition. Oracle: specification
/// (`kEncodedHeader`: the header a folder packs).
#[test]
fn a_header_packed_in_a_folder_of_its_own_is_decoded_and_held_to_its_crc() {
    let inner = header(
        &streams(
            &[4],
            &[(
                Folder {
                    coders: vec![COPY],
                    bindings: Vec::new(),
                    packed: vec![0],
                    sizes: vec![4],
                },
                None,
            )],
            &[vec![(4, crc(b"data"))]],
        ),
        &files(&[with_data("packed")]),
    );
    let bytes = encoded(b"data", &inner, Some(crc(&inner)), &[0]);
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    assert_eq!(archive.entries[0].name, "packed");
    assert_eq!(
        extracted(&bytes, &archive).expect("data"),
        [b"data".to_vec()]
    );
    assert!(matches!(
        read_with(
            &encoded(b"data", &inner, Some(crc(&inner) ^ 1), &[0]),
            &Limits::default()
        ),
        Err(Error::Checksum("packed header"))
    ));
    assert!(matches!(
        read_with(
            &encoded(b"data", &inner, None, &[6, 0xf1, 7, 1]),
            &Limits::default()
        ),
        Err(Error::EncryptedHeader)
    ));
    let metadata = Limits {
        metadata_bytes: inner.len() as u64 - 1,
        ..Limits::default()
    };
    assert!(matches!(
        read_with(&encoded(b"data", &inner, None, &[0]), &metadata),
        Err(Error::Metadata { .. })
    ));
    // A packed header that packs itself: its folder decodes the packed
    // stream it lies in, which is the same header again. Its length, below
    // 128, takes one byte to state whatever it is.
    let packing = |length: u64| {
        let folder = Folder {
            coders: vec![COPY],
            bindings: Vec::new(),
            packed: vec![0],
            sizes: vec![length],
        };
        let mut head = vec![id::ENCODED_HEADER];
        head.extend(streams(&[length], &[(folder, None)], &[]));
        head
    };
    let itself = packing(packing(0).len() as u64);
    assert!(matches!(
        read_with(&laid_out(&itself, &itself), &Limits::default()),
        Err(Error::Malformed(
            "a header packed more often than 7-Zip packs one"
        ))
    ));
}

/// Verifies: REQ-SEC-12. Technique: partition (each malformed header).
/// Oracle: specification.
#[test]
fn a_header_out_of_its_layout_is_refused_by_what_is_wrong() {
    let refused =
        |head: &[u8]| read_with(&laid_out(&[], head), &Limits::default()).expect_err("refused");
    assert!(matches!(
        refused(&[0x42]),
        Error::Property {
            found: 0x42,
            wanted: id::HEADER
        }
    ));
    assert!(matches!(refused(&[id::HEADER]), Error::Short));
    assert!(matches!(
        refused(&[id::HEADER, id::FILES, 0, id::END, 0x42]),
        Error::Property {
            found: 0x42,
            wanted: id::END
        }
    ));
    assert!(matches!(
        refused(&[id::HEADER, id::ADDITIONAL_STREAMS]),
        Error::Unsupported(what) if what == "additional streams"
    ));
    // Archive properties are passed over.
    let read = read_with(
        &laid_out(
            &[],
            &[
                id::HEADER,
                id::ARCHIVE_PROPERTIES,
                0x30,
                1,
                0,
                id::END,
                id::END,
            ],
        ),
        &Limits::default(),
    )
    .expect("properties passed over");
    assert_eq!(read.entries.len(), 0);
    // A file with data, and no substream for it.
    let mut head = vec![id::HEADER];
    head.extend(files(&[with_data("a")]));
    head.push(id::END);
    assert!(matches!(
        refused(&head),
        Error::Malformed("more files with data than substreams")
    ));
    // A substream, and no file with data.
    let folder = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![0],
    };
    let head = header(
        &streams(&[0], &[(folder, None)], &[vec![(0, 0)]]),
        &files(&[Item {
            stream: false,
            ..with_data("a")
        }]),
    );
    assert!(matches!(
        refused(&head),
        Error::Malformed("more substreams than files with data")
    ));
    // A name that is no UTF-16: a lone surrogate.
    let lone = [
        id::HEADER,
        id::FILES,
        1,
        id::NAME,
        5,
        0,
        0x00,
        0xd8,
        0,
        0,
        id::END,
        id::END,
    ];
    assert!(matches!(
        refused(&lone),
        Error::Malformed("a name that is not UTF-16")
    ));
    // A name's property one byte longer than the name.
    let longer = [
        id::HEADER,
        id::FILES,
        1,
        id::NAME,
        6,
        0,
        b'a',
        0,
        0,
        0,
        0,
        id::END,
        id::END,
    ];
    assert!(matches!(
        refused(&longer),
        Error::Malformed("a file property longer than it states")
    ));
}

/// Verifies: REQ-SEC-12. Technique: partition (BCJ2's four inputs). Oracle:
/// specification (`7zFormat.txt`: a complex coder's inputs, each bound or
/// packed).
#[test]
fn a_bcj2_folder_reads_its_four_streams_each_from_its_own_place() {
    // BCJ2 over four Copy coders' streams, the range-coded one first among
    // the packed streams; every bit 0, so the main stream is the data.
    let main = [0x55, 0xe8, 1, 2, 3, 4, 0xc3];
    let range = [0_u8; 9];
    let folder = Folder {
        coders: vec![
            Coder {
                id: &[3, 3, 1, 0x1b],
                properties: &[],
                inputs: 4,
            },
            COPY,
            COPY,
            COPY,
        ],
        // BCJ2's inputs 0 to 2 the Copy coders' outputs 1 to 3; its input 3
        // and the Copy coders' inputs 4 to 6 packed.
        bindings: vec![(0, 1), (1, 2), (2, 3)],
        packed: vec![3, 4, 5, 6],
        sizes: vec![7, 7, 0, 0],
    };
    let mut data = range.to_vec();
    data.extend(main);
    let bytes = one_folder(folder, &[9, 7, 0, 0], &data, &main);
    let archive = read_with(&bytes, &Limits::default()).expect("read");
    assert_eq!(extracted(&bytes, &archive).expect("data"), [main.to_vec()]);
}

/// A header of a Copy folder of one packed stream of 8 bytes, before
/// `after`.
fn copy8(after: &[u8]) -> Vec<u8> {
    use id::{FOLDER, HEADER, MAIN_STREAMS, PACK_INFO, SIZE, UNPACK_INFO, UNPACK_SIZES};
    let mut head = vec![
        HEADER,
        MAIN_STREAMS,
        PACK_INFO,
        0,
        1,
        SIZE,
        8,
        id::END,
        UNPACK_INFO,
        FOLDER,
        1,
        0,
        1,
        0x01,
        0x00,
        UNPACK_SIZES,
        8,
    ];
    head.extend_from_slice(after);
    head
}

/// Holds each header of `cases`, after 8 bytes of packed streams, refused
/// as its text says.
fn each_refused_as_said(cases: Vec<(Vec<u8>, &str)>) {
    for (head, why) in cases {
        let error = read_with(&laid_out(&[0; 8], &head), &Limits::default()).expect_err("refused");
        let said = atomos_error::said(&error);
        assert!(said.contains(why), "{head:02x?}: {said}");
    }
}

/// Verifies: REQ-SEC-12. Technique: partition (each part of the streams'
/// information out of its layout). Oracle: specification
/// (`7zFormat.txt`).
#[test]
fn every_part_of_the_streams_out_of_its_layout_is_refused_by_what_is_wrong() {
    use id::{END, FOLDER, HEADER, MAIN_STREAMS, PACK_INFO, UNPACK_INFO, UNPACK_SIZES};
    each_refused_as_said(vec![
        (
            vec![HEADER, MAIN_STREAMS, 0x42],
            "the property 0x42 where 0x00 belongs",
        ),
        (
            vec![HEADER, MAIN_STREAMS, PACK_INFO, 0, 0, 0x42],
            "the property 0x42 where 0x00 belongs",
        ),
        (
            vec![HEADER, MAIN_STREAMS, UNPACK_INFO, 0x42],
            "the property 0x42 where 0x0b belongs",
        ),
        (
            vec![HEADER, MAIN_STREAMS, UNPACK_INFO, FOLDER, 1, 1],
            "folders stated in another stream",
        ),
        (
            vec![
                HEADER,
                MAIN_STREAMS,
                UNPACK_INFO,
                FOLDER,
                1,
                0,
                1,
                0x01,
                0x00,
                UNPACK_SIZES,
                0,
                END,
                END,
                END,
            ],
            "folders that take more packed streams than there are",
        ),
        (copy8(&[0x42]), "the property 0x42 where 0x00 belongs"),
        (
            vec![HEADER, MAIN_STREAMS, UNPACK_INFO, FOLDER, 1, 0, 1, 0x41],
            "a coder with alternative methods",
        ),
    ]);
    assert!(matches!(
        read_with(
            &laid_out(&[], &[HEADER, MAIN_STREAMS, 0x42]),
            &Limits::default()
        ),
        Err(Error::Property { found: 0x42, .. })
    ));
}

/// Verifies: REQ-SEC-12. Technique: partition (each part of a folder's,
/// the substreams' and the files' information out of its layout). Oracle:
/// specification (`7zFormat.txt`).
#[test]
fn every_part_of_the_folders_and_the_files_out_of_its_layout_is_refused_by_what_is_wrong() {
    use id::{
        END, FILES, FOLDER, HEADER, MAIN_STREAMS, MODIFIED, NAME, SUBSTREAMS, UNPACK_INFO,
        UNPACK_STREAMS,
    };
    each_refused_as_said(vec![
        (
            vec![
                HEADER,
                MAIN_STREAMS,
                UNPACK_INFO,
                FOLDER,
                1,
                0,
                1,
                0x11,
                0x00,
                1,
                2,
            ],
            "a coder of 2 output streams",
        ),
        (
            vec![HEADER, MAIN_STREAMS, UNPACK_INFO, FOLDER, 1, 0, 0],
            "a folder of no coder or of too many",
        ),
        (
            [
                &[
                    HEADER,
                    MAIN_STREAMS,
                    UNPACK_INFO,
                    FOLDER,
                    1,
                    0,
                    1,
                    0x10,
                    65,
                    1,
                ][..],
                &[0; 80],
            ]
            .concat(),
            "a folder of more inputs than 7-Zip takes",
        ),
        (
            copy8(&[END, SUBSTREAMS, UNPACK_STREAMS, 2, END]),
            "a folder of several substreams without their sizes",
        ),
        (
            copy8(&[END, SUBSTREAMS, 0x42]),
            "the property 0x42 where 0x00 belongs",
        ),
        (
            vec![HEADER, FILES, 1, NAME, 1, 1, END, END],
            "names stated in another stream",
        ),
        (
            vec![HEADER, FILES, 1, MODIFIED, 2, 1, 1, END, END],
            "properties stated in another stream",
        ),
    ]);
}

/// Verifies: REQ-SEC-12. Technique: partition (each part left out of the
/// streams' and the files' information). Oracle: specification
/// (`7zFormat.txt`: each part optional).
#[test]
fn parts_left_out_of_the_streams_and_the_files_leave_the_rest_read() {
    use id::{
        ACCESSED, CRC, CREATED, EMPTY_STREAM, END, FILES, HEADER, MAIN_STREAMS, PACK_INFO, SIZE,
        SUBSTREAMS, UNPACK_STREAMS,
    };
    let read_of = |data: &[u8], head: &[u8]| read_with(&laid_out(data, head), &Limits::default());
    // Streams of nothing, and packed streams of no sizes: an archive of
    // no entry.
    for head in [
        &[HEADER, MAIN_STREAMS, END, END][..],
        &[HEADER, MAIN_STREAMS, PACK_INFO, 0, 0, END, END, END],
    ] {
        assert_eq!(read_of(&[], head).expect("read").entries.len(), 0);
    }
    // The packed streams' own CRC-32s, passed over.
    let crcs = [
        HEADER,
        MAIN_STREAMS,
        PACK_INFO,
        0,
        1,
        SIZE,
        0,
        CRC,
        1,
        0,
        0,
        0,
        0,
        END,
        END,
        END,
    ];
    assert_eq!(read_of(&[], &crcs).expect("read").entries.len(), 0);
    // A folder of no substream, and its CRC-32s left out.
    let none = copy8(&[END, SUBSTREAMS, UNPACK_STREAMS, 0, END, END, END]);
    assert_eq!(read_of(&[0; 8], &none).expect("read").entries.len(), 0);
    // A folder's creation and last access, beside its last write.
    let mut times = vec![HEADER, FILES, 1, EMPTY_STREAM, 1, 0x80];
    for (property, time) in [(CREATED, 1_u64), (ACCESSED, 2)] {
        times.extend([property, 10, 1, 0]);
        times.extend(time.to_le_bytes());
    }
    times.extend([END, END]);
    let read = read_of(&[], &times).expect("read");
    assert_eq!(
        (read.entries[0].created, read.entries[0].accessed),
        (Some(1), Some(2))
    );
}

/// Verifies: REQ-SEC-12. Technique: boundary (files and folders one past
/// the entries' bound). Oracle: specification (a folder holds an entry's
/// data at least).
#[test]
fn files_and_folders_past_the_entries_bound_are_refused() {
    use id::{END, FILES, FOLDER, HEADER, MAIN_STREAMS, UNPACK_INFO};
    let few = Limits {
        entries: 1,
        ..Limits::default()
    };
    assert!(matches!(
        read_with(&laid_out(&[], &[HEADER, FILES, 2, END, END]), &few),
        Err(Error::Entries { limit: 1 })
    ));
    let folders = [
        HEADER,
        MAIN_STREAMS,
        UNPACK_INFO,
        FOLDER,
        2,
        0,
        1,
        0x01,
        0x00,
        1,
        0x01,
        0x00,
    ];
    assert!(matches!(
        read_with(&laid_out(&[], &folders), &few),
        Err(Error::Entries { limit: 1 })
    ));
}

/// Verifies: REQ-SEC-12. Technique: breaker (a packed header whose folder
/// states another size than it decodes to). Oracle: specification
/// (`kEncodedHeader`).
#[test]
fn a_packed_header_of_other_than_one_folder_or_size_is_refused() {
    assert!(matches!(
        read_with(
            &laid_out(&[], &[id::ENCODED_HEADER, id::END]),
            &Limits::default()
        ),
        Err(Error::Malformed("a packed header of other than one folder"))
    ));
    // A Copy folder stating 10 bytes over a packed stream of 4, and 2
    // over 4.
    let stating = |size: u64| {
        let folder = Folder {
            coders: vec![COPY],
            bindings: Vec::new(),
            packed: vec![0],
            sizes: vec![size],
        };
        let mut head = vec![id::ENCODED_HEADER];
        head.extend(streams(&[4], &[(folder, None)], &[]));
        laid_out(b"\x01\x00\x00\x00", &head)
    };
    assert!(matches!(
        read_with(&stating(10), &Limits::default()),
        Err(Error::Malformed(
            "a packed header shorter than its folder states"
        ))
    ));
    assert!(read_with(&stating(2), &Limits::default()).is_err());
    // An LZMA2 folder whose packed stream opens with no chunk LZMA2 knows:
    // the header's decoding fails, and is said as the header's.
    let undecodable = Folder {
        coders: vec![coder(&[0x21], &[18])],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let mut head = vec![id::ENCODED_HEADER];
    head.extend(streams(&[4], &[(undecodable, None)], &[]));
    let refused = read_with(&laid_out(b"\xff\xff\xff\xff", &head), &Limits::default()).err();
    assert!(
        matches!(&refused, Some(Error::Data { name, .. }) if name == "header"),
        "{refused:?}"
    );
}

/// Verifies: REQ-SEC-12. Technique: partition (an entry left unread, an
/// empty read, an entry between cut short or failing). Oracle:
/// specification (each entry held to its size and CRC-32).
#[test]
fn an_entry_left_unread_is_read_through_and_one_between_cut_short_is_refused() {
    // An entry whose CRC-32 is not its data's, left unread by the visitor.
    let folder = || Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let bytes = one_folder(folder(), &[4], b"data", b"dat!");
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    let unread = archive.extract(&mut Cursor::new(&bytes), &[0], |_, data| {
        assert_eq!(data.read(&mut [])?, 0);
        Ok::<(), Error>(())
    });
    assert!(matches!(unread, Err(Error::Contents { .. })), "{unread:?}");
    // Two entries of 4 bytes in a folder of 8 over a packed stream of 2:
    // the first, passed through for the second, ends short.
    let short = Folder {
        coders: vec![COPY],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![8],
    };
    let bytes = laid_out(
        b"ab",
        &header(
            &streams(
                &[2],
                &[(short, None)],
                &[vec![(4, crc(b"abcd")), (4, crc(b"efgh"))]],
            ),
            &files(&[with_data("a"), with_data("b")]),
        ),
    );
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    let second = archive.extract(&mut Cursor::new(&bytes), &[1], |_, _| Ok::<(), Error>(()));
    assert!(
        matches!(
            second,
            Err(Error::Contents {
                why: "lies past the end of what its folder decodes to",
                ..
            })
        ),
        "{second:?}"
    );
    // The same over LZMA2, whose data is no LZMA2 stream: the first
    // fails as it is passed through.
    let lzma2 = Folder {
        coders: vec![coder(&[0x21], &[18])],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![8],
    };
    let bytes = laid_out(
        b"\xff\xff",
        &header(
            &streams(
                &[2],
                &[(lzma2, None)],
                &[vec![(4, crc(b"abcd")), (4, crc(b"efgh"))]],
            ),
            &files(&[with_data("a"), with_data("b")]),
        ),
    );
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    let failing = archive.extract(&mut Cursor::new(&bytes), &[1], |_, _| Ok::<(), Error>(()));
    assert!(failing.is_err(), "{failing:?}");
}

/// Verifies: M12.29 (a branch converter or Delta over any coder, as 7-Zip
/// lays BCJ over PPMd, bzip2, Deflate or Copy for a program). Technique:
/// partition (over a packed stream, over Copy, past one stored chunk).
/// Oracle: specification (Delta's running sums; x86 code without a call
/// or a jump is left as it is).
#[test]
fn a_filter_over_another_coder_or_a_packed_stream_is_decoded_by_liblzma() {
    // Delta of distance 1 straight over the packed stream: each byte the
    // sum of those before, modulo 256.
    let delta = Folder {
        coders: vec![coder(&[3], &[0])],
        bindings: Vec::new(),
        packed: vec![0],
        sizes: vec![4],
    };
    let summed = [100, 197, 57, 154];
    let bytes = one_folder(delta, &[4], b"data", &summed);
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    assert_eq!(
        extracted(&bytes, &archive).expect("decoded"),
        [summed.to_vec()]
    );
    // x86's branch converter over Copy, 100,000 bytes of no call or jump:
    // two stored chunks.
    let plain: Vec<u8> = (0..100_000_u32)
        .map(|at| 0x20 + u8::try_from(at % 7).expect("below 7"))
        .collect();
    let x86 = Folder {
        coders: vec![coder(&[3, 3, 1, 3], &[]), COPY],
        bindings: vec![(0, 1)],
        packed: vec![1],
        sizes: vec![100_000, 100_000],
    };
    let bytes = one_folder(x86, &[100_000], &plain, &plain);
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    assert_eq!(extracted(&bytes, &archive).expect("decoded"), [plain]);
    // Four filters over Copy: one more than liblzma chains.
    let four = Folder {
        coders: vec![
            coder(&[3], &[0]),
            coder(&[3], &[0]),
            coder(&[3], &[0]),
            coder(&[3], &[0]),
            COPY,
        ],
        bindings: vec![(0, 1), (1, 2), (2, 3), (3, 4)],
        packed: vec![4],
        sizes: vec![4; 5],
    };
    let bytes = one_folder(four, &[4], b"data", b"data");
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    assert!(matches!(
        extracted(&bytes, &archive),
        Err(Error::Unsupported(what)) if what == "a chain of more than three filters"
    ));
    // Over a coder that decodes nothing: LZMA2's end alone.
    let nothing = Folder {
        coders: vec![coder(&[3], &[0]), COPY],
        bindings: vec![(0, 1)],
        packed: vec![1],
        sizes: vec![0, 0],
    };
    let bytes = one_folder(nothing, &[0], &[], &[]);
    let archive = read_with(&bytes, &Limits::default()).expect("listed");
    assert_eq!(
        extracted(&bytes, &archive).expect("decoded"),
        [Vec::<u8>::new()]
    );
}
