// SPDX-License-Identifier: Apache-2.0

//! A RAR archive of several volumes, as a reader of a set reads one (§7:
//! every parser boundary; archreview-r92: a parser's targets feed raw bytes
//! to its outermost reader, here `rar::read_volumes`): the input cut into
//! volumes before every RAR signature after its first, the first
//! volume handed in and each next one when the set asks for it; every
//! entry's data, across the volumes it spans, decoded in the archive's
//! order and again backwards. The reader answers or refuses, never panics,
//! and stops: an entry's data is its stated size, and decoded twice it is
//! the same bytes. The input is a set of files the Archive Manager opens.
//!
//! Each set is read twice: of the volumes as they are, which fuzzes the
//! headers' own checks, and of the volumes sealed again -- every header's
//! CRC taken anew over what it holds -- which reaches what lies behind
//! them: the volumes' order and numbers, an entry split across them, the
//! data the headers place. The sealing is this harness's, never the
//! product's: an archive is read only as its writer sealed it.
//!
//! Checksums: the CRC of every RAR 4 header, the low half of its CRC32, and
//! the CRC32 of every RAR 5 header, recomputed by `sealed`.
//!
//! An entry's data CRC32 is checked after the decoder has run over the
//! data, and a compressed block's or a filter program's check byte passes
//! one mutation in 256: neither stands in front of what it guards.

use std::io::Cursor;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::rar;

/// The bytes every RAR signature, RAR 4's and RAR 5's, begins with.
const SIGNATURE: &[u8] = b"Rar!\x1a\x07";

/// A RAR 4 block's head: its CRC, type, flags and size.
const HEAD: usize = 7;
/// RAR 4's marker block's type: the signature's.
const MARKER: u8 = 0x72;
/// Its main header's.
const MAIN: u8 = 0x73;
/// A file header's.
const FILE: u8 = 0x74;
/// A service header's, laid out as a file header's.
const SERVICE: u8 = 0x7a;
/// The end of the archive's.
const END: u8 = 0x7b;
/// A block's flag of four bytes of data its header adds.
const ADDED_DATA: u16 = 0x8000;
/// A file header's flag of sizes in 64 bits.
const LARGE: u16 = 0x0100;

/// RAR 5's flag of an extra area in a header.
const HAS_EXTRA: u64 = 0x0001;
/// Its flag of a data area after a header.
const HAS_DATA: u64 = 0x0002;
/// Its end of the archive's type.
const END_OF_ARCHIVE: u64 = 0x05;

fn exercise(data: &[u8]) {
    let volumes = cut(data);
    read_set(&volumes);
    let sealed: Vec<Vec<u8>> = volumes.iter().map(|volume| sealed(volume)).collect();
    let sealed: Vec<&[u8]> = sealed.iter().map(Vec::as_slice).collect();
    read_set(&sealed);
}

/// `data` cut into volumes: before every RAR signature after its first,
/// so that the first volume may carry a self-extractor's stub before its
/// own.
fn cut(data: &[u8]) -> Vec<&[u8]> {
    let signatures = (0..data.len()).filter(|&at| data[at..].starts_with(SIGNATURE));
    let mut starts: Vec<usize> = signatures.skip(1).collect();
    starts.push(data.len());
    let mut volumes = Vec::with_capacity(starts.len());
    let mut from = 0;
    for to in starts {
        volumes.push(&data[from..to]);
        from = to;
    }
    volumes
}

/// Every entry of the set `volumes` are, its first first, decoded forwards
/// and backwards.
fn read_set(volumes: &[&[u8]]) {
    // A decoder's memory and an entry's data bounded, so that a run stays
    // a run: a bomb the ratio lets through is a test's, not the fuzzer's.
    let limits = Limits {
        entry_bytes: 1 << 20,
        expanded_bytes: 1 << 22,
        ratio: u64::MAX,
        memory: 16 << 20,
        ..Limits::default()
    };
    let next = |index: u32| {
        Ok(usize::try_from(index)
            .ok()
            .and_then(|index| volumes.get(index))
            .map(|volume| Cursor::new(*volume)))
    };
    let Ok(mut archive) = rar::read_volumes(Cursor::new(volumes[0]), next, &limits) else {
        return;
    };
    let count = archive.entries().len();
    let mut first = Vec::with_capacity(count);
    for index in 0..count {
        let mut data = Vec::new();
        let extracted = archive.extract(index, &mut data);
        if let Ok(length) = extracted {
            let entry = &archive.entries()[index];
            assert!(entry.is_file(), "only a file has data");
            assert_eq!(length, entry.size, "the data is its stated size");
            assert_eq!(data.len() as u64, length, "every byte said is written");
            assert!(
                entry.first_volume <= entry.last_volume,
                "its volumes in order"
            );
        }
        first.push(extracted.ok().map(|_| data));
    }
    for index in (0..count).rev() {
        if let Some(expected) = &first[index] {
            let mut again = Vec::new();
            assert!(
                archive.extract(index, &mut again).is_ok(),
                "decoded once, decoded again"
            );
            assert_eq!(&again, expected, "the same bytes the second time");
        }
    }
}

/// `volume` with the CRC of every header it holds taken anew over what the
/// header holds, as RAR's formats lay them out -- RAR 4's technical note
/// and RARLAB's RAR 5.0 archive format note -- from its first signature
/// on: RAR 5's CRC32 of a header's size field and body, RAR 4's low half
/// of the CRC32 of a header's bytes after its CRC, a block passed over
/// sealed with the data its header adds, as the reader checks it. The walk
/// ends at a header it cannot follow, the rest left as it is.
fn sealed(volume: &[u8]) -> Vec<u8> {
    let mut sealed = volume.to_vec();
    let Some(start) = (0..volume.len()).find(|&at| volume[at..].starts_with(SIGNATURE)) else {
        return sealed;
    };
    match volume.get(start + SIGNATURE.len()..start + SIGNATURE.len() + 2) {
        Some([0x01, 0x00]) => seal_rar5(&mut sealed, start + 8),
        Some([0x00, _]) => seal_rar4(&mut sealed, start + 7),
        _ => {}
    }
    sealed
}

/// RAR 4's blocks from `at` on, each sealed by the low half of the CRC32
/// of its bytes after the CRC.
fn seal_rar4(volume: &mut [u8], mut at: usize) {
    // Below the volume's length, the small sums of a header's places hold.
    while let Some(head) = volume.get(at..).and_then(|rest| rest.get(..HEAD)) {
        let kind = head[2];
        if kind == MARKER {
            // A marker block is the signature, its "CRC" two letters.
            at += HEAD;
            continue;
        }
        let flags = u16::from_le_bytes([head[3], head[4]]);
        let size = usize::from(u16::from_le_bytes([head[5], head[6]]));
        if size < HEAD {
            return;
        }
        let word = |from: usize| {
            volume.get(at + from..at + from + 4).map_or(0, |bytes| {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            })
        };
        // What follows the header: a file's or a service block's packed
        // data, outside its CRC; another block's added data, inside it.
        let (sealed_length, after) = match kind {
            FILE | SERVICE => {
                let mut packed = u64::from(word(HEAD));
                if flags & LARGE != 0 {
                    packed |= u64::from(word(HEAD + 25)) << 32;
                }
                (size, usize::try_from(packed).unwrap_or(usize::MAX))
            }
            MAIN => (size, 0),
            _ if flags & ADDED_DATA != 0 => {
                let added = usize::try_from(word(HEAD)).unwrap_or(usize::MAX);
                (size.saturating_add(added), 0)
            }
            _ => (size, 0),
        };
        let Some(sealed) = volume.get(at + 2..at.saturating_add(sealed_length)) else {
            return;
        };
        let [low, high, _, _] = atomos_checksum::IEEE.checksum(sealed).to_le_bytes();
        volume[at..at + 2].copy_from_slice(&[low, high]);
        if kind == END {
            return;
        }
        at = at.saturating_add(sealed_length).saturating_add(after);
    }
}

/// RAR 5's headers from `at` on, each sealed by the CRC32 of its size
/// field and its body.
fn seal_rar5(volume: &mut [u8], mut at: usize) {
    // Below the volume's length, the small sums of a header's places hold.
    while at < volume.len() {
        let Some((size, length)) = number(volume, at + 4) else {
            return;
        };
        let body = at + 4 + length;
        let Some(end) = usize::try_from(size)
            .ok()
            .and_then(|size| body.checked_add(size))
            .filter(|&end| end <= volume.len())
        else {
            return;
        };
        let crc = atomos_checksum::IEEE.checksum(&volume[at + 4..end]);
        volume[at..at + 4].copy_from_slice(&crc.to_le_bytes());
        // The body: its type, its flags, the extra area's size where the
        // flags say one follows, the data's size where they say data does.
        let Some((kind, read)) = number(volume, body) else {
            return;
        };
        let Some((flags, more)) = number(volume, body + read) else {
            return;
        };
        let mut field = body + read + more;
        if flags & HAS_EXTRA != 0 {
            let Some((_, read)) = number(volume, field) else {
                return;
            };
            field += read;
        }
        let data = if flags & HAS_DATA == 0 {
            0
        } else {
            number(volume, field).map_or(0, |(data, _)| data)
        };
        if kind == END_OF_ARCHIVE {
            return;
        }
        at = usize::try_from(data)
            .ok()
            .and_then(|data| end.checked_add(data))
            .unwrap_or(usize::MAX);
    }
}

/// RAR 5's variable-length number at `at`: seven bits a byte, the least
/// significant first, the high bit saying another byte follows, ten bytes
/// at most; with how many bytes it took.
fn number(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, byte) in bytes.get(at..)?.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
