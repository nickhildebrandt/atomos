// SPDX-License-Identifier: Apache-2.0

//! Metadata blocks: the stream that carries inodes, directories and the tables.
//!
//! Everything here is checked by reading the stream back with the format
//! description in hand — the two-byte header, its top bit, the 8 KiB ceiling —
//! rather than by asking the writer what it wrote.

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_image::squashfs::metadata::{BLOCK_SIZE, Reference, Writer, read};
use atomos_image::squashfs::{Compressor, Decompressor, Uncompressed, Zstd};

/// A compressor that never shrinks anything, so the uncompressed path is
/// reachable on purpose rather than by luck.
struct Expands;

impl Compressor for Expands {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Uncompressed> {
        let mut out = data.to_vec();
        out.push(0xFF);
        Ok(out)
    }
    fn id(&self) -> u16 {
        0
    }
}

/// Read a whole stream back as one run of bytes, plus the block boundaries.
fn read_all(stream: &[u8], decompressor: &dyn Decompressor) -> (Vec<u8>, Vec<usize>) {
    let mut out = Vec::new();
    let mut starts = Vec::new();
    let mut at = 0;
    while at < stream.len() {
        starts.push(at);
        let (block, next) = read(stream, at, decompressor).expect("a readable block");
        out.extend_from_slice(&block);
        at = next;
    }
    (out, starts)
}

#[test]
fn what_goes_in_comes_back_out_in_order() {
    let zstd = Zstd::default();
    let mut writer = Writer::new();
    for record in [&b"first"[..], b"second", b"third"] {
        writer.push(record, &zstd).unwrap();
    }
    let stream = writer.finish(&zstd).unwrap();
    let (contents, _) = read_all(&stream, &zstd);
    assert_eq!(contents, b"firstsecondthird");
}

#[test]
fn a_record_is_addressed_by_its_block_and_its_offset() {
    let zstd = Zstd::default();
    let mut writer = Writer::new();
    let first = writer.push(b"aaaa", &zstd).unwrap();
    let second = writer.push(b"bbbb", &zstd).unwrap();

    assert_eq!(
        first,
        Reference {
            block: 0,
            offset: 0
        }
    );
    assert_eq!(
        second,
        Reference {
            block: 0,
            offset: 4
        },
        "the second record sits four bytes into the same block"
    );
}

#[test]
fn a_reference_packs_the_way_the_format_stores_it() {
    // Block start in the upper bits, offset in the lower sixteen. Getting this
    // backwards produces a number that looks plausible and points nowhere.
    let reference = Reference {
        block: 0x0001_2345,
        offset: 0x6789,
    };
    assert_eq!(reference.packed(), 0x0001_2345_6789);
}

#[test]
fn the_stream_is_chopped_at_eight_kilobytes_uncompressed() {
    let zstd = Zstd::default();
    let mut writer = Writer::new();
    // Incompressible, so the block boundaries are about the uncompressed size
    // and not about how well one run of bytes happens to squeeze.
    let noise: Vec<u8> = (0..BLOCK_SIZE * 3 + 100)
        .map(|index| {
            let scrambled = (index as u64).wrapping_mul(2_654_435_761) >> 13;
            u8::try_from(scrambled & 0xFF).unwrap()
        })
        .collect();
    writer.push(&noise, &zstd).unwrap();
    let stream = writer.finish(&zstd).unwrap();

    let (contents, starts) = read_all(&stream, &zstd);
    assert_eq!(contents, noise, "the stream did not survive the chopping");
    assert_eq!(starts.len(), 4, "three full blocks and a remainder");
}

#[test]
fn a_record_may_straddle_a_boundary() {
    // The format allows it and mksquashfs relies on it. A writer that padded
    // to avoid it would be writing a different format, and a reader that
    // assumed against it would stop mid-inode.
    let zstd = Zstd::default();
    let mut writer = Writer::new();
    writer.push(&vec![0xAB; BLOCK_SIZE - 3], &zstd).unwrap();
    let straddling = writer.push(b"0123456789", &zstd).unwrap();
    let stream = writer.finish(&zstd).unwrap();

    assert_eq!(
        straddling,
        Reference {
            block: 0,
            offset: u16::try_from(BLOCK_SIZE - 3).unwrap()
        },
        "a record that crosses a boundary is still addressed where it starts"
    );
    let (contents, starts) = read_all(&stream, &zstd);
    assert_eq!(&contents[BLOCK_SIZE - 3..], b"0123456789");
    assert_eq!(starts.len(), 2);
}

#[test]
fn a_block_that_does_not_shrink_is_stored_as_it_is() {
    // Not an optimisation: the format says so. A reader handed a "compressed"
    // block that the compressor made larger has nothing it can do with it.
    let mut writer = Writer::new();
    writer.push(b"whatever", &Expands).unwrap();
    let stream = writer.finish(&Expands).unwrap();

    let header = u16::from_le_bytes([stream[0], stream[1]]);
    assert_ne!(header & 0x8000, 0, "the uncompressed flag is not set");
    assert_eq!(
        usize::from(header & 0x7FFF),
        8,
        "the stored length is wrong"
    );
    assert_eq!(&stream[2..], b"whatever");
}

#[test]
fn an_empty_stream_is_empty_rather_than_one_empty_block() {
    let zstd = Zstd::default();
    assert_eq!(Writer::new().finish(&zstd).unwrap(), b"");
}

#[test]
fn the_position_of_the_next_record_is_available_before_writing_it() {
    // The tables are written by pushing a record and recording where it went,
    // and several of them need the address before the bytes exist.
    let zstd = Zstd::default();
    let mut writer = Writer::new();
    let before = writer.position().unwrap();
    let actual = writer.push(b"record", &zstd).unwrap();
    assert_eq!(before, actual);
}

// --- reading bytes nobody wrote ----------------------------------------

#[test]
fn a_malformed_stream_is_a_message_rather_than_a_panic() {
    // This function is on the fuzz target's path, so every shape has to come
    // back as an error.
    let zstd = Zstd::default();
    for (stream, at, expected) in [
        (vec![], 0usize, "no header"),
        (vec![0x01], 0, "no header"),
        (vec![0x00, 0x00], 0, "length of zero"),
        (vec![0x00, 0x80], 0, "length of zero"),
        (vec![0xFF, 0x7F, 0x01], 0, "does not have"),
        (vec![0x10, 0x00, 0x01, 0x02], 0, "does not have"),
    ] {
        let error = read(&stream, at, &zstd).expect_err("not a readable block");
        assert!(
            error.to_string().contains(expected),
            "for {stream:?} expected {expected:?}, got: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_block_claiming_to_decompress_past_the_ceiling_is_refused() {
    // A stream is arbitrary bytes when it is being fuzzed, and an unbounded
    // decoder answers "this expands to four gigabytes" by trying.
    let zstd = Zstd::default();
    let mut encoder = Encoder::new(Encoding::Zstd(atomos_archive_methods::Zstd(1)), Vec::new())
        .expect("an encoder");
    encoder
        .write_all(&vec![0u8; BLOCK_SIZE * 4])
        .expect("written");
    let oversized = encoder.finish().expect("finished");
    let mut stream = u16::try_from(oversized.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    stream.extend_from_slice(&oversized);

    let error = read(&stream, 0, &zstd).expect_err("past the ceiling");
    assert!(
        error.to_string().contains("more than") || error.to_string().contains("past the"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_compressed_block_that_is_not_compressed_data_is_a_message() {
    let zstd = Zstd::default();
    let stream = vec![0x04, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    let error = read(&stream, 0, &zstd)
        .expect_err("not a zstd frame")
        .to_string();
    assert!(!error.is_empty(), "an empty explanation is no explanation");
}

#[test]
fn a_stored_block_larger_than_the_ceiling_is_refused_too() {
    // The uncompressed path has no decompressor to enforce the limit for it:
    // the length field holds fifteen bits, so a stream can declare a stored
    // block of thirty thousand bytes where the format allows eight thousand.
    let zstd = Zstd::default();
    let body = vec![0x00; 20_000];
    let mut stream = (u16::try_from(body.len()).unwrap() | 0x8000)
        .to_le_bytes()
        .to_vec();
    stream.extend_from_slice(&body);

    let error = read(&stream, 0, &zstd).expect_err("past the ceiling");
    assert!(
        error.to_string().contains("past the"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_compressor_identifies_itself_the_way_the_superblock_records_it() {
    // The superblock stores a number, not a name. Six is zstd; writing four
    // there produces an image the kernel tries to read as xz.
    assert_eq!(Zstd::default().id(), 6);
}
