// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/main.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the reference pictures read by the png crate, the
// budget, the packed page unpacked and the segments written by hand are
// atomos's own.

//! What the crate's integration tests share: the streams and reference
//! pictures of `fixtures/`, the comparison of a decoded page with its
//! reference, and a writer of segments for the streams a test states
//! itself.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::io::Cursor;
use std::path::PathBuf;

use atomos_budget::{Budget, Limits};
use atomos_jbig2::{Error, File, Page, PageBitmap};

/// A picture as rows of pixels, true for black.
pub(crate) type Picture = Vec<Vec<bool>>;

/// The fixtures' directory.
fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

/// The JBIG2 file `fixtures/streams/<name>.jbig2`.
pub(crate) fn stream(name: &str) -> Vec<u8> {
    let path = fixtures().join("streams").join(format!("{name}.jbig2"));
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The reference picture `fixtures/references/<name>.png`, each pixel
/// black where its luma is below half, as upstream reads it.
pub(crate) fn reference(name: &str) -> Picture {
    let path = fixtures().join("references").join(format!("{name}.png"));
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().expect("the reference is a PNG");
    let mut pixels = vec![0; reader.output_buffer_size().expect("its size fits")];
    let frame = reader.next_frame(&mut pixels).expect("its frame decodes");
    let width = usize::try_from(frame.width).expect("a width fits");
    // Expanded and stripped to 8 bits, a line holds each pixel's samples
    // a byte each.
    let samples = frame.line_size / width;
    pixels
        .chunks(frame.line_size)
        .take(usize::try_from(frame.height).expect("a height fits"))
        .map(|line| {
            line.chunks(samples)
                .take(width)
                .map(|pixel| luma(pixel) < 128)
                .collect()
        })
        .collect()
}

/// The luma of a grey or colour pixel, its alpha left out.
fn luma(pixel: &[u8]) -> u32 {
    match pixel {
        [red, green, blue, ..] => {
            (299 * u32::from(*red) + 587 * u32::from(*green) + 114 * u32::from(*blue)) / 1000
        }
        [grey, ..] => u32::from(*grey),
        [] => 0,
    }
}

/// The part of `picture` at `x`, `y` of `width` by `height` pixels.
pub(crate) fn crop(
    picture: &Picture,
    (x, y, width, height): (usize, usize, usize, usize),
) -> Picture {
    picture[y..y + height]
        .iter()
        .map(|row| row[x..x + width].to_vec())
        .collect()
}

/// A budget with no limit of its own.
pub(crate) fn unlimited() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// A budget of `bytes` and `work`.
pub(crate) fn limited(bytes: u64, work: u64) -> Budget {
    Budget::new(Limits { bytes, work })
}

/// The pixels of a packed page, true for black.
pub(crate) fn pixels(bitmap: &PageBitmap) -> Picture {
    let width = bitmap.width() as usize;
    bitmap
        .rows()
        .map(|row| {
            (0..width)
                .map(|x| row[x / 8] & (0x80 >> (x % 8)) != 0)
                .collect()
        })
        .collect()
}

/// Asserts that `picture` is `expected`, naming the stream and the first
/// pixel that differs.
pub(crate) fn assert_picture(stream: &str, picture: &Picture, expected: &Picture) {
    assert_eq!(
        picture.len(),
        expected.len(),
        "{stream}: the number of rows"
    );
    for (y, (row, expected_row)) in picture.iter().zip(expected).enumerate() {
        assert_eq!(
            row.len(),
            expected_row.len(),
            "{stream}: the width of row {y}"
        );
        if let Some(x) = row.iter().zip(expected_row).position(|(a, b)| a != b) {
            panic!("{stream}: the first pixel that differs is at column {x} of row {y}");
        }
    }
}

/// Decodes `page`, which must decode, as a picture.
pub(crate) fn decode(stream: &str, page: &Page<'_>, budget: &Budget) -> Picture {
    let bitmap = page.decode(budget).unwrap_or_else(|error| {
        panic!("{stream}: the page decodes: {}", atomos_error::said(&error))
    });
    assert_eq!(
        (bitmap.width(), bitmap.height()),
        (page.width(), page.height()),
        "{stream}: the bitmap has the page's size"
    );
    pixels(&bitmap)
}

/// Asserts that the first page of file `stream` decodes to `expected`.
pub(crate) fn check_picture(stream: &str, expected: &Picture) {
    let data = self::stream(stream);
    let budget = unlimited();
    let file = File::new(&data, &budget)
        .unwrap_or_else(|error| panic!("{stream}: the file reads: {}", atomos_error::said(&error)));
    let page = file
        .page(0)
        .unwrap_or_else(|| panic!("{stream}: the file has a page"));
    assert_picture(stream, &decode(stream, &page, &budget), expected);
}

/// Asserts that the first page of file `stream` decodes to the reference
/// picture `reference`.
pub(crate) fn check(stream: &str, reference: &str) {
    check_picture(stream, &self::reference(reference));
}

/// Asserts that each `(stream, reference)` decodes to its reference.
pub(crate) fn check_all(cases: &[(&str, &str)]) {
    for (stream, reference) in cases {
        check(stream, reference);
    }
}

/// Asserts that file `stream` has a page for each of `references`, in
/// increasing page numbers, each decoding to its reference.
pub(crate) fn check_pages(stream: &str, references: &[&str]) {
    let data = self::stream(stream);
    let budget = unlimited();
    let file = File::new(&data, &budget)
        .unwrap_or_else(|error| panic!("{stream}: the file reads: {}", atomos_error::said(&error)));
    assert_eq!(
        file.page_count(),
        references.len(),
        "{stream}: the page count"
    );

    let mut previous = 0;
    for (page, reference) in file.pages().zip(references) {
        assert!(
            page.number() > previous,
            "{stream}: page {} after page {previous}",
            page.number()
        );
        previous = page.number();
        let expected = self::reference(reference);
        assert_picture(stream, &decode(stream, &page, &budget), &expected);
    }
}

/// Reads the file `data` and decodes each of its pages with `budget`:
/// the first refusal, or the pages.
pub(crate) fn decode_file(data: &[u8], budget: &Budget) -> Result<Vec<PageBitmap>, Error> {
    let file = File::new(data, budget)?;
    file.pages().map(|page| page.decode(budget)).collect()
}

/// The header and data of segment `number` of type `kind` on page `page`,
/// referring to `referred` (numbers of at most 255).
pub(crate) fn segment(number: u32, kind: u8, referred: &[u8], page: u8, data: &[u8]) -> Vec<u8> {
    let count = u8::try_from(referred.len()).expect("at most four referred segments");
    let mut bytes = number.to_be_bytes().to_vec();
    bytes.push(kind);
    bytes.push(count << 5);
    bytes.extend_from_slice(referred);
    bytes.push(page);
    bytes.extend_from_slice(
        &u32::try_from(data.len())
            .expect("a length fits")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(data);
    bytes
}

/// A page information segment's data: `width` by `height` pixels, no
/// resolution, `flags`, no striping.
pub(crate) fn page_information(width: u32, height: u32, flags: u8) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&width.to_be_bytes());
    data.extend_from_slice(&height.to_be_bytes());
    data.extend_from_slice(&[0; 8]);
    data.push(flags);
    data.extend_from_slice(&[0, 0]);
    data
}

/// A region segment information field: `width` by `height` pixels at the
/// page's origin, combined by OR.
pub(crate) fn region_information(width: u32, height: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&width.to_be_bytes());
    data.extend_from_slice(&height.to_be_bytes());
    data.extend_from_slice(&[0; 9]);
    data
}

/// A sequential file (T.88 Annex D.1) split as a PDF holds it (Annex
/// D.3): the segments of no page, for `/JBIG2Globals`, and the others,
/// for the image's stream. Only the short forms of the headers that the
/// fixtures use are read.
pub(crate) fn split(file: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(file[8] & 0x03, 0x01, "a sequential file with a page count");
    let mut position = 13;
    let mut globals = Vec::new();
    let mut page = Vec::new();

    while position < file.len() {
        let start = position;
        let number = u32::from_be_bytes(file[position..position + 4].try_into().expect("4 bytes"));
        let flags = file[position + 4];
        let count = usize::from(file[position + 5] >> 5);
        assert!(count < 5, "a short count of referred segments");
        let referred_size = match number {
            0..=256 => 1,
            257..=65_536 => 2,
            _ => 4,
        };
        position += 6 + count * referred_size;
        let page_association = if flags & 0x40 == 0 {
            position += 1;
            u32::from(file[position - 1])
        } else {
            position += 4;
            u32::from_be_bytes(file[position - 4..position].try_into().expect("4 bytes"))
        };
        let length = u32::from_be_bytes(file[position..position + 4].try_into().expect("4 bytes"));
        assert_ne!(length, u32::MAX, "a known data length");
        position += 4 + usize::try_from(length).expect("a length fits");

        let bytes = &file[start..position];
        if page_association == 0 {
            globals.extend_from_slice(bytes);
        } else {
            page.extend_from_slice(bytes);
        }
    }

    (globals, page)
}

/// Template 0's adaptive pixels at their nominal places (section
/// 6.2.5.3).
pub(crate) const NOMINAL_PIXELS: [u8; 8] = [0x03, 0xFF, 0xFD, 0xFF, 0x02, 0xFE, 0xFE, 0xFE];

/// The data of a generic region of `width` by `height` pixels at the
/// origin: its region flags `region_flags` (the combination operator),
/// its generic flags `flags`, its adaptive pixels `pixels`, its coded
/// `data`.
pub(crate) fn generic_region_data(
    (width, height): (u32, u32),
    region_flags: u8,
    flags: u8,
    pixels: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut bytes = region_information(width, height);
    bytes[16] = region_flags;
    bytes.push(flags);
    bytes.extend_from_slice(pixels);
    bytes.extend_from_slice(data);
    bytes
}

/// A Huffman symbol dictionary (segment `number`) of one black symbol of
/// 1 by 1 pixel, exported, by the standard tables B.4, B.2 and B.1.
pub(crate) fn one_pixel_dictionary(number: u32) -> Vec<u8> {
    let mut data = vec![0x00, 0x01];
    data.extend_from_slice(&1_u32.to_be_bytes());
    data.extend_from_slice(&1_u32.to_be_bytes());
    // HCDH 1 ('0'), DW 1 ('10'), OOB ('111111'), BMSIZE 0 ('0 0000'),
    // aligned; the uncompressed row; EXRUNLENGTH 0 and 1 by B.1.
    data.extend_from_slice(&[0x5F, 0x80, 0x80, 0x00, 0x40]);
    segment(number, SYMBOL_DICTIONARY, &[], 1, &data)
}

/// The symbol ID table of a text region of one symbol (section
/// 7.4.3.1.7): run code 1 of a 1-bit code, the 34 others of none, then
/// the symbol's code length 1 by it.
pub(crate) const ONE_SYMBOL_IDS: [u8; 18] =
    [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// The data of a Huffman text region of 8 by 8 pixels at the origin, its
/// symbols placed by their top left corners, by the tables B.6, B.8 and
/// B.11: `instances` instances, the symbol ID table `symbol_ids`, then
/// `data`.
pub(crate) fn huffman_text_region_data(instances: u32, symbol_ids: &[u8], data: &[u8]) -> Vec<u8> {
    let mut bytes = region_information(8, 8);
    bytes.extend_from_slice(&[0x00, 0x11, 0x00, 0x00]);
    bytes.extend_from_slice(&instances.to_be_bytes());
    bytes.extend_from_slice(symbol_ids);
    bytes.extend_from_slice(data);
    bytes
}

/// The embedded page `data` read and decoded with no limit.
pub(crate) fn decode_embedded(data: &[u8]) -> Result<PageBitmap, Error> {
    let budget = unlimited();
    Page::embedded(data, None, &budget)?.decode(&budget)
}

/// The segment type of a page information segment.
pub(crate) const PAGE_INFORMATION: u8 = 48;
/// The segment type of an end-of-page segment.
pub(crate) const END_OF_PAGE: u8 = 49;
/// The segment type of a symbol dictionary.
pub(crate) const SYMBOL_DICTIONARY: u8 = 0;
/// The segment type of a pattern dictionary.
pub(crate) const PATTERN_DICTIONARY: u8 = 16;
/// The segment type of an intermediate text region.
pub(crate) const INTERMEDIATE_TEXT_REGION: u8 = 4;
/// The segment type of an immediate text region.
pub(crate) const IMMEDIATE_TEXT_REGION: u8 = 6;
/// The segment type of an intermediate halftone region.
pub(crate) const INTERMEDIATE_HALFTONE_REGION: u8 = 20;
/// The segment type of an intermediate generic region.
pub(crate) const INTERMEDIATE_GENERIC_REGION: u8 = 36;
/// The segment type of an immediate generic region.
pub(crate) const IMMEDIATE_GENERIC_REGION: u8 = 38;
/// The segment type of an intermediate generic refinement region.
pub(crate) const INTERMEDIATE_REFINEMENT_REGION: u8 = 40;
/// The segment type of an immediate generic refinement region.
pub(crate) const IMMEDIATE_REFINEMENT_REGION: u8 = 42;

/// An embedded stream of page 1: its page information of `width` by
/// `height` pixels with `flags`, `segments` after it, and its end.
pub(crate) fn embedded(width: u32, height: u32, flags: u8, segments: &[Vec<u8>]) -> Vec<u8> {
    let mut data = segment(
        0,
        PAGE_INFORMATION,
        &[],
        1,
        &page_information(width, height, flags),
    );
    for bytes in segments {
        data.extend_from_slice(bytes);
    }
    let last = u32::try_from(segments.len() + 1).expect("a segment number fits");
    data.extend_from_slice(&segment(last, END_OF_PAGE, &[], 1, &[]));
    data
}
