// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/main.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the reference pictures read by the png crate, the
// budget, the packed page unpacked, the segments written by hand and the
// files' segments read are atomos's own.

//! What the crate's integration tests share: the streams and reference
//! pictures of `fixtures/`, the comparison of a decoded page with its
//! reference, a writer of segments for the streams a test states
//! itself, and a reader of a file's segments.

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

/// The page and the globals of the embedded stream `name`, as a PDF
/// image and its `/JBIG2Globals` hold them: `fixtures/embedded/<name>.page`
/// and `<name>.globals`.
pub(crate) fn embedded_stream(name: &str) -> (Vec<u8>, Vec<u8>) {
    let read = |kind: &str| {
        let path = fixtures().join("embedded").join(format!("{name}.{kind}"));
        std::fs::read(&path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
    };
    (read("page"), read("globals"))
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
    let file = File::read(&data, &budget)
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
    let file = File::read(&data, &budget)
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
    let file = File::read(data, budget)?;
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

/// A JBIG2 file (T.88 Annex D.1 or D.2) split as a PDF holds it (Annex
/// D.3): the segments of no page, for `/JBIG2Globals`, and the others,
/// for the image's stream, in file order.
pub(crate) fn split(file: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut globals = Vec::new();
    let mut page = Vec::new();
    for segment in segments(file) {
        let into = if segment.page == 0 {
            &mut globals
        } else {
            &mut page
        };
        into.extend_from_slice(&segment.header);
        into.extend_from_slice(&segment.data);
    }
    (globals, page)
}

/// A segment of a JBIG2 file (T.88 7.2): its header's bytes, its data's,
/// its type and the page it belongs to.
#[derive(Debug)]
pub(crate) struct Segment {
    /// The header, its data length stated.
    pub(crate) header: Vec<u8>,
    /// The data.
    pub(crate) data: Vec<u8>,
    /// The type (T.88 7.3).
    pub(crate) kind: u8,
    /// The page association: 0 for none.
    pub(crate) page: u32,
}

/// The segment types of the generic regions, intermediate, immediate and
/// immediate lossless (T.88 7.3), whose data's end a reader finds where
/// their length is unknown (T.88 7.2.7).
const GENERIC_REGIONS: [u8; 3] = [
    INTERMEDIATE_GENERIC_REGION,
    IMMEDIATE_GENERIC_REGION,
    IMMEDIATE_LOSSLESS_GENERIC_REGION,
];

/// A big-endian word of `bytes` at `at`, where it has one.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
}

/// The header of the segment at `at` of `file`: where it ends, its type
/// and page, and its data length; none where the file ends inside it.
fn segment_header(file: &[u8], at: usize) -> Option<(usize, u8, u32, u32)> {
    let number = word(file, at)?;
    let flags = *file.get(at + 4)?;
    let mut place = at + 5;
    // T.88 7.2.4: three bits of count, or 7 and a count of 29 bits with a
    // retention bit for the segment and for each it refers to.
    let referred = if file.get(place)? >> 5 == 7 {
        let count = word(file, place)? & 0x1FFF_FFFF;
        place += 4 + usize::try_from(count + 1).ok()?.div_ceil(8);
        count
    } else {
        let count = u32::from(file.get(place)? >> 5);
        place += 1;
        count
    };
    // T.88 7.2.5: each number in the fewest bytes the segment's own number
    // allows.
    let size = match number {
        0..=256 => 1,
        257..=65_536 => 2,
        _ => 4,
    };
    place = place.checked_add(size * usize::try_from(referred).ok()?)?;
    let page = if flags & 0x40 == 0 {
        place += 1;
        u32::from(*file.get(place - 1)?)
    } else {
        place += 4;
        word(file, place - 4)?
    };
    Some((place, flags & 0x3F, page, word(file, place)?))
}

/// The length of an immediate generic region's data of unknown length at
/// `at` (T.88 7.2.7): its region's information and flags, then its coded
/// data to the end marker -- `FF AC` arithmetic, `00 00` MMR -- and the
/// row count after it; the rest of the file where it has no end marker.
fn unknown_length(file: &[u8], at: usize) -> usize {
    let rest = file.len().saturating_sub(at);
    let Some(&flags) = file.get(at + 17) else {
        return rest;
    };
    let mmr = flags & 1 != 0;
    let template = (flags >> 1) & 3;
    let pixels = match (mmr, template, flags & 0x10 != 0) {
        (true, _, _) => 0,
        (false, 0, true) => 24,
        (false, 0, false) => 8,
        _ => 2,
    };
    let start = (at + 18 + pixels).min(file.len());
    let marker: &[u8] = if mmr { &[0, 0] } else { &[0xFF, 0xAC] };
    file[start..]
        .windows(2)
        .position(|window| window == marker)
        .map_or(rest, |end| (start + end + 2 + 4 - at).min(rest))
}

/// The segments of the JBIG2 file `file` (T.88 Annex D.1 and D.2), in
/// file order, an unknown data length found and stated, and a segment the
/// file ends inside cut where it ends.
pub(crate) fn segments(file: &[u8]) -> Vec<Segment> {
    // T.88 D.4: the identifier, the flags -- bit 0 sequential, bit 1 the
    // number of pages unknown -- and the number of pages where it is known.
    let flags = file[8];
    let mut at = if flags & 2 == 0 { 13 } else { 9 };
    let sequential = flags & 1 != 0;
    let mut headers = Vec::new();
    let mut segments = Vec::new();
    let data = |from: usize, length: usize| {
        &file[from.min(file.len())..from.saturating_add(length).min(file.len())]
    };
    while let Some((end, kind, page, length)) = segment_header(file, at) {
        let data_at = end + 4;
        if sequential {
            // T.88 7.2.7 leaves the length unknown for an immediate generic
            // region alone; the crate reads it of an intermediate one too.
            let length = if length == u32::MAX && GENERIC_REGIONS.contains(&kind) {
                unknown_length(file, data_at)
            } else if length == u32::MAX {
                file.len().saturating_sub(data_at)
            } else {
                usize::try_from(length).expect("a length fits")
            };
            segments.push(stated(&file[at..end], data(data_at, length), kind, page));
            at = data_at.saturating_add(length);
        } else {
            headers.push((at, end, kind, page, length));
            at = data_at;
        }
        if kind == END_OF_FILE {
            break;
        }
    }
    for (header, end, kind, page, length) in headers {
        let length = usize::try_from(length).expect("a length fits");
        segments.push(stated(&file[header..end], data(at, length), kind, page));
        at = at.saturating_add(length);
    }
    segments
}

/// A segment of `header`, whose data length is to be stated, and `data`.
fn stated(header: &[u8], data: &[u8], kind: u8, page: u32) -> Segment {
    let mut header = header.to_vec();
    header.extend_from_slice(
        &u32::try_from(data.len())
            .expect("a length fits")
            .to_be_bytes(),
    );
    Segment {
        header,
        data: data.to_vec(),
        kind,
        page,
    }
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
/// The segment type of an end-of-file segment (T.88 7.4.11).
pub(crate) const END_OF_FILE: u8 = 51;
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
/// The segment type of an immediate lossless generic region.
pub(crate) const IMMEDIATE_LOSSLESS_GENERIC_REGION: u8 = 39;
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
