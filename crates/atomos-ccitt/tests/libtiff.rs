// SPDX-License-Identifier: Apache-2.0
//
// atomos's own.

//! The fax decoder held to libtiff's coder (decision 0254, REQ-PDF-156):
//! pictures drawn by the test are coded by libtiff's `tiffcp` in Group 3's
//! one- and two-dimensional coding, with and without fill before the
//! end-of-line codes, and in Group 4, and their strips decoded here to the
//! picture, bit for bit; and the crate's own streams that a TIFF file can
//! carry are decoded by libtiff to the pixels the crate decodes. libtiff
//! is Debian's, pinned (decision 0077): an implementation of T.4 and T.6
//! independent of the crate's origin, hayro-ccitt.
//!
//! The TIFF files around the strips are written and read here, a strip a
//! file and nothing else (TIFF 6.0, sections 2, 3, 10 and 11): atomos has
//! no TIFF crate yet.

mod common;

use std::path::Path;

use atomos_ccitt::{Coding, Parameters};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::{Bitmap, decoded, reference, stream};

/// TIFF's compression of a strip left uncompressed (TIFF 6.0, section 3).
const UNCOMPRESSED: u16 = 1;

/// TIFF's Modified Huffman compression: T.4's one-dimensional coding, each
/// row starting on a byte, no end-of-line codes (TIFF 6.0, section 10).
const MODIFIED_HUFFMAN: u16 = 2;

/// TIFF's T.4 compression, Group 3 (TIFF 6.0, section 11): every row
/// after an end-of-line code.
const GROUP_3: u16 = 3;

/// TIFF's T.6 compression, Group 4 (TIFF 6.0, section 11).
const GROUP_4: u16 = 4;

/// `T4Options`' bit of the two-dimensional coding (TIFF 6.0, section 11).
const TWO_DIMENSIONAL: u32 = 1;

/// `T4Options`' bit of the fill before each end-of-line code, so that it
/// ends on a byte (TIFF 6.0, section 11): PDF's `/EncodedByteAlign` with
/// `/EndOfLine`.
const FILLED: u32 = 4;

/// A place of the test's own (§5d rule 31).
fn place() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-ccitt-libtiff-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// libtiff's `tiffcp`, Debian's pinned (decision 0077), run in `place`
/// with `arguments`: whether it copied, and what it said.
fn tiffcp(place: &Path, arguments: &[&str]) -> (bool, String) {
    let words = atomos_testkit_oracles::oracle::words("tiffcp");
    let output = Run::new(&words[0])
        .args(&words[1..])
        .args(arguments)
        .current_dir(place)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("tiffcp {arguments:?}: {}", atomos_error::said(&error)));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// TIFF's field type SHORT, two bytes (TIFF 6.0, section 2).
const SHORT: u16 = 3;
/// TIFF's field type LONG, four bytes.
const LONG: u16 = 4;
/// TIFF's field type RATIONAL, two LONGs.
const RATIONAL: u16 = 5;

/// A TIFF file of one strip of a bilevel picture of `columns` by `rows`,
/// its strip's `data` compressed as `compression` says, with `T4Options`
/// where they are given: little-endian, white zero
/// (`PhotometricInterpretation` 0), a byte's first pixel its most
/// significant bit (`FillOrder` 1), at fax's 204 by 196 pixels an inch.
fn tiff(
    (columns, rows): (u32, u32),
    compression: u16,
    t4_options: Option<u32>,
    data: &[u8],
) -> Vec<u8> {
    let count = if t4_options.is_some() { 14 } else { 13 };
    // The header, the directory's count, its entries and the offset of the
    // next (none), then the two resolutions, then the strip.
    let resolutions = 8 + 2 + 12 * count + 4;
    let strip = resolutions + 16;
    let length = u32::try_from(data.len()).expect("a strip's length fits");
    let mut entries = vec![
        (256, LONG, columns),
        (257, LONG, rows),
        (258, SHORT, 1),
        (259, SHORT, u32::from(compression)),
        (262, SHORT, 0),
        (266, SHORT, 1),
        (273, LONG, strip),
        (277, SHORT, 1),
        (278, LONG, rows),
        (279, LONG, length),
        (282, RATIONAL, resolutions),
        (283, RATIONAL, resolutions + 8),
        (296, SHORT, 2),
    ];
    if let Some(options) = t4_options {
        entries.push((292, LONG, options));
        entries.sort_unstable_by_key(|(tag, _, _)| *tag);
    }
    let mut file = b"II*\0".to_vec();
    file.extend_from_slice(&8_u32.to_le_bytes());
    file.extend_from_slice(&u16::try_from(count).expect("a few entries").to_le_bytes());
    for (tag, kind, value) in entries {
        file.extend_from_slice(&u16::to_le_bytes(tag));
        file.extend_from_slice(&u16::to_le_bytes(kind));
        file.extend_from_slice(&1_u32.to_le_bytes());
        // A SHORT is the first two of the field's four bytes, which a
        // little-endian LONG of its value writes.
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(&0_u32.to_le_bytes());
    for (numerator, denominator) in [(204_u32, 1_u32), (196, 1)] {
        file.extend_from_slice(&numerator.to_le_bytes());
        file.extend_from_slice(&denominator.to_le_bytes());
    }
    file.extend_from_slice(data);
    file
}

/// What the first directory of the TIFF `file` says of its one strip: its
/// compression, its `T4Options` (0 where none) and the strip's bytes. A
/// file of either byte order (TIFF 6.0, section 2); one of more strips
/// fails the test, as `tiffcp -r` is asked for one.
fn strip_of(file: &[u8]) -> (u16, u32, Vec<u8>) {
    let big = file.starts_with(b"MM");
    let half = |at: usize| {
        let bytes = [file[at], file[at + 1]];
        if big {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        }
    };
    let word = |at: usize| {
        let bytes = [file[at], file[at + 1], file[at + 2], file[at + 3]];
        if big {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    let at = |offset: u32| usize::try_from(offset).expect("an offset fits");
    let directory = at(word(4));
    let (mut compression, mut options, mut offset, mut length) = (UNCOMPRESSED, 0, None, None);
    for entry in 0..usize::from(half(directory)) {
        let place = directory + 2 + 12 * entry;
        let (tag, kind, count) = (half(place), half(place + 2), word(place + 4));
        // A SHORT value lies in the field's first two bytes in either order.
        let value = if kind == SHORT {
            u32::from(half(place + 8))
        } else {
            word(place + 8)
        };
        match tag {
            259 => compression = u16::try_from(value).expect("a compression is a SHORT"),
            292 => options = value,
            273 | 279 => {
                assert_eq!(count, 1, "tag {tag}: the file has one strip");
                if tag == 273 {
                    offset = Some(at(value));
                } else {
                    length = Some(at(value));
                }
            }
            _ => {}
        }
    }
    let offset = offset.expect("StripOffsets");
    let length = length.expect("StripByteCounts");
    (compression, options, file[offset..offset + length].to_vec())
}

/// The picture packed as a TIFF strip of white zero: each row padded to a
/// whole byte, a black pixel a set bit, the first pixel the most
/// significant.
fn tiff_strip(picture: &Bitmap) -> Vec<u8> {
    picture
        .iter()
        .flat_map(|row| {
            row.chunks(8).map(|eight| {
                eight.iter().enumerate().fold(0_u8, |byte, (index, white)| {
                    byte | u8::from(!white) << (7 - index)
                })
            })
        })
        .collect()
}

/// The picture of `columns` by `rows` packed in `strip` as [`tiff_strip`]
/// packs it, the strip whole.
fn strip_picture(strip: &[u8], columns: usize, rows: usize) -> Bitmap {
    let stride = columns.div_ceil(8);
    assert_eq!(strip.len(), stride * rows, "a strip of every row");
    (0..rows)
        .map(|y| {
            (0..columns)
                .map(|x| strip[y * stride + x / 8] & (0x80 >> (x % 8)) == 0)
                .collect()
        })
        .collect()
}

/// How a picture drawn by a property test is coded: `tiffcp`'s `-c`
/// option and the parameters of ISO 32000-2 Table 11 that read it.
const CODINGS: [(&str, Coding, bool); 5] = [
    ("g4", Coding::Group4, false),
    ("g3:1d", Coding::Group3OneDimensional, false),
    ("g3:2d", Coding::Group3TwoDimensional, false),
    ("g3:1d:fill", Coding::Group3OneDimensional, true),
    ("g3:2d:fill", Coding::Group3TwoDimensional, true),
];

/// `picture` coded by `tiffcp -c <coding>`, as `strip_of` reads it from
/// the file `tiffcp` wrote.
fn coded_by_libtiff(place: &Path, picture: &Bitmap, coding: &str) -> (u16, u32, Vec<u8>) {
    let columns = u32::try_from(picture[0].len()).expect("columns fit");
    let rows = u32::try_from(picture.len()).expect("rows fit");
    std::fs::write(
        place.join("drawn.tif"),
        tiff((columns, rows), UNCOMPRESSED, None, &tiff_strip(picture)),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (copied, said) = tiffcp(
        place,
        &[
            "-c",
            coding,
            "-r",
            &rows.to_string(),
            "drawn.tif",
            "coded.tif",
        ],
    );
    assert!(copied, "tiffcp -c {coding}: {said}");
    let file = std::fs::read(place.join("coded.tif"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    strip_of(&file)
}

/// A row of a drawn picture: runs of alternating colours, from white, the
/// last colour to the row's end; or the row above moved by a few pixels,
/// its edge pixel repeated, so that the two-dimensional codings find the
/// changes of the row above near.
#[derive(Debug, Clone)]
enum Drawn {
    /// Runs of alternating colours, from white.
    Runs(Vec<usize>),
    /// The row above moved right by this many pixels, or left.
    Moved(i32),
}

/// A picture of `columns` drawn row by row as `rows` say, true for white.
fn drawn(columns: usize, rows: &[Drawn]) -> Bitmap {
    let mut picture: Bitmap = Vec::with_capacity(rows.len());
    for row in rows {
        let made = match row {
            Drawn::Runs(runs) => {
                let mut made = Vec::with_capacity(columns);
                let mut white = true;
                for run in runs {
                    let taken = (*run).min(columns - made.len());
                    made.extend(std::iter::repeat_n(white, taken));
                    white = !white;
                }
                made.resize(columns, white);
                made
            }
            Drawn::Moved(by) => {
                let above = picture
                    .last()
                    .cloned()
                    .unwrap_or_else(|| vec![true; columns]);
                (0..columns)
                    .map(|x| {
                        let from = i64::try_from(x).expect("a column fits") - i64::from(*by);
                        let from = usize::try_from(from.max(0)).expect("not below 0");
                        above[from.min(columns - 1)]
                    })
                    .collect()
            }
        };
        picture.push(made);
    }
    picture
}

/// Pictures of 1 to 2,600 columns -- the fax's 1,728 among them, and
/// often rows past 2,560 pixels, which the make-up codes of T.4 Table 3
/// reach -- and of 1 to 16 rows.
fn pictures() -> impl Strategy<Value = Bitmap> {
    let row = prop_oneof![
        prop::collection::vec(1..=3000_usize, 0..12).prop_map(Drawn::Runs),
        prop::collection::vec(1..=8_usize, 0..64).prop_map(Drawn::Runs),
        (-3..=3_i32).prop_map(Drawn::Moved),
    ];
    (
        prop_oneof![
            1..=64_usize,
            65..=2600_usize,
            2561..=2600_usize,
            Just(1728_usize)
        ],
        prop::collection::vec(row, 1..=16),
    )
        .prop_map(|(columns, rows)| drawn(columns, &rows))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-156, REQ-PDF-21. Technique: differential, property.
    /// Oracle: reference -- libtiff's coder, Debian's pinned (decision
    /// 0077), which codes the drawn picture; the picture itself decides.
    /// (Each of Group 4, Group 3 in one and in two dimensions, each of
    /// those with fill before its end-of-line codes, read with the
    /// parameters of ISO 32000-2 Table 11 that say it.)
    #[test]
    #[ignore = "an oracle: needs the pinned tiffcp, and unshare, and the mechanism stage runs it"]
    fn pictures_libtiff_codes_decode_to_themselves_bit_for_bit(
        picture in pictures(),
        coding in 0..CODINGS.len(),
    ) {
        let (option, coding, filled) = CODINGS[coding];
        let place = place();
        let (compression, options, data) = coded_by_libtiff(place.path(), &picture, option);
        let group_3 = coding != Coding::Group4;
        prop_assert_eq!(compression, if group_3 { GROUP_3 } else { GROUP_4 });
        prop_assert_eq!(options & TWO_DIMENSIONAL != 0, coding == Coding::Group3TwoDimensional);
        prop_assert_eq!(options & FILLED != 0, filled);
        let parameters = Parameters {
            columns: u32::try_from(picture[0].len()).expect("columns fit"),
            rows: Some(u32::try_from(picture.len()).expect("rows fit")),
            coding,
            end_of_line: group_3,
            encoded_byte_align: filled,
            end_of_block: false,
            damaged_rows_before_error: 0,
        };
        let (result, rows) = decoded(&data, &parameters);
        prop_assert!(result.is_ok(), "{option}: {}", result.map_or_else(|error| atomos_error::said(&error), |_| String::new()));
        prop_assert_eq!(rows, picture, "{}", option);
    }
}

/// How one of the crate's own streams is read: the parameters of ISO
/// 32000-2 Table 11 its own test reads it with -- its coding, and
/// `/EndOfLine`, `/EncodedByteAlign` and `/EndOfBlock` -- and the picture
/// it is decoded to.
#[derive(Debug, Clone, Copy)]
struct Read {
    /// The stream's name.
    stream: &'static str,
    /// The name of its reference picture.
    reference: &'static str,
    /// Its coding, as `/K` says it.
    coding: Coding,
    /// `/EndOfLine`.
    end_of_line: bool,
    /// `/EncodedByteAlign`.
    encoded_byte_align: bool,
    /// `/EndOfBlock`.
    end_of_block: bool,
}

/// A stream of the crate's own, read as its test reads it.
const fn read(
    stream: &'static str,
    reference: &'static str,
    coding: Coding,
    (end_of_line, encoded_byte_align, end_of_block): (bool, bool, bool),
) -> Read {
    Read {
        stream,
        reference,
        coding,
        end_of_line,
        encoded_byte_align,
        end_of_block,
    }
}

/// Group 4.
const G4: Coding = Coding::Group4;
/// Group 3 in one dimension.
const G3_1D: Coding = Coding::Group3OneDimensional;
/// Group 3 in two dimensions.
const G3_2D: Coding = Coding::Group3TwoDimensional;

/// The crate's streams that a TIFF file carries -- Group 4 without
/// alignment or end-of-line codes, Group 3 with an end-of-line code before
/// every row, and Group 3's one-dimensional rows each on a byte without
/// them, TIFF's Modified Huffman -- read as their tests read them. Left
/// out: Group 3 rows without end-of-line codes but those, which TIFF
/// cannot say (section 11: libtiff seeks an end-of-line code before each
/// row), Group 4 rows on a byte or after end-of-line codes, which neither
/// can it, and the damaged streams, which have no right reading to hold
/// libtiff's to: each decoder mends a damaged row its own way.
const CARRIED: [Read; 24] = [
    read("g4", "base", G4, (false, false, false)),
    read("g4_eofb", "base", G4, (false, false, true)),
    read("g4_eofb_pad_bits", "base", G4, (false, false, true)),
    read("g4_eofb_trailing_data", "base", G4, (false, false, true)),
    read("codes_g4", "wedge", G4, (false, false, false)),
    read("edges_g4", "edges", G4, (false, false, false)),
    read("mode_pass_g4", "mode_pass", G4, (false, false, false)),
    read(
        "mode_vertical_g4",
        "mode_vertical",
        G4,
        (false, false, false),
    ),
    read(
        "mode_horizontal_g4",
        "mode_horizontal",
        G4,
        (false, false, false),
    ),
    read("width_1_g4", "width_1", G4, (false, false, false)),
    read("height_1_g4", "height_1", G4, (false, false, false)),
    read("g3_1d_eol", "base", G3_1D, (true, false, false)),
    read("g3_1d_eol_fill", "base", G3_1D, (true, false, false)),
    read("g3_1d_long_fill", "base", G3_1D, (true, false, false)),
    read("g3_1d_rtc", "base", G3_1D, (true, false, true)),
    read("g3_1d_byte_align", "base", G3_1D, (false, true, false)),
    read("g3_1d_byte_align_eol", "base", G3_1D, (true, true, false)),
    read(
        "g3_1d_byte_align_eol_fill",
        "base",
        G3_1D,
        (true, true, false),
    ),
    read("g3_1d_byte_align_rtc", "base", G3_1D, (true, true, true)),
    read("g3_2d_eol", "base", G3_2D, (true, false, false)),
    read("g3_2d_eol_fill", "base", G3_2D, (true, false, false)),
    read("g3_2d_rtc", "base", G3_2D, (true, false, true)),
    read("g3_2d_byte_align_eol", "base", G3_2D, (true, true, false)),
    read(
        "g3_2d_byte_align_eol_fill",
        "base",
        G3_2D,
        (true, true, false),
    ),
];

/// `stream` as libtiff decodes it from a TIFF file of `columns` by `rows`:
/// `tiffcp -c none` copied to an uncompressed strip, read back by
/// [`strip_picture`]; none where `tiffcp` refuses it, with what it said.
fn decoded_by_libtiff(
    place: &Path,
    data: &[u8],
    (columns, rows): (u32, u32),
    (compression, options): (u16, Option<u32>),
) -> Result<Bitmap, String> {
    std::fs::write(
        place.join("coded.tif"),
        tiff((columns, rows), compression, options, data),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (copied, said) = tiffcp(
        place,
        &[
            "-c",
            "none",
            "-r",
            &rows.to_string(),
            "coded.tif",
            "plain.tif",
        ],
    );
    if !copied {
        return Err(said);
    }
    let file = std::fs::read(place.join("plain.tif"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_, _, strip) = strip_of(&file);
    Ok(strip_picture(
        &strip,
        usize::try_from(columns).expect("columns fit"),
        usize::try_from(rows).expect("rows fit"),
    ))
}

/// Verifies: REQ-PDF-156, REQ-PDF-21. Technique: differential, partition.
/// Oracle: reference -- libtiff's decoder, Debian's pinned (decision
/// 0077), reading each of the crate's streams a TIFF file carries, in a
/// file of its reference picture's size. (Every coding, alignment,
/// end-of-line code, fill and end of block a TIFF file can say; no
/// damaged rows, as `CARRIED` says why.)
#[test]
#[ignore = "an oracle: needs the pinned tiffcp, and unshare, and the mechanism stage runs it"]
fn libtiff_decodes_the_crate_s_streams_to_the_pixels_the_crate_decodes() {
    let place = place();
    let mut differing = Vec::new();
    for read in CARRIED {
        let data = stream(read.stream);
        let picture = reference(read.reference);
        let columns = u32::try_from(picture[0].len()).expect("columns fit");
        let rows = u32::try_from(picture.len()).expect("rows fit");
        let tiff = match (read.coding, read.end_of_line, read.encoded_byte_align) {
            (Coding::Group4, _, _) => (GROUP_4, None),
            (Coding::Group3OneDimensional, false, true) => (MODIFIED_HUFFMAN, None),
            (coding, _, aligned) => (
                GROUP_3,
                Some(
                    (u32::from(coding == Coding::Group3TwoDimensional) * TWO_DIMENSIONAL)
                        | (u32::from(aligned) * FILLED),
                ),
            ),
        };
        let parameters = Parameters {
            columns,
            rows: Some(rows),
            coding: read.coding,
            end_of_line: read.end_of_line,
            encoded_byte_align: read.encoded_byte_align,
            end_of_block: read.end_of_block,
            damaged_rows_before_error: 0,
        };
        let (_, ours) = decoded(&data, &parameters);
        let theirs = decoded_by_libtiff(place.path(), &data, (columns, rows), tiff);
        if theirs.as_ref() != Ok(&ours) {
            let said = match &theirs {
                Ok(rows) => format!(
                    "libtiff decodes {} rows, the first differing {:?}",
                    rows.len(),
                    rows.iter()
                        .zip(&ours)
                        .position(|(theirs, ours)| theirs != ours)
                ),
                Err(why) => format!("libtiff refuses it: {why}"),
            };
            differing.push(format!(
                "{} ({} rows here): {said}",
                read.stream,
                ours.len()
            ));
        }
    }
    assert!(differing.is_empty(), "{}", differing.join("\n"));
}
