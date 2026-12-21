// SPDX-License-Identifier: GPL-3.0-or-later

//! A JPEG's segments: the EXIF read from its `APP1`, and written into a
//! JPEG in place of every other metadata it carries.
//!
//! A JPEG (ITU-T T.81) is a start marker (`FF D8`) and segments, each a
//! marker and a big-endian length that counts itself. A start of scan
//! (`FF DA`) is followed by its entropy-coded data, in which a `FF` byte
//! is followed by a zero (a stuffed `FF`) or a restart marker (`FF D0` to
//! `FF D7`); any other marker ends the data. A progressive or
//! multi-scan JPEG has tables, comments or application segments between
//! its scans, and the end marker (`FF D9`) ends the file. The walker
//! reads every segment, before and between the scans, so that the writer
//! filters all of them alike and a segment whose bytes hold `FF D9` is
//! never taken for the end.

use super::{Error, Found};

/// The start of every JPEG.
pub const START: [u8; 2] = [0xff, 0xd8];

/// The marker of the EXIF segment, `APP1`.
const APP1: u8 = 0xe1;

/// The marker of a start of scan.
const SCAN: u8 = 0xda;

/// The end marker.
const END: u8 = 0xd9;

/// The marker of the colour profile's and the Multi-Picture Format's
/// segments, `APP2`.
const APP2: u8 = 0xe2;

/// What begins a Multi-Picture Format segment's payload.
const MULTI_PICTURE: &[u8] = b"MPF\0";

/// What begins an EXIF segment's payload.
const EXIF: &[u8] = b"Exif\0\0";

/// The largest payload a segment holds: its length counts itself.
const LARGEST_PAYLOAD: usize = 65_533;

/// The largest EXIF block an `APP1` segment carries: its payload less the
/// six bytes of `Exif\0\0`.
pub const LARGEST_BLOCK: usize = LARGEST_PAYLOAD - EXIF.len();

/// A part of a JPEG between its start and its end marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A segment: its marker, where its payload begins and ends.
    Segment {
        /// Its marker, the byte after `FF`.
        marker: u8,
        /// Where its payload begins, after the marker and the length.
        start: usize,
        /// Where it ends.
        end: usize,
    },
    /// A scan's entropy-coded data, from `start` to `end`.
    Entropy {
        /// Where it begins, after its scan's header.
        start: usize,
        /// Where the next marker begins.
        end: usize,
    },
}

/// The parts of `jpeg`, in order, and where its end marker ends.
fn parts(jpeg: &[u8]) -> Result<(Vec<Part>, usize), Error> {
    if !jpeg.starts_with(&START) {
        return Err(Error::Container);
    }
    let mut parts = Vec::new();
    let mut scanned = false;
    let mut at = 2;
    loop {
        if jpeg.get(at) != Some(&0xff) {
            return Err(Error::Structure(at));
        }
        // Fill bytes: any number of FF before a marker.
        while jpeg.get(at + 1) == Some(&0xff) {
            at += 1;
        }
        let marker = *jpeg.get(at + 1).ok_or(Error::Structure(at))?;
        if marker == END && scanned {
            return Ok((parts, at + 2));
        }
        if matches!(marker, 0x00 | 0x01 | 0xd0..=END) {
            return Err(Error::Structure(at));
        }
        let length = jpeg
            .get(at + 2..at + 4)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            .filter(|length| *length >= 2)
            .ok_or(Error::Structure(at))?;
        let end = at + 2 + length;
        if end > jpeg.len() {
            return Err(Error::Structure(at));
        }
        parts.push(Part::Segment {
            marker,
            start: at + 4,
            end,
        });
        at = end;
        if marker == SCAN {
            scanned = true;
            let data = entropy(jpeg, at).ok_or(Error::Structure(at))?;
            parts.push(Part::Entropy {
                start: at,
                end: data,
            });
            at = data;
        }
    }
}

/// Where the entropy-coded data beginning at `start` ends: at the first
/// `FF` that is neither stuffed nor a restart marker. `None` where the
/// bytes end first.
fn entropy(jpeg: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    loop {
        at += jpeg.get(at..)?.iter().position(|byte| *byte == 0xff)?;
        match jpeg.get(at + 1)? {
            0x00 | 0xd0..=0xd7 => at += 2,
            _ => return Some(at),
        }
    }
}

/// The EXIF block of `jpeg`'s first EXIF segment, `None` where it has
/// none; and whether it holds more images than the photo: an `APP2`
/// Multi-Picture Format index (CIPA DC-007), or data after its end marker
/// that is not padding, as a gain map or a motion photo's video appended.
///
/// # Errors
///
/// [`Error::Structure`] for a broken JPEG.
pub fn read(jpeg: &[u8]) -> Result<Found<'_>, Error> {
    let (parts, end) = parts(jpeg)?;
    let segment = |wanted: u8, beginning: &[u8]| {
        parts.iter().find_map(|part| match *part {
            Part::Segment { marker, start, end }
                if marker == wanted && jpeg[start..end].starts_with(beginning) =>
            {
                Some(&jpeg[start + beginning.len()..end])
            }
            _ => None,
        })
    };
    Ok(Found {
        block: segment(APP1, EXIF),
        more_images: segment(APP2, MULTI_PICTURE).is_some()
            || jpeg[end..].iter().any(|byte| !matches!(byte, 0x00 | 0xff)),
    })
}

/// An `APP1` segment carrying `block`.
fn exif_segment(block: &[u8]) -> Result<Vec<u8>, Error> {
    // The payload and the length's own two bytes, held to a segment's.
    let length = u16::try_from(EXIF.len() + block.len() + 2)
        .ok()
        .filter(|_| block.len() <= LARGEST_BLOCK)
        .ok_or(Error::Size(EXIF.len() + block.len()))?;
    Ok([&[0xff, APP1], &length.to_be_bytes()[..], EXIF, block].concat())
}

/// Whether a segment of `marker` with `payload` stays in a written JPEG:
/// every one the decoding needs -- tables, frames, scans, restart
/// intervals -- and of the application segments the JFIF header, the
/// colour profile and Adobe's `APP14`, whose transform says whether three
/// components are YCbCr or RGB and four YCCK or CMYK; no other
/// application segment and no comment.
fn kept(marker: u8, payload: &[u8]) -> bool {
    match marker {
        0xe0 => payload.starts_with(b"JFIF\0"),
        APP2 => payload.starts_with(b"ICC_PROFILE\0"),
        0xee => payload.starts_with(b"Adobe"),
        0xe1 | 0xe3..=0xed | 0xef | 0xfe => false,
        _ => true,
    }
}

/// `jpeg` with `block` as its EXIF and nothing else of metadata: the
/// segments the decoding needs -- tables, frames, scans and restart
/// intervals -- the JFIF header, the colour profile and Adobe's `APP14`,
/// and the compressed data stay byte for byte, before and between the
/// scans; every other application segment and comment goes, and so does
/// anything after its end marker. It serves
/// a JPEG an encoder wrote, and the lossless save of a photo only turned
/// or mirrored, whose compressed data is the original's with a new
/// orientation in `block`.
///
/// # Errors
///
/// [`Error::Structure`] for a broken JPEG or one without an end,
/// [`Error::Size`] for a block a segment cannot hold.
pub fn with_exif(jpeg: &[u8], block: &[u8]) -> Result<Vec<u8>, Error> {
    let (parts, end) = parts(jpeg)?;
    let bytes = |part: &Part| match *part {
        Part::Segment { marker, start, end } => {
            kept(marker, &jpeg[start..end]).then(|| &jpeg[start - 4..end])
        }
        Part::Entropy { start, end } => Some(&jpeg[start..end]),
    };
    let header = |part: &&Part| matches!(part, Part::Segment { marker: 0xe0, .. });
    let mut written = START.to_vec();
    for part in parts.iter().filter(header) {
        written.extend(bytes(part).into_iter().flatten());
    }
    written.extend_from_slice(&exif_segment(block)?);
    for part in parts.iter().filter(|part| !header(part)) {
        written.extend(bytes(part).into_iter().flatten());
    }
    written.extend_from_slice(&jpeg[end - 2..end]);
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::{Part, parts, read, with_exif};
    use crate::metadata::{Error, Found};

    /// The smallest JPEG the walker accepts: a start, a table, a scan and
    /// its data, and an end.
    fn minimal() -> Vec<u8> {
        vec![
            0xff, 0xd8, 0xff, 0xdb, 0x00, 0x03, 0x00, 0xff, 0xda, 0x00, 0x02, 0x12, 0xff, 0x00,
            0xff, 0xd9,
        ]
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn the_walker_finds_every_part_and_refuses_breaks() {
        let (found, end) = parts(&minimal()).expect("a JPEG");
        assert_eq!(
            found,
            vec![
                Part::Segment {
                    marker: 0xdb,
                    start: 6,
                    end: 7
                },
                Part::Segment {
                    marker: 0xda,
                    start: 11,
                    end: 11
                },
                Part::Entropy { start: 11, end: 14 },
            ]
        );
        assert_eq!(end, 16);
        assert_eq!(parts(b"PNG"), Err(Error::Container));
        assert_eq!(parts(&[0xff, 0xd8, 0x00]), Err(Error::Structure(2)));
        assert_eq!(parts(&[0xff, 0xd8, 0xff]), Err(Error::Structure(2)));
        assert_eq!(parts(&[0xff, 0xd8, 0xff, 0xd9]), Err(Error::Structure(2)));
        assert_eq!(
            parts(&[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x01]),
            Err(Error::Structure(2))
        );
        assert_eq!(
            parts(&[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x09]),
            Err(Error::Structure(2))
        );
        let filled = [&[0xff, 0xd8, 0xff][..], &minimal()[2..]].concat();
        assert!(parts(&filled).is_ok());
        // Data that ends with a lone FF, and data that never ends.
        let cut = [&minimal()[..12], &[0xff]].concat();
        assert_eq!(parts(&cut), Err(Error::Structure(11)));
        assert_eq!(
            parts(&minimal()[..minimal().len() - 2]),
            Err(Error::Structure(11))
        );
    }

    #[test]
    fn a_jpeg_without_exif_has_none() {
        assert_eq!(
            read(&minimal()),
            Ok(Found {
                block: None,
                more_images: false
            })
        );
    }

    #[test]
    fn more_images_are_found_by_their_index_or_after_the_end() {
        let more = |jpeg: &[u8]| read(jpeg).map(|found| found.more_images);
        let indexed = [
            &[0xff, 0xd8, 0xff, 0xe2, 0x00, 0x08][..],
            b"MPF\0II",
            &minimal()[2..],
        ]
        .concat();
        assert_eq!(more(&indexed), Ok(true));
        // A motion photo's video appended, and a camera's zero padding.
        let video = [&minimal()[..], b"\0\0\0\x18ftypmp42"].concat();
        assert_eq!(more(&video), Ok(true));
        let padded = [&minimal()[..], &[0, 0, 0xff, 0]].concat();
        assert_eq!(more(&padded), Ok(false));
        // A colour profile is no image.
        let profiled = [
            &[0xff, 0xd8, 0xff, 0xe2, 0x00, 0x0e][..],
            b"ICC_PROFILE\0",
            &minimal()[2..],
        ]
        .concat();
        assert_eq!(more(&profiled), Ok(false));
    }

    #[test]
    fn an_encoders_jpeg_takes_the_block_and_loses_the_rest() {
        let jpeg = [
            &[0xff, 0xd8][..],
            &[0xff, 0xe0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0x00],
            &[0xff, 0xe0, 0x00, 0x04, b'X', b'X'],
            &[0xff, 0xfe, 0x00, 0x04, b'h', b'i'],
            &[0xff, 0xe2, 0x00, 0x0e],
            b"ICC_PROFILE\0",
            &[0xff, 0xe2, 0x00, 0x05, b'M', b'P', b'F'],
            &minimal()[2..],
            b"trailing secrets",
        ]
        .concat();
        let written = with_exif(&jpeg, b"II*\0block").expect("a JPEG");
        assert_eq!(
            read(&written).map(|found| found.block),
            Ok(Some(&b"II*\0block"[..]))
        );
        assert!(written.ends_with(&[0xff, 0xd9]));
        assert!(!contains(&written, b"hi"));
        assert!(!contains(&written, b"MPF"));
        assert!(!contains(&written, b"secrets"));
        assert!(contains(&written, b"JFIF"));
        assert!(contains(&written, b"ICC_PROFILE"));
        assert_eq!(
            with_exif(&minimal(), &vec![0; 70_000]),
            Err(Error::Size(70_006))
        );
    }

    #[test]
    fn segments_between_scans_are_filtered_and_never_end_the_file() {
        // A progressive JPEG: two scans, with a table, a comment holding
        // FF D9 and an application segment between them; the first scan's
        // data holds a stuffed FF and a restart marker.
        let jpeg = [
            &[0xff, 0xd8][..],
            &[0xff, 0xdb, 0x00, 0x03, 0x00],
            &[
                0xff, 0xda, 0x00, 0x02, 0x11, 0xff, 0x00, 0x22, 0xff, 0xd3, 0x33,
            ],
            &[0xff, 0xc4, 0x00, 0x03, 0x07],
            &[0xff, 0xfe, 0x00, 0x08, b'n', b'o', 0xff, 0xd9, b't', b'e'],
            &[0xff, 0xe5, 0x00, 0x06, b'G', b'P', b'S', b'!'],
            &[0xff, 0xda, 0x00, 0x02, 0x44, 0x55],
            &[0xff, 0xd9],
            b"after the end",
        ]
        .concat();
        let written = with_exif(&jpeg, b"II*\0").expect("a JPEG");
        let expected = [
            &[0xff, 0xd8][..],
            &[0xff, 0xe1, 0x00, 0x0c],
            b"Exif\0\0II*\0",
            &[0xff, 0xdb, 0x00, 0x03, 0x00],
            &[
                0xff, 0xda, 0x00, 0x02, 0x11, 0xff, 0x00, 0x22, 0xff, 0xd3, 0x33,
            ],
            &[0xff, 0xc4, 0x00, 0x03, 0x07],
            &[0xff, 0xda, 0x00, 0x02, 0x44, 0x55],
            &[0xff, 0xd9],
        ]
        .concat();
        assert_eq!(written, expected);
        assert_eq!(with_exif(&written, b"II*\0"), Ok(expected));
    }

    #[test]
    fn adobes_transform_stays_and_other_application_segments_go() {
        // A four-component JPEG's APP14: version 100, flags, transform 2
        // (YCCK). Without it a decoder takes the data for CMYK.
        let adobe = [
            &[0xff, 0xee, 0x00, 0x0e][..],
            b"Adobe",
            &[0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x02],
        ]
        .concat();
        let other = [&[0xff, 0xee, 0x00, 0x07][..], b"Other"].concat();
        let jpeg = [&minimal()[..2], &adobe, &other, &minimal()[2..]].concat();
        let written = with_exif(&jpeg, b"II*\0").expect("a JPEG");
        assert!(contains(&written, &adobe));
        assert!(!contains(&written, b"Other"));
    }
}
