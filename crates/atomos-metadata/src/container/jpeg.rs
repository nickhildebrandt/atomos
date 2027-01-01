// SPDX-License-Identifier: Apache-2.0

//! A JPEG's framing (ITU-T T.81, annex B): its regions, the segments a
//! metadata block is framed in, and the Multi-Picture Format index's
//! offsets written anew.
//!
//! A JPEG is a start marker (`FF D8`), segments -- a marker and a
//! big-endian length that counts itself -- and, after each start of scan
//! (`FF DA`), entropy-coded data, in which a `FF` is followed by a zero (a
//! stuffed `FF`) or a restart marker (`FF D0` to `FF D7`); any other marker
//! ends the data. A progressive JPEG has tables, comments and application
//! segments between its scans; the end marker (`FF D9`) ends the image,
//! and whatever follows it is a trailer: a Multi-Picture file's further
//! images, an Ultra HDR gain map, a Motion Photo's video, padding. Fill
//! bytes (`FF`s before a marker) belong to the segment they precede.
//!
//! Every segment the decoder reads -- frames, tables, scans, restart
//! intervals, Adobe's `APP14` whose transform tells YCbCr from RGB -- and
//! the entropy-coded data are content. The application segments are told
//! by their markers and the identifiers that begin them (EXIF 3.0 4.5.4;
//! XMP Part 3 1.1.3; ICC.1 annex B.4; CIPA DC-007 5.2; C2PA 2.2's JUMBF in
//! `APP11`; Photoshop's `APP13`).

use std::ops::Range;

use super::{Error, Part, Region};

/// The start of every JPEG.
pub const START: [u8; 2] = [0xff, 0xd8];

/// The largest payload a segment holds: its length counts itself.
pub const LARGEST_PAYLOAD: usize = 65_533;

/// What begins an EXIF segment's payload.
pub const EXIF: &[u8] = b"Exif\0\0";

/// What begins a standard XMP segment's payload.
pub const XMP: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";

/// What begins an Extended XMP segment's payload.
pub const EXTENDED_XMP: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";

/// What begins an ICC profile's segment's payload.
pub const ICC: &[u8] = b"ICC_PROFILE\0";

/// What begins a Multi-Picture Format index's payload.
pub const MULTI_PICTURE: &[u8] = b"MPF\0";

/// What begins Photoshop's resources' payload.
pub const RESOURCES: &[u8] = b"Photoshop 3.0\0";

/// The largest standard XMP packet a segment holds (XMP Part 3, 1.1.3.1).
pub const LARGEST_XMP: usize = LARGEST_PAYLOAD - XMP.len();

/// The largest piece of an Extended XMP a segment holds: the payload less
/// its identifier, the GUID's 32 digits and the two lengths (XMP Part 3,
/// 1.1.3.1).
pub const LARGEST_EXTENDED_PIECE: usize = LARGEST_PAYLOAD - EXTENDED_XMP.len() - 32 - 8;

/// The largest piece of an ICC profile a segment holds: the payload less
/// its identifier and the chunk's number and count (ICC.1, B.4).
pub const LARGEST_ICC_PIECE: usize = LARGEST_PAYLOAD - ICC.len() - 2;

/// The marker of the EXIF and XMP segments.
pub const APP1: u8 = 0xe1;

/// The marker of the ICC profile's and Multi-Picture Format's segments.
pub const APP2: u8 = 0xe2;

/// The marker of JUMBF's segments.
const APP11: u8 = 0xeb;

/// The marker of Photoshop's resources.
pub const APP13: u8 = 0xed;

/// The marker of Adobe's colour transform.
const APP14: u8 = 0xee;

/// The marker of a comment.
pub const COMMENT: u8 = 0xfe;

/// The marker of a start of scan.
const SCAN: u8 = 0xda;

/// The end marker.
const END: u8 = 0xd9;

/// What a segment of `marker` beginning with `payload` is.
fn part(marker: u8, payload: &[u8]) -> Part {
    match marker {
        APP1 if payload.starts_with(EXIF) => Part::Exif,
        APP1 if payload.starts_with(XMP) => Part::Xmp,
        APP1 if payload.starts_with(EXTENDED_XMP) => Part::ExtendedXmp,
        APP2 if payload.starts_with(ICC) => Part::Icc,
        APP2 if payload.starts_with(MULTI_PICTURE) => Part::MultiPicture,
        APP11 if payload.starts_with(b"JP") => Part::Provenance,
        APP13 if payload.starts_with(RESOURCES) => Part::Resources,
        APP14 if payload.starts_with(b"Adobe") => Part::Content,
        0xe0..=0xef => Part::Application,
        COMMENT => Part::Comment,
        _ => Part::Content,
    }
}

/// The regions of `jpeg`.
///
/// # Errors
///
/// [`Error::Format`] for bytes that do not begin as a JPEG,
/// [`Error::Framing`] at the first byte that breaks its framing.
pub fn regions(jpeg: &[u8]) -> Result<Vec<Region>, Error> {
    if !jpeg.starts_with(&START) {
        return Err(Error::Format);
    }
    let mut regions = vec![Region {
        part: Part::Framing,
        range: 0..2,
    }];
    let mut scanned = false;
    let mut at = 2;
    loop {
        let begun = at;
        if jpeg.get(at) != Some(&0xff) {
            return Err(Error::Framing(at));
        }
        while jpeg.get(at + 1) == Some(&0xff) {
            at += 1;
        }
        let marker = *jpeg.get(at + 1).ok_or(Error::Framing(at))?;
        if marker == END && scanned {
            regions.push(Region {
                part: Part::Framing,
                range: begun..at + 2,
            });
            if at + 2 < jpeg.len() {
                regions.push(Region {
                    part: Part::Trailer,
                    range: at + 2..jpeg.len(),
                });
            }
            return Ok(regions);
        }
        if matches!(marker, 0x00 | 0x01 | 0xd0..=END) {
            return Err(Error::Framing(at));
        }
        let length = jpeg
            .get(at + 2..at + 4)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            .filter(|length| *length >= 2)
            .ok_or(Error::Framing(at))?;
        let end = at + 2 + length;
        let payload = jpeg.get(at + 4..end).ok_or(Error::Framing(at))?;
        regions.push(Region {
            part: part(marker, payload),
            range: begun..end,
        });
        at = end;
        if marker == SCAN {
            scanned = true;
            let data = entropy(jpeg, at).ok_or(Error::Framing(at))?;
            regions.push(Region {
                part: Part::Content,
                range: at..data,
            });
            at = data;
        }
    }
}

/// Where the entropy-coded data beginning at `start` ends: at the first
/// `FF` that is neither stuffed nor a restart marker; none where the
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

/// The width and height of `jpeg`'s frame: its first frame header's (ITU-T
/// T.81, B.2.2), of any of the start-of-frame markers C0 to CF but DHT's
/// (C4), JPG's (C8) and DAC's (CC); none where it has none or does not
/// read.
#[must_use]
pub(crate) fn frame_size(jpeg: &[u8]) -> Option<(u16, u16)> {
    regions(jpeg).ok()?.iter().find_map(|region| {
        let bytes = &jpeg[region.range.clone()];
        // A segment begins with its fill and marker; entropy-coded data,
        // which has no marker of its own, never with FF.
        let fill = bytes.iter().take_while(|byte| **byte == 0xff).count();
        if fill == 0
            || !matches!(
                bytes.get(fill)?,
                0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf
            )
        {
            return None;
        }
        let header = payload(jpeg, region);
        let number = |at: usize| Some(u16::from_be_bytes(header.get(at..at + 2)?.try_into().ok()?));
        // Its sample precision, then the lines, then the samples a line.
        let height = number(1)?;
        Some((number(3)?, height))
    })
}

/// The payload of the segment `region` of `jpeg` holds, after its marker
/// and length, and after the fill bytes before them.
#[must_use]
pub fn payload<'a>(jpeg: &'a [u8], region: &Region) -> &'a [u8] {
    let bytes = &jpeg[region.range.clone()];
    let fill = bytes.iter().take_while(|byte| **byte == 0xff).count();
    // The marker is the byte after the fill, the length the two after it.
    bytes.get(fill + 3..).unwrap_or_default()
}

/// A segment of `marker` holding `payload`.
///
/// # Errors
///
/// [`Error::Size`] for a payload past [`LARGEST_PAYLOAD`].
pub fn segment(marker: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let length = u16::try_from(payload.len() + 2)
        .ok()
        .filter(|_| payload.len() <= LARGEST_PAYLOAD)
        .ok_or(Error::Size(payload.len()))?;
    Ok([&[0xff, marker], &length.to_be_bytes()[..], payload].concat())
}

/// An EXIF block framed: one `APP1`.
///
/// # Errors
///
/// [`Error::Size`] for a block one segment cannot hold.
pub fn exif_segment(block: &[u8]) -> Result<Vec<u8>, Error> {
    segment(APP1, &[EXIF, block].concat()).map_err(|_| Error::Size(block.len()))
}

/// A standard XMP packet framed: one `APP1`.
///
/// # Errors
///
/// [`Error::Size`] for a packet past [`LARGEST_XMP`].
pub fn xmp_segment(packet: &[u8]) -> Result<Vec<u8>, Error> {
    segment(APP1, &[XMP, packet].concat()).map_err(|_| Error::Size(packet.len()))
}

/// An Extended XMP framed (XMP Part 3, 1.1.3.1): `APP1` segments, each
/// the identifier, the GUID's 32 digits, the extension's whole length and
/// the piece's offset in it, then a piece of at most
/// [`LARGEST_EXTENDED_PIECE`] bytes.
///
/// # Errors
///
/// [`Error::Size`] for a GUID other than 32 bytes, or an extension past
/// 4 GiB.
pub fn extended_xmp_segments(guid: &[u8], extension: &[u8]) -> Result<Vec<u8>, Error> {
    let total = u32::try_from(extension.len()).map_err(|_| Error::Size(extension.len()))?;
    if guid.len() != 32 {
        return Err(Error::Size(guid.len()));
    }
    let mut framed = Vec::new();
    // Each piece's offset counted in the length's own 32 bits: below it,
    // so it fits them.
    let offsets = (0..total).step_by(LARGEST_EXTENDED_PIECE);
    for (offset, piece) in offsets.zip(extension.chunks(LARGEST_EXTENDED_PIECE)) {
        framed.extend(segment(
            APP1,
            &[
                EXTENDED_XMP,
                guid,
                &total.to_be_bytes(),
                &offset.to_be_bytes(),
                piece,
            ]
            .concat(),
        )?);
    }
    Ok(framed)
}

/// The pieces of an Extended XMP read back from its segments' payloads:
/// those of `guid` put together by their offsets, where they cover its
/// whole length exactly once; none otherwise.
#[must_use]
pub fn extended_xmp(guid: &[u8], payloads: &[&[u8]]) -> Option<Vec<u8>> {
    let header = EXTENDED_XMP.len() + 32 + 8;
    let mut pieces: Vec<(usize, &[u8])> = Vec::new();
    let mut total = None;
    for payload in payloads {
        let rest = payload.strip_prefix(EXTENDED_XMP)?;
        if rest.get(..32)? != guid {
            continue;
        }
        let length =
            usize::try_from(u32::from_be_bytes(rest.get(32..36)?.try_into().ok()?)).ok()?;
        let offset =
            usize::try_from(u32::from_be_bytes(rest.get(36..40)?.try_into().ok()?)).ok()?;
        if *total.get_or_insert(length) != length {
            return None;
        }
        pieces.push((offset, payload.get(header..)?));
    }
    pieces.sort_by_key(|(offset, _)| *offset);
    let mut joined = Vec::new();
    for (offset, piece) in pieces {
        if offset != joined.len() {
            return None;
        }
        joined.extend_from_slice(piece);
    }
    (joined.len() == total?).then_some(joined)
}

/// An ICC profile framed (ICC.1, B.4): `APP2` segments, each the
/// identifier, its number counted from 1 and their count, then a piece of
/// at most [`LARGEST_ICC_PIECE`] bytes.
///
/// # Errors
///
/// [`Error::Size`] for a profile of more than 255 pieces.
pub fn icc_segments(profile: &[u8]) -> Result<Vec<u8>, Error> {
    let mut pieces: Vec<&[u8]> = profile.chunks(LARGEST_ICC_PIECE).collect();
    if pieces.is_empty() {
        pieces.push(&[]);
    }
    let count = u8::try_from(pieces.len()).map_err(|_| Error::Size(profile.len()))?;
    let mut framed = Vec::new();
    for (place, piece) in pieces.iter().enumerate() {
        let number = u8::try_from(place + 1).map_err(|_| Error::Size(profile.len()))?;
        framed.extend(segment(APP2, &[ICC, &[number, count], piece].concat())?);
    }
    Ok(framed)
}

/// An ICC profile read back from its segments' payloads: the pieces put
/// together by their numbers, where they are numbered 1 to their count,
/// each once ([`icc_pieces`]); none otherwise.
#[must_use]
pub fn icc(payloads: &[&[u8]]) -> Option<Vec<u8>> {
    icc_pieces(payloads).map(|pieces| pieces.concat())
}

/// The pieces of an ICC profile its segments' payloads carry, slices of
/// the payloads in the order of their numbers, where they are numbered 1
/// to their count, each once; none otherwise. The one reading of a JPEG's
/// profile's pieces, for the record's reading and for a decoder that joins
/// them itself, within a bound of its own, without a copy before.
#[must_use]
pub fn icc_pieces<'a>(payloads: &[&'a [u8]]) -> Option<Vec<&'a [u8]>> {
    let mut pieces: Vec<(u8, u8, &[u8])> = Vec::new();
    for payload in payloads {
        let rest = payload.strip_prefix(ICC)?;
        let (&[number, count], piece) = rest.split_first_chunk::<2>()?;
        pieces.push((number, count, piece));
    }
    pieces.sort_by_key(|(number, _, _)| *number);
    let count = pieces.first()?.1;
    let numbered = pieces
        .iter()
        .enumerate()
        .all(|(place, (number, of, _))| usize::from(*number) == place + 1 && *of == count);
    (numbered && usize::from(count) == pieces.len())
        .then(|| pieces.iter().map(|(_, _, piece)| *piece).collect())
}

/// The payloads of `jpeg`'s ICC segments ([`Part::Icc`]), in the order
/// they stand, each a slice of `jpeg`.
///
/// # Errors
///
/// As [`regions`]: [`Error::Format`] for bytes that do not begin as a
/// JPEG, [`Error::Framing`] at the first byte that breaks its framing.
pub fn icc_payloads(jpeg: &[u8]) -> Result<Vec<&[u8]>, Error> {
    Ok(regions(jpeg)?
        .iter()
        .filter(|region| region.part == Part::Icc)
        .map(|region| payload(jpeg, region))
        .collect())
}

/// Photoshop's resources framed: `APP13` segments, each beginning with
/// Photoshop's identifier, the resources split where a segment ends, as
/// Photoshop splits them.
///
/// # Errors
///
/// None in practice: every piece fits its segment.
pub fn resources_segments(resources: &[u8]) -> Result<Vec<u8>, Error> {
    let mut framed = Vec::new();
    for piece in resources.chunks(LARGEST_PAYLOAD - RESOURCES.len()) {
        framed.extend(segment(APP13, &[RESOURCES, piece].concat())?);
    }
    if resources.is_empty() {
        framed.extend(segment(APP13, RESOURCES)?);
    }
    Ok(framed)
}

/// An image a Multi-Picture Format index names: where in its segment's
/// payload its `MPEntry`'s size and offset fields are, and their values as
/// read (CIPA DC-007 5.2.3.3: attribute, size, offset, dependants).
struct Picture {
    size_field: usize,
    size: u32,
    offset_field: usize,
    offset: u32,
}

/// The images of a Multi-Picture Format index: where in its segment's
/// payload the MP endian field is, and each image's entry.
fn pictures(payload: &[u8]) -> Option<(usize, Vec<Picture>)> {
    let base = MULTI_PICTURE.len();
    let structure = payload.get(base..)?;
    let order = crate::tiff::order(structure)?;
    let long = |at: usize| -> Option<u32> {
        Some(order.long(structure.get(at..at + 4)?.try_into().ok()?))
    };
    let short = |at: usize| -> Option<u16> {
        Some(order.short(structure.get(at..at + 2)?.try_into().ok()?))
    };
    let first = usize::try_from(long(4)?).ok()?;
    let count = usize::from(short(first)?);
    let mut found = Vec::new();
    for place in 0..count {
        let entry = first + 2 + 12 * place;
        // MPEntry (0xB002): sixteen bytes an image, its size at 4 and its
        // offset at 8.
        if short(entry)? != 0xb002 {
            continue;
        }
        let length = usize::try_from(long(entry + 4)?).ok()?;
        if length < 16 {
            // Fewer bytes than one image's: no image, and so no offset.
            continue;
        }
        let values = usize::try_from(long(entry + 8)?).ok()?;
        for image in 0..length / 16 {
            let at = values + 16 * image;
            found.push(Picture {
                size_field: base + at + 4,
                size: long(at + 4)?,
                offset_field: base + at + 8,
                offset: long(at + 8)?,
            });
        }
    }
    Some((base, found))
}

/// Where the further images the Multi-Picture Format index segment at
/// `index` of `jpeg` names lie in `jpeg`: each image but the first, whose
/// offset is nought, in the index's order. None where the index does not
/// read or names an image past the file.
#[must_use]
pub fn further_pictures(jpeg: &[u8], index: Range<usize>) -> Option<Vec<Range<usize>>> {
    let segment = jpeg.get(index.clone())?;
    let fill = segment.iter().take_while(|byte| **byte == 0xff).count();
    let payload_at = index.start + fill + 3;
    let (base, pictures) = pictures(jpeg.get(payload_at..index.end)?)?;
    let endian = payload_at + base;
    pictures
        .into_iter()
        .filter(|picture| picture.offset != 0)
        .map(|picture| {
            let start = endian.checked_add(usize::try_from(picture.offset).ok()?)?;
            let end = start.checked_add(usize::try_from(picture.size).ok()?)?;
            (end <= jpeg.len()).then_some(start..end)
        })
        .collect()
}

/// The written file `written`, whose Multi-Picture Format index segment
/// lies at `index` and whose appended media begin at `trailer`, its index
/// written anew: the first image's size is everything before the trailer,
/// and each further image, in the index's order, is at `places`' offset
/// from the trailer's start and of its length.
///
/// # Errors
///
/// [`Error::Picture`] where the index names another count of further
/// images than `places` gives, or a place past what an offset holds.
pub fn placed_pictures(
    written: &mut [u8],
    index: Range<usize>,
    trailer: usize,
    places: &[Range<usize>],
) -> Result<(), Error> {
    let fill = written[index.clone()]
        .iter()
        .take_while(|byte| **byte == 0xff)
        .count();
    let payload_at = index.start + fill + 3;
    let Some((base, pictures)) = pictures(&written[payload_at..index.end]) else {
        return Err(Error::Picture(index.start));
    };
    let order =
        crate::tiff::order(&written[payload_at + base..]).unwrap_or(crate::tiff::Order::Big);
    let endian = payload_at + base;
    let mut further = places.iter();
    let long = |number: usize| u32::try_from(number).map_err(|_| Error::Picture(number));
    for picture in pictures {
        let (size, offset) = if picture.offset == 0 {
            (long(trailer)?, 0)
        } else {
            let place = further.next().ok_or(Error::Picture(index.start))?;
            let at = trailer + place.start;
            let relative = at.checked_sub(endian).ok_or(Error::Picture(at))?;
            (long(place.len())?, long(relative)?)
        };
        let field = payload_at + picture.size_field;
        written[field..field + 4].copy_from_slice(&order.long_bytes(size));
        let field = payload_at + picture.offset_field;
        written[field..field + 4].copy_from_slice(&order.long_bytes(offset));
    }
    if further.next().is_some() {
        return Err(Error::Picture(index.start));
    }
    Ok(())
}

/// The written file `written`, whose Multi-Picture Format index segment
/// lies at `index` and was at `original` in the input, its offsets written
/// anew: each image's offset, measured from the MP endian field (CIPA
/// DC-007 5.2), found again through `moved`, which says where a byte of
/// the input lies in the written file. An offset of nought -- the first
/// image, the file itself -- stays; that image's size, from its start to
/// the end of its EOI marker, follows its last byte where it was `first`,
/// the first image's length in the input, and stays as it is otherwise.
///
/// # Errors
///
/// [`Error::Picture`] for an image whose place `moved` does not know.
pub fn moved_pictures(
    written: &mut [u8],
    index: Range<usize>,
    original: usize,
    first: usize,
    moved: impl Fn(usize) -> Option<usize>,
) -> Result<(), Error> {
    let fill = written[index.clone()]
        .iter()
        .take_while(|byte| **byte == 0xff)
        .count();
    let payload_at = index.start + fill + 3;
    let Some((base, pictures)) = pictures(&written[payload_at..index.end]) else {
        // An index that does not read is carried as it is.
        return Ok(());
    };
    let order =
        crate::tiff::order(&written[payload_at + base..]).unwrap_or(crate::tiff::Order::Big);
    let original_base = original + fill + 3 + base;
    let new_base = payload_at + base;
    for picture in pictures {
        if picture.offset == 0 {
            if usize::try_from(picture.size).ok() != Some(first) || first == 0 {
                continue;
            }
            // The first image begins at the file's start in both files:
            // its size is where its last byte went, and one more.
            let last = usize::try_from(picture.size - 1).unwrap_or(usize::MAX);
            let size = moved(last)
                .and_then(|now| u32::try_from(now + 1).ok())
                .ok_or(Error::Picture(last))?;
            let at = payload_at + picture.size_field;
            written[at..at + 4].copy_from_slice(&order.long_bytes(size));
            continue;
        }
        let was = original_base + usize::try_from(picture.offset).unwrap_or(usize::MAX);
        let now = moved(was).ok_or(Error::Picture(was))?;
        let relative = now
            .checked_sub(new_base)
            .and_then(|relative| u32::try_from(relative).ok())
            .ok_or(Error::Picture(was))?;
        let at = payload_at + picture.offset_field;
        written[at..at + 4].copy_from_slice(&order.long_bytes(relative));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        LARGEST_EXTENDED_PIECE, LARGEST_ICC_PIECE, LARGEST_PAYLOAD, exif_segment, extended_xmp,
        extended_xmp_segments, frame_size, icc, icc_payloads, icc_pieces, icc_segments,
        moved_pictures, payload, regions, resources_segments, segment, xmp_segment,
    };
    use crate::container::{Error, Part, Region};

    /// The smallest JPEG: a start, a table, a scan and its data, an end.
    fn minimal() -> Vec<u8> {
        vec![
            0xff, 0xd8, 0xff, 0xdb, 0x00, 0x03, 0x00, 0xff, 0xda, 0x00, 0x02, 0x12, 0xff, 0x00,
            0xff, 0xd9,
        ]
    }

    /// The parts of `jpeg`'s regions, in order.
    fn parts(jpeg: &[u8]) -> Vec<Part> {
        regions(jpeg)
            .expect("a JPEG")
            .iter()
            .map(|region| region.part)
            .collect()
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// ITU-T T.81, B.2.2: a frame header's lines and samples a line, of the
    /// first start of frame of any process; none without a whole one.
    #[test]
    fn a_frame_s_size_is_its_first_frame_header_s() {
        let framed = |marker: u8, header: &[u8]| {
            let mut jpeg = minimal();
            let frame = segment(marker, header).expect("a segment");
            jpeg.splice(2..2, frame);
            jpeg
        };
        // Precision 8, 2 lines of 3 samples, one component.
        let header = [8, 0, 2, 0, 3, 1, 1, 0x11, 0];
        assert_eq!(frame_size(&framed(0xc0, &header)), Some((3, 2)));
        assert_eq!(frame_size(&framed(0xc2, &header)), Some((3, 2)));
        assert_eq!(frame_size(&framed(0xcf, &header)), Some((3, 2)));
        // DHT, JPG and DAC are no frames; nor is a header cut short.
        for marker in [0xc4, 0xc8, 0xcc] {
            assert_eq!(frame_size(&framed(marker, &header)), None);
        }
        assert_eq!(frame_size(&framed(0xc0, &header[..4])), None);
        // Scan data that begins as a frame's marker is no frame.
        let mut scan = minimal();
        scan[11] = 0xc0;
        assert_eq!(frame_size(&scan), None);
        assert_eq!(frame_size(b"no JPEG"), None);
    }

    /// Verifies: REQ-METADATA-1. Technique: partition. Oracle: specification.
    #[test]
    fn every_kind_of_segment_is_the_region_its_marker_and_identifier_say() {
        let application = |marker: u8, payload: &[u8]| segment(marker, payload).expect("a segment");
        let jpeg = [
            &minimal()[..2],
            &application(0xe0, b"JFIF\0\x01\x02"),
            &application(0xe1, b"Exif\0\0II*\0"),
            &application(0xe1, b"http://ns.adobe.com/xap/1.0/\0<x/>"),
            &application(0xe1, b"http://ns.adobe.com/xmp/extension/\0..."),
            &application(0xe2, b"ICC_PROFILE\0\x01\x01icc"),
            &application(0xe2, b"MPF\0MM"),
            &application(0xeb, b"JP\0\x01"),
            &application(0xed, b"Photoshop 3.0\08BIM"),
            &application(0xee, b"Adobe\0"),
            &application(0xe7, b"other"),
            &application(0xfe, b"a comment"),
            &minimal()[2..],
            b"VIDEO",
        ]
        .concat();
        assert_eq!(
            parts(&jpeg),
            vec![
                Part::Framing,
                Part::Application,
                Part::Exif,
                Part::Xmp,
                Part::ExtendedXmp,
                Part::Icc,
                Part::MultiPicture,
                Part::Provenance,
                Part::Resources,
                Part::Content,
                Part::Application,
                Part::Comment,
                Part::Content,
                Part::Content,
                Part::Content,
                Part::Framing,
                Part::Trailer,
            ]
        );
        let read = regions(&jpeg).expect("a JPEG");
        let joined: Vec<u8> = read
            .iter()
            .flat_map(|region| jpeg[region.range.clone()].iter().copied())
            .collect();
        assert_eq!(joined, jpeg);
        assert_eq!(payload(&jpeg, &read[11]), b"a comment");
    }

    /// Verifies: REQ-METADATA-1. Technique: partition. Oracle: specification.
    #[test]
    fn fill_bytes_belong_to_the_segment_after_them_and_a_scan_s_markers_stay_in_its_data() {
        // Fill before the table; a stuffed FF and a restart marker in the
        // data; a comment holding FF D9 between two scans.
        let jpeg = [
            &[0xff, 0xd8, 0xff, 0xff][..],
            &[0xff, 0xdb, 0x00, 0x03, 0x00],
            &[
                0xff, 0xda, 0x00, 0x02, 0x11, 0xff, 0x00, 0x22, 0xff, 0xd3, 0x33,
            ],
            &[0xff, 0xfe, 0x00, 0x04, 0xff, 0xd9],
            &[0xff, 0xda, 0x00, 0x02, 0x44],
            &[0xff, 0xd9],
        ]
        .concat();
        assert_eq!(
            regions(&jpeg).expect("a JPEG"),
            vec![
                Region {
                    part: Part::Framing,
                    range: 0..2
                },
                Region {
                    part: Part::Content,
                    range: 2..9
                },
                Region {
                    part: Part::Content,
                    range: 9..13
                },
                Region {
                    part: Part::Content,
                    range: 13..20
                },
                Region {
                    part: Part::Comment,
                    range: 20..26
                },
                Region {
                    part: Part::Content,
                    range: 26..30
                },
                Region {
                    part: Part::Content,
                    range: 30..31
                },
                Region {
                    part: Part::Framing,
                    range: 31..33
                },
            ]
        );
        assert_eq!(
            payload(
                &jpeg,
                &Region {
                    part: Part::Content,
                    range: 2..9
                }
            ),
            [0x00]
        );
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_broken_jpeg_is_refused_where_it_breaks() {
        assert_eq!(regions(b"PNG"), Err(Error::Format));
        assert_eq!(regions(&[0xff, 0xd8, 0x00]), Err(Error::Framing(2)));
        assert_eq!(regions(&[0xff, 0xd8, 0xff]), Err(Error::Framing(2)));
        assert_eq!(regions(&[0xff, 0xd8, 0xff, 0xd9]), Err(Error::Framing(2)));
        assert_eq!(
            regions(&[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x01]),
            Err(Error::Framing(2))
        );
        assert_eq!(
            regions(&[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x09]),
            Err(Error::Framing(2))
        );
        let cut = [&minimal()[..12], &[0xff]].concat();
        assert_eq!(regions(&cut), Err(Error::Framing(11)));
        assert_eq!(
            regions(&minimal()[..minimal().len() - 2]),
            Err(Error::Framing(11))
        );
    }

    /// Verifies: REQ-METADATA-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_segment_holds_65533_bytes_and_not_one_more() {
        let full = segment(0xe1, &vec![7; LARGEST_PAYLOAD]).expect("a segment");
        assert_eq!(&full[..4], &[0xff, 0xe1, 0xff, 0xff]);
        assert_eq!(full.len(), 4 + LARGEST_PAYLOAD);
        assert_eq!(
            segment(0xe1, &vec![7; LARGEST_PAYLOAD + 1]),
            Err(Error::Size(LARGEST_PAYLOAD + 1))
        );
        assert_eq!(
            exif_segment(&vec![0; LARGEST_PAYLOAD - 6]).map(|segment| segment.len()),
            Ok(65_537)
        );
        assert_eq!(
            exif_segment(&vec![0; LARGEST_PAYLOAD - 5]),
            Err(Error::Size(LARGEST_PAYLOAD - 5))
        );
        assert_eq!(
            xmp_segment(&vec![b' '; 65_504]).map(|segment| segment.len()),
            Ok(65_537)
        );
        assert_eq!(xmp_segment(&vec![b' '; 65_505]), Err(Error::Size(65_505)));
    }

    /// Verifies: REQ-METADATA-4, REQ-METADATA-12. Technique: boundary. Oracle: specification.
    #[test]
    fn an_extended_xmp_is_framed_in_pieces_of_65458_bytes_and_read_back_by_its_guid() {
        assert_eq!(LARGEST_EXTENDED_PIECE, 65_458);
        let guid = b"0123456789ABCDEF0123456789ABCDEF";
        let extension: Vec<u8> = (0..=LARGEST_EXTENDED_PIECE)
            .map(|at| u8::try_from(at % 251).expect("small"))
            .collect();
        let framed = extended_xmp_segments(guid, &extension).expect("framed");
        let read = regions(&[&[0xff, 0xd8][..], &framed, &[0xff, 0xda, 0, 2, 0xff, 0xd9]].concat())
            .expect("a JPEG");
        let jpeg = [&[0xff, 0xd8][..], &framed, &[0xff, 0xda, 0, 2, 0xff, 0xd9]].concat();
        let payloads: Vec<&[u8]> = read
            .iter()
            .filter(|region| region.part == Part::ExtendedXmp)
            .map(|region| payload(&jpeg, region))
            .collect();
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[1].len(), 35 + 32 + 8 + 1);
        // Read back in either order; another GUID's piece is passed over.
        let other = [
            b"http://ns.adobe.com/xmp/extension/\0".as_slice(),
            &[b'F'; 32],
            &[0, 0, 0, 1, 0, 0, 0, 0],
            b"z",
        ]
        .concat();
        assert_eq!(
            extended_xmp(guid, &[payloads[1], &other, payloads[0]]),
            Some(extension.clone())
        );
        // A piece missing, a length that disagrees, a payload of another kind.
        assert_eq!(extended_xmp(guid, &[payloads[0]]), None);
        let mut disagreeing = payloads[1].to_vec();
        disagreeing[35 + 32 + 3] ^= 1;
        assert_eq!(extended_xmp(guid, &[payloads[0], &disagreeing]), None);
        assert_eq!(extended_xmp(guid, &[b"ICC_PROFILE\0"]), None);
        assert_eq!(extended_xmp(guid, &[]), None);
        assert_eq!(extended_xmp_segments(b"short", b"x"), Err(Error::Size(5)));
    }

    /// Verifies: REQ-METADATA-4. Technique: boundary. Oracle: specification.
    #[test]
    fn an_icc_profile_is_framed_in_chunks_numbered_from_one_and_read_back() {
        let profile: Vec<u8> = (0..LARGEST_ICC_PIECE * 2 + 3)
            .map(|at| u8::try_from(at % 253).expect("small"))
            .collect();
        let framed = icc_segments(&profile).expect("framed");
        let jpeg = [&[0xff, 0xd8][..], &framed, &[0xff, 0xda, 0, 2, 0xff, 0xd9]].concat();
        let read = regions(&jpeg).expect("a JPEG");
        let payloads: Vec<&[u8]> = read
            .iter()
            .filter(|region| region.part == Part::Icc)
            .map(|region| payload(&jpeg, region))
            .collect();
        let numbers: Vec<[u8; 2]> = payloads
            .iter()
            .map(|payload| [payload[12], payload[13]])
            .collect();
        assert_eq!(numbers, vec![[1, 3], [2, 3], [3, 3]]);
        assert_eq!(
            icc(&[payloads[2], payloads[0], payloads[1]]),
            Some(profile.clone())
        );
        assert_eq!(icc(&[payloads[0], payloads[1]]), None);
        assert_eq!(icc(&[payloads[0], payloads[0], payloads[2]]), None);
        assert_eq!(icc(&[b"ICC_PROFILE\0\x01"]), None);
        assert_eq!(icc(&[b"Exif\0\0"]), None);
        assert_eq!(icc(&[]), None);
        // The pieces are slices of the file's own bytes, in their numbers'
        // order, whatever order the segments stand in.
        assert_eq!(icc_payloads(&jpeg).expect("a JPEG"), payloads);
        let pieces = icc_pieces(&[payloads[2], payloads[0], payloads[1]]).expect("numbered pieces");
        assert_eq!(
            pieces.iter().map(|piece| piece.len()).collect::<Vec<_>>(),
            vec![LARGEST_ICC_PIECE, LARGEST_ICC_PIECE, 3]
        );
        let file = jpeg.as_ptr_range();
        assert!(pieces.iter().all(|piece| file.contains(&piece.as_ptr())));
        assert_eq!(pieces.concat(), profile);
        assert_eq!(icc_pieces(&[payloads[0], payloads[0], payloads[2]]), None);
        assert_eq!(icc_payloads(b"GIF89a"), Err(Error::Format));
        // An empty profile is one chunk of nothing.
        assert_eq!(
            icc_segments(&[]).expect("framed"),
            [&[0xff, 0xe2, 0, 16][..], b"ICC_PROFILE\0", &[1, 1]].concat()
        );
        assert_eq!(
            icc_segments(&vec![0; LARGEST_ICC_PIECE * 255 + 1]),
            Err(Error::Size(LARGEST_ICC_PIECE * 255 + 1))
        );
    }

    /// Verifies: REQ-METADATA-4. Technique: boundary. Oracle: specification.
    #[test]
    fn photoshop_s_resources_are_split_where_a_segment_ends() {
        let resources = vec![9; LARGEST_PAYLOAD - 14 + 1];
        let framed = resources_segments(&resources).expect("framed");
        assert_eq!(framed.len(), 2 * (4 + 14) + resources.len());
        assert_eq!(&framed[..4], &[0xff, 0xed, 0xff, 0xff]);
        assert_eq!(
            resources_segments(&[]).expect("framed"),
            [&[0xff, 0xed, 0, 16][..], b"Photoshop 3.0\0"].concat()
        );
    }

    /// A Multi-Picture Format index's segment, big-endian, naming two
    /// images: the first at offset nought, the second at `second`.
    fn index(second: u32) -> Vec<u8> {
        let mut payload = b"MPF\0MM\0*\0\0\0\x08".to_vec();
        payload.extend_from_slice(&[0, 1]); // one entry
        payload.extend_from_slice(&[0xb0, 0x02, 0, 7, 0, 0, 0, 32, 0, 0, 0, 26]);
        payload.extend_from_slice(&[0; 4]);
        payload.extend_from_slice(&[0; 16]); // the first image
        payload.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
        payload.extend_from_slice(&second.to_be_bytes());
        payload.extend_from_slice(&[0; 4]);
        segment(0xe2, &payload).expect("a segment")
    }

    /// Verifies: REQ-METADATA-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_multi_picture_index_s_offsets_follow_their_images() {
        // In the input the index's endian field is at 4 + 4 + 4 = 12 of a
        // file whose segment begins at 4; its second image at 112.
        let mut written = vec![0; 300];
        let segment = index(100);
        written[50..50 + segment.len()].copy_from_slice(&segment);
        // The image moved from 112 to 250; the index from 4 to 50, its
        // endian field from 12 to 58.
        moved_pictures(&mut written, 50..50 + segment.len(), 4, 0, |at| {
            (at == 112).then_some(250)
        })
        .expect("moved");
        let field = 50 + 4 + 4 + 8 + 2 + 12 + 4 + 16 + 8;
        assert_eq!(&written[field..field + 4], &192_u32.to_be_bytes());
        // The first image's nought stays.
        assert_eq!(&written[field - 16..field - 12], &[0; 4]);
        // An image the plan does not keep is named.
        let mut again = vec![0; 300];
        again[50..50 + segment.len()].copy_from_slice(&segment);
        assert_eq!(
            moved_pictures(&mut again, 50..50 + segment.len(), 4, 0, |_| None),
            Err(Error::Picture(112))
        );
        // An index that does not read is carried as it is.
        let unread = super::segment(0xe2, b"MPF\0XX").expect("a segment");
        let mut kept = unread.clone();
        let length = kept.len();
        assert_eq!(moved_pictures(&mut kept, 0..length, 0, 0, |_| None), Ok(()));
        assert_eq!(kept, unread);
    }

    /// Verifies: REQ-METADATA-5. Technique: boundary. Oracle: specification.
    #[test]
    fn the_first_image_s_size_follows_its_last_byte() {
        // CIPA DC-007 5.2.3.3.2: the first image's Individual Image Size
        // runs from its SOI to the end of its EOI. A first image of 200
        // bytes whose last byte went from 199 to 260 is 261 bytes now; the
        // second image's offset, 100 from the endian field at 12, follows
        // its image from 112 to 250.
        let mut framed = index(100);
        // The first image's size field: the payload's endian field at 4 + 4,
        // its entry values at 8 + 26, the size at 4 of the entry.
        let size = 4 + 4 + 26 + 4;
        framed[size..size + 4].copy_from_slice(&200_u32.to_be_bytes());
        let mut written = vec![0; 300];
        written[50..50 + framed.len()].copy_from_slice(&framed);
        let moved = |at: usize| {
            [(112, 250), (199, 260)]
                .into_iter()
                .find(|(was, _)| *was == at)
                .map(|(_, now)| now)
        };
        moved_pictures(&mut written, 50..50 + framed.len(), 4, 200, moved).expect("moved");
        assert_eq!(&written[50 + size..50 + size + 4], &261_u32.to_be_bytes());
        let offset = 50 + 4 + 4 + 8 + 2 + 12 + 4 + 16 + 8;
        assert_eq!(&written[offset..offset + 4], &192_u32.to_be_bytes());
        // A first image whose end the plan does not keep is named.
        let mut again = vec![0; 300];
        again[50..50 + framed.len()].copy_from_slice(&framed);
        assert_eq!(
            moved_pictures(&mut again, 50..50 + framed.len(), 4, 200, |at| {
                (at == 112).then_some(250)
            }),
            Err(Error::Picture(199))
        );
        // A size that was not the first image's length in the input says
        // something else, and stays.
        let mut other = vec![0; 300];
        other[50..50 + framed.len()].copy_from_slice(&framed);
        moved_pictures(&mut other, 50..50 + framed.len(), 4, 180, moved).expect("moved");
        assert_eq!(&other[50 + size..50 + size + 4], &200_u32.to_be_bytes());
    }

    /// Verifies: REQ-METADATA-5. Technique: boundary. Oracle: specification.
    #[test]
    fn an_index_placed_anew_names_as_many_images_as_are_placed() {
        // The first image is everything before the trailer at 250; the
        // second is at 10 of it, 40 bytes long, 250 + 10 - 58 from the
        // endian field at 58.
        let framed = index(100);
        let mut written = vec![0; 300];
        written[50..50 + framed.len()].copy_from_slice(&framed);
        let range = 50..50 + framed.len();
        super::placed_pictures(
            &mut written,
            range.clone(),
            250,
            std::slice::from_ref(&(10..50)),
        )
        .expect("placed");
        let entry = 50 + 4 + 4 + 26;
        assert_eq!(&written[entry + 4..entry + 8], &250_u32.to_be_bytes());
        assert_eq!(&written[entry + 8..entry + 12], &0_u32.to_be_bytes());
        assert_eq!(&written[entry + 20..entry + 24], &40_u32.to_be_bytes());
        assert_eq!(&written[entry + 24..entry + 28], &202_u32.to_be_bytes());
        // An index naming one further image, given none or two, and an
        // index that does not read, are refused.
        for places in [&[][..], &[10..20, 20..30][..]] {
            assert_eq!(
                super::placed_pictures(&mut written, range.clone(), 250, places),
                Err(Error::Picture(50))
            );
        }
        let unread = super::segment(0xe2, b"MPF\0XX").expect("a segment");
        let mut kept = unread.clone();
        let length = kept.len();
        assert_eq!(
            super::placed_pictures(&mut kept, 0..length, 0, &[]),
            Err(Error::Picture(0))
        );
    }

    /// Verifies: REQ-METADATA-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_multi_picture_index_s_other_entries_and_an_entry_of_no_image_are_passed_over() {
        // An MP Index IFD as CIPA DC-007 5.2.3 lays it, big-endian: its
        // MPFVersion (B000, "0100"), its NumberOfImages (B001, 2) and its
        // MPEntry (B002, 2 x 16 bytes at 50, the IFD's end), the second
        // image at `second`.
        let index = |second: u32, entries: u32| {
            let mut payload = b"MPF\0MM\0*\0\0\0\x08".to_vec();
            payload.extend_from_slice(&[0, 3]);
            payload.extend_from_slice(&[0xb0, 0x00, 0, 7, 0, 0, 0, 4, b'0', b'1', b'0', b'0']);
            payload.extend_from_slice(&[0xb0, 0x01, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2]);
            payload.extend_from_slice(&[0xb0, 0x02, 0, 7]);
            payload.extend_from_slice(&entries.to_be_bytes());
            payload.extend_from_slice(&[0, 0, 0, 50]);
            payload.extend_from_slice(&[0; 4]);
            payload.extend_from_slice(&[0; 16]); // the first image
            payload.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
            payload.extend_from_slice(&second.to_be_bytes());
            payload.extend_from_slice(&[0; 4]);
            segment(0xe2, &payload).expect("a segment")
        };
        // The segment at 4 of the input, its endian field at 12, the second
        // image at 112; written at 50, the endian field at 58, the image
        // at 250: its offset is 250 - 58 = 192, at 58 + 50 + 16 + 8.
        let framed = index(100, 32);
        let mut written = vec![0; 300];
        written[50..50 + framed.len()].copy_from_slice(&framed);
        let mut expected = written.clone();
        expected[132..136].copy_from_slice(&192_u32.to_be_bytes());
        assert_eq!(
            moved_pictures(&mut written, 50..50 + framed.len(), 4, 0, |at| {
                (at == 112).then_some(250)
            }),
            Ok(())
        );
        assert_eq!(written, expected);
        // An MPEntry of no bytes names no image: nothing is looked up, and
        // the index stays as it was.
        let empty = index(100, 0);
        let mut kept = empty.clone();
        let length = kept.len();
        assert_eq!(moved_pictures(&mut kept, 0..length, 4, 0, |_| None), Ok(()));
        assert_eq!(kept, empty);
    }

    /// The payload of an Extended XMP segment of `guid`: the extension's
    /// length `total`, the piece's `offset` and the piece.
    fn extended_piece(guid: &[u8], total: u32, offset: u32, piece: &[u8]) -> Vec<u8> {
        [
            b"http://ns.adobe.com/xmp/extension/\0".as_slice(),
            guid,
            &total.to_be_bytes(),
            &offset.to_be_bytes(),
            piece,
        ]
        .concat()
    }

    /// Verifies: REQ-METADATA-12. Technique: partition. Oracle: specification.
    #[test]
    fn an_extended_xmp_whose_pieces_leave_a_gap_or_repeat_is_not_joined() {
        // XMP Part 3 1.1.3.1: the pieces, put in the order of their
        // offsets, are the extension; "abcdef" is "abc" at 0 and "def" at 3.
        let guid = b"0123456789ABCDEF0123456789ABCDEF";
        let first = extended_piece(guid, 6, 0, b"abc");
        let second = extended_piece(guid, 6, 3, b"def");
        assert_eq!(
            extended_xmp(guid, &[&second, &first]),
            Some(b"abcdef".to_vec())
        );
        // The first piece missing: the second's offset 3 is no start.
        assert_eq!(extended_xmp(guid, &[&second]), None);
        // The first piece twice: the second copy's offset 0 is not 3.
        assert_eq!(extended_xmp(guid, &[&first, &first, &second]), None);
        // The writer gives each piece its offset in the length's terms.
        assert_eq!(
            extended_xmp_segments(guid, b"abcdef").expect("framed"),
            segment(0xe1, &extended_piece(guid, 6, 0, b"abcdef")).expect("a segment")
        );
        assert_eq!(extended_xmp_segments(guid, b""), Ok(Vec::new()));
    }
}
