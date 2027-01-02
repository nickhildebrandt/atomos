// SPDX-License-Identifier: Apache-2.0

//! A profile's tag table held to what its reading may ask of the engine,
//! before the engine reads a tag (codequality-r19-1).
//!
//! A profile is a header of 128 bytes, the count of its tags and a table
//! of twelve bytes a tag -- its signature, the offset of its data and the
//! data's size -- then the tags' data (ISO 15076-1, 7.2 and 7.3). The
//! engine reads each entry of the table whose signature it knows, in the
//! table's order, and parses and copies the tag's data again for every
//! entry: nothing of its own refuses a signature named twice, so one large
//! table named by every entry a profile's bytes hold was read hundreds of
//! thousands of times, terabytes of copying for ten MiB of profile. The walk
//! here reads the header's count and the table, never a tag's values, and
//! holds the profile to four bounds before the engine sees its bytes:
//!
//! - at most [`MOST_TAGS`] tags;
//! - each signature once, as a tag table names a tag;
//! - each tag's data inside the profile's bytes;
//! - the values the engine builds of every tag it reads, summed over the
//!   table -- a curve's entries, a table's points and its curves, a text's
//!   characters -- at most [`VALUES_PER_BYTE`] for each byte of the
//!   profile, counted from the counts the tags declare, as the engine will
//!   take them.
//!
//! A tag whose data several entries name -- the three intents of a
//! direction sharing one table, the three colours one curve -- is counted
//! for each entry, as the engine builds it for each: the engine as
//! published keeps no record of data it has read (reading such data once is
//! 03-colouradopt's, its brief's addendum of 2027-01-01 18:33, as the
//! coordinator ruled). Every other bound of a tag -- its points against the
//! bytes that hold them, its channels -- is the engine's own, and a tag the
//! engine passes over counts nothing.
//!
//! A refusal ([`Table`]) names where it arose, a byte offset of the
//! profile, and the tag's kind from a closed set ([`Tag`]), an unknown
//! signature as unknown: never a value read (C-REFUSALS-1).

use std::fmt;

/// The bytes of a profile's header, before the count of its tags (ISO
/// 15076-1, 7.2).
const HEADER_BYTES: usize = 128;

/// The bytes of an entry of the tag table: its signature, its offset and
/// its size, four bytes each (ISO 15076-1, 7.3).
const ENTRY_BYTES: usize = 12;

/// The most tags a profile's table may name: lcms2's bound
/// (`MAX_TABLE_TAG`). Of the 53 profiles measured for it -- colord's 38,
/// the press profiles of FOGRA, SWOP, IFRA and Idealliance among them,
/// ghostscript's 13 and the two the JPEG 2000 decoder's tests hold -- none
/// names more than sixteen.
pub const MOST_TAGS: u32 = 100;

/// The most values the engine may build of a profile's tags for each byte
/// of the profile. A tag's values lie in its data at a byte or more each,
/// so a profile whose tags name their data once builds a value a byte at
/// the most; the three intents of a direction sharing one table, which
/// press profiles do, read it three times; a fourth is room for the rest
/// of the profile beside such tables. The most any of the 53 profiles
/// measured builds is 2.66 values a byte (ghostscript's `default_cmyk.icc`,
/// its intents shared), the press profiles 1.38.
pub const VALUES_PER_BYTE: u64 = 4;

/// The values a tag of a fixed shape counts: a colorant's or a point's
/// three numbers, a matrix's nine -- the largest such tag's.
const FIXED_VALUES: u64 = 9;

/// The parameters of a parametric curve by its function type, 0 to 4
/// (ISO 15076-1, 10.18).
const PARAMETERS: [usize; 5] = [1, 3, 4, 5, 7];

/// A tag of a profile, by its signature (ISO 15076-1, clause 9): those the
/// engine reads, and any other as unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    /// `rXYZ`: the red colorant.
    RedColorant,
    /// `gXYZ`: the green colorant.
    GreenColorant,
    /// `bXYZ`: the blue colorant.
    BlueColorant,
    /// `rTRC`: the red tone curve.
    RedCurve,
    /// `gTRC`: the green tone curve.
    GreenCurve,
    /// `bTRC`: the blue tone curve.
    BlueCurve,
    /// `kTRC`: the grey tone curve.
    GreyCurve,
    /// `wtpt`: the media white point.
    WhitePoint,
    /// `bkpt`: the media black point.
    BlackPoint,
    /// `lumi`: the luminance.
    Luminance,
    /// `cicp`: the coding-independent code points.
    CodePoints,
    /// `chad`: the chromatic adaptation.
    ChromaticAdaptation,
    /// `meas`: the measurement.
    Measurement,
    /// `chrm`: the chromaticity.
    Chromaticity,
    /// `view`: the viewing conditions.
    ViewingConditions,
    /// `tech`: the technology.
    Technology,
    /// `calt`: the calibration date and time.
    CalibrationDate,
    /// `A2B0`: the perceptual table from the device into the connection
    /// space.
    DeviceToPcsPerceptual,
    /// `A2B1`: the colorimetric table from the device.
    DeviceToPcsColorimetric,
    /// `A2B2`: the saturation table from the device.
    DeviceToPcsSaturation,
    /// `B2A0`: the perceptual table into the device.
    PcsToDevicePerceptual,
    /// `B2A1`: the colorimetric table into the device.
    PcsToDeviceColorimetric,
    /// `B2A2`: the saturation table into the device.
    PcsToDeviceSaturation,
    /// `gamt`: the gamut table.
    Gamut,
    /// `desc`: the profile's description.
    Description,
    /// `cprt`: the copyright.
    Copyright,
    /// `vued`: the viewing conditions' description.
    ViewingDescription,
    /// `dmnd`: the device's manufacturer.
    Manufacturer,
    /// `dmdd`: the device's model.
    Model,
    /// `targ`: the characterization target.
    Target,
    /// A signature the engine does not read.
    Unknown,
}

/// How the engine reads a tag's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// A tag of a fixed shape: a few numbers.
    Fixed,
    /// A tone curve: a table of entries or a parametric function.
    Curve,
    /// A table of the colours' conversion: `mft1`, `mft2`, `mAB ` or `mBA `.
    Table,
    /// A text: `text`, `desc` or `mluc`.
    Text,
    /// Nothing: the engine passes the tag over.
    Passed,
}

/// Every tag the engine reads, its signature and how it reads it.
const KNOWN: [(Tag, [u8; 4], Reading); 30] = [
    (Tag::RedColorant, *b"rXYZ", Reading::Fixed),
    (Tag::GreenColorant, *b"gXYZ", Reading::Fixed),
    (Tag::BlueColorant, *b"bXYZ", Reading::Fixed),
    (Tag::RedCurve, *b"rTRC", Reading::Curve),
    (Tag::GreenCurve, *b"gTRC", Reading::Curve),
    (Tag::BlueCurve, *b"bTRC", Reading::Curve),
    (Tag::GreyCurve, *b"kTRC", Reading::Curve),
    (Tag::WhitePoint, *b"wtpt", Reading::Fixed),
    (Tag::BlackPoint, *b"bkpt", Reading::Fixed),
    (Tag::Luminance, *b"lumi", Reading::Fixed),
    (Tag::CodePoints, *b"cicp", Reading::Fixed),
    (Tag::ChromaticAdaptation, *b"chad", Reading::Fixed),
    (Tag::Measurement, *b"meas", Reading::Fixed),
    (Tag::Chromaticity, *b"chrm", Reading::Passed),
    (Tag::ViewingConditions, *b"view", Reading::Fixed),
    (Tag::Technology, *b"tech", Reading::Fixed),
    (Tag::CalibrationDate, *b"calt", Reading::Fixed),
    (Tag::DeviceToPcsPerceptual, *b"A2B0", Reading::Table),
    (Tag::DeviceToPcsColorimetric, *b"A2B1", Reading::Table),
    (Tag::DeviceToPcsSaturation, *b"A2B2", Reading::Table),
    (Tag::PcsToDevicePerceptual, *b"B2A0", Reading::Table),
    (Tag::PcsToDeviceColorimetric, *b"B2A1", Reading::Table),
    (Tag::PcsToDeviceSaturation, *b"B2A2", Reading::Table),
    (Tag::Gamut, *b"gamt", Reading::Table),
    (Tag::Description, *b"desc", Reading::Text),
    (Tag::Copyright, *b"cprt", Reading::Text),
    (Tag::ViewingDescription, *b"vued", Reading::Text),
    (Tag::Manufacturer, *b"dmnd", Reading::Text),
    (Tag::Model, *b"dmdd", Reading::Text),
    (Tag::Target, *b"targ", Reading::Text),
];

impl Tag {
    /// The tag of `signature`: [`Tag::Unknown`] for one the engine does
    /// not read.
    #[must_use]
    pub fn of(signature: [u8; 4]) -> Self {
        KNOWN
            .iter()
            .find(|(_, known, _)| *known == signature)
            .map_or(Self::Unknown, |(tag, _, _)| *tag)
    }

    /// Its signature's four letters, as ISO 15076-1 writes them; `unknown`
    /// for [`Tag::Unknown`], whose letters the file chose.
    #[must_use]
    pub fn word(self) -> &'static str {
        KNOWN
            .iter()
            .find(|(tag, _, _)| *tag == self)
            .and_then(|(_, signature, _)| std::str::from_utf8(signature).ok())
            .unwrap_or("unknown")
    }

    /// How the engine reads it.
    fn reading(self) -> Reading {
        KNOWN
            .iter()
            .find(|(tag, _, _)| *tag == self)
            .map_or(Reading::Passed, |(_, _, reading)| *reading)
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => formatter.write_str("of an unknown signature"),
            known => write!(formatter, "`{}`", known.word()),
        }
    }
}

atomos_error::error! {
    /// Why a profile's tag table is refused: where, as a byte offset of the
    /// profile, and the tag's kind -- never a value read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Table {
        /// The count at byte 128 names more tags than [`MOST_TAGS`].
        #[error(
            "the ICC profile's tag table, counted at byte {HEADER_BYTES}, names more than the \
             {MOST_TAGS} tags a profile may"
        )]
        Count,
        /// The table ends past the profile's bytes: the entry at `at` is cut
        /// short.
        #[error("the ICC profile's tag table is cut short at byte {at}")]
        Cut {
            /// Where the entry cut short begins.
            at: usize,
        },
        /// The entry at `at` names a tag an entry before it named.
        #[error("the ICC profile's tag table names the tag {tag} again at byte {at}")]
        Repeated {
            /// Where the entry begins.
            at: usize,
            /// The tag it names again.
            tag: Tag,
        },
        /// The entry at `at` places its tag's data outside the profile's
        /// bytes.
        #[error("the ICC profile's tag {tag}, named at byte {at}, lies outside the profile")]
        Outside {
            /// Where the entry begins.
            at: usize,
            /// The tag it names.
            tag: Tag,
        },
        /// The values the engine would build of the tags up to the entry at
        /// `at` pass [`VALUES_PER_BYTE`] for each byte of the profile.
        #[error(
            "the ICC profile's tags, to the tag {tag} named at byte {at}, declare more values \
             than the {VALUES_PER_BYTE} a byte of the profile may"
        )]
        Values {
            /// Where the entry begins.
            at: usize,
            /// The tag it names.
            tag: Tag,
        },
    }
}

/// `bytes`, a profile's, held to the table's bounds: nothing of a
/// profile shorter than its header and count, which the engine refuses
/// itself.
///
/// # Errors
///
/// The first bound the table passes, in the table's order, as [`Table`]
/// names it.
pub(crate) fn held(bytes: &[u8]) -> Result<(), Table> {
    let Some(count) = word(bytes, HEADER_BYTES) else {
        return Ok(());
    };
    if count > MOST_TAGS {
        return Err(Table::Count);
    }
    let most = VALUES_PER_BYTE.saturating_mul(bytes.len() as u64);
    let mut named: Vec<[u8; 4]> = Vec::new();
    let mut values = 0_u64;
    // Within MOST_TAGS, the table's offsets are far inside a usize.
    let first = HEADER_BYTES + 4;
    for at in (0..count as usize).map(|index| first + index * ENTRY_BYTES) {
        let Some((signature, offset, size)) = entry(bytes, at) else {
            return Err(Table::Cut { at });
        };
        let tag = Tag::of(signature);
        if named.contains(&signature) {
            return Err(Table::Repeated { at, tag });
        }
        named.push(signature);
        // An entry of no size is read by the engine, where it reads a
        // curve, to the profile's end: counted so, whatever its tag.
        let Some(data) = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(size).ok())
            .and_then(|(offset, size)| match size {
                0 => bytes.get(offset..),
                _ => bytes.get(offset..offset.checked_add(size)?),
            })
        else {
            return Err(Table::Outside { at, tag });
        };
        values = values.saturating_add(built(tag.reading(), data));
        if values > most {
            return Err(Table::Values { at, tag });
        }
    }
    Ok(())
}

/// The entry of the table at `at`: its signature, offset and size; none
/// where the bytes end before it does.
fn entry(bytes: &[u8], at: usize) -> Option<([u8; 4], u32, u32)> {
    let signature = bytes.get(at..at + 4)?.try_into().ok()?;
    Some((signature, word(bytes, at + 4)?, word(bytes, at + 8)?))
}

/// The values the engine builds of `data`, a tag's, read as `reading`:
/// as the counts the data declare say, nothing where they declare none.
fn built(reading: Reading, data: &[u8]) -> u64 {
    match reading {
        Reading::Passed => 0,
        Reading::Fixed => FIXED_VALUES,
        Reading::Curve => curve(data, 0).0,
        Reading::Table => table(data),
        Reading::Text => text(data),
    }
}

/// The curve at `at` of `data`: its values -- a table's entries or a
/// function's parameters -- and the bytes it takes (ISO 15076-1, 10.6 and
/// 10.18); none and its type's twelve bytes for any other type.
fn curve(data: &[u8], at: usize) -> (u64, usize) {
    let kind = data.get(at..at.saturating_add(4));
    if kind == Some(b"curv".as_slice()) {
        let entries = word(data, at.saturating_add(8)).unwrap_or(0);
        let bytes = usize::try_from(entries)
            .unwrap_or(usize::MAX)
            .saturating_mul(2)
            .saturating_add(12);
        (u64::from(entries), bytes)
    } else if kind == Some(b"para".as_slice()) {
        let function = usize::from(half(data, at.saturating_add(8)).unwrap_or(u16::MAX));
        PARAMETERS.get(function).map_or((0, 12), |&parameters| {
            (parameters as u64, 12 + 4 * parameters)
        })
    } else {
        (0, 12)
    }
}

/// The values of a table of the colours' conversion, `data` a tag's: an
/// `mft1` or `mft2` table's input tables, grid and output tables (ISO
/// 15076-1, 10.10 and 10.11); an `mAB ` or `mBA ` table's curves, matrix
/// and grid (10.12 and 10.13); none for another type, or one the engine
/// passes over.
fn table(data: &[u8]) -> u64 {
    // The engine reads no table of fewer bytes than an `mft1`'s header.
    if data.len() < 48 {
        return 0;
    }
    let (inputs, outputs, grid) = (u64::from(data[8]), u64::from(data[9]), data[10]);
    let points = |entries: u64| {
        u64::from(grid)
            .saturating_pow(data[8].into())
            .saturating_mul(entries)
    };
    match &data[..4] {
        b"mft1" => (256 * inputs)
            .saturating_add(points(outputs))
            .saturating_add(256 * outputs),
        b"mft2" => {
            let (Some(input), Some(output)) = (half(data, 48), half(data, 50)) else {
                return 0;
            };
            (u64::from(input) * inputs)
                .saturating_add(points(outputs))
                .saturating_add(u64::from(output) * outputs)
        }
        kind @ (b"mAB " | b"mBA ") if inputs <= 4 || outputs <= 4 => {
            let to_connection = kind == b"mAB ".as_slice();
            let (device, connection) = if to_connection {
                (data[8], data[9])
            } else {
                (data[9], data[8])
            };
            let offset = |at: usize| word(data, at).map_or(0, |offset| offset as usize);
            let curves = |at: usize, count: u8| {
                let mut values = 0_u64;
                let mut place = offset(at);
                if place != 0 {
                    for _ in 0..count {
                        let (curve, bytes) = curve(data, place);
                        values = values.saturating_add(curve);
                        place = place
                            .saturating_add(bytes)
                            .checked_next_multiple_of(4)
                            .unwrap_or(usize::MAX);
                    }
                }
                values
            };
            let matrix = if offset(16) == 0 { 0 } else { 12 };
            // The engine takes the sides of sixteen channels at the most,
            // however many the table names: the bytes after them are its
            // precision and padding.
            let lattice = match offset(24) {
                0 => 0,
                at => data
                    .get(at..)
                    .unwrap_or_default()
                    .iter()
                    .take(usize::from(data[8]).min(16))
                    .fold(1_u64, |points, &side| points.saturating_mul(side.into()))
                    .saturating_mul(outputs),
            };
            // B's and M's curves are of the connection space's side, A's of
            // the device's.
            curves(12, connection)
                .saturating_add(curves(20, connection))
                .saturating_add(curves(28, device))
                .saturating_add(matrix)
                .saturating_add(lattice)
        }
        _ => 0,
    }
}

/// The values of a text, `data` a tag's: a `text`'s characters, a
/// `desc`'s ASCII and Unicode characters (ICC.1:2001-04, 6.5.17), an
/// `mluc`'s records and each record's characters (ISO 15076-1, 10.15);
/// none for another type, or one the engine refuses.
fn text(data: &[u8]) -> u64 {
    match data.get(..4) {
        Some(b"text") => data.len().saturating_sub(8) as u64,
        Some(b"desc") => {
            let ascii = word(data, 8).unwrap_or(0);
            let unicode = usize::try_from(ascii)
                .ok()
                .and_then(|ascii| word(data, ascii.checked_add(16)?))
                .unwrap_or(0);
            u64::from(ascii).saturating_add(unicode.into())
        }
        Some(b"mluc") => {
            let (Some(records), Some(record)) = (word(data, 8), word(data, 12)) else {
                return 0;
            };
            let (records, record) = (records as usize, record as usize);
            // The engine refuses records that are not all in the tag, so
            // their count is held to its bytes before they are walked.
            if record < 12
                || records
                    .checked_mul(record)
                    .and_then(|bytes| bytes.checked_add(16))
                    .is_none_or(|end| end > data.len())
            {
                return 0;
            }
            (0..records)
                .map(|index| u64::from(word(data, 16 + index * record + 4).unwrap_or(0) / 2))
                .fold(records as u64, u64::saturating_add)
        }
        _ => 0,
    }
}

/// The big-endian `u32` at `at` of `bytes`, where it is whole.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_be_bytes)
}

/// The big-endian `u16` at `at` of `bytes`, where it is whole.
fn half(bytes: &[u8], at: usize) -> Option<u16> {
    bytes
        .get(at..at.checked_add(2)?)?
        .try_into()
        .ok()
        .map(u16::from_be_bytes)
}

#[cfg(test)]
mod tests;
