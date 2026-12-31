// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A TrueType glyph's data walked as ISO/IEC 14496-22 section 5.3.3 lays
//! it out, without drawing it: how many bytes the glyph takes, and whether
//! it keeps the table's rules.
//!
//! The walk serves two readings of a program. The repair of a `loca`
//! table whose offsets are out of order takes each glyph's length from its
//! own data, read no further than a next offset that follows its own, so
//! that one stray entry cuts no other glyph (the round's differential
//! against FreeType 2.13.3, archreview-r73 strand Q2, finding Q2-1). And as a program is read, each
//! glyph that breaks the table's rules -- contour ends that do not
//! increase, flags or coordinates past its data, a component naming a
//! glyph at or past `maxp.numGlyphs` -- is drawn as nothing and said, as
//! FreeType's
//! `TT_Load_Simple_Glyph` and `TT_Load_Composite_Glyph` refuse it with
//! `Invalid_Outline` and `Invalid_Composite`, and PDFium and MuPDF, which
//! draw with FreeType, show nothing there (decision 0254 section 8, the
//! consensus of PDFium and MuPDF).

use std::cmp::Ordering;

/// A simple glyph's flag: the x coordinate is one byte (section 5.3.3).
const X_SHORT: u8 = 0x02;
/// A simple glyph's flag: the y coordinate is one byte.
const Y_SHORT: u8 = 0x04;
/// A simple glyph's flag: the next byte counts the repeats of this flag.
const REPEAT: u8 = 0x08;
/// A simple glyph's flag: a short x is positive, a long x is the same as
/// the point before and takes no byte.
const X_SAME: u8 = 0x10;
/// A simple glyph's flag: a short y is positive, a long y is the same as
/// the point before and takes no byte.
const Y_SAME: u8 = 0x20;

/// A component's flag: its arguments are 16-bit words, not bytes.
const ARGS_ARE_WORDS: u16 = 0x0001;
/// A component's flag: one scale follows its arguments.
const SCALE: u16 = 0x0008;
/// A component's flag: another component follows this one.
const MORE_COMPONENTS: u16 = 0x0020;
/// A component's flag: an x and a y scale follow its arguments.
const X_AND_Y_SCALE: u16 = 0x0040;
/// A component's flag: a two-by-two matrix follows its arguments.
const TWO_BY_TWO: u16 = 0x0080;
/// A component's flag: instructions follow the last component, read only
/// by a hinted drawing.
const INSTRUCTIONS: u16 = 0x0100;
/// A component's flag: its glyph is named in three bytes, not two -- the
/// flag OpenType 1.9.1 reserves and the extension of glyph IDs past 65,535
/// gives this meaning, which `read-fonts` honours as it draws
/// (`read-fonts` 0.47.0 `src/tables/glyf.rs:649-655`, the flag's value
/// `generated/generated_glyf.rs:860`): the walk judges the glyph `skrifa`
/// draws (attack-r30's F14).
const GLYPH_OF_24_BITS: u16 = 0x2000;

/// The bytes of a glyph's header: its number of contours and its box.
const HEADER: usize = 10;

/// How a glyph's data breaks the table's rules: the words of each, the
/// cause its diagnostic names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Its header, contour ends, instructions, flags, coordinates or
    /// component records run past its data.
    PastItsData,
    /// A contour's last point is not after the last point of the contour
    /// before it.
    ContourEndsNotIncreasing,
    /// A component names a glyph at or past the program's count.
    ComponentPastGlyphs,
    /// Its components nest deeper than [`DEEPEST_COMPONENT`] glyphs: a
    /// glyph among them names itself, or one that names it.
    ComponentsTooDeep,
    /// Its data is read past twice the `glyf` table, its glyphs' offsets
    /// naming the same bytes again: the bound of a program's reading,
    /// past which a glyph is drawn as nothing.
    SharedPastBound,
    /// Drawing it would read more component records, its own and its
    /// components' through every level, than a drawing reads.
    RecordsPastBound,
}

/// The deepest a composite glyph's components nest: `read-fonts`'s own
/// bound on their recursion, as FreeType bounds it by
/// `maxp.maxComponentDepth`; a glyph that names itself nests past any
/// bound.
pub(crate) const DEEPEST_COMPONENT: usize = skrifa::raw::limits::MAX_RECURSION_DEPTH;

impl Fault {
    /// The fault of a walk of data `cut` at the bound of a program's
    /// reading: a glyph that runs past the cut data runs past the bound.
    pub(crate) fn within_bound(self, cut: bool) -> Self {
        if cut && self == Self::PastItsData {
            Self::SharedPastBound
        } else {
            self
        }
    }

    /// What the fault is, in words naming nothing of the document.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::PastItsData => "its contours, flags, coordinates or components run past its data",
            Self::ContourEndsNotIncreasing => "its contours' last points do not increase",
            Self::ComponentPastGlyphs => "a component names a glyph past the program's glyphs",
            Self::ComponentsTooDeep => "its components nest deeper than 64 glyphs",
            Self::SharedPastBound => "its loca shares its data past twice the glyf table",
            Self::RecordsPastBound => {
                "its components hold more than 2048 records through every level"
            }
        }
    }
}

/// A glyph walked whole: the bytes it takes, and the glyphs its components
/// name where they were asked for -- none for a simple glyph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Walked {
    /// The bytes from the glyph's start to the end of its data.
    pub(crate) length: usize,
    /// The glyphs of a composite glyph's components, in its order.
    pub(crate) components: Vec<u32>,
}

/// How far a walk went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Walk {
    /// The whole glyph.
    Whole(Walked),
    /// The first rule of the table its data breaks.
    Broken(Fault),
    /// A composite of more components than the walk was to collect: it
    /// stopped there, the glyph's rules left unjudged.
    Unjudged,
}

/// Why a walk stopped short of the glyph's end.
enum Stop {
    Fault(Fault),
    Components,
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

/// The glyph whose data begins `data`, walked; `glyph_count` the program's
/// count of glyphs, which every component must name one of. A composite's
/// components are collected, and the walk stops at the first past
/// `most_components` -- so that its work is bounded as drawing's is
/// (`read-fonts` draws no more). Beside it, the bytes the walk read one by
/// one, its work: a count of contours, flags or coordinates is skipped
/// over, never read.
pub(crate) fn walk(data: &[u8], glyph_count: u32, most_components: usize) -> (Walk, usize) {
    let mut reader = Reader {
        data,
        at: 0,
        read: 0,
    };
    let walk = match glyph(&mut reader, glyph_count, most_components) {
        Ok(walked) => Walk::Whole(walked),
        Err(Stop::Fault(fault)) => Walk::Broken(fault),
        Err(Stop::Components) => Walk::Unjudged,
    };
    (walk, reader.read)
}

/// Walks the glyph at the start of `reader`'s data.
fn glyph(
    reader: &mut Reader<'_>,
    glyph_count: u32,
    most_components: usize,
) -> Result<Walked, Stop> {
    let contours = reader.u16()?.cast_signed();
    reader.skip(HEADER - 2)?;
    match contours.cmp(&0) {
        Ordering::Equal => {
            // A glyph of no contours: FreeType reads nothing past its
            // header, and the instructions it may carry are kept with it.
            let header = reader.at;
            let length = reader
                .u16()
                .and_then(|instructions| reader.skip(usize::from(instructions)))
                .map_or(header, |()| reader.at);
            Ok(Walked {
                length,
                components: Vec::new(),
            })
        }
        Ordering::Greater => {
            simple(reader, contours.unsigned_abs())?;
            Ok(Walked {
                length: reader.at,
                components: Vec::new(),
            })
        }
        Ordering::Less => {
            let components = composite(reader, glyph_count, most_components)?;
            Ok(Walked {
                length: reader.at,
                components,
            })
        }
    }
}

/// Walks a simple glyph of `contours` contours past its header.
fn simple(reader: &mut Reader<'_>, contours: u16) -> Result<(), Fault> {
    let mut last: Option<u16> = None;
    for _ in 0..contours {
        let end = reader.u16()?;
        if last.is_some_and(|last| end <= last) {
            return Err(Fault::ContourEndsNotIncreasing);
        }
        last = Some(end);
    }
    let points = last.map_or(0, |last| usize::from(last) + 1);
    let instructions = reader.u16()?;
    reader.skip(usize::from(instructions))?;
    let mut coordinates = 0_usize;
    let mut flagged = 0_usize;
    while flagged < points {
        let flag = reader.u8()?;
        let times = if flag & REPEAT == 0 {
            1
        } else {
            usize::from(reader.u8()?) + 1
        };
        // A repeat past the glyph's points is a flag of none of them.
        flagged += times;
        if flagged > points {
            return Err(Fault::PastItsData);
        }
        coordinates += times
            * (coordinate_bytes(flag, X_SHORT, X_SAME) + coordinate_bytes(flag, Y_SHORT, Y_SAME));
    }
    reader.skip(coordinates)
}

/// The bytes one coordinate of a point of `flag` takes, of the axis whose
/// short flag is `short` and whose same-or-positive flag is `same`.
fn coordinate_bytes(flag: u8, short: u8, same: u8) -> usize {
    if flag & short != 0 {
        1
    } else if flag & same != 0 {
        0
    } else {
        2
    }
}

/// Walks a composite glyph's components past its header, to
/// `most_components` of them; the glyphs they name, each in two bytes or,
/// where its flags say, three.
fn composite(
    reader: &mut Reader<'_>,
    glyph_count: u32,
    most_components: usize,
) -> Result<Vec<u32>, Stop> {
    let mut components = Vec::new();
    loop {
        let flags = reader.u16()?;
        let glyph = if flags & GLYPH_OF_24_BITS == 0 {
            u32::from(reader.u16()?)
        } else {
            reader.u24()?
        };
        if glyph >= glyph_count {
            return Err(Fault::ComponentPastGlyphs.into());
        }
        if components.len() == most_components {
            return Err(Stop::Components);
        }
        components.push(glyph);
        let arguments = if flags & ARGS_ARE_WORDS == 0 { 2 } else { 4 };
        // The flags are asked in the specification's order, a scale first,
        // as FreeType and read-fonts ask them: a component that sets more
        // than one takes the first's bytes.
        let transform = if flags & SCALE != 0 {
            2
        } else if flags & X_AND_Y_SCALE != 0 {
            4
        } else if flags & TWO_BY_TWO != 0 {
            8
        } else {
            0
        };
        reader.skip(arguments + transform)?;
        if flags & MORE_COMPONENTS == 0 {
            // Instructions drawn unhinted are never read: the glyph ends
            // after them where it holds them whole, else after its last
            // component, as FreeType draws it.
            if flags & INSTRUCTIONS != 0 {
                let records = reader.at;
                if reader
                    .u16()
                    .and_then(|instructions| reader.skip(usize::from(instructions)))
                    .is_err()
                {
                    reader.at = records;
                }
            }
            return Ok(components);
        }
    }
}

/// A place in a glyph's data, and the bytes read one by one to it.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    read: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Result<u8, Fault> {
        let byte = *self.data.get(self.at).ok_or(Fault::PastItsData)?;
        self.at += 1;
        self.read += 1;
        Ok(byte)
    }

    fn u16(&mut self) -> Result<u16, Fault> {
        let high = self.u8()?;
        let low = self.u8()?;
        Ok(u16::from_be_bytes([high, low]))
    }

    fn u24(&mut self) -> Result<u32, Fault> {
        let high = self.u8()?;
        let low = self.u16()?.to_be_bytes();
        Ok(u32::from_be_bytes([0, high, low[0], low[1]]))
    }

    fn skip(&mut self, bytes: usize) -> Result<(), Fault> {
        let end = self.at.checked_add(bytes).ok_or(Fault::PastItsData)?;
        if end > self.data.len() {
            return Err(Fault::PastItsData);
        }
        self.at = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, GLYPH_OF_24_BITS, Walk, Walked};

    /// The glyph whose data begins `data`, walked whole, its components
    /// collected, without the walk's work.
    fn walk(data: &[u8], glyph_count: u32) -> Result<Walked, Fault> {
        match super::walk(data, glyph_count, usize::MAX).0 {
            Walk::Whole(walked) => Ok(walked),
            Walk::Broken(fault) => Err(fault),
            Walk::Unjudged => panic!("no bound on the components was asked for"),
        }
    }

    /// A simple glyph's data: `ends` its contours' last points, then
    /// `instructions` bytes of instructions, then `rest` -- its flags and
    /// coordinates.
    fn simple(ends: &[u16], instructions: u16, rest: &[u8]) -> Vec<u8> {
        let mut data = i16::try_from(ends.len()).unwrap().to_be_bytes().to_vec();
        data.extend_from_slice(&[0; 8]);
        for end in ends {
            data.extend_from_slice(&end.to_be_bytes());
        }
        data.extend_from_slice(&instructions.to_be_bytes());
        data.extend(std::iter::repeat_n(0xB0, usize::from(instructions)));
        data.extend_from_slice(rest);
        data
    }

    /// Verifies: REQ-PDF-209. Technique: partition (each width a
    /// coordinate can take, a repeated flag). Oracle: specification
    /// (ISO/IEC 14496-22 section 5.3.3: a short coordinate takes one
    /// byte, a long one two, a long one the same as the point before none;
    /// a repeated flag stands for the points its count adds).
    #[test]
    fn a_simple_glyph_s_length_counts_its_flags_and_each_coordinate_s_width() {
        // Four points: one flag of short x and long y, one repeated once
        // of the same x and y, one of short x and short y.
        let rest = [0x02, 0x38, 1, 0x06, 1, 2, 3, 4, 5];
        let data = simple(&[3], 2, &rest);
        let mut padded = data.clone();
        padded.extend_from_slice(&[0, 0]);
        assert_eq!(
            walk(&padded, 1),
            Ok(Walked {
                length: data.len(),
                components: Vec::new(),
            })
        );
        // Read one by one: the count of contours, the end, the count of
        // instructions and the four bytes of flags; the box, the
        // instructions and the coordinates skipped.
        assert_eq!(super::walk(&padded, 1, 0).1, 10);
        // No contour at all: the header, and the instructions where it
        // carries them whole.
        let empty = simple(&[], 2, &[]);
        assert_eq!(walk(&empty, 1).map(|walked| walked.length), Ok(14));
        for cut in [10, 11, 13] {
            assert_eq!(
                walk(&empty[..cut], 1).map(|walked| walked.length),
                Ok(10),
                "{cut}"
            );
        }
    }

    /// Verifies: REQ-PDF-211. Technique: boundary. Oracle: specification
    /// (section 5.3.3: each contour's last point lies after the one
    /// before's; equal or falling ends break the rule, and a glyph whose
    /// data ends before its header, instructions, flags or coordinates do
    /// runs past its data).
    #[test]
    fn a_simple_glyph_whose_ends_do_not_increase_or_whose_data_runs_short_is_a_fault() {
        // Four points, each the same as the one before.
        let flags = [0x30, 0x30, 0x30, 0x30];
        assert!(walk(&simple(&[1, 3], 0, &flags), 1).is_ok());
        assert_eq!(
            walk(&simple(&[1, 1], 0, &flags), 1),
            Err(Fault::ContourEndsNotIncreasing)
        );
        assert_eq!(
            walk(&simple(&[3, 1], 0, &flags), 1),
            Err(Fault::ContourEndsNotIncreasing)
        );
        let whole = simple(
            &[3],
            0,
            &[
                0x00, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ],
        );
        assert!(walk(&whole, 1).is_ok());
        for cut in [0, 5, 11, 13, 15, whole.len() - 1] {
            assert_eq!(walk(&whole[..cut], 1), Err(Fault::PastItsData), "{cut}");
        }
        // Instructions longer than the glyph.
        let mut long = simple(&[0], 0, &[0x36]);
        long[12..14].copy_from_slice(&0xFFFF_u16.to_be_bytes());
        assert_eq!(walk(&long, 1), Err(Fault::PastItsData));
        // A repeat counting past the glyph's two points.
        assert_eq!(
            walk(&simple(&[1], 0, &[0x3E, 5]), 1),
            Err(Fault::PastItsData)
        );
    }

    /// A composite glyph's data of the components `components`, each its
    /// flags and glyph, its arguments and transform as the flags say,
    /// filled with zeros, then `instructions` bytes of instructions where
    /// the last component's flags ask for them.
    fn composite(components: &[(u16, u16)], instructions: u16) -> Vec<u8> {
        let mut data = (-1_i16).to_be_bytes().to_vec();
        data.extend_from_slice(&[0; 8]);
        for (flags, glyph) in components {
            data.extend_from_slice(&flags.to_be_bytes());
            data.extend_from_slice(&glyph.to_be_bytes());
            let arguments = if flags & 0x0001 == 0 { 2 } else { 4 };
            let transform = match (flags & 0x0008, flags & 0x0040, flags & 0x0080) {
                (0, 0, 0) => 0,
                (0, 0, _) => 8,
                (0, _, _) => 4,
                _ => 2,
            };
            data.extend(std::iter::repeat_n(0, arguments + transform));
        }
        if instructions > 0 {
            data.extend_from_slice(&instructions.to_be_bytes());
            data.extend(std::iter::repeat_n(0xB0, usize::from(instructions)));
        }
        data
    }

    /// Verifies: REQ-PDF-209. Technique: partition (arguments of bytes and
    /// of words; no transform, a scale, two scales, a matrix; instructions
    /// after the last component). Oracle: specification (ISO/IEC 14496-22
    /// section 5.3.3, the composite glyph description's flags).
    #[test]
    fn a_composite_glyph_s_length_counts_each_component_and_its_instructions() {
        let data = composite(
            &[
                (0x0020, 1),
                (0x0021 | 0x0008, 2),
                (0x0020 | 0x0040, 3),
                (0x0100 | 0x0080, 4),
            ],
            3,
        );
        let mut padded = data.clone();
        padded.push(0);
        assert_eq!(
            walk(&padded, 5),
            Ok(Walked {
                length: data.len(),
                components: vec![1, 2, 3, 4],
            })
        );
        let plain = composite(&[(0x0000, 1)], 0);
        assert_eq!(walk(&plain, 2).map(|walked| walked.length), Ok(16));
    }

    /// Verifies: REQ-PDF-211. Technique: boundary. Oracle: specification
    /// (OpenType `maxp`: a program has `numGlyphs` glyphs, so a component
    /// naming one at or past the count names none; a composite whose
    /// records end past its data runs past it) and FreeType 2.13.3's
    /// `TT_Load_Composite_Glyph` (instructions an unhinted drawing never
    /// reads: a glyph whose instructions are cut ends after its last
    /// component, and is drawn).
    #[test]
    fn a_composite_naming_a_glyph_past_the_count_or_running_short_is_a_fault() {
        let data = composite(&[(0x0020, 1), (0x0000, 4)], 0);
        assert!(walk(&data, 5).is_ok());
        assert_eq!(walk(&data, 4), Err(Fault::ComponentPastGlyphs));
        assert_eq!(walk(&data[..data.len() - 1], 5), Err(Fault::PastItsData));
        let instructed = composite(&[(0x0100, 1)], 4);
        assert_eq!(walk(&instructed, 2).map(|walked| walked.length), Ok(22));
        for cut in [16, 17, 18, 21] {
            assert_eq!(
                walk(&instructed[..cut], 2).map(|walked| walked.length),
                Ok(16),
                "{cut}"
            );
        }
    }

    /// Verifies: REQ-PDF-209. Technique: decision table (a scale beside two
    /// scales or a matrix). Oracle: specification (ISO/IEC 14496-22 section
    /// 5.3.3: a scale, two scales and a matrix are asked in that order, as
    /// FreeType and read-fonts ask them), each record's bytes written out.
    #[test]
    fn a_component_of_more_than_one_transform_takes_the_first_the_specification_asks() {
        let header = [0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0];
        for (flags, transform) in [
            (0x0088_u16, 2_usize),
            (0x0048, 2),
            (0x00C8, 2),
            (0x00C0, 4),
            (0x0080, 8),
        ] {
            let mut data = header.to_vec();
            data.extend_from_slice(&flags.to_be_bytes());
            data.extend_from_slice(&[0, 1, 0, 0]);
            data.extend(std::iter::repeat_n(0, transform));
            let mut padded = data.clone();
            padded.extend_from_slice(&[0; 8]);
            assert_eq!(
                walk(&padded, 2),
                Ok(Walked {
                    length: data.len(),
                    components: vec![1],
                }),
                "{flags:#06x}"
            );
        }
    }

    /// Verifies: REQ-PDF-211. Technique: partition. Oracle: specification
    /// (each fault's words name the rule and nothing of the document).
    #[test]
    fn each_fault_says_its_rule() {
        assert_eq!(
            [
                Fault::PastItsData,
                Fault::ContourEndsNotIncreasing,
                Fault::ComponentPastGlyphs,
                Fault::ComponentsTooDeep,
                Fault::SharedPastBound,
                Fault::RecordsPastBound,
            ]
            .map(Fault::words),
            [
                "its contours, flags, coordinates or components run past its data",
                "its contours' last points do not increase",
                "a component names a glyph past the program's glyphs",
                "its components nest deeper than 64 glyphs",
                "its loca shares its data past twice the glyf table",
                "its components hold more than 2048 records through every level",
            ]
        );
    }

    /// Verifies: REQ-PDF-250, REQ-PDF-211. Technique: equivalence
    /// partitioning (a component's glyph in two bytes and in three) and
    /// boundary (a glyph of three bytes at and past the program's count).
    /// Oracle: `read-fonts` 0.47.0 `src/tables/glyf.rs:649-655`, the reader
    /// `skrifa` draws with: a component whose flags hold 0x2000 names its
    /// glyph in three bytes, and its arguments follow them.
    #[test]
    fn a_component_s_glyph_of_three_bytes_is_the_glyph_judged() {
        // Glyph 0x010203 in three bytes, then byte arguments.
        let mut data = (-1_i16).to_be_bytes().to_vec();
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&(GLYPH_OF_24_BITS | 0x0002).to_be_bytes());
        data.extend_from_slice(&[0x01, 0x02, 0x03, 0, 0]);
        let glyph = 0x01_0203;
        assert_eq!(
            walk(&data, glyph + 1),
            Ok(Walked {
                length: data.len(),
                components: vec![glyph],
            })
        );
        assert_eq!(walk(&data, glyph), Err(Fault::ComponentPastGlyphs));
        // Read in two bytes, the record would name glyph 0x0102 and end a
        // byte short of its data.
        assert_eq!(
            walk(&data[..data.len() - 1], glyph + 1),
            Err(Fault::PastItsData)
        );
    }

    /// Verifies: REQ-PDF-211, REQ-PDF-46. Technique: boundary (a composite
    /// of 100,000 components, walked to a bound of 2,048, and whole).
    /// Oracle: specification (`read-fonts` draws a composite of no more
    /// than `MAX_COMPOSITE_EDGES` components; the walk stops at the same
    /// bound, its work no more than the bound's records).
    #[test]
    fn a_composite_s_walk_stops_at_its_bound_of_components() {
        let records = 100_000;
        let data = composite(&vec![(0x0020, 1); records - 1], 0);
        let mut data = data;
        data.extend_from_slice(&composite(&[(0x0000, 1)], 0)[10..]);
        let (bounded, read) = super::walk(&data, 2, 2048);
        assert_eq!(bounded, Walk::Unjudged);
        // The count of contours, then four bytes of each record read, its
        // arguments skipped: 2,048 records and the flags and glyph of the
        // one past them.
        assert_eq!(read, 2 + 4 * 2049);
        assert_eq!(
            walk(&data, 2).map(|walked| walked.components.len()),
            Ok(records)
        );
    }
}
