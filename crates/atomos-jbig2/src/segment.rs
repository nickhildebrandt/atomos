// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jbig2`: `hayro-jbig2/src/segment.rs`,
//! `hayro-jbig2/src/file.rs`; the lists held to the budget, the fuel of each
//! segment and the lenient reading as the only one are atomos's own.
//!
//! Segments (T.88 section 7.2): a header -- number, type, the segments
//! it refers to, its page -- and its data.

use atomos_budget::{Budget, HeldVec, bytes_of};

use crate::error::Error;
use crate::segment_reader::SegmentReader;

/// A segment's type (T.88 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SegmentType {
    /// Type 0.
    SymbolDictionary,
    /// Type 16.
    PatternDictionary,
    /// A region of `kind`: `immediate` for types 6, 7, 22, 23, 38, 39, 42
    /// and 43, which go onto the page at once.
    Region {
        /// The region's kind.
        kind: RegionKind,
        /// Whether it goes onto the page at once.
        immediate: bool,
    },
    /// Type 48.
    PageInformation,
    /// Type 49.
    EndOfPage,
    /// Type 50.
    EndOfStripe,
    /// Type 51.
    EndOfFile,
    /// Type 53.
    Tables,
    /// Types 52 (profiles), 54 (colour palette), 62 (extension) and every
    /// reserved type: read past.
    Other,
}

/// The kind of a region segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegionKind {
    /// A text region (section 7.4.4).
    Text,
    /// A halftone region (section 7.4.5).
    Halftone,
    /// A generic region (section 7.4.6).
    Generic,
    /// A generic refinement region (section 7.4.7).
    Refinement,
}

impl SegmentType {
    /// Whether it is a region's.
    pub(crate) fn is_region(self) -> bool {
        matches!(self, Self::Region { .. })
    }

    /// The type of the 6 bits of a header's flags.
    fn from_value(value: u8) -> Self {
        let kind = match value {
            0 => return Self::SymbolDictionary,
            4 | 6 | 7 => RegionKind::Text,
            16 => return Self::PatternDictionary,
            20 | 22 | 23 => RegionKind::Halftone,
            36 | 38 | 39 => RegionKind::Generic,
            40 | 42 | 43 => RegionKind::Refinement,
            48 => return Self::PageInformation,
            49 => return Self::EndOfPage,
            50 => return Self::EndOfStripe,
            51 => return Self::EndOfFile,
            53 => return Self::Tables,
            _ => return Self::Other,
        };

        Self::Region {
            kind,
            immediate: value & 0x02 != 0,
        }
    }
}

/// A segment's header (T.88 section 7.2).
#[derive(Debug, Clone)]
pub(crate) struct SegmentHeader {
    /// Its number.
    pub(crate) segment_number: u32,
    /// Its type.
    pub(crate) segment_type: SegmentType,
    /// The page it belongs to; 0 for none.
    pub(crate) page_association: u32,
    /// The numbers of the segments it refers to, each below its own.
    pub(crate) referred_to_segments: Vec<u32>,
    /// Its data's length; none where it is unknown (0xFFFFFFFF).
    pub(crate) data_length: Option<u32>,
}

/// The data length a segment header leaves open with (T.88 section 7.2.7).
const UNKNOWN_LENGTH: u32 = 0xFFFF_FFFF;

/// The segment type of an immediate generic region, the one whose length
/// may be left open (T.88 section 7.2.7).
const IMMEDIATE_GENERIC_REGION: u8 = 38;

/// A segment: its header and its data.
#[derive(Debug)]
pub(crate) struct Segment<'a> {
    /// Its header.
    pub(crate) header: SegmentHeader,
    /// Its data.
    pub(crate) data: &'a [u8],
    /// Whether the stream's data ended inside it: its data is then what
    /// was there, short of the length its header states.
    pub(crate) cut: bool,
}

/// The next segment header, the list of its referred-to segments held to
/// `holder`'s reservation before it is allocated.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header,
/// [`Error::ReferredCount`] for a reserved count,
/// [`Error::ForwardReference`] for a reference to itself or a later
/// segment, [`Error::UnknownLength`] for a length left open by a segment
/// other than an immediate generic region, [`Error::Stopped`] when the
/// budget refuses the list.
pub(crate) fn read_header<T>(
    reader: &mut SegmentReader<'_>,
    holder: &mut HeldVec<T>,
) -> Result<SegmentHeader, Error> {
    let segment_number = reader.read_u32().ok_or(Error::Truncated)?;
    let flags = reader.read_byte().ok_or(Error::Truncated)?;
    let segment_type = SegmentType::from_value(flags & 0x3F);
    let page_association_long = flags & 0x40 != 0;

    let count_and_retention = reader.read_byte().ok_or(Error::Truncated)?;
    let short_count = (count_and_retention >> 5) & 0x07;

    if short_count == 5 || short_count == 6 {
        return Err(Error::ReferredCount);
    }

    let referred_to_count = if short_count < 7 {
        u32::from(short_count)
    } else {
        let rest = reader.read_bytes(3).ok_or(Error::Truncated)?;
        let mut bytes = [count_and_retention & 0x1F, 0, 0, 0];
        bytes[1..].copy_from_slice(rest);
        u32::from_be_bytes(bytes)
    };
    // At most 2^29, so it fits `usize`.
    let referred_to_count = referred_to_count as usize;

    if short_count == 7 {
        reader
            .skip_bytes((referred_to_count + 1).div_ceil(8))
            .ok_or(Error::Truncated)?;
    }

    let number_size = if segment_number <= 256 {
        1
    } else if segment_number <= 65_536 {
        2
    } else {
        4
    };
    let numbers = referred_to_count
        .checked_mul(number_size)
        .and_then(|len| reader.read_bytes(len))
        .ok_or(Error::Truncated)?;

    // The numbers were read, so their count's bytes fit.
    holder.hold(bytes_of(referred_to_count, size_of::<u32>()).unwrap_or(u64::MAX))?;
    let mut referred_to_segments = Vec::with_capacity(referred_to_count);
    for bytes in numbers.chunks_exact(number_size) {
        let referred = bytes
            .iter()
            .fold(0, |number, &byte| (number << 8) | u32::from(byte));

        if referred >= segment_number {
            return Err(Error::ForwardReference);
        }

        referred_to_segments.push(referred);
    }

    let page_association = if page_association_long {
        reader.read_u32().ok_or(Error::Truncated)?
    } else {
        u32::from(reader.read_byte().ok_or(Error::Truncated)?)
    };

    let data_length = reader.read_u32().ok_or(Error::Truncated)?;
    // T.88 section 7.2.7: the length is left open by an immediate generic
    // region (type 38) alone, whose end marker says where its data end.
    if data_length == UNKNOWN_LENGTH && flags & 0x3F != IMMEDIATE_GENERIC_REGION {
        return Err(Error::UnknownLength);
    }

    Ok(SegmentHeader {
        segment_number,
        segment_type,
        page_association,
        referred_to_segments,
        data_length: (data_length != UNKNOWN_LENGTH).then_some(data_length),
    })
}

/// The segment whose header is `header`, its data read next.
///
/// # Errors
///
/// [`Error::MissingEndMarker`] for an immediate generic region of unknown
/// length without its end. Data shorter than the header says is the
/// segment's, cut.
pub(crate) fn read_data<'a>(
    reader: &mut SegmentReader<'a>,
    header: SegmentHeader,
) -> Result<Segment<'a>, Error> {
    let len = match header.data_length {
        // A length of 32 bits fits `usize`.
        Some(len) => len as usize,
        None => unknown_length(reader)?,
    };
    let (data, cut) = if let Some(data) = reader.read_bytes(len) {
        (data, false)
    } else {
        let rest = reader.tail().unwrap_or_default();
        reader.skip_bytes(rest.len());
        (rest, true)
    };

    Ok(Segment { header, data, cut })
}

/// The segments of `data` one after another, as an embedded stream
/// (T.88 Annex D.3) and a sequential file (Annex D.1) have them, up to
/// the end of the file segment or the data's end, and whether the data
/// ended inside a segment: a region whose data is cut keeps what was
/// there, for the rows it holds; any other segment cut short, or a header,
/// is left out. Each segment spends a unit of work.
///
/// # Errors
///
/// What a segment's header refuses but a cut, [`Error::Stopped`] when the
/// budget refuses the list or the work.
pub(crate) fn read_sequential<'a>(
    reader: &mut SegmentReader<'a>,
    budget: &Budget,
) -> Result<(HeldVec<Segment<'a>>, bool), Error> {
    let mut segments = HeldVec::new(budget);

    while !reader.at_end() {
        budget.spend(1)?;
        let segment =
            match read_header(reader, &mut segments).and_then(|header| read_data(reader, header)) {
                Ok(segment) => segment,
                Err(Error::Truncated) => return Ok((segments, true)),
                Err(error) => return Err(error),
            };

        if segment.cut && !segment.header.segment_type.is_region() {
            return Ok((segments, true));
        }
        let ends = segment.header.segment_type == SegmentType::EndOfFile || segment.cut;
        let cut = segment.cut;
        segments.push(segment)?;

        if ends {
            return Ok((segments, cut));
        }
    }

    Ok((segments, false))
}

/// Sorts `segments` by their numbers, as T.88 requires them and lookups
/// find them, in place: a stable sort would allocate a buffer the budget
/// does not hold. Segments of one number, which no valid stream has, may
/// change places.
pub(crate) fn sort(segments: &mut [Segment<'_>]) {
    segments.sort_unstable_by_key(|segment| segment.header.segment_number);
}

/// The length of an immediate generic region's data whose header leaves
/// it open (section 7.2.7): up to its end marker -- 0xFFAC after
/// arithmetic coding, 0x0000 after MMR -- and the row count after it.
fn unknown_length(reader: &SegmentReader<'_>) -> Result<usize, Error> {
    let mut scan = reader.clone();
    let start = scan.byte_position();

    scan.skip_bytes(17).ok_or(Error::Truncated)?;
    let flags = scan.read_byte().ok_or(Error::Truncated)?;
    let uses_mmr = (flags & 1) != 0;

    // The adaptive template pixels can hold the end marker, so the search
    // starts after them.
    let pixel_bytes = match (uses_mmr, (flags >> 1) & 0x03, flags & 0x10 != 0) {
        (true, _, _) => 0,
        (false, 0, false) => 8,
        (false, 0, true) => 24,
        (false, _, _) => 2,
    };
    scan.skip_bytes(pixel_bytes).ok_or(Error::Truncated)?;

    let end_marker: [u8; 2] = if uses_mmr { [0x00, 0x00] } else { [0xFF, 0xAC] };

    while let Some(bytes) = scan.peek_bytes(6) {
        if bytes.starts_with(&end_marker) {
            return Ok(scan.byte_position() - start + 2 + 4);
        }
        scan.skip_bytes(1);
    }

    Err(Error::MissingEndMarker)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, HeldVec, Limits};

    use super::{RegionKind, SegmentType, read_header};
    use crate::error::Error;
    use crate::segment_reader::SegmentReader;

    /// The header of `data`.
    fn header(data: &[u8]) -> Result<super::SegmentHeader, Error> {
        let budget = Budget::new(Limits::UNLIMITED);
        read_header(
            &mut SegmentReader::new(data),
            &mut HeldVec::<u8>::new(&budget),
        )
    }

    /// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
    /// (T.88 section 7.2.8, example 1: segment 32, an immediate lossy
    /// text region referring to 2, 30 and 5, of page 4, 16 bytes long.)
    #[test]
    fn the_first_example_header_reads_as_the_specification_says() {
        let header = header(&[
            0x00, 0x00, 0x00, 0x20, 0x86, 0x6B, 0x02, 0x1E, 0x05, 0x04, 0x00, 0x00, 0x00, 0x10,
        ])
        .expect("the example reads");

        assert_eq!(header.segment_number, 32);
        assert_eq!(
            header.segment_type,
            SegmentType::Region {
                kind: RegionKind::Text,
                immediate: true,
            }
        );
        assert_eq!(header.referred_to_segments, [2, 30, 5]);
        assert_eq!(header.page_association, 4);
        assert_eq!(header.data_length, Some(16));
    }

    /// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
    /// (T.88 section 7.2.8, example 2: segment 564, a symbol dictionary
    /// with the long form of nine referred-to segments of 2 bytes, of page
    /// 1025 in 4 bytes, 32 bytes long.)
    #[test]
    fn the_second_example_header_reads_as_the_specification_says() {
        #[rustfmt::skip]
        let header = header(&[
            0x00, 0x00, 0x02, 0x34,
            0x40,
            0xE0, 0x00, 0x00, 0x09,
            0x02, 0xFD,
            0x01, 0x00,
            0x00, 0x02,
            0x00, 0x1E,
            0x00, 0x05,
            0x02, 0x00,
            0x02, 0x01,
            0x02, 0x02,
            0x02, 0x03,
            0x02, 0x04,
            0x00, 0x00, 0x04, 0x01,
            0x00, 0x00, 0x00, 0x20,
        ])
        .expect("the example reads");

        assert_eq!(header.segment_number, 564);
        assert_eq!(header.segment_type, SegmentType::SymbolDictionary);
        assert_eq!(
            header.referred_to_segments,
            [256, 2, 30, 5, 512, 513, 514, 515, 516]
        );
        assert_eq!(header.page_association, 1025);
        assert_eq!(header.data_length, Some(32));
    }

    /// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
    /// (Section 7.2.4 reserves the short counts 5 and 6; section 7.2.5
    /// lets a segment refer only to earlier ones; a header cut in its
    /// numbers; segments above 65,536 refer in 4 bytes; an immediate
    /// generic region of unknown length.)
    #[test]
    fn reserved_counts_forward_references_and_cuts_are_refused() {
        assert_eq!(
            header(&[0, 0, 0, 9, 0x00, 0xA0]).err(),
            Some(Error::ReferredCount)
        );
        assert_eq!(
            header(&[0, 0, 0, 9, 0x00, 0xC0]).err(),
            Some(Error::ReferredCount)
        );
        assert_eq!(
            header(&[0, 0, 0, 9, 0x00, 0x20, 9]).err(),
            Some(Error::ForwardReference)
        );
        assert_eq!(
            header(&[0, 0, 0, 9, 0x00, 0x40, 1]).err(),
            Some(Error::Truncated)
        );
        let header = header(&[
            0, 1, 0, 1, 0x26, 0x20, 0, 1, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF,
        ])
        .expect("a header");
        assert_eq!(header.referred_to_segments, [65_536]);
        assert_eq!(
            header.segment_type,
            SegmentType::Region {
                kind: RegionKind::Generic,
                immediate: true,
            }
        );
        assert_eq!(header.data_length, None);
    }

    /// Verifies: REQ-PDF-20. Technique: exhaustive (every segment type, 0
    /// to 63, with its data length left open). Oracle: specification (T.88
    /// section 7.2.7: "If the segment's type is 'Immediate generic region',
    /// then the length field may contain the value 0xFFFFFFFF" -- type 38
    /// alone; every other type, the immediate lossless generic region (39),
    /// the text, halftone and refinement regions and the intermediate
    /// generic region among them, is refused at its header, where the
    /// length was read as type 38's before).
    #[test]
    fn a_length_left_open_is_read_for_an_immediate_generic_region_alone() {
        for kind in 0..64_u8 {
            let read = header(&[0, 0, 0, 1, kind, 0x00, 1, 0xFF, 0xFF, 0xFF, 0xFF]);
            if kind == 38 {
                assert_eq!(read.map(|header| header.data_length), Ok(None));
            } else {
                assert_eq!(read.err(), Some(Error::UnknownLength), "type {kind}");
            }
        }
    }

    /// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
    /// (A generic region of unknown length, section 7.2.7: its end marker,
    /// 0xFF 0xAC or for MMR 0x00 0x00, and the 4 bytes of its row count
    /// after it, searched for past its adaptive pixels -- 8 bytes of them
    /// for template 0, 24 extended, 2 for templates 1 to 3, none for MMR --
    /// which may hold the marker's bytes; no marker is refused.)
    #[test]
    fn the_end_of_a_region_of_unknown_length_is_found_past_its_pixels() {
        for (flags, pixels, marker) in [
            (0x00, 8, [0xFF, 0xAC]),
            (0x10, 24, [0xFF, 0xAC]),
            (0x02, 2, [0xFF, 0xAC]),
            (0x06, 2, [0xFF, 0xAC]),
            (0x01, 0, [0x00, 0x00]),
        ] {
            let mut data = vec![0; 17];
            data.push(flags);
            // Adaptive pixels that hold the marker, and 3 bytes of data.
            data.extend(marker.iter().cycle().take(pixels));
            data.extend_from_slice(&[0x12, 0x34, 0x56]);
            data.extend_from_slice(&marker);
            data.extend_from_slice(&[0, 0, 0, 1]);
            assert_eq!(
                super::unknown_length(&SegmentReader::new(&data)),
                Ok(data.len()),
                "flags {flags:#04x}"
            );
            assert_eq!(
                super::unknown_length(&SegmentReader::new(&data[..data.len() - 1])),
                Err(Error::MissingEndMarker),
                "flags {flags:#04x}, its row count cut"
            );
        }
    }
}
