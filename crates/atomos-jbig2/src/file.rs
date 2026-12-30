// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `file.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the lists held to the budget, the fuel of each segment and the lenient
// reading as the only one are atomos's own.

//! The two organisations of a JBIG2 file (T.88 Annex D.1 and D.2): its
//! header, then its segments one after another or all headers first.

use atomos_budget::{Budget, HeldVec, bytes_of};

use crate::error::Error;
use crate::segment::{self, Segment, SegmentType};
use crate::segment_reader::SegmentReader;

/// The identifier a file starts with (Annex D.4.1).
const IDENTIFIER: [u8; 8] = [0x97, 0x4A, 0x42, 0x32, 0x0D, 0x0A, 0x1A, 0x0A];

/// The segments of a file, sorted by their numbers, as both
/// organisations require them and as lookups find them, and whether the
/// file's data ended inside a segment.
///
/// # Errors
///
/// [`Error::NotAFile`] without the identifier, [`Error::ReservedBits`]
/// for a header with reserved flags set, [`Error::Truncated`] for one cut
/// short, and what reading the segments refuses.
pub(crate) fn read<'a>(
    data: &'a [u8],
    budget: &Budget,
) -> Result<(HeldVec<Segment<'a>>, bool), Error> {
    let mut reader = SegmentReader::new(data);

    if reader.read_bytes(IDENTIFIER.len()) != Some(&IDENTIFIER[..]) {
        return Err(Error::NotAFile);
    }

    let flags = reader.read_byte().ok_or(Error::Truncated)?;
    if flags & 0xF0 != 0 {
        return Err(Error::ReservedBits);
    }

    // The number of pages, where the file states it, is not needed: the
    // pages are found by their segments.
    if flags & 0x02 == 0 {
        reader.skip_bytes(4).ok_or(Error::Truncated)?;
    }

    let (mut segments, cut) = if flags & 0x01 != 0 {
        segment::read_sequential(&mut reader, budget)?
    } else {
        read_random_access(&mut reader, budget)?
    };
    segment::sort(&mut segments);

    Ok((segments, cut))
}

/// The segments of a file of the random-access organisation (Annex D.2):
/// every header up to the end of the file segment, then every data part
/// in the same order, and whether the data ended inside one. Each segment
/// spends a unit of work.
fn read_random_access<'a>(
    reader: &mut SegmentReader<'a>,
    budget: &Budget,
) -> Result<(HeldVec<Segment<'a>>, bool), Error> {
    let mut headers = HeldVec::new(budget);

    while !reader.at_end() {
        budget.spend(1)?;
        let header = segment::read_header(reader, &mut headers)?;
        let is_end = header.segment_type == SegmentType::EndOfFile;
        headers.push(header)?;

        if is_end {
            break;
        }
    }

    let mut segments = HeldVec::with_capacity(Some(budget), headers.len())?;
    // The segments take over the lists of referred-to segments, and hold
    // their bytes in turn.
    let referred: usize = headers
        .iter()
        .map(|header| header.referred_to_segments.len())
        .sum();
    // Each number was read from the file, so their count's bytes fit.
    segments.hold(bytes_of(referred, size_of::<u32>()).unwrap_or(u64::MAX))?;
    let (headers, _) = headers.into_parts();
    for header in headers {
        let segment = segment::read_data(reader, header)?;
        // The data ended here: a region keeps what was there, as a
        // sequential file's does.
        if segment.cut {
            if segment.header.segment_type.is_region() {
                segments.push(segment)?;
            }
            return Ok((segments, true));
        }
        segments.push(segment)?;
    }

    Ok((segments, false))
}
