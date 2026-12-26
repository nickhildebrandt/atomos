// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `file.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the lists held to the budget, the fuel of each segment and the lenient
// reading as the only one are atomos's own.

//! The two organisations of a JBIG2 file (T.88 Annex D.1 and D.2): its
//! header, then its segments one after another or all headers first.

use atomos_budget::Budget;

use crate::error::Error;
use crate::held::{self, Held};
use crate::reader::Reader;
use crate::segment::{self, Segment, SegmentType};

/// The identifier a file starts with (Annex D.4.1).
const IDENTIFIER: [u8; 8] = [0x97, 0x4A, 0x42, 0x32, 0x0D, 0x0A, 0x1A, 0x0A];

/// The segments of a file, sorted by their numbers, as both
/// organisations require them and as lookups find them.
///
/// # Errors
///
/// [`Error::NotAFile`] without the identifier, [`Error::ReservedBits`]
/// for a header with reserved flags set, [`Error::Truncated`] for one cut
/// short, and what reading the segments refuses.
pub(crate) fn read<'a>(data: &'a [u8], budget: &Budget) -> Result<Held<Segment<'a>>, Error> {
    let mut reader = Reader::new(data);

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

    let mut segments = if flags & 0x01 != 0 {
        segment::read_sequential(&mut reader, budget)?
    } else {
        read_random_access(&mut reader, budget)?
    };
    segment::sort(&mut segments);

    Ok(segments)
}

/// The segments of a file of the random-access organisation (Annex D.2):
/// every header up to the end of the file segment, then every data part
/// in the same order. Each segment spends a unit of work.
fn read_random_access<'a>(
    reader: &mut Reader<'a>,
    budget: &Budget,
) -> Result<Held<Segment<'a>>, Error> {
    let mut headers = Held::new(budget);

    while !reader.at_end() {
        budget.spend(1)?;
        let header = segment::read_header(reader, &mut headers)?;
        let is_end = header.segment_type == SegmentType::EndOfFile;
        headers.push(header)?;

        if is_end {
            break;
        }
    }

    let mut segments = Held::with_capacity(budget, headers.len())?;
    // The segments take over the lists of referred-to segments, and hold
    // their bytes in turn.
    segments.hold(held::bytes::<u32>(
        headers
            .iter()
            .map(|header| header.referred_to_segments.len())
            .sum(),
    ))?;
    let (headers, _) = headers.into_parts();
    for header in headers {
        segments.push(segment::read_data(reader, header)?)?;
    }

    Ok(segments)
}
