// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::lzw_flate` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the table of places in the output, drawn from the
// budget, and the decode into the budgeted output are atomos's own.

//! `LZWDecode` (ISO 32000-2 section 7.4.4.2).
//!
//! The data is a sequence of codes, most significant bit first, 9 bits
//! wide at first and up to 12. Codes 0 to 255 stand for their byte, 256
//! clears the table, 257 ends the data; each later code stands for an
//! entry of the table, which grows by one entry per code: the previous
//! code's string and the first byte of this code's. A code one past the
//! table names the entry being made (the string `KwKwK` of Welch's paper).
//! The width grows to 10, 11 and 12 bits when the table reaches 512, 1024
//! and 2048 entries, or one entry earlier with `/EarlyChange 1`, the
//! default; a full table of 4096 entries grows no further.
//!
//! The table holds no strings: each entry is the place in the output
//! where its string was written, since every string is written whole the
//! first time it is made -- the previous code's string, immediately
//! followed by the first byte of the next. So the table is a fixed 4096
//! places, drawn from the budget before it is allocated, and each code is
//! one copy within the output. A code past the table breaks the data;
//! data without its end code ends where it ends.

use atomos_budget::Budget;

use super::{Fault, Output};
use crate::bit_reader::BitReader;
use crate::object::Dictionary;
use crate::object::keys::EARLY_CHANGE;

/// The code that clears the table.
const CLEAR: usize = 256;
/// The code that ends the data.
const END: usize = 257;
/// The first code of an entry of the table.
const FIRST_ENTRY: usize = 258;
/// The most codes, those of 12 bits.
const CODES: usize = 4096;

/// Where an entry's string was written in the output.
#[derive(Debug, Clone, Copy)]
struct Place {
    start: usize,
    length: usize,
}

/// Decodes `data` into `output`, with the parameters `parameters` give and
/// the table drawn from `budget`.
pub(super) fn decode(
    data: &[u8],
    parameters: &Dictionary<'_>,
    budget: &Budget,
    output: &mut Output,
) -> Result<(), Fault> {
    let early = parameters
        .get::<i64>(EARLY_CHANGE)
        .is_none_or(|value| value != 0);
    let entries = CODES - FIRST_ENTRY;
    let table_bytes = u64::try_from(entries * size_of::<Place>()).unwrap_or(u64::MAX);
    let _table_reservation = budget.reserve(table_bytes).map_err(Fault::MemoryRefused)?;
    let mut table: Vec<Place> = Vec::with_capacity(entries);
    let mut reader = BitReader::new(data);
    let mut previous: Option<Place> = None;
    while let Some(code) = reader.read(width(FIRST_ENTRY + table.len(), early)) {
        let code = usize::try_from(code).unwrap_or(usize::MAX);
        let start = output.len();
        let current = match (code, previous) {
            (CLEAR, _) => {
                table.clear();
                previous = None;
                continue;
            }
            (END, _) => break,
            (0..CLEAR, _) => {
                output.push(u8::try_from(code).unwrap_or(0))?;
                Place { start, length: 1 }
            }
            (_, _) if code < FIRST_ENTRY + table.len() => {
                let entry = table
                    .get(code - FIRST_ENTRY)
                    .copied()
                    .ok_or(Fault::Broken)?;
                output.extend_from_within(entry.start, entry.length)?;
                Place {
                    start,
                    length: entry.length,
                }
            }
            (_, Some(previous)) if code == FIRST_ENTRY + table.len() => {
                output.extend_from_within(previous.start, previous.length)?;
                output.extend_from_within(start, 1)?;
                Place {
                    start,
                    length: previous.length + 1,
                }
            }
            _ => return Err(Fault::Broken),
        };
        if let Some(previous) = previous
            && table.len() < entries
        {
            table.push(Place {
                start: previous.start,
                length: previous.length + 1,
            });
        }
        previous = Some(current);
    }
    Ok(())
}

/// The width of the next code when the table holds `size` entries.
fn width(size: usize, early: bool) -> u8 {
    match size + usize::from(early) {
        ..512 => 9,
        512..1024 => 10,
        1024..2048 => 11,
        _ => 12,
    }
}
