// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `jp2::pclr` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the entries held of the budget in one list, row by row, are atomos's
// own.

//! The palette box (T.800 I.5.3.4): NE entries of NPC columns, each
//! column of its own depth.

use atomos_budget::{Budget, HeldVec};

use crate::Error;
use crate::reader::CodestreamReader;
use crate::work::{spend, wide};

/// The most bits a column's entry may have here (Table I.13 allows 38;
/// like SIZ's precisions, 31).
const MAX_DEPTH: u8 = 31;

/// A palette: its columns' depths and its entries, row by row.
#[derive(Debug)]
pub(crate) struct Palette {
    pub(crate) depths: HeldVec<u8>,
    entries: HeldVec<u64>,
}

impl Palette {
    /// The value of `column` in entry `entry`.
    pub(crate) fn map(&self, entry: usize, column: usize) -> Option<u64> {
        let index = entry
            .checked_mul(self.depths.len())?
            .checked_add(column)
            .filter(|_| column < self.depths.len())?;
        self.entries.get(index).copied()
    }

    /// The number of entries.
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len() / self.depths.len().max(1)
    }
}

/// Reads a palette box; a signed column or one deeper than 31 bits is
/// refused.
pub(crate) fn read(data: &[u8], budget: &Budget) -> Result<Palette, Error> {
    let mut reader = CodestreamReader::new(data);
    let entry_count = usize::from(reader.read_u16().ok_or(Error::BrokenBox)?);
    let column_count = usize::from(reader.read_byte().ok_or(Error::BrokenBox)?);
    if entry_count == 0 || column_count == 0 {
        return Err(Error::BrokenBox);
    }
    let mut depths = HeldVec::new(budget);
    for _ in 0..column_count {
        let descriptor = reader.read_byte().ok_or(Error::BrokenBox)?;
        let depth = (descriptor & 0x7F) + 1;
        if descriptor & 0x80 != 0 || depth > MAX_DEPTH {
            return Err(Error::BrokenBox);
        }
        depths.push(depth)?;
    }
    // The box holds every entry before room is made for them.
    let row_bytes: usize = depths
        .iter()
        .map(|depth| usize::from(depth.div_ceil(8)))
        .sum();
    if reader.tail().unwrap_or_default().len() < entry_count * row_bytes {
        return Err(Error::BrokenBox);
    }
    let mut entries = HeldVec::new(budget);
    spend(budget, wide(entry_count * column_count))?;
    entries.make_room(entry_count * column_count)?;
    for _ in 0..entry_count {
        for depth in depths.iter() {
            let bytes = reader
                .read_bytes(usize::from(depth.div_ceil(8)))
                .ok_or(Error::BrokenBox)?;
            let value = bytes
                .iter()
                .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
            entries.push(value)?;
        }
    }
    Ok(Palette { depths, entries })
}
