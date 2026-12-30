// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `jp2::cmap` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the entries held of the budget are atomos's own.

//! The component mapping box (T.800 I.5.3.5): for each channel, the
//! component it comes from, directly or through a palette column.

use atomos_budget::{Budget, HeldVec};

use crate::Error;
use crate::reader::CodestreamReader;
use crate::work::{spend, wide};

/// A channel's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ComponentMapping {
    pub(crate) component: u16,
    pub(crate) kind: MappingKind,
}

/// How a channel comes from its component (MTYP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingKind {
    Direct,
    Palette { column: u8 },
}

/// Reads a component mapping box: CMP, MTYP and PCOL for each channel.
pub(crate) fn read(data: &[u8], budget: &Budget) -> Result<HeldVec<ComponentMapping>, Error> {
    if data.is_empty() || data.len() % 4 != 0 {
        return Err(Error::BrokenBox);
    }
    let mut reader = CodestreamReader::new(data);
    let mut entries = HeldVec::new(budget);
    spend(budget, wide(data.len() / 4))?;
    entries.make_room(data.len() / 4)?;
    while !reader.at_end() {
        let component = reader.read_u16().ok_or(Error::BrokenBox)?;
        let kind = reader.read_byte().ok_or(Error::BrokenBox)?;
        let column = reader.read_byte().ok_or(Error::BrokenBox)?;
        let kind = match kind {
            0 => MappingKind::Direct,
            1 => MappingKind::Palette { column },
            _ => return Err(Error::BrokenBox),
        };
        entries.push(ComponentMapping { component, kind })?;
    }
    Ok(entries)
}
