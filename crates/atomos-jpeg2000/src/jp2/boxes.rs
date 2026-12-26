// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `jp2::box` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the lengths checked in `usize` and the reading without a strict mode
// are atomos's own.

//! The boxes of a JP2 file (T.800 I.4): a length, a type and the box's
//! contents.

use crate::reader::BitReader;

/// The file type box (T.800 I.5.2).
pub(crate) const FILE_TYPE: u32 = 0x6674_7970;
/// The JP2 header box (I.5.3).
pub(crate) const JP2_HEADER: u32 = 0x6A70_3268;
/// The colour specification box (I.5.3.3).
pub(crate) const COLOUR_SPECIFICATION: u32 = 0x636F_6C72;
/// The palette box (I.5.3.4).
pub(crate) const PALETTE: u32 = 0x7063_6C72;
/// The component mapping box (I.5.3.5).
pub(crate) const COMPONENT_MAPPING: u32 = 0x636D_6170;
/// The channel definition box (I.5.3.6).
pub(crate) const CHANNEL_DEFINITION: u32 = 0x6364_6566;
/// The contiguous codestream box (I.5.4).
pub(crate) const CONTIGUOUS_CODESTREAM: u32 = 0x6A70_3263;

/// A box: its type and contents.
#[derive(Debug)]
pub(crate) struct Jp2Box<'a> {
    pub(crate) data: &'a [u8],
    pub(crate) box_type: u32,
}

/// Reads the next box (T.800 I.4: `LBox`, `TBox` and `XLBox`): an `LBox` of 0
/// runs to the end, 1 says an `XLBox` follows. A box longer than the data
/// left takes what is left, as files in the wild need.
pub(crate) fn read<'a>(reader: &mut BitReader<'a>) -> Option<Jp2Box<'a>> {
    let length = reader.read_u32()?;
    let box_type = reader.read_u32()?;
    let content = match length {
        0 => None,
        1 => Some(usize::try_from(reader.read_u64()?.checked_sub(16)?).ok()?),
        _ => Some(usize::try_from(length.checked_sub(8)?).ok()?),
    };
    let data = if let Some(data) = content.and_then(|length| reader.read_bytes(length)) {
        data
    } else {
        let data = reader.tail()?;
        reader.jump_to_end();
        data
    };
    Some(Jp2Box { data, box_type })
}
