// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `page_info.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the code base's names are atomos's own.

//! The page information segment (T.88 section 7.4.8).

use crate::error::Error;
use crate::segment_reader::SegmentReader;

/// What a page information segment says of its page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PageInformation {
    /// The page's width.
    pub(crate) width: u32,
    /// The page's height; 0xFFFFFFFF where the stripes give it.
    pub(crate) height: u32,
    /// The colour of a pixel no region paints: true black.
    pub(crate) default_pixel: bool,
}

/// The page information of a segment's data: its width, height,
/// resolutions (read past), flags and striping (read past).
///
/// # Errors
///
/// [`Error::Truncated`] when the data is shorter than 19 bytes.
pub(crate) fn read(reader: &mut SegmentReader<'_>) -> Result<PageInformation, Error> {
    let width = reader.read_u32().ok_or(Error::Truncated)?;
    let height = reader.read_u32().ok_or(Error::Truncated)?;
    reader.skip_bytes(8).ok_or(Error::Truncated)?;
    let flags = reader.read_byte().ok_or(Error::Truncated)?;
    reader.skip_bytes(2).ok_or(Error::Truncated)?;

    Ok(PageInformation {
        width,
        height,
        default_pixel: flags & 0x04 != 0,
    })
}
