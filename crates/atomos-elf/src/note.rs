// SPDX-License-Identifier: Apache-2.0

//! The notes of a segment (the System V gABI, "Note Section"): each its
//! header -- the lengths of its owner's name and of its description, and
//! its type --, the name, and the description, each padded to the
//! segment's alignment. GNU's property notes are aligned to eight bytes on
//! ELF64, every other note to four, and the segment's own alignment says
//! which, as glibc's loader and binutils' readelf each read it.

use super::Error;
use super::dynamic::{Header, u32_at};
use super::image::Image;

/// One note: its owner's name without its NUL, its type, and its
/// description.
pub(super) struct Note<'a> {
    pub(super) owner: &'a [u8],
    pub(super) kind: u32,
    pub(super) description: &'a [u8],
}

/// Every note of the segment `segment` of `image`.
///
/// # Errors
///
/// `outside` for a segment past the file, and `cut` for a length past the
/// end of the segment.
pub(super) fn notes<'a>(
    image: Image<'a>,
    segment: &Header,
    (outside, cut): (Error, Error),
) -> Result<Vec<Note<'a>>, Error> {
    let bytes = (image.slice(segment.offset, segment.size)).ok_or(outside)?;
    let align = if segment.align == 8 { 8 } else { 4 };
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let name_size = u32_at(bytes, at).ok_or(cut)?;
        let description_size = u32_at(bytes, at + 4).ok_or(cut)?;
        let kind = u32_at(bytes, at + 8).ok_or(cut)?;
        let name_end = (at + 12)
            .checked_add(usize::try_from(name_size).map_err(|_| cut)?)
            .ok_or(cut)?;
        let name = bytes.get(at + 12..name_end).ok_or(cut)?;
        let start = padded(name_end, align).ok_or(cut)?;
        let end = start
            .checked_add(usize::try_from(description_size).map_err(|_| cut)?)
            .ok_or(cut)?;
        let description = bytes.get(start..end).ok_or(cut)?;
        out.push(Note {
            owner: name.strip_suffix(b"\0").unwrap_or(name),
            kind,
            description,
        });
        at = padded(end, align).ok_or(cut)?;
    }
    Ok(out)
}

/// `at` rounded up to a multiple of `align`.
pub(super) fn padded(at: usize, align: usize) -> Option<usize> {
    at.checked_next_multiple_of(align)
}
