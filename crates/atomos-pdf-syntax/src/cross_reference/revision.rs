// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/xref.rs`; the revisions of a file,
//! each with the byte offset at which it ends, are atomos's own.
//!
//! The revisions of a file (ISO 32000-2 section 7.5.6): the original and each
//! incremental update, with the byte offset at which each ends.
//!
//! A signature covers the bytes of the revision it was made in, and a
//! viewer shows "the signed version" by cutting the file there, so the end
//! of a revision is read from the file's own markers, never estimated: a
//! revision ends after the `%%EOF` (and its end of line) that follows the
//! `startxref` naming its cross-reference section (section 7.5.5). A file whose
//! chain could not be read has its revisions from its `%%EOF` markers
//! alone, in the file's order.

use atomos_budget::HeldVec;

use super::section::Section;
use crate::context::Context;
use crate::diagnostic::{Code, Diagnostic};
use crate::reader::SyntaxReader;
use crate::scan::first_occurrence;

/// One revision of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    /// Its place, from 1 for the original file.
    pub number: usize,
    /// The byte after its last: the length of the file as it was when the
    /// revision was written.
    pub end_offset: u64,
    /// Where its cross-reference section starts, when the chain was read.
    pub cross_reference_offset: Option<u64>,
    /// Where its trailer dictionary (or its cross-reference stream's
    /// dictionary) starts, when the chain was read.
    pub trailer_offset: Option<u64>,
}

/// The revisions of a file whose chain was read, oldest first: one per
/// section, its end the `%%EOF` after the `startxref` naming the section,
/// else the first `%%EOF` after its trailer.
///
/// Two corrections to "one per section":
/// - a section that starts before the end of the revision before it was
///   written with that revision, not after it: the first-page section of a
///   linearized file (ISO 32000-2 Annex F), at the file's start and the
///   newest of its chain, belongs to the revision whose main section is at
///   the end; it adds none;
/// - where the chain was cut before its oldest section (`whole` false: an
///   older section unreadable, a cycle, a chain past its limit), the
///   revisions before the oldest section read are the `%%EOF` markers that
///   end before it, so that an update is never taken for the original.
pub(crate) fn from_chain(
    data: &[u8],
    sections: &[Section],
    whole: bool,
    context: &Context,
) -> Vec<Revision> {
    let markers = Markers::new(data, sections, context);
    let mut revisions: Vec<Revision> = Vec::new();
    if !whole && let Some(oldest) = sections.first() {
        let before = markers
            .ends
            .iter()
            .take_while(|(_, end)| *end <= oldest.offset)
            .take(context.limits().sections());
        for (_, end) in before {
            revisions.push(Revision {
                number: revisions.len() + 1,
                end_offset: *end as u64,
                cross_reference_offset: None,
                trailer_offset: None,
            });
        }
    }
    let mut floor = revisions.last().map_or(0, |last| {
        usize::try_from(last.end_offset).unwrap_or(usize::MAX)
    });
    for section in sections {
        if section.offset < floor {
            continue;
        }
        let from = section.trailer_offset.max(floor);
        let end = markers
            .named(section.offset, from)
            .and_then(|number_end| markers.end_from(number_end))
            .or_else(|| markers.end_from(from))
            .unwrap_or_else(|| {
                context.record(Diagnostic::new(Code::EndMarkerMissing).at(data.len() as u64));
                data.len()
            });
        floor = end;
        revisions.push(Revision {
            number: revisions.len() + 1,
            end_offset: end as u64,
            cross_reference_offset: Some(section.offset as u64),
            trailer_offset: Some(section.trailer_offset as u64),
        });
    }
    revisions
}

/// The end markers of a file and the `startxref`s that name a section of
/// its chain, found in one pass each, their bytes held.
struct Markers {
    /// Each `%%EOF`: where it starts, and where its line ends.
    ends: HeldVec<(usize, usize)>,
    /// Each `startxref` naming a section: the section's offset, and where
    /// its number ends; sorted.
    names: HeldVec<(usize, usize)>,
}

impl Markers {
    fn new(data: &[u8], sections: &[Section], context: &Context) -> Self {
        let mut markers = Self {
            ends: HeldVec::new(context.budget()),
            names: HeldVec::new(context.budget()),
        };
        let mut offsets: Vec<usize> = sections.iter().map(|section| section.offset).collect();
        offsets.sort_unstable();
        let mut held = Ok(());
        let mut from = 0;
        while held.is_ok()
            && let Some(at) = data
                .get(from..)
                .and_then(|tail| first_occurrence(tail, b"%%EOF"))
        {
            let at = from + at;
            let mut reader = SyntaxReader::new_with(data, at + b"%%EOF".len());
            let _ = reader.read_end_of_line();
            held = markers.ends.push((at, reader.offset()));
            from = at + 1;
        }
        let mut from = 0;
        while held.is_ok()
            && let Some(at) = data
                .get(from..)
                .and_then(|tail| first_occurrence(tail, b"startxref"))
        {
            let at = from + at;
            let mut reader = SyntaxReader::new_with(data, at + b"startxref".len());
            reader.skip_white_spaces_and_comments();
            if let Some(named) = reader.read_integer::<usize>()
                && offsets.binary_search(&named).is_ok()
            {
                held = markers.names.push((named, reader.offset()));
            }
            from = at + 1;
        }
        if let Err(exhausted) = held {
            context.refused(exhausted);
        }
        markers.names.sort_and_dedup();
        markers
    }

    /// Where the number of the first `startxref` at or after `from` naming
    /// `section` ends.
    fn named(&self, section: usize, from: usize) -> Option<usize> {
        let index = self.names.partition_point(|&name| name < (section, from));
        self.names
            .get(index)
            .filter(|(named, _)| *named == section)
            .map(|(_, number_end)| *number_end)
    }

    /// The end of the first `%%EOF` line at or after `from`.
    fn end_from(&self, from: usize) -> Option<usize> {
        let index = self.ends.partition_point(|(at, _)| *at < from);
        self.ends.get(index).map(|(_, end)| *end)
    }
}

/// The revisions of a file whose chain could not be read: one per
/// `%%EOF`, in the file's order, at most
/// [`Limits::sections`](crate::context::Limits::sections) of them, and the
/// bytes after the last as one more when they hold more than white space.
pub(crate) fn from_markers(data: &[u8], context: &Context) -> Vec<Revision> {
    let mut revisions = Vec::new();
    let mut from = 0;
    while let Some(end) = end_after(data, from) {
        // As many revisions as a chain may have sections: a fixed bound.
        if revisions.len() >= context.limits().sections() {
            context.record(Diagnostic::new(Code::SectionChainTooLong).at(end as u64));
            return revisions;
        }
        revisions.push(Revision {
            number: revisions.len() + 1,
            end_offset: end as u64,
            cross_reference_offset: None,
            trailer_offset: None,
        });
        from = end;
    }
    let rest = data.get(from..).unwrap_or_default();
    if rest
        .iter()
        .any(|byte| !byte.is_ascii_whitespace() && *byte != 0)
    {
        context.record(Diagnostic::new(Code::EndMarkerMissing).at(data.len() as u64));
        revisions.push(Revision {
            number: revisions.len() + 1,
            end_offset: data.len() as u64,
            cross_reference_offset: None,
            trailer_offset: None,
        });
    }
    revisions
}

/// The end of the first `%%EOF` line at or after `from`: the marker, and
/// the one end of line after it if there is one.
fn end_after(data: &[u8], from: usize) -> Option<usize> {
    let found = from + first_occurrence(data.get(from..)?, b"%%EOF")?;
    let mut reader = SyntaxReader::new_with(data, found + b"%%EOF".len());
    let _ = reader.read_end_of_line();
    Some(reader.offset())
}
