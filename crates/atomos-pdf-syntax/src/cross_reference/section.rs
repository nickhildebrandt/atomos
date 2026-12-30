// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `xref` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the walk without recursion and the entries of 19 and 21 bytes are
// atomos's own.

//! Cross-reference sections (ISO 32000-2 section 7.5.4 and section 7.5.8): tables and
//! streams, followed along `/Prev` and `/XRefStm` without recursion.
//!
//! The chain is first walked from the last `startxref` back to the oldest
//! section, every offset visited once ([`Code::SectionCycle`]) and at most
//! [`Limits::sections`](crate::context::Limits::sections) sections
//! ([`Code::SectionChainTooLong`]); then the sections are applied oldest
//! first, so that a newer entry replaces an older one. A hybrid file's
//! `/XRefStm` section (section 7.5.8.4) is applied before the table that names it
//! and after that table's `/Prev`.

use std::collections::BTreeSet;

use atomos_budget::HeldVec;

use super::{Entry, Table};
use crate::context::Context;
use crate::diagnostic::{Code, Diagnostic};
use crate::object::keys::{INDEX, PREV, SIZE, W, XREF_STM};
use crate::object::{Array, Dictionary, Object, ObjectIdentifier, Origin, Stream};
use crate::reader::SyntaxReader;

/// The length of a cross-reference table's entry the specification
/// prescribes (section 7.5.4).
pub(crate) const ENTRY_LENGTH: usize = 20;

/// A section read, before it is applied.
#[derive(Debug)]
pub(crate) struct Section {
    /// Where its `xref` keyword or its stream object starts.
    pub(crate) offset: usize,
    /// Where its trailer dictionary (or its stream's dictionary) starts.
    pub(crate) trailer_offset: usize,
    /// Its entries, in the order they were read, their bytes held: a
    /// number's place, or `None` where the section frees the number.
    pub(crate) entries: HeldVec<(ObjectIdentifier, Option<Entry>)>,
    /// A hybrid table's `/XRefStm` section.
    pub(crate) supplement: Option<Box<Section>>,
}

/// Why a section was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    /// Neither `xref` nor an object's header starts where it was looked
    /// for.
    Absent,
    /// Its rows end before its `/Size`, its `/Index` or a table's
    /// subsection header says.
    Short,
    /// It breaks its form otherwise.
    Broken,
    /// The budget refused its bytes, which is said already.
    Refused,
}

impl Unread {
    /// Says why the section at `offset` was not read.
    fn say(self, offset: usize, context: &Context) {
        let code = match self {
            Self::Absent => Code::SectionMissing,
            Self::Short => Code::SectionShort,
            Self::Broken => Code::SectionBroken,
            Self::Refused => return,
        };
        context.record(Diagnostic::new(code).at(u64::try_from(offset).unwrap_or(u64::MAX)));
    }
}

/// The sections of the chain that starts at `start`, oldest first, and
/// whether the chain is whole (its oldest section names no `/Prev`);
/// `None` when not even the newest can be read, which is said.
pub(crate) fn read_chain(
    data: &[u8],
    start: usize,
    context: &Context,
) -> Option<(Vec<Section>, bool)> {
    let mut visited = BTreeSet::new();
    let mut sections = Vec::new();
    let mut next = Some(start);
    while let Some(offset) = next {
        if !visited.insert(offset) {
            context.record(Diagnostic::new(Code::SectionCycle).at(offset as u64));
            break;
        }
        if sections.len() >= context.limits().sections() {
            context.record(Diagnostic::new(Code::SectionChainTooLong).at(offset as u64));
            break;
        }
        let (section, previous) = match read_section(data, offset, context) {
            Ok(read) => read,
            Err(unread) if sections.is_empty() => {
                unread.say(offset, context);
                return None;
            }
            Err(unread) => {
                // An older section that cannot be read ends the chain; the
                // newer ones stand.
                unread.say(offset, context);
                break;
            }
        };
        sections.push(section);
        next = previous;
    }
    sections.reverse();
    Some((sections, next.is_none()))
}

/// Applies `sections`, oldest first, to `table`: an entry replaces what
/// the sections before said of its number, whatever the generation, and a
/// free entry leaves the number without an object (sections 7.5.4 and
/// 7.5.6). In a hybrid section the table's free entries come first, then
/// its supplement, then the table's entries in use: what the table frees
/// is freed in the revisions before it, never in its own supplement,
/// which places the objects the table frees for the readers of tables
/// alone (section 7.5.8.4). Stops where the table refuses an object, and
/// says so.
pub(crate) fn apply(sections: &[Section], table: &mut Table, context: &Context) {
    let entries = sections.iter().flat_map(|section| {
        let freed = section.entries.iter().filter(|(_, entry)| entry.is_none());
        let supplement = section
            .supplement
            .iter()
            .flat_map(|supplement| supplement.entries.iter());
        let used = section.entries.iter().filter(|(_, entry)| entry.is_some());
        freed.chain(supplement).chain(used)
    });
    for (identifier, entry) in entries {
        let Some(entry) = entry else {
            table.free(identifier.number);
            continue;
        };
        if let Err(exhausted) = table.insert(*identifier, *entry) {
            context.refused(exhausted);
            return;
        }
    }
}

/// The section at `offset` and its `/Prev`.
fn read_section(
    data: &[u8],
    offset: usize,
    context: &Context,
) -> Result<(Section, Option<usize>), Unread> {
    let mut reader = SyntaxReader::new(data);
    reader.jump(offset);
    // Some writers point at the white space before the section.
    reader.skip_white_spaces_and_comments();
    let at = reader.offset();
    if ObjectIdentifier::read_header(&mut reader.clone()).is_some() {
        read_stream_section(data, at, context)
    } else if reader.peek_tag(b"xref").is_some() {
        read_table_section(data, at, context)
    } else {
        Err(Unread::Absent)
    }
}

fn previous_of(dictionary: &Dictionary<'_>) -> Option<usize> {
    dictionary
        .get::<i64>(PREV)
        .and_then(|previous| usize::try_from(previous).ok())
}

/// A cross-reference stream at `offset` and its `/Prev`.
fn read_stream_section(
    data: &[u8],
    offset: usize,
    context: &Context,
) -> Result<(Section, Option<usize>), Unread> {
    let mut reader = SyntaxReader::new_with(data, offset);
    ObjectIdentifier::read_header(&mut reader).ok_or(Unread::Absent)?;
    reader.skip_white_spaces_and_comments();
    let trailer_offset = reader.offset();
    let stream = Object::read_indirect(&mut reader, Origin::Detached)
        .and_then(Object::cast::<Stream<'_>>)
        .ok_or(Unread::Broken)?;
    let dictionary = stream.dictionary();
    let size = dictionary.get::<u32>(SIZE).ok_or(Unread::Broken)?;
    let [type_width, field_width, generation_width] =
        dictionary.get::<[u8; 3]>(W).ok_or(Unread::Broken)?;
    if field_width == 0 || usize::from(field_width) > size_of::<u64>() {
        return Err(Unread::Broken);
    }
    let decoded = stream.decode(context, None);
    // Rows the budget kept from being decoded are no rows the section
    // lacks: the decode said its refusal.
    if decoded.is_exhausted() {
        return Err(Unread::Refused);
    }
    let mut fields = SyntaxReader::new(decoded.bytes());
    let widths = Widths {
        kind: type_width,
        field: field_width,
        generation: generation_width,
    };
    let mut entries = HeldVec::new(context.budget());
    if let Some(index) = dictionary.get::<Array<'_>>(INDEX) {
        for (first, count) in index.pairs::<u32>() {
            read_stream_subsection(&mut fields, first, count, widths, &mut entries, context)?;
        }
    } else {
        read_stream_subsection(&mut fields, 0, size, widths, &mut entries, context)?;
    }
    let previous = previous_of(dictionary);
    Ok((
        Section {
            offset,
            trailer_offset,
            entries,
            supplement: None,
        },
        previous,
    ))
}

#[derive(Debug, Clone, Copy)]
struct Widths {
    kind: u8,
    field: u8,
    generation: u8,
}

fn read_stream_subsection(
    fields: &mut SyntaxReader<'_>,
    first: u32,
    count: u32,
    widths: Widths,
    entries: &mut HeldVec<(ObjectIdentifier, Option<Entry>)>,
    context: &Context,
) -> Result<(), Unread> {
    for index in 0..count {
        // section 7.5.8.3: a type field of width zero means type 1.
        let kind = if widths.kind == 0 {
            1
        } else {
            read_field(fields, widths.kind).ok_or(Unread::Short)?
        };
        let number = first.checked_add(index).ok_or(Unread::Broken)?;
        let second = read_field(fields, widths.field).ok_or(Unread::Short)?;
        let third = if widths.generation == 0 {
            0
        } else {
            read_field(fields, widths.generation).ok_or(Unread::Short)?
        };
        let entry = match kind {
            1 => (
                ObjectIdentifier::new(number, i32::try_from(third).map_err(|_| Unread::Broken)?),
                Some(Entry::Uncompressed(
                    usize::try_from(second).map_err(|_| Unread::Broken)?,
                )),
            ),
            2 => (
                ObjectIdentifier::new(number, 0),
                Some(Entry::Compressed {
                    stream: u32::try_from(second).map_err(|_| Unread::Broken)?,
                    member: u32::try_from(third).map_err(|_| Unread::Broken)?,
                }),
            ),
            // Type 0 is a free object; types above 2 are to be read as
            // references to the null object (section 7.5.8.3): either
            // leaves the number without an object.
            _ => (ObjectIdentifier::new(number, 0), None),
        };
        keep(entries, entry, context)?;
    }
    Ok(())
}

/// Appends `entry` to a section's `entries`; where the budget refuses its
/// bytes, says so and gives the section up.
fn keep(
    entries: &mut HeldVec<(ObjectIdentifier, Option<Entry>)>,
    entry: (ObjectIdentifier, Option<Entry>),
    context: &Context,
) -> Result<(), Unread> {
    entries.push(entry).map_err(|exhausted| {
        context.refused(exhausted);
        Unread::Refused
    })
}

/// A big-endian field of `width` bytes, at most eight.
fn read_field(fields: &mut SyntaxReader<'_>, width: u8) -> Option<u64> {
    let bytes = fields.read_bytes(usize::from(width))?;
    if bytes.len() > size_of::<u64>() {
        return None;
    }
    Some(
        bytes
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte)),
    )
}

/// A cross-reference table at `offset` and its `/Prev`.
fn read_table_section(
    data: &[u8],
    offset: usize,
    context: &Context,
) -> Result<(Section, Option<usize>), Unread> {
    let mut reader = SyntaxReader::new_with(data, offset);
    reader.forward_tag(b"xref").ok_or(Unread::Absent)?;
    let mut entries = HeldVec::new(context.budget());
    loop {
        reader.skip_white_spaces();
        let Some((first, count)) = reader.attempt(|reader| {
            let first = reader.read_integer::<u32>()?;
            reader.skip_white_spaces();
            let count = reader.read_integer::<u32>()?;
            Some((first, count))
        }) else {
            break;
        };
        // One end of line after the subsection's header (section 7.5.4).
        reader.forward_while(|byte| byte == b' ' || byte == b'\t');
        reader.read_end_of_line().ok_or(Unread::Broken)?;
        for index in 0..count {
            let number = first.checked_add(index).ok_or(Unread::Broken)?;
            // A subsection that ends early meets its trailer, or the
            // file's end, where an entry should stand.
            let ended = reader.at_end() || reader.peek_tag(b"trailer").is_some();
            let entry = read_table_entry(&mut reader, context).ok_or(if ended {
                Unread::Short
            } else {
                Unread::Broken
            })?;
            let place = entry.used.then_some(Entry::Uncompressed(entry.offset));
            keep(
                &mut entries,
                (ObjectIdentifier::new(number, entry.generation), place),
                context,
            )?;
        }
    }
    reader.skip_white_spaces_and_comments();
    reader.forward_tag(b"trailer").ok_or(Unread::Broken)?;
    reader.skip_white_spaces_and_comments();
    let trailer_offset = reader.offset();
    let trailer = Dictionary::read(&mut reader, Origin::Detached).ok_or(Unread::Broken)?;
    // A hybrid's supplement that cannot be read is said, and the table
    // stands without it, as a reader of tables alone reads it.
    let supplement = trailer
        .get::<i64>(XREF_STM)
        .and_then(|at| usize::try_from(at).ok())
        .and_then(|at| {
            let mut supplement = SyntaxReader::new_with(data, at);
            supplement.skip_white_spaces_and_comments();
            let at = supplement.offset();
            read_stream_section(data, at, context)
                .map_err(|unread| unread.say(at, context))
                .ok()
        })
        .map(|(section, _)| Box::new(section));
    let previous = previous_of(&trailer);
    Ok((
        Section {
            offset,
            trailer_offset,
            entries,
            supplement,
        },
        previous,
    ))
}

/// One entry of a table: `nnnnnnnnnn ggggg n` and its end of line, 20
/// bytes as section 7.5.4 prescribes, or 19 or 21 as writers make them (a lone
/// CR or LF, or a space before CR LF).
fn read_table_entry(reader: &mut SyntaxReader<'_>, context: &Context) -> Option<TableEntry> {
    let at = reader.offset();
    let head = reader.read_bytes(18)?;
    let offset = digits(head.get(0..10)?)?;
    if head.get(10) != Some(&b' ') || head.get(16) != Some(&b' ') {
        return None;
    }
    let generation = i32::try_from(digits(head.get(11..16)?)?).ok()?;
    let used = match head.get(17) {
        Some(b'n') => true,
        Some(b'f') => false,
        _ => return None,
    };
    let start = reader.offset();
    reader.forward_while(|byte| byte == b' ' || byte == b'\t');
    reader.read_end_of_line()?;
    let length = 18 + (reader.offset() - start);
    if length != ENTRY_LENGTH {
        context.record(Diagnostic::new(Code::EntryLengthNonstandard).at(at as u64));
    }
    let offset = usize::try_from(offset).ok()?;
    Some(TableEntry {
        offset,
        generation,
        used,
    })
}

/// One entry of a table as written: `n` (in use) or `f` (free).
struct TableEntry {
    offset: usize,
    generation: i32,
    used: bool,
}

/// A run of decimal digits.
fn digits(bytes: &[u8]) -> Option<u64> {
    bytes.iter().try_fold(0_u64, |value, byte| {
        let digit = byte.checked_sub(b'0').filter(|digit| *digit <= 9)?;
        value.checked_mul(10)?.checked_add(u64::from(digit))
    })
}
