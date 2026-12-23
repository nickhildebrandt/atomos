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

use super::{Entry, Table};
use crate::context::Context;
use crate::diagnostic::{Code, Diagnostic};
use crate::held::HeldVec;
use crate::object::keys::{INDEX, PREV, SIZE, W, XREF_STM};
use crate::object::{Array, Dict, Object, ObjectIdentifier, Origin, Stream};
use crate::reader::Reader;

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

/// The sections of the chain that starts at `start`, oldest first, and
/// whether the chain is whole (its oldest section names no `/Prev`);
/// `None` when not even the newest can be read.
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
        if sections.len() >= context.limits().sections {
            context.record(Diagnostic::new(Code::SectionChainTooLong).at(offset as u64));
            break;
        }
        let Some((section, prev)) = read_section(data, offset, context) else {
            if sections.is_empty() {
                return None;
            }
            // An older section that cannot be read ends the chain; the
            // newer ones stand.
            context.record(Diagnostic::new(Code::StartMissing).at(offset as u64));
            break;
        };
        sections.push(section);
        next = prev;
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
    for (id, entry) in entries {
        let Some(entry) = entry else {
            table.free(id.number);
            continue;
        };
        if let Err(exhausted) = table.insert(*id, *entry) {
            context.refused(exhausted);
            return;
        }
    }
}

/// The section at `offset` and its `/Prev`.
fn read_section(data: &[u8], offset: usize, context: &Context) -> Option<(Section, Option<usize>)> {
    let mut reader = Reader::new(data);
    reader.jump(offset);
    // Some writers point at the white space before the section.
    reader.skip_white_spaces_and_comments();
    let at = reader.offset();
    if ObjectIdentifier::read_header(&mut reader.clone()).is_some() {
        let (section, dict_prev) = read_stream_section(data, at, context)?;
        Some((section, dict_prev))
    } else {
        read_table_section(data, at, context)
    }
}

fn prev_of(dict: &Dict<'_>) -> Option<usize> {
    dict.get::<i64>(PREV)
        .and_then(|prev| usize::try_from(prev).ok())
}

/// A cross-reference stream at `offset` and its `/Prev`.
fn read_stream_section(
    data: &[u8],
    offset: usize,
    context: &Context,
) -> Option<(Section, Option<usize>)> {
    let mut reader = Reader::new_with(data, offset);
    ObjectIdentifier::read_header(&mut reader)?;
    reader.skip_white_spaces_and_comments();
    let trailer_offset = reader.offset();
    let stream = Object::read_indirect(&mut reader, Origin::Detached)?.cast::<Stream<'_>>()?;
    let dict = stream.dict();
    let size = dict.get::<u32>(SIZE)?;
    let [type_width, field_width, generation_width] = dict.get::<[u8; 3]>(W)?;
    if field_width == 0 || usize::from(field_width) > size_of::<u64>() {
        return None;
    }
    let decoded = stream.decode(context, None);
    let mut fields = Reader::new(decoded.bytes());
    let widths = Widths {
        kind: type_width,
        field: field_width,
        generation: generation_width,
    };
    let mut entries = HeldVec::new(context.budget());
    if let Some(index) = dict.get::<Array<'_>>(INDEX) {
        for (first, count) in index.pairs::<u32>() {
            read_stream_subsection(&mut fields, first, count, widths, &mut entries, context)?;
        }
    } else {
        read_stream_subsection(&mut fields, 0, size, widths, &mut entries, context)?;
    }
    let prev = prev_of(dict);
    Some((
        Section {
            offset,
            trailer_offset,
            entries,
            supplement: None,
        },
        prev,
    ))
}

#[derive(Debug, Clone, Copy)]
struct Widths {
    kind: u8,
    field: u8,
    generation: u8,
}

fn read_stream_subsection(
    fields: &mut Reader<'_>,
    first: u32,
    count: u32,
    widths: Widths,
    entries: &mut HeldVec<(ObjectIdentifier, Option<Entry>)>,
    context: &Context,
) -> Option<()> {
    for index in 0..count {
        // section 7.5.8.3: a type field of width zero means type 1.
        let kind = if widths.kind == 0 {
            1
        } else {
            read_field(fields, widths.kind)?
        };
        let number = first.checked_add(index)?;
        let second = read_field(fields, widths.field)?;
        let third = if widths.generation == 0 {
            0
        } else {
            read_field(fields, widths.generation)?
        };
        let entry = match kind {
            1 => (
                ObjectIdentifier::new(number, i32::try_from(third).ok()?),
                Some(Entry::Uncompressed(usize::try_from(second).ok()?)),
            ),
            2 => (
                ObjectIdentifier::new(number, 0),
                Some(Entry::Compressed {
                    stream: u32::try_from(second).ok()?,
                    member: u32::try_from(third).ok()?,
                }),
            ),
            // Type 0 is a free object; types above 2 are to be read as
            // references to the null object (section 7.5.8.3): either
            // leaves the number without an object.
            _ => (ObjectIdentifier::new(number, 0), None),
        };
        keep(entries, entry, context)?;
    }
    Some(())
}

/// Appends `entry` to a section's `entries`; where the budget refuses its
/// bytes, says so and gives the section up.
fn keep(
    entries: &mut HeldVec<(ObjectIdentifier, Option<Entry>)>,
    entry: (ObjectIdentifier, Option<Entry>),
    context: &Context,
) -> Option<()> {
    entries
        .push(entry)
        .map_err(|exhausted| context.refused(exhausted))
        .ok()
}

/// A big-endian field of `width` bytes, at most eight.
fn read_field(fields: &mut Reader<'_>, width: u8) -> Option<u64> {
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
) -> Option<(Section, Option<usize>)> {
    let mut reader = Reader::new_with(data, offset);
    reader.forward_tag(b"xref")?;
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
        reader.read_eol()?;
        for index in 0..count {
            let number = first.checked_add(index)?;
            let entry = read_table_entry(&mut reader, context)?;
            let place = entry.used.then_some(Entry::Uncompressed(entry.offset));
            keep(
                &mut entries,
                (ObjectIdentifier::new(number, entry.generation), place),
                context,
            )?;
        }
    }
    reader.skip_white_spaces_and_comments();
    reader.forward_tag(b"trailer")?;
    reader.skip_white_spaces_and_comments();
    let trailer_offset = reader.offset();
    let trailer = Dict::read(&mut reader, Origin::Detached)?;
    let supplement = trailer
        .get::<i64>(XREF_STM)
        .and_then(|at| usize::try_from(at).ok())
        .and_then(|at| {
            let mut supplement = Reader::new_with(data, at);
            supplement.skip_white_spaces_and_comments();
            read_stream_section(data, supplement.offset(), context)
        })
        .map(|(section, _)| Box::new(section));
    let prev = prev_of(&trailer);
    Some((
        Section {
            offset,
            trailer_offset,
            entries,
            supplement,
        },
        prev,
    ))
}

/// One entry of a table: `nnnnnnnnnn ggggg n` and its end of line, 20
/// bytes as section 7.5.4 prescribes, or 19 or 21 as writers make them (a lone
/// CR or LF, or a space before CR LF).
fn read_table_entry(reader: &mut Reader<'_>, context: &Context) -> Option<TableEntry> {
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
    reader.read_eol()?;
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
