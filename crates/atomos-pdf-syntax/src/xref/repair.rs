// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `xref` scan at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the rule of the choices and their diagnostics are atomos's own.

//! The one repair: cross-reference data rebuilt by a scan of the file.
//!
//! Engines disagree on damaged files because each repairs in its own way;
//! atomos repairs in one deterministic pass and says every choice. The
//! scan reads the file once, front to back, and collects candidates: each
//! `N G obj` whose object parses, each object stream, each dictionary
//! holding `/Root` (a trailer), each `/Type /Catalog`. Then each choice is
//! made by one rule, the same in every file, and said with the offset of
//! the candidate chosen:
//!
//! | Choice | Candidates | Rule |
//! |---|---|---|
//! | the object numbered `N` | its occurrences whose object parses, of any generation, direct or as an object stream's member | the one latest in the file, of its generation: a number names one object at a time (section 7.3.10), so an older generation reads as null; a member counts at its stream's place, after the members before it |
//! | the trailer | the dictionaries holding `/Root` | the latest whose `/Root` is a catalogue with a page tree; else the latest whose `/Root` is a dictionary; else none, and the latest `/Type /Catalog` object is the root |
//!
//! A document any of whose trailers names `/Encrypt` is refused, whichever
//! trailer the rule chooses: its objects were written encrypted.
//!
//! "Latest in the file" is the rule because incremental updates append
//! (section 7.5.6): what comes later was written later. Nothing depends on a
//! hash map's order: candidates are kept in file order and in ordered
//! maps. Applied to a file whose objects are each written once, the rule
//! chooses what the file says, so a repaired file read again repairs to
//! the same objects.

use super::{Entry, Table};
use crate::context::Context;
use crate::diagnostic::{Code, Diagnostic};
use crate::held::HeldVec;
use crate::object::keys::{CATALOG, LENGTH, OBJ_STM, ROOT, TYPE};
use crate::object::stream::skip_stream_start;
use crate::object::{Dict, Name, Object, ObjectIdentifier, Origin};
use crate::reader::Reader;
use crate::scan::find_needle;
use crate::trivia::{is_regular_character, is_white_space_character};

/// A candidate's place in the file: its offset, and for an object stream's
/// member its index after the stream itself.
pub(crate) type Position = (usize, u32);

/// What a scan of the file found, its bytes held.
#[derive(Debug)]
pub(crate) struct Scan {
    /// Every object that parses, with where it starts, in file order.
    pub(crate) objects: HeldVec<(ObjectIdentifier, usize)>,
    /// Every identifier some occurrence of which is an object stream,
    /// sorted, each once.
    pub(crate) object_streams: HeldVec<ObjectIdentifier>,
    /// Every dictionary holding `/Root`, in file order.
    pub(crate) trailers: HeldVec<usize>,
    /// Every object whose dictionary says `/Type /Catalog`, in file order.
    pub(crate) catalogues: HeldVec<ObjectIdentifier>,
}

impl Scan {
    /// Scans `data` once, front to back, checking the budget's request at
    /// each object.
    pub(crate) fn new(data: &[u8], context: &Context) -> Self {
        let budget = context.budget();
        let mut scan = Self {
            objects: HeldVec::new(budget),
            object_streams: HeldVec::new(budget),
            trailers: HeldVec::new(budget),
            catalogues: HeldVec::new(budget),
        };
        let mut reader = Reader::new(data);
        let mut last = None;
        let mut more_stream_ends = true;
        // Each object's body and each dictionary is read no further than
        // the next `obj` keyword, which every header ends with: the reads
        // of different objects cover different stretches of the file, so
        // the scan is linear in its size, however many objects never
        // close. A dictionary that does not close there hides the
        // dictionaries inside it up to there.
        let mut keywords = Keywords::new(data);
        let mut hidden_until = 0;
        // What the scan found is held as it is found; a refusal ends the
        // scan, and what it found stands.
        let mut held = Ok(());
        while let Some(first) = reader.peek_byte().filter(|_| held.is_ok()) {
            let offset = reader.offset();
            if first.is_ascii_digit()
                && let Some(id) = ObjectIdentifier::read_header(&mut reader)
            {
                if context.budget().check().is_err() {
                    break;
                }
                let mut body = reader.clone();
                body.skip_white_spaces_and_comments();
                let start = body.offset();
                let before = data.get(..keywords.bound(start)).unwrap_or(data);
                if Object::skip(&mut Reader::new_with(before, start)).is_some() {
                    held = scan.objects.push((id, offset));
                    last = Some(id);
                }
            } else if first == b'<'
                && offset >= hidden_until
                && let Some((dict, end)) =
                    dict_before(data, offset, keywords.bound(offset), &mut hidden_until)
            {
                reader.jump(end);
                if dict.contains_key(ROOT) {
                    held = scan.trailers.push(offset);
                }
                let kind = dict.get::<Name<'_>>(TYPE);
                if kind.as_deref() == Some(CATALOG) {
                    held = held.and(scan.catalogues.extend(last));
                }
                let mut stream = reader.clone();
                if skip_stream_start(&mut stream).is_none() {
                    continue;
                }
                if kind.as_deref() == Some(OBJ_STM) {
                    held = held.and(scan.object_streams.extend(last));
                }
                // Stream data can hold `<<` by chance, which would read as
                // a dictionary: the data is skipped.
                let end = end_by_length(&stream, &dict).or_else(|| {
                    let end = more_stream_ends.then(|| end_by_search(&stream))?;
                    more_stream_ends = end.is_some();
                    end
                });
                if let Some(end) = end {
                    reader.jump(end);
                }
            } else {
                reader.forward_while(|byte| !is_white_space_character(byte));
                if reader.offset() == offset {
                    reader.forward();
                }
            }
        }
        if let Err(exhausted) = held {
            context.refused(exhausted);
        }
        scan.object_streams.sort_and_dedup();
        scan
    }

    /// The direct objects' table: for each identifier the latest
    /// occurrence that parses, each duplicate said once, at the occurrence
    /// chosen.
    pub(crate) fn direct_table(&self, context: &Context) -> Table {
        let mut table = Table::new(context);
        for (id, offset) in self.objects.iter() {
            if let Err(exhausted) = table.insert_at(*id, Entry::Uncompressed(*offset), (*offset, 0))
            {
                context.refused(exhausted);
                break;
            }
        }
        for (id, offset) in self.objects.iter() {
            if let Some((chosen, _)) = table.position(id.number)
                && chosen != *offset
            {
                context.record(
                    Diagnostic::new(Code::DuplicateObjectChosen)
                        .of(*id)
                        .at(chosen as u64),
                );
            }
        }
        table
    }
}

/// The `obj` keywords of a file, found front to back.
struct Keywords<'a> {
    data: &'a [u8],
    found: Option<usize>,
}

impl<'a> Keywords<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, found: None }
    }

    /// Where the first `obj` keyword at or after `from` starts -- `obj`
    /// after white space, before no regular character -- or the end of
    /// the file. The searches go forward only.
    fn bound(&mut self, from: usize) -> usize {
        if let Some(found) = self.found.filter(|found| *found >= from) {
            return found;
        }
        let mut at = from;
        let found = loop {
            let Some(start) = self
                .data
                .get(at..)
                .and_then(|tail| find_needle(tail, b"obj"))
                .map(|relative| at + relative)
            else {
                break self.data.len();
            };
            let after_space = start
                .checked_sub(1)
                .and_then(|before| self.data.get(before))
                .is_some_and(|byte| is_white_space_character(*byte));
            let whole = self
                .data
                .get(start + 3)
                .is_none_or(|byte| !is_regular_character(*byte));
            if after_space && whole {
                break start;
            }
            at = start + 3;
        };
        self.found = Some(found);
        found
    }
}

/// The dictionary at `offset`, read no further than `bound`, and where it
/// ends; where a `<<` there does not close before `bound`, the
/// dictionaries up to `bound` are hidden.
fn dict_before<'a>(
    data: &'a [u8],
    offset: usize,
    bound: usize,
    hidden_until: &mut usize,
) -> Option<(Dict<'a>, usize)> {
    let mut bounded = Reader::new_with(data.get(..bound)?, offset);
    let dict = Dict::read(&mut bounded, Origin::Detached);
    if dict.is_none()
        && data
            .get(offset..)
            .is_some_and(|tail| tail.starts_with(b"<<"))
    {
        *hidden_until = bound;
    }
    Some((dict?, bounded.offset()))
}

/// Adds the readable members of an object stream at `stream_offset` to
/// `table` -- each `(index, number)` -- where each is later in the file
/// than what the table holds.
pub(crate) fn merge_members(
    table: &mut Table,
    stream: u32,
    stream_offset: usize,
    members: impl Iterator<Item = (u32, u32)>,
    object_streams: &[ObjectIdentifier],
    context: &Context,
) {
    for (member, number) in members {
        let id = ObjectIdentifier::new(number, 0);
        // An object stream that supplies members is never replaced by a
        // member: its members would be lost with it.
        let held = table.position(number);
        if object_streams.binary_search(&id).is_ok() {
            context.record(chosen(id, held.map(|(at, _)| at)));
            continue;
        }
        let position = (stream_offset, member.saturating_add(1));
        let member_wins = held.is_none_or(|held| held < position);
        if let Some((held_at, _)) = held {
            context.record(chosen(
                id,
                Some(if member_wins { stream_offset } else { held_at }),
            ));
        }
        if member_wins
            && let Err(exhausted) =
                table.insert_at(id, Entry::Compressed { stream, member }, position)
        {
            context.refused(exhausted);
            return;
        }
    }
}

/// The repair's choice among the occurrences of `id`: the one at `at`,
/// an object's offset or its object stream's.
fn chosen(id: ObjectIdentifier, at: Option<usize>) -> Diagnostic {
    Diagnostic {
        code: Code::DuplicateObjectChosen,
        offset: at.and_then(|at| u64::try_from(at).ok()),
        object: Some(id),
        glyph: None,
        glyphs: None,
        cause: None,
    }
}

fn end_by_length(data: &Reader<'_>, dict: &Dict<'_>) -> Option<usize> {
    let mut reader = data.clone();
    reader.read_bytes(usize::try_from(dict.get::<u32>(LENGTH)?).ok()?)?;
    let _ = reader.read_eol();
    reader.peek_tag(b"endstream")?;
    Some(reader.offset())
}

/// The next `endstream` or `endobj`: a stream without `endstream` does not
/// hide the objects after it.
pub(crate) fn end_by_search(data: &Reader<'_>) -> Option<usize> {
    let mut reader = data.clone();
    loop {
        let skip = find_needle(reader.tail()?, b"end")?;
        reader.read_bytes(skip)?;
        if reader.peek_tag(b"endstream").is_some() || reader.peek_tag(b"endobj").is_some() {
            return Some(reader.offset());
        }
        reader.forward_tag(b"end")?;
    }
}
