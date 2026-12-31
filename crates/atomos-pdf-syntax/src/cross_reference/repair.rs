// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/xref.rs`; the one deterministic
//! pass with scored candidates, the rule of the choices and their diagnostics
//! are atomos's own.
//!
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
//! | the trailer | the dictionaries holding `/Root` | the latest whose `/Root` is a catalogue with a page tree; else the latest whose `/Root` is a dictionary; else none |
//! | the catalogue, where no trailer is chosen | the occurrences of `/Type /Catalog`, each by its offset | the latest still a dictionary at its offset; where a later occurrence took its number, the catalogue's occurrence takes the number back |
//!
//! Whether the document is encrypted is decided over the trailers the
//! scan found, newest first, by the encryption module's one rule, whichever
//! trailer the repair then chooses: the objects were written encrypted.
//!
//! The choices among the occurrences of a number are said once the table
//! is final (`DuplicateObjectChosen`, at the occurrence chosen), so that
//! the catalogue's taking its number back is what is said. A repair made
//! when the file's own table holds a wrong entry, while it is read,
//! answers only for the entries a read proves wrong: a choice of its is
//! said when it answers for that number, never for a number the file's
//! table answers for.
//!
//! "Latest in the file" is the rule because incremental updates append
//! (section 7.5.6): what comes later was written later. Nothing depends on a
//! hash map's order: candidates are kept in file order and in ordered
//! maps. Applied to a file whose objects are each written once, the rule
//! chooses what the file says, so a repaired file read again repairs to
//! the same objects.

use atomos_budget::HeldVec;

use super::{Entry, Table};
use crate::context::Context;
use crate::diagnostic::{Code, Diagnostic};
use crate::object::keys::{CATALOG, LENGTH, OBJ_STM, ROOT, TYPE};
use crate::object::stream::skip_stream_start;
use crate::object::{Dictionary, Name, Object, ObjectIdentifier, Origin};
use crate::reader::SyntaxReader;
use crate::scan::first_occurrence;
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
    /// Every object whose dictionary says `/Type /Catalog`, with where
    /// its header starts, in file order: a candidate is the occurrence,
    /// never only its number, which a later occurrence may take.
    pub(crate) catalogues: HeldVec<(ObjectIdentifier, usize)>,
}

/// The number of every object header `data` holds, whatever its
/// generation and whether its body reads, sorted, each once: a reference to
/// one of them is no reference to an undefined object (ISO 32000-2 section
/// 7.3.10). Read as the scan reads headers, token by token, at a work unit
/// of the document's budget for each header, and held of its bytes; none
/// where the budget stops the read, which is said.
pub(crate) fn header_numbers(data: &[u8], context: &Context) -> Option<HeldVec<u32>> {
    let budget = context.budget();
    let mut numbers = HeldVec::new(budget);
    let mut reader = SyntaxReader::new(data);
    while let Some(first) = reader.peek_byte() {
        let offset = reader.offset();
        if first.is_ascii_digit()
            && let Some(identifier) = ObjectIdentifier::read_header(&mut reader)
        {
            if let Err(stop) = budget.spend(1) {
                context.stopped(stop, None);
                return None;
            }
            if context.refused_if(numbers.push(identifier.number)) {
                return None;
            }
        } else {
            reader.forward_while(|byte| !is_white_space_character(byte));
            if reader.offset() == offset {
                reader.forward();
            }
        }
    }
    numbers.sort_and_dedup();
    Some(numbers)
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
        let mut reader = SyntaxReader::new(data);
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
                && let Some(identifier) = ObjectIdentifier::read_header(&mut reader)
            {
                if context.budget().check().is_err() {
                    break;
                }
                let mut body = reader.clone();
                body.skip_white_spaces_and_comments();
                let start = body.offset();
                let before = data.get(..keywords.bound(start)).unwrap_or(data);
                if Object::skip(&mut SyntaxReader::new_with(before, start)).is_some() {
                    held = scan.objects.push((identifier, offset));
                    last = Some((identifier, offset));
                }
            } else if first == b'<'
                && offset >= hidden_until
                && let Some((dictionary, end)) =
                    dictionary_before(data, offset, keywords.bound(offset), &mut hidden_until)
            {
                reader.jump(end);
                if dictionary.contains_key(ROOT) {
                    held = scan.trailers.push(offset);
                }
                let kind = dictionary.get::<Name<'_>>(TYPE);
                if kind.as_deref() == Some(CATALOG) {
                    held = held.and(scan.catalogues.extend(last));
                }
                let mut stream = reader.clone();
                if skip_stream_start(&mut stream).is_none() {
                    continue;
                }
                if kind.as_deref() == Some(OBJ_STM) {
                    held = held.and(
                        scan.object_streams
                            .extend(last.map(|(identifier, _)| identifier)),
                    );
                }
                // Stream data can hold `<<` by chance, which would read as
                // a dictionary: the data is skipped.
                let end = end_by_length(&stream, &dictionary).or_else(|| {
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
        context.refused_if(held);
        scan.object_streams.sort_and_dedup();
        scan
    }

    /// Where the latest occurrence of `identifier` that parses stands, as
    /// the direct objects' table would hold it.
    pub(crate) fn occurrence(&self, identifier: ObjectIdentifier) -> Option<usize> {
        self.objects
            .iter()
            .rev()
            .find(|(found, _)| *found == identifier)
            .map(|(_, offset)| *offset)
    }

    /// The direct objects' table: for each identifier the latest
    /// occurrence that parses. The choices among duplicates are said from
    /// [`Self::choices`], once the table is final.
    pub(crate) fn direct_table(&self, context: &Context) -> Table {
        let mut table = Table::new(context);
        for (identifier, offset) in self.objects.iter() {
            if context.refused_if(table.insert_at(
                *identifier,
                Entry::Uncompressed(*offset),
                (*offset, 0),
            )) {
                break;
            }
        }
        table
    }

    /// Each choice `table` made among the occurrences of a number, as the
    /// occurrence passed over and where the one chosen stands: each direct
    /// occurrence it passed over, and each identifier of `contested` --
    /// the members that met an occurrence -- at the occurrence the table
    /// holds, an object's offset or its object stream's. Held of the
    /// budget; where it refuses, the choices listed so far.
    pub(crate) fn choices(
        &self,
        table: &Table,
        contested: &[ObjectIdentifier],
        context: &Context,
    ) -> HeldVec<(ObjectIdentifier, usize)> {
        let passed_over = self.objects.iter().filter_map(|(identifier, offset)| {
            let (chosen, _) = table.position(identifier.number)?;
            (chosen != *offset).then_some((*identifier, chosen))
        });
        let met = contested.iter().filter_map(|identifier| {
            let (chosen, _) = table.position(identifier.number)?;
            Some((*identifier, chosen))
        });
        let mut choices = HeldVec::new(context.budget());
        context.refused_if(choices.extend(passed_over.chain(met)));
        choices
    }
}

/// Says each of `choices` -- the identifier passed over, at the occurrence
/// chosen -- whose number `which` takes.
pub(crate) fn say_choices(
    choices: &[(ObjectIdentifier, usize)],
    which: impl Fn(u32) -> bool,
    context: &Context,
) {
    for (identifier, chosen) in choices
        .iter()
        .filter(|(identifier, _)| which(identifier.number))
    {
        context.record(
            Diagnostic::new(Code::DuplicateObjectChosen)
                .of(*identifier)
                .at(u64::try_from(*chosen).unwrap_or(u64::MAX)),
        );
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
                .and_then(|tail| first_occurrence(tail, b"obj"))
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
fn dictionary_before<'a>(
    data: &'a [u8],
    offset: usize,
    bound: usize,
    hidden_until: &mut usize,
) -> Option<(Dictionary<'a>, usize)> {
    let mut bounded = SyntaxReader::new_with(data.get(..bound)?, offset);
    let dictionary = Dictionary::read(&mut bounded, Origin::Detached);
    if dictionary.is_none()
        && data
            .get(offset..)
            .is_some_and(|tail| tail.starts_with(b"<<"))
    {
        *hidden_until = bound;
    }
    Some((dictionary?, bounded.offset()))
}

/// Adds the readable members of an object stream at `stream_offset` to
/// `table` -- each `(index, number)` -- where each is later in the file
/// than what the table holds; each member that met an occurrence of its
/// number is noted in `contested`, for the choice to be said once the
/// table is final.
pub(crate) fn merge_members(
    table: &mut Table,
    stream: u32,
    stream_offset: usize,
    members: impl Iterator<Item = (u32, u32)>,
    object_streams: &[ObjectIdentifier],
    contested: &mut HeldVec<ObjectIdentifier>,
    context: &Context,
) {
    for (member, number) in members {
        let identifier = ObjectIdentifier::new(number, 0);
        let held = table.position(number);
        // A refusal here leaves a choice unsaid; the merge goes on, and
        // the refusal is said.
        if held.is_some() {
            context.refused_if(contested.push(identifier));
        }
        // An object stream that supplies members is never replaced by a
        // member: its members would be lost with it.
        if object_streams.binary_search(&identifier).is_ok() {
            continue;
        }
        let position = (stream_offset, member.saturating_add(1));
        if held.is_none_or(|held| held < position)
            && context.refused_if(table.insert_at(
                identifier,
                Entry::Compressed { stream, member },
                position,
            ))
        {
            return;
        }
    }
}

fn end_by_length(data: &SyntaxReader<'_>, dictionary: &Dictionary<'_>) -> Option<usize> {
    let mut reader = data.clone();
    reader.read_bytes(usize::try_from(dictionary.get::<u32>(LENGTH)?).ok()?)?;
    let _ = reader.read_end_of_line();
    reader.peek_tag(b"endstream")?;
    Some(reader.offset())
}

/// The next `endstream` or `endobj`: a stream without `endstream` does not
/// hide the objects after it.
pub(crate) fn end_by_search(data: &SyntaxReader<'_>) -> Option<usize> {
    let mut reader = data.clone();
    loop {
        let skip = first_occurrence(reader.tail()?, b"end")?;
        reader.read_bytes(skip)?;
        if reader.peek_tag(b"endstream").is_some() || reader.peek_tag(b"endobj").is_some() {
            return Some(reader.offset());
        }
        reader.forward_tag(b"end")?;
    }
}
