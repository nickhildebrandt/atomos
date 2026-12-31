// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/xref.rs`; the revisions, the
//! diagnostics, the budget, the table kept in force for the entries the repair
//! does not prove wrong and the decision of whether a document is encrypted
//! are atomos's own.
//!
//! A file's cross-reference data (ISO 32000-2 section 7.5): where each object is,
//! the trailer, the revisions, and the one repair when the data is wrong.
//!
//! The data is read from the chain of sections `startxref` starts. When
//! the chain cannot be read, or names no catalogue with a page tree, the
//! repair rebuilds the table by a scan of the file when the document is
//! opened, and the rebuilt table is the table in force. Otherwise the
//! file's table is in force for as long as the document is read: an
//! entry whose object header matches answers for its object, and the
//! repaired table, built by the same scan once an entry turns out not to
//! hold the object it names, answers only for the entries proven wrong.
//! So every object has one answer in one open, whatever order it is read
//! in, and each choice is said once (REQ-PDF-2).
//!
//! Objects are read lazily and borrow the file's bytes. An object stream's
//! decoded data is an entry of the document's one store, its bytes held of
//! the budget in the same allocation as the data, so that they stay held
//! for as long as the data lives. The objects read from it borrow it, so
//! the cross-reference data keeps each object stream it read until
//! [`CrossReference::release`]: that takes `&mut`, so no object borrows any longer.
//! While it is kept, the store does not evict it, and its bytes stay
//! drawn: a request that reads more object streams than the budget holds
//! at once is refused the next one, said as
//! [`Code::BudgetExhausted`],
//! never given memory the budget does not count. After a release the
//! store evicts it under the budget's pressure as any other entry, and a
//! stream evicted is decoded again when it is next read.
//!
//! Linearization (Annex F) is not read: a local file's page tree reaches
//! the first page as fast, and the hint tables go stale with the first
//! incremental update. A linearized file reads as any other; its
//! linearization dictionary is an ordinary object.

pub(crate) mod repair;
mod revision;
pub(crate) mod section;

use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use atomos_budget::{EntryKind, Exhausted, HeldVec, Key, Stop, Stored};

use crate::context::Context;
use crate::data::Bytes;
use crate::diagnostic::{Code, Diagnostic};
use crate::encryption::{self, Named, Security, Unlock};
use crate::error::Error;
use crate::held::Tally;
use crate::object::keys::{ENCRYPT, FIRST, ID, KIDS, N, PAGES, ROOT, TYPE};
use crate::object::{
    Array, Dictionary, FromObject, MaybeReference, Name, Object, ObjectIdentifier, Origin, Stream,
    String, Watch,
};
use crate::reader::SyntaxReader;
use crate::scan::last_occurrence;
use repair::{Position, Scan, header_numbers};

pub use revision::Revision;

/// Where an object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// At a byte offset of the file.
    Uncompressed(usize),
    /// The `member`th object of the object stream numbered `stream`.
    Compressed {
        /// The object stream's number.
        stream: u32,
        /// The member's index.
        member: u32,
    },
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    generation: i32,
    entry: Entry,
    position: Position,
}

/// Where each object is, and the object streams read so far.
#[derive(Debug)]
pub(crate) struct Table {
    // One slot a number: a number names one object at a time, of one
    // generation (section 7.3.10). Keys are the document's object numbers:
    // the standard library's keyed SipHash, so that no document can
    // arrange collisions.
    slots: HashMap<u32, Slot>,
    // The object streams the objects read so far borrow, each as the store
    // handed it out, its bytes held with it, or `None` where it could not
    // be read.
    object_streams: HashMap<u32, OnceLock<Option<Arc<Stored<ObjectStream>>>>>,
    // The bytes of both maps, reserved before each grows (REQ-PDF-5).
    slots_room: Tally,
    object_streams_room: Tally,
}

impl Table {
    /// An empty table drawing on `context`'s budget.
    pub(crate) fn new(context: &Context) -> Self {
        let budget = context.budget();
        Self {
            slots: HashMap::new(),
            object_streams: HashMap::new(),
            slots_room: Tally::new(budget, size_of::<(u32, Slot)>()),
            object_streams_room: Tally::new(
                budget,
                size_of::<(u32, OnceLock<Option<Arc<Stored<ObjectStream>>>>)>(),
            ),
        }
    }

    /// Places `identifier` at `entry`, as a section of cross-reference data names
    /// it.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] as [`Self::insert_at`] refuses.
    pub(crate) fn insert(
        &mut self,
        identifier: ObjectIdentifier,
        entry: Entry,
    ) -> Result<(), Exhausted> {
        self.insert_at(identifier, entry, (0, 0))
    }

    /// Places `identifier` at `entry`, found by the repair at `position` of the
    /// file, in place of whatever the table held for its number.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the bytes of a new object;
    /// the table is left as it was.
    pub(crate) fn insert_at(
        &mut self,
        identifier: ObjectIdentifier,
        entry: Entry,
        position: Position,
    ) -> Result<(), Exhausted> {
        if !self.slots.contains_key(&identifier.number) {
            self.slots_room.admit(self.slots.len())?;
        }
        if let Entry::Compressed { stream, .. } = entry
            && !self.object_streams.contains_key(&stream)
        {
            self.object_streams_room.admit(self.object_streams.len())?;
            self.object_streams.insert(stream, OnceLock::new());
        }
        self.slots.insert(
            identifier.number,
            Slot {
                generation: identifier.generation,
                entry,
                position,
            },
        );
        Ok(())
    }

    /// Lets go of every object stream read so far.
    fn release(&mut self) {
        for slot in self.object_streams.values_mut() {
            drop(slot.take());
        }
    }

    /// The object stream numbered `number` as read so far, if it was.
    fn object_stream_read(&self, number: u32) -> Option<&Arc<Stored<ObjectStream>>> {
        self.object_streams.get(&number)?.get()?.as_ref()
    }

    /// The bytes of the object streams read so far, as allocated, but for
    /// those `other` holds as well.
    fn borrowed_beside(&self, other: Option<&Self>) -> u64 {
        self.object_streams
            .keys()
            .filter_map(|number| {
                let held = self.object_stream_read(*number)?;
                let shared = other
                    .and_then(|other| other.object_stream_read(*number))
                    .is_some_and(|theirs| Arc::ptr_eq(theirs, held));
                (!shared).then(|| held.allocated())
            })
            .fold(0, u64::saturating_add)
    }

    /// Leaves `number` without an object, as a free entry does.
    pub(crate) fn free(&mut self, number: u32) {
        self.slots.remove(&number);
    }

    /// Where the repair found the object numbered `number` in the file, if
    /// this table holds one.
    pub(crate) fn position(&self, number: u32) -> Option<Position> {
        self.slots.get(&number).map(|slot| slot.position)
    }

    fn entry(&self, identifier: ObjectIdentifier) -> Option<Entry> {
        self.slots
            .get(&identifier.number)
            .filter(|slot| slot.generation == identifier.generation)
            .map(|slot| slot.entry)
    }

    /// Each identifier the table holds, in no order.
    fn each_identifier(&self) -> impl Iterator<Item = ObjectIdentifier> + '_ {
        self.slots
            .iter()
            .map(|(number, slot)| ObjectIdentifier::new(*number, slot.generation))
    }

    fn identifiers(&self) -> Vec<ObjectIdentifier> {
        let mut identifiers: Vec<_> = self.each_identifier().collect();
        identifiers.sort_unstable();
        identifiers
    }
}

/// An object stream's decoded data and its members' places, both held by
/// the one reservation of the [`Stored`] around it, so that the store counts
/// every byte of the entry.
#[derive(Debug)]
pub(crate) struct ObjectStream {
    data: Vec<u8>,
    members: Vec<(u32, Option<Range<usize>>)>,
}

impl ObjectStream {
    /// The object stream `stream` decoded and its header read, held by
    /// what its decode reserved, grown by its members' list; none, noted in
    /// `watch`, where the budget or the request stopped the decode or the
    /// header's reading, so that what a stop cut is never kept as the
    /// stream.
    fn new(stream: &Stream<'_>, context: &Context, watch: &Watch) -> Option<Stored<Self>> {
        let object = stream.dictionary().object_identifier();
        let decoded = stream.decode_watched(context, None, watch);
        // A request gone stale between filters leaves the decode cut
        // short: the request's own state says so.
        if decoded.is_exhausted() || context.budget().check().is_err() {
            watch.note();
        }
        if watch.stopped() {
            return None;
        }
        let (data, reservation) = decoded.into_parts();
        let mut members = HeldVec::on(reservation);
        let read = read_members(stream.dictionary(), &data, context, &mut members, watch);
        if watch.stopped() {
            return None;
        }
        if read.is_none() {
            context.record(Diagnostic {
                code: Code::ObjectStreamBroken,
                offset: None,
                object,
                glyph: None,
                glyphs: None,
                cause: None,
            });
            members.clear();
        }
        let (members, reservation) = members.into_parts();
        Some(Stored::new(Self { data, members }, reservation?))
    }

    /// The bytes the stream allocated: its data's and its members' list's.
    fn allocated(&self) -> u64 {
        let members = self
            .members
            .capacity()
            .saturating_mul(size_of::<(u32, Option<Range<usize>>)>());
        u64::try_from(self.data.capacity().saturating_add(members)).unwrap_or(u64::MAX)
    }

    fn number(&self, member: u32) -> Option<u32> {
        Some(self.members.get(usize::try_from(member).ok()?)?.0)
    }

    /// The members that can be read, each `(index, number)`.
    fn readable(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, (_, range))| range.is_some())
            .filter_map(|(index, (number, _))| Some((u32::try_from(index).ok()?, *number)))
    }

    /// Member `member` read from `within` bytes into it.
    fn get<'a>(&'a self, member: u32, origin: Origin<'a>, within: usize) -> Option<Object<'a>> {
        let range = self.members.get(usize::try_from(member).ok()?)?.1.clone()?;
        Object::read(
            &mut SyntaxReader::new_with(self.data.get(range)?, within),
            origin,
        )
    }
}

/// The members of an object stream (section 7.5.7): pairs of an object number
/// and an offset before `/First`, offsets strictly increasing; their bytes
/// held; read into `members`, none where the header is broken. A refusal
/// of the budget, of the bytes or of reading the header, is noted in
/// `watch`: the stream is not kept.
fn read_members(
    dictionary: &Dictionary<'_>,
    data: &[u8],
    context: &Context,
    members: &mut HeldVec<(u32, Option<Range<usize>>)>,
    watch: &Watch,
) -> Option<()> {
    let count = dictionary.get_watched::<usize>(N, Some(watch))?;
    let first = dictionary.get_watched::<usize>(FIRST, Some(watch))?;
    let mut reader = SyntaxReader::new(data.get(..first)?);
    let mut last_start = None;
    for _ in 0..count {
        reader.skip_white_spaces_and_comments();
        let number = reader.read_integer::<u32>()?;
        reader.skip_white_spaces_and_comments();
        let relative = reader.read_integer::<usize>()?;
        let start = first
            .checked_add(relative)
            .filter(|&start| start < data.len() && last_start.is_none_or(|last| start > last));
        last_start = start.or(last_start);
        if let Err(exhausted) = members.push((number, start.map(|start| start..data.len()))) {
            context.refused(exhausted);
            watch.note();
            break;
        }
    }
    let mut end = data.len();
    for (_, member) in members.iter_mut().rev() {
        if let Some(range) = member.take() {
            let mut reader = SyntaxReader::new(data.get(range.start..end)?);
            reader.skip_white_spaces_and_comments();
            if !reader.at_end() {
                *member = Some(range.start + reader.offset()..end);
            }
            end = range.start;
        }
    }
    Some(())
}

/// How an object is read where its entry places it: as any object, or
/// as a direct object only (no stream).
pub(crate) type ReadObject<'a> = fn(&mut SyntaxReader<'a>, Origin<'a>) -> Option<Object<'a>>;

/// An entry that does not hold the object it names: the object's own, or
/// that of the object stream it names, whose identifier this is.
struct WrongEntry(ObjectIdentifier);

/// The most object streams one object's loading passes through: an object
/// stream's dictionary may refer to an object in another.
const MOST_OBJECT_STREAM_DEPTH: u8 = 32;

/// A file's cross-reference data.
pub struct CrossReference {
    data: Bytes,
    context: Context,
    /// The file's table, as its chain of sections names its objects.
    table: Table,
    /// Built from a scan: at the open where the chain could not be read,
    /// else once an entry of `table` turns out to be wrong.
    repaired: OnceLock<Table>,
    /// The choices among occurrences that the repaired table made, when it
    /// was built while `table` stays in force: each said when the repaired
    /// table answers for its number.
    choices: OnceLock<HeldVec<(ObjectIdentifier, usize)>>,
    /// Whether the repaired table is the table in force, decided at the
    /// open: where it is not, it answers only for the entries of `table`
    /// proven wrong.
    rebuilt: bool,
    trailer_offset: Option<usize>,
    root: ObjectIdentifier,
    revisions: Vec<Revision>,
    /// The key and the crypt filters of an encrypted document, decided
    /// when it was opened, before any object stream was decoded; none for
    /// a plain one.
    security: Option<Arc<Security>>,
    /// Whether the encryption is being decided: while it is, an object is
    /// read only where the table in force puts it at an offset of the
    /// file, so that no object stream is decoded, kept or stored, and no
    /// repair is made, before the key that decrypts them is known.
    deciding: AtomicBool,
}

impl std::fmt::Debug for CrossReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrossReference")
            .field("objects", &self.len())
            .field("root", &self.root)
            .field("revisions", &self.revisions)
            .finish_non_exhaustive()
    }
}

/// What one decision on encryption reads of the whole file, each at most
/// once however many trailers it weighs: a scan per trailer would read the
/// file as many times as it holds trailers.
#[derive(Default)]
struct Whole {
    /// The repair's scan, for an object the table in force got wrong.
    scan: OnceCell<Scan>,
    /// The number of every object header, for an object that does not
    /// read; none where the budget left them unread.
    headers: OnceCell<Option<HeldVec<u32>>>,
}

impl CrossReference {
    /// Reads the cross-reference data of `data`, repairing it when it
    /// cannot be read, and opens an encrypted document with `unlock`.
    pub(crate) fn new(data: Bytes, context: Context, unlock: Unlock<'_>) -> Result<Self, Error> {
        let mut cross_reference = Self::empty(data, context);
        if cross_reference.read_chain() {
            let trailers: Vec<usize> = cross_reference
                .revisions
                .iter()
                .filter_map(|revision| usize::try_from(revision.trailer_offset?).ok())
                .collect();
            cross_reference.unlock(&trailers, unlock)?;
        } else {
            cross_reference.rebuild(unlock)?;
        }
        cross_reference
            .context
            .budget()
            .check()
            .map_err(Error::Stopped)?;
        if !cross_reference.is_repaired() && !cross_reference.has_page_tree() {
            cross_reference.rebuild(unlock)?;
        }
        if cross_reference.catalogue_dictionary().is_none() {
            // A structure the budget left unread is refused by the budget.
            return Err(cross_reference
                .context
                .first_refusal()
                .map_or(Error::NoCatalogue, |exhausted| {
                    Error::Stopped(Stop::Exhausted(exhausted))
                }));
        }
        Ok(cross_reference)
    }

    fn empty(data: Bytes, context: Context) -> Self {
        Self {
            table: Table::new(&context),
            data,
            context,
            repaired: OnceLock::new(),
            choices: OnceLock::new(),
            rebuilt: false,
            trailer_offset: None,
            root: ObjectIdentifier::new(0, 0),
            revisions: Vec::new(),
            security: None,
            deciding: AtomicBool::new(false),
        }
    }

    /// Decides whether the document is encrypted by the trailers at
    /// `trailers`, oldest first, by the encryption module's one rule, and
    /// opens it with `unlock` where it is: before any object stream is
    /// decoded, so that every one is decrypted.
    fn unlock(&mut self, trailers: &[usize], unlock: Unlock<'_>) -> Result<(), Error> {
        // A decision made before -- the chain's, where the repair decides
        // again over the scan's trailers -- reads nothing of this one: an
        // encryption dictionary is read plain, never under an earlier key.
        self.security = None;
        // Ordering: Release -- pairs with the Acquire load in the object
        // read, so that a read during the decision sees it under way.
        self.deciding.store(true, Ordering::Release);
        let opened = self.opened(trailers, unlock);
        // Ordering: Release -- pairs with the same Acquire load: a read after
        // the decision sees it ended, with the security it set.
        self.deciding.store(false, Ordering::Release);
        self.security = opened?.map(Arc::new);
        Ok(())
    }

    /// The security the trailers at `trailers` name, opened with
    /// `unlock`; none for a plain document.
    fn opened(&self, trailers: &[usize], unlock: Unlock<'_>) -> Result<Option<Security>, Error> {
        let whole = Whole::default();
        let named = trailers
            .iter()
            .rev()
            .filter_map(|offset| self.trailer_at(*offset))
            .filter_map(|trailer| self.named_encryption(&trailer, &whole));
        let Some((dictionary, identifier)) = encryption::decide(named, &self.context)? else {
            return Ok(None);
        };
        let identifier = identifier.as_ref().map_or(&[][..], String::as_bytes);
        encryption::open(&dictionary, identifier, unlock, &self.context).map(Some)
    }

    /// What `trailer`'s `/Encrypt` resolves to, and the first string of
    /// its `/ID`; none where it has no `/Encrypt`, and something other than
    /// a dictionary where it has one that does not read. A reference is
    /// resolved to an object at an offset of the file alone: an encryption
    /// dictionary is never a member of an object stream (section 7.5.7),
    /// and reading one would decode a stream before its key is known.
    /// Where the table in force has no entry, or one that does not hold the
    /// object, the file is scanned for it, as the repair would find it, so
    /// that the chain and the repair decide alike. A reference to no object
    /// of the file is null (section 7.3.10); one whose number has a header
    /// in the file, but no object there that reads -- cut short, or more
    /// than the budget allows -- is no reference to an undefined object,
    /// and something other than a dictionary, as is one the budget leaves
    /// unread. What is read of the whole file is read into `whole`, once
    /// however many trailers the decision weighs.
    fn named_encryption<'a>(
        &'a self,
        trailer: &Dictionary<'a>,
        whole: &Whole,
    ) -> Option<Named<'a>> {
        let Some(read) = trailer.value(ENCRYPT) else {
            return trailer.contains_key(ENCRYPT).then_some(Named::Other);
        };
        let value = match read {
            MaybeReference::Indirect(reference) => {
                let found = match self.current().entry(reference) {
                    Some(Entry::Compressed { .. }) => return Some(Named::Other),
                    Some(Entry::Uncompressed(offset)) => self
                        .object_at(reference, offset)
                        .or_else(|| self.scanned(reference, whole)),
                    None => self.scanned(reference, whole),
                };
                if found.is_none() {
                    let headers = whole
                        .headers
                        .get_or_init(|| header_numbers(self.data.as_ref(), &self.context));
                    if headers
                        .as_ref()
                        .is_none_or(|numbers| numbers.binary_search(&reference.number).is_ok())
                    {
                        return Some(Named::Other);
                    }
                }
                found
            }
            MaybeReference::Direct(object) => Some(object),
        };
        let identifier = trailer
            .get::<Array<'_>>(ID)
            .and_then(|identifiers| identifiers.iter::<String<'_>>().next());
        Some(match value {
            Some(Object::Dictionary(dictionary)) => Named::Dictionary(dictionary, identifier),
            Some(Object::Null(_)) | None => Named::Null,
            Some(_) => Named::Other,
        })
    }

    /// The object `identifier` where a scan of the file finds its latest
    /// occurrence, said as an entry the table got wrong; none where the
    /// table in force is the scan's already, or the file holds no such
    /// object. The scan is `whole`'s, made at most once a decision.
    fn scanned(&self, identifier: ObjectIdentifier, whole: &Whole) -> Option<Object<'_>> {
        if self.rebuilt {
            return None;
        }
        let offset = whole
            .scan
            .get_or_init(|| Scan::new(self.data.as_ref(), &self.context))
            .occurrence(identifier)?;
        self.context
            .record(Diagnostic::new(Code::EntryOffsetWrong).of(identifier));
        self.object_at(identifier, offset)
    }

    /// The object `identifier` where its header stands at `offset`, read
    /// there alone.
    fn object_at(&self, identifier: ObjectIdentifier, offset: usize) -> Option<Object<'_>> {
        let mut reader = SyntaxReader::new_with(self.data.as_ref(), offset);
        reader.skip_white_spaces_and_comments();
        (ObjectIdentifier::read_header(&mut reader) == Some(identifier)).then_some(())?;
        reader.skip_white_spaces_and_comments();
        Object::read_indirect(&mut reader, self.origin_of(identifier))
    }

    /// The key and the crypt filters of an encrypted document, once it was
    /// opened; none for a plain one.
    pub(crate) fn security(&self) -> Option<&Security> {
        self.security.as_deref()
    }

    /// Reads the chain `startxref` starts; whether it held a trailer with a
    /// `/Root`.
    fn read_chain(&mut self) -> bool {
        let data = self.data.as_ref();
        let Some(start) = last_startxref(data) else {
            self.context.record(Diagnostic::new(Code::SectionMissing));
            return false;
        };
        // A chain whose newest section cannot be read is said by the walk.
        let Some((sections, whole)) = section::read_chain(data, start, &self.context) else {
            return false;
        };
        let mut table = Table::new(&self.context);
        section::apply(&sections, &mut table, &self.context);
        let revisions = revision::from_chain(data, &sections, whole, &self.context);
        self.table = table;
        self.trailer_offset = sections.last().map(|newest| newest.trailer_offset);
        self.revisions = revisions;
        let Some(root) = self.trailer().and_then(|trailer| trailer.reference(ROOT)) else {
            return false;
        };
        self.root = root;
        true
    }

    /// Whether the root is a catalogue with a page tree, read through the
    /// file's table, or where its entry is wrong through the repaired one,
    /// saying no choice: what the open then decides -- this table, or one
    /// rebuilt -- is said by the reads that follow, the repair's choices
    /// among them.
    fn has_page_tree(&self) -> bool {
        let read = |table| {
            self.load_from(table, self.root, 0, Object::read_indirect, 0, None)
                .map(|object| {
                    object
                        .and_then(Object::cast::<Dictionary<'_>>)
                        .is_some_and(|root| root.contains_key(PAGES))
                })
        };
        read(&self.table).unwrap_or_else(|_| read(self.repair()).unwrap_or(false))
    }

    /// Rebuilds the table by a scan, opens an encrypted document with
    /// `unlock`, and chooses the trailer and the root.
    fn rebuild(&mut self, unlock: Unlock<'_>) -> Result<(), Error> {
        self.context
            .record(Diagnostic::new(Code::CrossReferenceRebuilt));
        let scan = Scan::new(self.data.as_ref(), &self.context);
        self.context.budget().check().map_err(Error::Stopped)?;
        // The trailers the scan found decide the encryption, newest first,
        // read through the scan's direct objects alone: the repair may
        // choose another trailer, or none, but the objects were written
        // encrypted, and every object stream is decoded with the key.
        self.repaired = OnceLock::from(scan.direct_table(&self.context));
        self.rebuilt = true;
        self.unlock(&scan.trailers, unlock)?;
        let (table, contested) = self.repaired_table(&scan);
        self.repaired = OnceLock::from(table);
        if self.revisions.is_empty() {
            self.revisions = revision::from_markers(self.data.as_ref(), &self.context);
        }
        self.choose_trailer(&scan);
        let choices = self.repaired.get().map_or_else(HeldVec::unheld, |table| {
            scan.choices(table, &contested, &self.context)
        });
        repair::say_choices(&choices, |_| true, &self.context);
        Ok(())
    }

    /// The direct objects of the scan, and the readable members of its
    /// object streams, each chosen by the repair's rule; and the members
    /// that met an occurrence of their number, whose choice is said once
    /// the table is final.
    fn repaired_table(&self, scan: &Scan) -> (Table, HeldVec<ObjectIdentifier>) {
        let mut table = scan.direct_table(&self.context);
        let mut contested = HeldVec::new(self.context.budget());
        // The object streams are read through the direct objects alone.
        let mut direct = Self::empty(self.data.clone(), self.context.clone());
        direct.repaired = OnceLock::from(scan.direct_table(&self.context));
        direct.rebuilt = true;
        direct.security.clone_from(&self.security);
        // Each object stream is read once, at its chosen occurrence; an
        // identifier whose chosen occurrence is no stream adds no member,
        // and nor does a stream of a generation other than 0, which no
        // entry can name (section 7.5.7).
        let streams = scan
            .object_streams
            .iter()
            .filter(|identifier| identifier.generation == 0);
        for identifier in streams {
            let (Some(Entry::Uncompressed(offset)), Some(object_stream)) = (
                direct.entry(*identifier),
                direct.get::<Stream<'_>>(*identifier).and_then(|stream| {
                    ObjectStream::new(&stream, &self.context, &Watch::default())
                }),
            ) else {
                continue;
            };
            repair::merge_members(
                &mut table,
                identifier.number,
                offset,
                object_stream.readable(),
                &scan.object_streams,
                &mut contested,
                &self.context,
            );
        }
        (table, contested)
    }

    /// Chooses among the scan's trailers by the repair's rule, and says
    /// the choice with its offset: a trailer, or where none names a
    /// catalogue, a catalogue object.
    fn choose_trailer(&mut self, scan: &Scan) {
        let chosen = scan
            .trailers
            .iter()
            .rev()
            .find(|offset| {
                self.trailer_root(**offset)
                    .is_some_and(|(_, root)| has_page_tree(&root))
            })
            .or_else(|| {
                scan.trailers
                    .iter()
                    .rev()
                    .find(|offset| self.trailer_root(**offset).is_some())
            })
            .copied();
        if let Some(offset) = chosen
            && let Some((root, _)) = self.trailer_root(offset)
        {
            self.context.record(
                Diagnostic::new(Code::TrailerChosen)
                    .of(root)
                    .at(u64::try_from(offset).unwrap_or(u64::MAX)),
            );
            self.trailer_offset = Some(offset);
            self.root = root;
            return;
        }
        self.trailer_offset = None;
        // The latest catalogue in the file, at the occurrence it was found
        // at: where a later occurrence of its number took the number, the
        // catalogue takes it back, and the duplicates are said at it.
        let Some((catalogue, offset)) = scan
            .catalogues
            .iter()
            .rev()
            .find(|(identifier, offset)| self.dictionary_at(*identifier, *offset).is_some())
            .copied()
        else {
            return;
        };
        if let Some(table) = self.repaired.get_mut()
            && table.position(catalogue.number) != Some((offset, 0))
            && let Err(exhausted) =
                table.insert_at(catalogue, Entry::Uncompressed(offset), (offset, 0))
        {
            self.context.refused(exhausted);
            return;
        }
        self.context.record(
            Diagnostic::new(Code::CatalogueChosen)
                .of(catalogue)
                .at(u64::try_from(offset).unwrap_or(u64::MAX)),
        );
        self.root = catalogue;
    }

    /// The dictionary that is object `identifier` where its header stands
    /// at `offset`, read there whatever the table holds for its number.
    fn dictionary_at(&self, identifier: ObjectIdentifier, offset: usize) -> Option<Dictionary<'_>> {
        let mut reader = SyntaxReader::new_with(self.data.as_ref(), offset);
        // The scan found the catalogue at its header: the header is there.
        (ObjectIdentifier::read_header(&mut reader) == Some(identifier)).then_some(())?;
        reader.skip_white_spaces_and_comments();
        let origin = Origin::File {
            cross_reference: self,
            identifier: Some(identifier),
            object_stream_depth: 0,
            plain: false,
            watch: None,
        };
        Dictionary::read(&mut reader, origin)
    }

    fn trailer_root(&self, offset: usize) -> Option<(ObjectIdentifier, Dictionary<'_>)> {
        let root = self.trailer_at(offset)?.reference(ROOT)?;
        Some((root, self.get::<Dictionary<'_>>(root)?))
    }

    /// The object `identifier`, read as `T`; `None` when the file has no
    /// such object (said as [`Code::ReferenceUnresolved`]) or it is no `T`.
    pub fn get<'a, T: FromObject<'a>>(&'a self, identifier: ObjectIdentifier) -> Option<T> {
        let object = self.load(identifier, 0, Object::read_indirect, 0, None)?;
        self.origin_of(identifier).cast(object)
    }

    /// The file, inside object `identifier`: where a value read from it is
    /// said.
    fn origin_of(&self, identifier: ObjectIdentifier) -> Origin<'_> {
        Origin::File {
            cross_reference: self,
            identifier: Some(identifier),
            object_stream_depth: 0,
            plain: false,
            watch: None,
        }
    }

    /// The direct object that starts `within` bytes into object `identifier`'s
    /// body, read as `T`: a value inside an object, found again without
    /// reading the values before it.
    pub(crate) fn get_within<'a, T: FromObject<'a>>(
        &'a self,
        identifier: ObjectIdentifier,
        within: usize,
    ) -> Option<T> {
        let object = self.load(identifier, 0, Object::read, within, None)?;
        self.origin_of(identifier).cast(object)
    }

    /// The document catalogue's identifier.
    #[must_use]
    pub fn catalogue(&self) -> ObjectIdentifier {
        self.root
    }

    /// The document catalogue.
    pub(crate) fn catalogue_dictionary(&self) -> Option<Dictionary<'_>> {
        self.get(self.root)
    }

    /// The trailer in force: the newest revision's, or the one the repair
    /// chose.
    #[must_use]
    pub fn trailer(&self) -> Option<Dictionary<'_>> {
        self.trailer_at(self.trailer_offset?)
    }

    /// The trailer dictionary at `offset`.
    pub(crate) fn trailer_at(&self, offset: usize) -> Option<Dictionary<'_>> {
        let mut reader = SyntaxReader::new_with(self.data.as_ref(), offset);
        Dictionary::read(&mut reader, Origin::file(self))
    }

    /// The revisions of the file, oldest first.
    #[must_use]
    pub fn revisions(&self) -> &[Revision] {
        &self.revisions
    }

    /// Whether the table in force was rebuilt by the repair.
    #[must_use]
    pub fn is_repaired(&self) -> bool {
        self.rebuilt
    }

    /// The offset the file's last `startxref` names, as the file says it:
    /// the head of the chain of sections every reader walks, which an
    /// incremental update's `/Prev` names (section 7.5.6). In a linearised
    /// file it is the first-page section (Annex F), which no revision of
    /// [`revisions`](Self::revisions) is counted for.
    #[must_use]
    pub fn startxref(&self) -> Option<usize> {
        last_startxref(self.data())
    }

    /// How many objects the table in force holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.current().slots.len()
    }

    /// Whether the table in force holds no object.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Where the table in force says object `identifier` is.
    #[must_use]
    pub fn entry(&self, identifier: ObjectIdentifier) -> Option<Entry> {
        self.current().entry(identifier)
    }

    /// The identifiers of the table in force, in their order: a list
    /// made for the caller.
    #[must_use]
    pub fn identifiers(&self) -> Vec<ObjectIdentifier> {
        self.current().identifiers()
    }

    /// The identifiers of the table in force, in no particular order,
    /// without a list.
    pub(crate) fn each_identifier(&self) -> impl Iterator<Item = ObjectIdentifier> + '_ {
        self.current().each_identifier()
    }

    /// The document's context.
    #[must_use]
    pub fn context(&self) -> &Context {
        &self.context
    }

    /// The file's bytes.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.data.as_ref()
    }

    /// The table in force, fixed when the document was opened.
    fn current(&self) -> &Table {
        if self.rebuilt {
            self.repaired.get().unwrap_or(&self.table)
        } else {
            &self.table
        }
    }

    /// Object `id` read by `read`, `within` bytes into its body (0: the
    /// object itself): through the table, and through the repair where the
    /// table has no readable entry; every failure said, and each stop of
    /// the budget noted in `watch` as well.
    pub(crate) fn load<'a>(
        &'a self,
        identifier: ObjectIdentifier,
        object_stream_depth: u8,
        read: ReadObject<'a>,
        within: usize,
        watch: Option<&'a Watch>,
    ) -> Option<Object<'a>> {
        // One work unit per object: a document that makes the syntax load
        // objects without end runs out of work, and a stale request stops
        // here.
        if let Err(stop) = self.context.budget().spend(1) {
            self.stopped(stop, identifier, watch);
            return None;
        }
        // Ordering: Acquire -- pairs with the Release stores of `unlock`: the
        // flag read is the decision's own state, never an older one.
        if self.deciding.load(Ordering::Acquire) {
            let table = self.current();
            return match table.entry(identifier) {
                Some(Entry::Uncompressed(_)) => self
                    .load_from(table, identifier, object_stream_depth, read, within, watch)
                    .ok()
                    .flatten(),
                Some(Entry::Compressed { .. }) | None => None,
            };
        }
        if !self.rebuilt {
            match self.load_from(
                &self.table,
                identifier,
                object_stream_depth,
                read,
                within,
                watch,
            ) {
                Ok(Some(object)) => return Some(object),
                Ok(None) => {
                    if self.table.entry(identifier).is_none() {
                        self.context
                            .record(Diagnostic::new(Code::ReferenceUnresolved).of(identifier));
                    }
                    return None;
                }
                Err(WrongEntry(wrong)) => {
                    self.context
                        .record(Diagnostic::new(Code::EntryOffsetWrong).of(wrong));
                }
            }
        }
        let repaired = self.repair();
        if !self.rebuilt
            && let Some(choices) = self.choices.get()
        {
            repair::say_choices(choices, |number| number == identifier.number, &self.context);
        }
        if let Ok(Some(object)) = self.load_from(
            repaired,
            identifier,
            object_stream_depth,
            read,
            within,
            watch,
        ) {
            return Some(object);
        }
        if repaired.entry(identifier).is_none() {
            self.context
                .record(Diagnostic::new(Code::ReferenceUnresolved).of(identifier));
        }
        None
    }

    /// Says that the budget stopped the reading of object `identifier`, and notes
    /// it in `watch`.
    fn stopped(&self, stop: Stop, identifier: ObjectIdentifier, watch: Option<&Watch>) {
        self.context.stopped(stop, Some(identifier));
        Watch::note_in(watch);
    }

    fn repair(&self) -> &Table {
        self.repaired.get_or_init(|| {
            self.context
                .record(Diagnostic::new(Code::CrossReferenceRebuilt));
            let scan = Scan::new(self.data.as_ref(), &self.context);
            let (table, contested) = self.repaired_table(&scan);
            // Said as the table answers: the file's table answers for
            // every number whose entry it proves right.
            // This closure runs once, so that the choices are set once.
            let _ = self
                .choices
                .set(scan.choices(&table, &contested, &self.context));
            table
        })
    }

    fn load_from<'a>(
        &'a self,
        table: &'a Table,
        identifier: ObjectIdentifier,
        object_stream_depth: u8,
        read: ReadObject<'a>,
        within: usize,
        watch: Option<&'a Watch>,
    ) -> Result<Option<Object<'a>>, WrongEntry> {
        let Some(entry) = table.entry(identifier) else {
            return Ok(None);
        };
        let origin = Origin::File {
            cross_reference: self,
            identifier: Some(identifier),
            object_stream_depth,
            plain: matches!(entry, Entry::Compressed { .. }),
            watch,
        };
        match entry {
            Entry::Uncompressed(offset) => {
                let mut reader = SyntaxReader::new_with(self.data.as_ref(), offset);
                // Some writers point at the end of line before the object.
                reader.skip_white_spaces_and_comments();
                if ObjectIdentifier::read_header(&mut reader) != Some(identifier) {
                    return Err(WrongEntry(identifier));
                }
                reader.skip_white_spaces_and_comments();
                reader.jump(reader.offset().saturating_add(within));
                Ok(read(&mut reader, origin))
            }
            Entry::Compressed { stream, member } => {
                let Some(object_stream) =
                    self.object_stream(table, stream, object_stream_depth, watch)?
                else {
                    return Ok(None);
                };
                if object_stream.number(member) != Some(identifier.number) {
                    return Err(WrongEntry(identifier));
                }
                Ok(object_stream.get(member, origin, within))
            }
        }
    }

    /// Object stream `number` of `table`, read once and kept; where the
    /// budget stops its reading, nothing is kept, so that the next read
    /// tries again, and the stop is noted in `watch`.
    fn object_stream<'a>(
        &'a self,
        table: &'a Table,
        number: u32,
        depth: u8,
        watch: Option<&Watch>,
    ) -> Result<Option<&'a ObjectStream>, WrongEntry> {
        let Some(cached) = table.object_streams.get(&number) else {
            return Ok(None);
        };
        if cached.get().is_none() {
            let identifier = ObjectIdentifier::new(number, 0);
            if depth >= MOST_OBJECT_STREAM_DEPTH {
                self.context
                    .record(Diagnostic::new(Code::ObjectStreamCycle).of(identifier));
                return Ok(None);
            }
            let Some(Entry::Uncompressed(offset)) = table.entry(identifier) else {
                self.context
                    .record(Diagnostic::new(Code::ObjectStreamBroken).of(identifier));
                return Ok(None);
            };
            // The store's entry is the stream at this occurrence: the
            // repaired table may choose another.
            let key = Key {
                kind: EntryKind::Object,
                object: u64::from(number),
                part: u64::try_from(offset).unwrap_or(u64::MAX),
            };
            let stored = self.context.store().get::<ObjectStream>(&key);
            let stored = if stored.is_some() {
                stored
            } else {
                // The stream is an object loaded as any other: a work
                // unit.
                if let Err(stop) = self.context.budget().spend(1) {
                    self.stopped(stop, identifier, watch);
                    return Ok(None);
                }
                // Not in `get_or_init`: reading the stream may come back
                // here. Its own reading's stops are watched apart, so that
                // a stream the budget stopped is never kept as none.
                let own = Watch::default();
                let stream = self
                    .load_from(
                        table,
                        identifier,
                        depth + 1,
                        Object::read_indirect,
                        0,
                        Some(&own),
                    )?
                    .and_then(Object::cast::<Stream<'_>>);
                if stream.is_none() && !own.stopped() {
                    // The entry names an object that is no stream.
                    self.context
                        .record(Diagnostic::new(Code::ObjectStreamBroken).of(identifier));
                }
                let read =
                    stream.and_then(|stream| ObjectStream::new(&stream, &self.context, &own));
                if own.stopped() {
                    Watch::note_in(watch);
                    return Ok(None);
                }
                read.map(|object_stream| self.context.store().adopt(key, object_stream))
            };
            let _ = cached.set(stored);
        }
        Ok(cached.get().and_then(Option::as_deref).map(|held| &**held))
    }

    /// The bytes of the object streams that the objects read since the
    /// last [`Self::release`] borrow, as allocated: what the reader keeps
    /// in memory by holding them, every byte of it held of the budget
    /// until the release.
    #[must_use]
    pub fn borrowed(&self) -> u64 {
        // A stream both tables read from the store is counted once.
        let repaired = self.repaired.get();
        let theirs = repaired.map_or(0, |repaired| repaired.borrowed_beside(None));
        self.table.borrowed_beside(repaired).saturating_add(theirs)
    }

    /// Lets go of the object streams the objects read so far borrow: the
    /// store keeps them, to be evicted under the budget's pressure from
    /// then on, and a stream read again comes from the store, or is
    /// decoded again. A reader calls it between requests, when no object
    /// of the document is held (`&mut` proves it), so that the store may
    /// give their bytes back.
    pub fn release(&mut self) {
        let repaired = self.repaired.get_mut();
        for table in std::iter::once(&mut self.table).chain(repaired) {
            table.release();
        }
    }
}

/// Whether a catalogue's `/Pages` is a page tree's root.
fn has_page_tree(root: &Dictionary<'_>) -> bool {
    root.get::<Dictionary<'_>>(PAGES).is_some_and(|pages| {
        pages.get::<Name<'_>>(TYPE).as_deref() == Some(PAGES) || pages.contains_key(KIDS)
    })
}

/// The offset the last `startxref` names.
fn last_startxref(data: &[u8]) -> Option<usize> {
    let at = last_occurrence(data, b"startxref")?;
    let mut reader = SyntaxReader::new_with(data, at);
    reader.forward_tag(b"startxref")?;
    reader.skip_white_spaces_and_comments();
    reader.read_integer()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Weak};

    use atomos_budget::{Budget, Limits as BudgetLimits, Reservation, Resource, Stored};
    use proptest::prelude::*;

    use crate::context::{Context, Limits};
    use crate::cross_reference::{CrossReference, ObjectStream, Table};
    use crate::data::Bytes;
    use crate::diagnostic::Code;
    use crate::encryption::Unlock;
    use crate::object::{ObjectIdentifier, String};

    /// Verifies: REQ-PDF-9. Technique: fault injection (a table whose
    /// compressed entry has lost its stream's slot, which `Table::insert_at`
    /// never makes). Oracle: invariant (the member is no object; nothing
    /// panics).
    #[test]
    fn a_member_of_a_stream_without_a_slot_is_no_object() {
        let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
        let cross_reference = CrossReference::empty(Bytes::from(Vec::new()), context);
        assert!(matches!(
            cross_reference.object_stream(&Table::new(cross_reference.context()), 5, 0, None),
            Ok(None)
        ));
    }

    /// The object number of the one member of the `index`th object stream.
    fn member(index: usize) -> ObjectIdentifier {
        ObjectIdentifier::new(100 + u32::try_from(index).unwrap_or(0), 0)
    }

    /// A file of a page and, for each of `sizes`, an object stream whose
    /// one member is a string of that many bytes, without cross-reference
    /// data: the repair finds them.
    fn object_streams(sizes: &[usize]) -> Vec<u8> {
        let mut bytes = b"%PDF-1.5\n".to_vec();
        for (number, body) in [
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
            (3, "<< /Type /Page /Parent 2 0 R >>"),
        ] {
            bytes.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
        }
        for (index, size) in sizes.iter().enumerate() {
            let header = format!("{} 0 ", member(index).number);
            let data = format!("{header}({})", "a".repeat(*size));
            bytes.extend_from_slice(
                format!(
                    "{} 0 obj\n<< /Type /ObjStm /N 1 /First {} /Length {} >>\nstream\n{data}\nendstream\nendobj\n",
                    10 + index,
                    header.len(),
                    data.len()
                )
                .as_bytes(),
            );
        }
        bytes.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
        bytes
    }

    /// Every object stream that has been in a table of `cross_reference`, kept by a
    /// weak handle: whether it is still in memory, whoever holds it.
    #[derive(Default)]
    struct Seen(Vec<Weak<Stored<ObjectStream>>>);

    impl Seen {
        /// Notes the streams `cross_reference`'s tables hold now.
        fn note(&mut self, cross_reference: &CrossReference) {
            let tables =
                std::iter::once(&cross_reference.table).chain(cross_reference.repaired.get());
            for table in tables {
                for number in table.object_streams.keys() {
                    if let Some(held) = table.object_stream_read(*number)
                        && !self.0.iter().any(|seen| seen.as_ptr() == Arc::as_ptr(held))
                    {
                        self.0.push(Arc::downgrade(held));
                    }
                }
            }
        }

        /// The bytes of the streams still in memory, as allocated: the
        /// measurement, made apart from every reservation.
        fn in_memory(&self) -> u64 {
            self.0
                .iter()
                .filter_map(Weak::upgrade)
                .map(|held| held.allocated())
                .sum()
        }

        /// Whether each stream still in memory holds of the budget exactly
        /// what it allocated, its members' list with its data: what the
        /// store counts of the entry is the whole of it.
        fn held_whole(&self) -> bool {
            self.0
                .iter()
                .filter_map(Weak::upgrade)
                .all(|held| held.bytes() == held.allocated())
        }
    }

    /// The bytes of the budget a test's file is opened under.
    const WHOLE: u64 = 1 << 20;

    /// `sizes` opened under a budget of [`WHOLE`] bytes, all but `spare` of
    /// what opening leaves then held by a reservation beside: what the
    /// reads may draw. The budget, the reservation, and what opening
    /// keeps.
    fn opened(sizes: &[usize], spare: u64) -> (CrossReference, Budget, Reservation, u64) {
        let budget = Budget::new(BudgetLimits {
            bytes: WHOLE,
            work: u64::MAX,
        });
        let cross_reference = CrossReference::new(
            Bytes::from(object_streams(sizes)),
            Context::new(budget.clone(), Limits::DEFAULT),
            Unlock::Empty,
        )
        .expect("a file");
        // Opening keeps nothing of the object streams the repair read.
        assert_eq!(
            (
                cross_reference.borrowed(),
                cross_reference.context().store().len()
            ),
            (0, 0)
        );
        let base = budget.drawn(Resource::Bytes);
        let beside = budget.reserve(WHOLE - base - spare).expect("the room left");
        (cross_reference, budget, beside, base)
    }

    /// The length of the string that is the `index`th stream's member.
    fn length(cross_reference: &CrossReference, index: usize) -> Option<usize> {
        cross_reference
            .get::<String<'_>>(member(index))
            .map(|string| string.as_bytes().len())
    }

    /// Verifies: REQ-PDF-5, REQ-PDF-9. Technique: state transition (two
    /// object streams that do not fit the budget together, read in one
    /// request, then each in a request of its own). Oracle: specification
    /// of REQ-PDF-5, by a measurement made apart from the budget (every
    /// stream in memory, found by a weak handle and counted as allocated,
    /// is held of the budget: before this was mended, the store evicted the
    /// first stream for the second while the request still borrowed it, and
    /// both were in memory beside a budget that counted one).
    #[test]
    fn the_object_streams_in_memory_are_never_more_than_the_budget_holds() {
        let (mut cross_reference, budget, beside, base) = opened(&[4000, 4001], 6000);
        let mut seen = Seen::default();
        // What the reads draw: never past the room, and every stream in
        // memory within it.
        let held_within = |cross_reference: &CrossReference, seen: &mut Seen| {
            seen.note(cross_reference);
            let drawn = budget.drawn(Resource::Bytes) - beside.bytes() - base;
            assert!(drawn <= 6000);
            assert!(
                seen.in_memory() <= drawn,
                "{} in memory, {drawn} drawn",
                seen.in_memory()
            );
            assert!(cross_reference.borrowed() <= seen.in_memory());
            assert!(seen.held_whole());
        };
        assert_eq!(length(&cross_reference, 0), Some(4000));
        held_within(&cross_reference, &mut seen);
        assert_eq!(
            length(&cross_reference, 1),
            None,
            "the first still borrowed"
        );
        assert!(
            cross_reference
                .context()
                .diagnostics()
                .kept()
                .iter()
                .any(|diagnostic| diagnostic.code == Code::BudgetExhausted)
        );
        held_within(&cross_reference, &mut seen);
        assert_eq!(seen.0.len(), 1);
        cross_reference.release();
        assert_eq!(cross_reference.borrowed(), 0);
        assert_eq!(
            length(&cross_reference, 1),
            Some(4001),
            "the first evicted once let go"
        );
        held_within(&cross_reference, &mut seen);
        assert_eq!(
            seen.0
                .iter()
                .filter(|seen| seen.upgrade().is_some())
                .count(),
            1
        );
        cross_reference.release();
        assert_eq!(length(&cross_reference, 0), Some(4000), "decoded again");
        held_within(&cross_reference, &mut seen);
        drop((cross_reference, beside));
        assert_eq!(seen.in_memory(), 0);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// One step of a reader in the property: a member read, or a release
    /// between requests.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Read(usize),
        Release,
    }

    fn step(streams: usize) -> impl Strategy<Value = Step> {
        prop_oneof![
            3 => (0..streams).prop_map(Step::Read),
            1 => Just(Step::Release),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PDF-5, REQ-PDF-16. Technique: property-based
        /// (invariant over random orders of use: object streams of random
        /// sizes, read and released in any order under a budget of any
        /// room). Oracle: specification of REQ-PDF-5, by a measurement
        /// made apart from the budget (the bytes of every stream still in
        /// memory, counted as allocated, are held of the room the reads
        /// have, which they never draw past, each stream's whole held by
        /// its entry; a member read is the string its stream holds; every
        /// byte comes back).
        #[test]
        fn the_bytes_in_memory_never_pass_the_budget_whatever_the_order_of_use(
            sizes in proptest::collection::vec(1..3000_usize, 1..5),
            spare in 0..9000_u64,
            steps in proptest::collection::vec(step(4), 0..24),
        ) {
            let (mut cross_reference, budget, beside, base) = opened(&sizes, spare);
            let mut seen = Seen::default();
            for step in steps {
                match step {
                    Step::Read(index) if index < sizes.len() => {
                        if let Some(read) = length(&cross_reference, index) {
                            prop_assert_eq!(read, sizes[index]);
                        }
                    }
                    Step::Read(_) => {}
                    Step::Release => cross_reference.release(),
                }
                seen.note(&cross_reference);
                let drawn = budget.drawn(Resource::Bytes) - beside.bytes() - base;
                prop_assert!(drawn <= spare);
                prop_assert!(seen.in_memory() <= drawn, "{} in memory, {} drawn", seen.in_memory(), drawn);
                prop_assert!(cross_reference.borrowed() <= seen.in_memory());
                prop_assert!(seen.held_whole());
            }
            drop((cross_reference, beside));
            prop_assert_eq!(seen.in_memory(), 0);
            prop_assert_eq!(budget.drawn(Resource::Bytes), 0);
        }
    }
}
