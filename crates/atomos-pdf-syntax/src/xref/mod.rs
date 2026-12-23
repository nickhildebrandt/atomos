// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `xref` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the revisions, the diagnostics, the budget and the refusal of encryption
// are atomos's own.

//! A file's cross-reference data (ISO 32000-2 section 7.5): where each object is,
//! the trailer, the revisions, and the one repair when the data is wrong.
//!
//! The data is read from the chain of sections `startxref` starts. When
//! the chain cannot be read, or when an entry turns out not to hold the
//! object it names, the repair rebuilds the table by a scan of
//! the file, once per document, and says so.
//!
//! Objects are read lazily and borrow the file's bytes. An object stream's
//! decoded data is an entry of the document's one store, holding its bytes
//! of the budget, and evicted under the budget's pressure as any other
//! entry. The objects read from it borrow it, so the cross-reference data
//! keeps each object stream it read until [`XRef::release`]: that takes
//! `&mut`, so no object borrows any longer, and a stream the store evicted
//! meanwhile is gone then, to be decoded again when it is next read.
//!
//! Linearization (Annex F) is not read: a local file's page tree reaches
//! the first page as fast, and the hint tables go stale with the first
//! incremental update. A linearized file reads as any other; its
//! linearization dictionary is an ordinary object.

pub(crate) mod repair;
mod revision;
pub(crate) mod section;

use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use atomos_budget::{EntryKind, Exhausted, Key, Reservation, Stop};

use crate::context::Context;
use crate::data::Bytes;
use crate::diagnostic::{Code, Diagnostic};
use crate::error::{Error, SecurityHandler};
use crate::held::{HeldVec, Tally};
use crate::object::keys::{ENCRYPT, FILTER, FIRST, KIDS, N, PAGES, ROOT, TYPE};
use crate::object::{Dict, FromObject, Name, Object, ObjectIdentifier, Origin, Stream};
use crate::reader::Reader;
use crate::scan::findr_needle;
use repair::{Position, Scan};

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
    // handed it out or `None` where it could not be read.
    object_streams: HashMap<u32, OnceLock<Option<Arc<ObjectStream>>>>,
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
                size_of::<(u32, OnceLock<Option<Arc<ObjectStream>>>)>(),
            ),
        }
    }

    /// Places `id` at `entry`, as a section of cross-reference data names
    /// it.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] as [`Self::insert_at`] refuses.
    pub(crate) fn insert(&mut self, id: ObjectIdentifier, entry: Entry) -> Result<(), Exhausted> {
        self.insert_at(id, entry, (0, 0))
    }

    /// Places `id` at `entry`, found by the repair at `position` of the
    /// file, in place of whatever the table held for its number.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the bytes of a new object;
    /// the table is left as it was.
    pub(crate) fn insert_at(
        &mut self,
        id: ObjectIdentifier,
        entry: Entry,
        position: Position,
    ) -> Result<(), Exhausted> {
        if !self.slots.contains_key(&id.number) {
            self.slots_room.admit(self.slots.len())?;
        }
        if let Entry::Compressed { stream, .. } = entry
            && !self.object_streams.contains_key(&stream)
        {
            self.object_streams_room.admit(self.object_streams.len())?;
            self.object_streams.insert(stream, OnceLock::new());
        }
        self.slots.insert(
            id.number,
            Slot {
                generation: id.generation,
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

    /// Leaves `number` without an object, as a free entry does.
    pub(crate) fn free(&mut self, number: u32) {
        self.slots.remove(&number);
    }

    /// Where the repair found the object numbered `number` in the file, if
    /// this table holds one.
    pub(crate) fn position(&self, number: u32) -> Option<Position> {
        self.slots.get(&number).map(|slot| slot.position)
    }

    fn entry(&self, id: ObjectIdentifier) -> Option<Entry> {
        self.slots
            .get(&id.number)
            .filter(|slot| slot.generation == id.generation)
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

/// An object stream's decoded data and its members' places.
#[derive(Debug)]
pub(crate) struct ObjectStream {
    data: Vec<u8>,
    members: HeldVec<(u32, Option<Range<usize>>)>,
    /// What the decode reserved for `data`, until the store adopts it.
    reservation: Reservation,
}

impl ObjectStream {
    /// The object stream `stream` decoded and its header read; none where
    /// the budget stopped the decode, so that what the budget cut is
    /// never kept as the stream.
    fn new(stream: &Stream<'_>, context: &Context) -> Option<Self> {
        let object = stream.dict().obj_id();
        let decoded = stream.decode(context, None);
        if decoded.is_exhausted() {
            return None;
        }
        let (data, reservation) = decoded.into_parts();
        let members = read_members(stream.dict(), &data, context).unwrap_or_else(|| {
            context.record(Diagnostic {
                code: Code::ObjectStreamBroken,
                offset: None,
                object,
            });
            HeldVec::new(context.budget())
        });
        Some(Self {
            data,
            members,
            reservation,
        })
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
        Object::read(&mut Reader::new_with(self.data.get(range)?, within), origin)
    }
}

/// The members of an object stream (section 7.5.7): pairs of an object number
/// and an offset before `/First`, offsets strictly increasing; their bytes
/// held, and where the budget refuses them, the members before.
fn read_members(
    dict: &Dict<'_>,
    data: &[u8],
    context: &Context,
) -> Option<HeldVec<(u32, Option<Range<usize>>)>> {
    let count = dict.get::<usize>(N)?;
    let first = dict.get::<usize>(FIRST)?;
    let mut reader = Reader::new(data.get(..first)?);
    let mut members = HeldVec::new(context.budget());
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
            break;
        }
    }
    let mut end = data.len();
    for (_, member) in members.iter_mut().rev() {
        if let Some(range) = member.take() {
            let mut reader = Reader::new(data.get(range.start..end)?);
            reader.skip_white_spaces_and_comments();
            if !reader.at_end() {
                *member = Some(range.start + reader.offset()..end);
            }
            end = range.start;
        }
    }
    Some(members)
}

/// How an object is read where its entry places it: as any object, or
/// as a direct object only (no stream).
pub(crate) type ReadObject<'a> = fn(&mut Reader<'a>, Origin<'a>) -> Option<Object<'a>>;

/// An entry that does not hold the object it names.
struct WrongEntry;

/// The most object streams one object's loading passes through: an object
/// stream's dictionary may refer to an object in another.
const MOST_OBJECT_STREAM_DEPTH: u8 = 32;

/// A file's cross-reference data.
pub struct XRef {
    data: Bytes,
    context: Context,
    table: Table,
    /// Built from a scan once an entry of `table` turns out to be wrong.
    repaired: OnceLock<Table>,
    trailer_offset: Option<usize>,
    root: ObjectIdentifier,
    revisions: Vec<Revision>,
}

impl std::fmt::Debug for XRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XRef")
            .field("objects", &self.len())
            .field("root", &self.root)
            .field("revisions", &self.revisions)
            .finish_non_exhaustive()
    }
}

impl XRef {
    /// Reads the cross-reference data of `data`, repairing it when it
    /// cannot be read.
    pub(crate) fn new(data: Bytes, context: Context) -> Result<Self, Error> {
        let mut xref = Self::empty(data, context);
        if !xref.read_chain() {
            xref.rebuild()?;
        }
        xref.context.budget().check().map_err(Error::Stopped)?;
        xref.refuse_encryption()?;
        if xref
            .root_dict()
            .is_none_or(|root| !root.contains_key(PAGES))
            && !xref.is_repaired()
        {
            xref.rebuild()?;
            xref.refuse_encryption()?;
        }
        if xref.root_dict().is_none() {
            // A structure the budget left unread is refused by the budget.
            return Err(xref
                .context
                .first_refusal()
                .map_or(Error::NoCatalogue, |exhausted| {
                    Error::Stopped(Stop::Exhausted(exhausted))
                }));
        }
        Ok(xref)
    }

    fn empty(data: Bytes, context: Context) -> Self {
        Self {
            table: Table::new(&context),
            data,
            context,
            repaired: OnceLock::new(),
            trailer_offset: None,
            root: ObjectIdentifier::new(0, 0),
            revisions: Vec::new(),
        }
    }

    /// Reads the chain `startxref` starts; whether it held a trailer with a
    /// `/Root`.
    fn read_chain(&mut self) -> bool {
        let data = self.data.as_ref();
        let Some(start) = last_startxref(data) else {
            self.context.record(Diagnostic::new(Code::StartMissing));
            return false;
        };
        let Some((sections, whole)) = section::read_chain(data, start, &self.context) else {
            self.context
                .record(Diagnostic::new(Code::StartMissing).at(start as u64));
            return false;
        };
        let mut table = Table::new(&self.context);
        section::apply(&sections, &mut table, &self.context);
        let revisions = revision::from_chain(data, &sections, whole, &self.context);
        self.table = table;
        self.trailer_offset = sections.last().map(|newest| newest.trailer_offset);
        self.revisions = revisions;
        let Some(root) = self.trailer().and_then(|trailer| trailer.get_ref(ROOT)) else {
            return false;
        };
        self.root = root.into();
        true
    }

    /// Rebuilds the table by a scan, and chooses the trailer and the root.
    fn rebuild(&mut self) -> Result<(), Error> {
        self.context
            .record(Diagnostic::new(Code::CrossReferenceRebuilt));
        let scan = Scan::new(self.data.as_ref(), &self.context);
        self.context.budget().check().map_err(Error::Stopped)?;
        let table = self.repaired_table(&scan);
        self.repaired = OnceLock::from(table);
        // Any trailer the scan found that names `/Encrypt` refuses the
        // document, the latest first: the repair may choose another
        // trailer, or none, but the objects were written encrypted.
        if let Some(handler) = scan
            .trailers
            .iter()
            .rev()
            .find_map(|offset| encryption(&self.trailer_at(*offset)?))
        {
            return Err(Error::Encrypted(handler));
        }
        if self.revisions.is_empty() {
            self.revisions = revision::from_markers(self.data.as_ref(), &self.context);
        }
        self.choose_trailer(&scan);
        Ok(())
    }

    /// The direct objects of the scan, and the readable members of its
    /// object streams, each chosen by the repair's rule.
    fn repaired_table(&self, scan: &Scan) -> Table {
        let mut table = scan.direct_table(&self.context);
        // The object streams are read through the direct objects alone.
        let mut direct = Self::empty(self.data.clone(), self.context.clone());
        direct.repaired = OnceLock::from(scan.direct_table(&self.context));
        // Each object stream is read once, at its chosen occurrence; an
        // identifier whose chosen occurrence is no stream adds no member,
        // and nor does a stream of a generation other than 0, which no
        // entry can name (section 7.5.7).
        let streams = scan.object_streams.iter().filter(|id| id.generation == 0);
        for id in streams {
            let (Some(Entry::Uncompressed(offset)), Some(object_stream)) = (
                direct.entry(*id),
                direct
                    .get::<Stream<'_>>(*id)
                    .and_then(|stream| ObjectStream::new(&stream, &self.context)),
            ) else {
                continue;
            };
            repair::merge_members(
                &mut table,
                id.number,
                offset,
                object_stream.readable(),
                &scan.object_streams,
                &self.context,
            );
        }
        table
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
        if let Some(catalogue) = scan
            .catalogues
            .iter()
            .rev()
            .find(|id| self.get::<Dict<'_>>(**id).is_some())
        {
            self.context.record(Diagnostic {
                code: Code::CatalogueChosen,
                offset: self.found_at(*catalogue),
                object: Some(*catalogue),
            });
            self.root = *catalogue;
        }
    }

    /// Where the repair found `id` in the file: the object's own offset,
    /// or its object stream's.
    fn found_at(&self, id: ObjectIdentifier) -> Option<u64> {
        let (offset, _) = self.current().position(id.number)?;
        u64::try_from(offset).ok()
    }

    fn trailer_root(&self, offset: usize) -> Option<(ObjectIdentifier, Dict<'_>)> {
        let root: ObjectIdentifier = self.trailer_at(offset)?.get_ref(ROOT)?.into();
        Some((root, self.get::<Dict<'_>>(root)?))
    }

    /// Refuses a document whose trailer in force has an `/Encrypt`
    /// dictionary.
    fn refuse_encryption(&self) -> Result<(), Error> {
        match self.trailer().as_ref().and_then(encryption) {
            Some(handler) => Err(Error::Encrypted(handler)),
            None => Ok(()),
        }
    }

    /// The object `id`, read as `T`; `None` when the file has no such
    /// object (said as [`Code::ReferenceUnresolved`]) or it is no `T`.
    pub fn get<'a, T: FromObject<'a>>(&'a self, id: ObjectIdentifier) -> Option<T> {
        self.load(id, 0, Object::read_indirect, 0)?.cast()
    }

    /// The direct object that starts `within` bytes into object `id`'s
    /// body, read as `T`: a value inside an object, found again without
    /// reading the values before it.
    pub(crate) fn get_within<'a, T: FromObject<'a>>(
        &'a self,
        id: ObjectIdentifier,
        within: usize,
    ) -> Option<T> {
        self.load(id, 0, Object::read, within)?.cast()
    }

    /// The document catalogue's identifier.
    #[must_use]
    pub fn root_id(&self) -> ObjectIdentifier {
        self.root
    }

    /// The document catalogue.
    pub(crate) fn root_dict(&self) -> Option<Dict<'_>> {
        self.get(self.root)
    }

    /// The trailer in force: the newest revision's, or the one the repair
    /// chose.
    #[must_use]
    pub fn trailer(&self) -> Option<Dict<'_>> {
        self.trailer_at(self.trailer_offset?)
    }

    /// The trailer dictionary at `offset`.
    pub(crate) fn trailer_at(&self, offset: usize) -> Option<Dict<'_>> {
        let mut reader = Reader::new_with(self.data.as_ref(), offset);
        Dict::read(&mut reader, Origin::file(self))
    }

    /// The revisions of the file, oldest first.
    #[must_use]
    pub fn revisions(&self) -> &[Revision] {
        &self.revisions
    }

    /// Whether the table in force was rebuilt by the repair.
    #[must_use]
    pub fn is_repaired(&self) -> bool {
        self.repaired.get().is_some()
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

    /// Where the table in force says object `id` is.
    #[must_use]
    pub fn entry(&self, id: ObjectIdentifier) -> Option<Entry> {
        self.current().entry(id)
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

    fn current(&self) -> &Table {
        self.repaired.get().unwrap_or(&self.table)
    }

    /// Object `id` read by `read`, `within` bytes into its body (0: the
    /// object itself): through the table, and through the repair where the
    /// table has no readable entry; every failure said.
    pub(crate) fn load<'a>(
        &'a self,
        id: ObjectIdentifier,
        object_stream_depth: u8,
        read: ReadObject<'a>,
        within: usize,
    ) -> Option<Object<'a>> {
        // One work unit per object: a document that makes the syntax load
        // objects without end runs out of work, and a stale request stops
        // here.
        if let Err(stop) = self.context.budget().spend(1) {
            self.context.stopped(stop, Some(id));
            return None;
        }
        if self.repaired.get().is_none() {
            match self.load_from(&self.table, id, object_stream_depth, read, within) {
                Ok(Some(object)) => return Some(object),
                Ok(None) => {
                    if self.table.entry(id).is_none() {
                        self.context
                            .record(Diagnostic::new(Code::ReferenceUnresolved).of(id));
                    }
                    return None;
                }
                Err(WrongEntry) => {
                    self.context
                        .record(Diagnostic::new(Code::EntryOffsetWrong).of(id));
                }
            }
        }
        let repaired = self.repair();
        if let Ok(Some(object)) = self.load_from(repaired, id, object_stream_depth, read, within) {
            return Some(object);
        }
        if repaired.entry(id).is_none() {
            self.context
                .record(Diagnostic::new(Code::ReferenceUnresolved).of(id));
        }
        None
    }

    fn repair(&self) -> &Table {
        self.repaired.get_or_init(|| {
            self.context
                .record(Diagnostic::new(Code::CrossReferenceRebuilt));
            let scan = Scan::new(self.data.as_ref(), &self.context);
            self.repaired_table(&scan)
        })
    }

    fn load_from<'a>(
        &'a self,
        table: &'a Table,
        id: ObjectIdentifier,
        object_stream_depth: u8,
        read: ReadObject<'a>,
        within: usize,
    ) -> Result<Option<Object<'a>>, WrongEntry> {
        let Some(entry) = table.entry(id) else {
            return Ok(None);
        };
        let origin = Origin::File {
            xref: self,
            id: Some(id),
            object_stream_depth,
        };
        match entry {
            Entry::Uncompressed(offset) => {
                let mut reader = Reader::new_with(self.data.as_ref(), offset);
                // Some writers point at the end of line before the object.
                reader.skip_white_spaces_and_comments();
                if ObjectIdentifier::read_header(&mut reader) != Some(id) {
                    return Err(WrongEntry);
                }
                reader.skip_white_spaces_and_comments();
                reader.jump(reader.offset().saturating_add(within));
                Ok(read(&mut reader, origin))
            }
            Entry::Compressed { stream, member } => {
                let Some(object_stream) = self.object_stream(table, stream, object_stream_depth)?
                else {
                    return Ok(None);
                };
                if object_stream.number(member) != Some(id.number) {
                    return Err(WrongEntry);
                }
                Ok(object_stream.get(member, origin, within))
            }
        }
    }

    fn object_stream<'a>(
        &'a self,
        table: &'a Table,
        number: u32,
        depth: u8,
    ) -> Result<Option<&'a ObjectStream>, WrongEntry> {
        let Some(cached) = table.object_streams.get(&number) else {
            return Ok(None);
        };
        if cached.get().is_none() {
            let id = ObjectIdentifier::new(number, 0);
            if depth >= MOST_OBJECT_STREAM_DEPTH {
                self.context
                    .record(Diagnostic::new(Code::ObjectStreamCycle).of(id));
                return Ok(None);
            }
            let Some(Entry::Uncompressed(offset)) = table.entry(id) else {
                self.context
                    .record(Diagnostic::new(Code::ObjectStreamBroken).of(id));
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
                    self.context.stopped(stop, Some(id));
                    return Ok(None);
                }
                // Not in `get_or_init`: reading the stream may come back
                // here.
                let stream = self
                    .load_from(table, id, depth + 1, Object::read_indirect, 0)?
                    .and_then(Object::cast::<Stream<'_>>);
                match stream.map(|stream| ObjectStream::new(&stream, &self.context)) {
                    // The budget stopped the decode: nothing is kept, and
                    // the next read tries again.
                    Some(None) => return Ok(None),
                    Some(Some(object_stream)) => Some(self.store(key, object_stream)),
                    None => None,
                }
            };
            let _ = cached.set(stored);
        }
        Ok(cached.get().and_then(Option::as_deref))
    }

    /// `object_stream` made an entry of the store under `key`, the bytes
    /// its decode reserved now the entry's.
    fn store(&self, key: Key, mut object_stream: ObjectStream) -> Arc<ObjectStream> {
        let reservation = std::mem::replace(
            &mut object_stream.reservation,
            self.context.budget().nothing(),
        );
        let stored = Arc::new(object_stream);
        self.context
            .store()
            .adopt(key, Arc::clone(&stored), reservation);
        stored
    }

    /// Lets go of the object streams the objects read so far borrow: the
    /// store keeps those it has not evicted, and a stream read again comes
    /// from the store, or is decoded again. A reader calls it between
    /// requests, when no object of the document is held (`&mut` proves
    /// it), so that the bytes the store gave back under pressure are
    /// freed too.
    pub fn release(&mut self) {
        let repaired = self.repaired.get_mut();
        for table in std::iter::once(&mut self.table).chain(repaired) {
            table.release();
        }
    }
}

/// The security handler `trailer`'s `/Encrypt` names, where it has one.
fn encryption(trailer: &Dict<'_>) -> Option<SecurityHandler> {
    if !trailer.contains_key(ENCRYPT) {
        return None;
    }
    Some(
        trailer
            .get::<Dict<'_>>(ENCRYPT)
            .and_then(|encrypt| encrypt.get::<Name<'_>>(FILTER))
            .map_or(SecurityHandler::Other, |name| security_handler(&name)),
    )
}

/// Whether a catalogue's `/Pages` is a page tree's root.
fn has_page_tree(root: &Dict<'_>) -> bool {
    root.get::<Dict<'_>>(PAGES).is_some_and(|pages| {
        pages.get::<Name<'_>>(TYPE).as_deref() == Some(PAGES) || pages.contains_key(KIDS)
    })
}

/// The handler a `/Filter` of an `/Encrypt` dictionary names.
fn security_handler(name: &[u8]) -> SecurityHandler {
    match name {
        b"Standard" => SecurityHandler::Standard,
        b"Adobe.PubSec" | b"adbe.pkcs7.s3" | b"adbe.pkcs7.s4" | b"adbe.pkcs7.s5" => {
            SecurityHandler::PublicKey
        }
        _ => SecurityHandler::Other,
    }
}

/// The offset the last `startxref` names.
fn last_startxref(data: &[u8]) -> Option<usize> {
    let at = findr_needle(data, b"startxref")?;
    let mut reader = Reader::new_with(data, at);
    reader.forward_tag(b"startxref")?;
    reader.skip_white_spaces_and_comments();
    reader.read_integer()
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits as BudgetLimits};

    use crate::context::{Context, Limits};
    use crate::data::Bytes;
    use crate::xref::{Table, XRef};

    /// Verifies: REQ-PDF-9. Technique: fault injection (a table whose
    /// compressed entry has lost its stream's slot, which `Table::insert_at`
    /// never makes). Oracle: invariant (the member is no object; nothing
    /// panics).
    #[test]
    fn a_member_of_a_stream_without_a_slot_is_no_object() {
        let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
        let xref = XRef::empty(Bytes::from(Vec::new()), context);
        assert!(matches!(
            xref.object_stream(&Table::new(xref.context()), 5, 0),
            Ok(None)
        ));
    }
}
