// SPDX-License-Identifier: Apache-2.0

//! One journal file, read an entry at a time where it lies -- one journald
//! may still be writing -- by the journal's one reader of the format
//! ([`atomos_journal::file`]): the header read as the file is opened, which
//! the journal does again at every look, each object read at its offset
//! and held to every check systemd makes before it trusts a byte, and an
//! entry's fields taken from its data objects, unpacked where journald
//! compressed them.
//!
//! Nothing is read that the header does not count: an entry is followed
//! only once the header says it is there (`n_entries`), which journald
//! raises once the entry's data objects and the entry object are written
//! and the entry is in the file's array of entries. journald sets no
//! memory barrier before that count, so a reader on another processor
//! could in principle see the count first: an entry of a file still
//! written that is not as the format says is therefore waited for, never
//! passed over ([`Error::Broken`]), and only one in a file put away is a
//! damaged one. The header is read before the file's length, which
//! journald grows before it writes into what it added, so that every
//! object of an entry counted lies within that length. Every offset and
//! every length comes from a file whoever was root could write, and is
//! checked before a byte is read at it; an object larger than [`LARGEST`]
//! is not read at all, nor more of one entry's fields than
//! [`ENTRY_LARGEST`]: one budget for all of them, whatever their number,
//! each charged at least the [`OBJECT_HEADER`] that is read of it -- so
//! that no more than `ENTRY_LARGEST / OBJECT_HEADER` of an entry's items
//! are followed -- and what is said of one not read charged too.
//!
//! A field whose data object is not as the format says is left out of its
//! entry, said among its [`Entry::unread`], as journalctl leaves it out
//! (`sd_journal_enumerate_data`); the entry is read without it.

use std::io::Read as _;

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY, Xz, Zstd};
use atomos_journal::file::{
    Broken, COMPRESSED, HEADER, Header, Kind, OBJECT_HEADER, Object, State, Unreadable, at, entry,
    entry_array, object_size,
};

use super::source::Source;

/// The most bytes one object, or one field unpacked, may take: a field of
/// 16 MiB is a core dump's, never a line, and nothing larger is read into
/// memory. journald itself takes a field of up to 768 MiB.
pub const LARGEST: u64 = 16 << 20;

/// The most bytes the fields of one entry are read to: the data objects
/// read and, where compressed, what they unpack to, and what is said of a
/// field not read -- room for a few fields as large as [`LARGEST`], and a
/// bound on an entry whose items name one field again and again, or more
/// fields than journald ever writes to one entry. One budget for the
/// fields read to select the entry and those read where it is shipped;
/// each item is charged at least its object's header, [`OBJECT_HEADER`]
/// bytes, which is read of it whatever it holds.
pub const ENTRY_LARGEST: u64 = 4 * LARGEST;

/// The most bytes a field is read and unpacked to before its entry is
/// selected: the fields that decide whether it leaves the machine -- an
/// account, a unit's name, a priority -- are a few bytes each, which
/// journald never compresses (it compresses from 512 bytes). A larger field
/// is read only where its entry leaves, so that what nobody ships costs a
/// few kilobytes of reading, however large it is.
pub const SMALL: u64 = 4 << 10;

/// An object's header in bytes, as an array is sized: [`OBJECT_HEADER`],
/// which the format fixes at 16.
const OBJECT_HEADER_BYTES: usize = 16;
const _: () = assert!(OBJECT_HEADER == OBJECT_HEADER_BYTES as u64);

/// An object's compression flags (`OBJECT_COMPRESSED_*`).
const XZ: u8 = 1 << 0;
const LZ4: u8 = 1 << 1;
/// Zstandard's flag: the program's tests pack the fields of a round at its
/// largest with it, to measure what unpacking holds.
pub(crate) const ZSTD: u8 = 1 << 2;

/// Why an entry of a file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read where it was asked.
    #[error("the file could not be read")]
    Unread(#[source] std::io::Error),
    /// Its header is no journal file's header.
    #[error("its header is not one journalctl reads: {0}")]
    Unreadable(Unreadable),
    /// An object in it is not as the format says.
    #[error("an object in it is not as the format says: {0}")]
    Broken(Broken),
    /// An object larger than [`LARGEST`], which is not read.
    #[error("the object at {at:#x} says it is {size} bytes long, more than {LARGEST} are read")]
    Oversized {
        /// Where it is.
        at: u64,
        /// The size it says.
        size: u64,
    },
    /// An entry beyond those the header counts.
    #[error("entry {index} was asked of a file whose header counts {entries}")]
    Beyond {
        /// The entry asked.
        index: u64,
        /// How many the header counts.
        entries: u64,
    },
}

/// Why one field of an entry could not be read, where the entry is read
/// without it: said in [`Entry::unread`].
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// Larger than any field is read.
    #[error("a field of {size} bytes, which is not read")]
    Oversized {
        /// Its size, as its object says it.
        size: u64,
    },
    /// Larger than what is left of what one entry's fields are read to.
    #[error(
        "a field of {size} bytes, past the {ENTRY_LARGEST} bytes the fields of one entry are \
         read to, which is not read"
    )]
    PastTheEntry {
        /// Its size, as its object says it.
        size: u64,
    },
    /// Its object breaks the format.
    #[error("a field whose object is not as the format says")]
    Broken(#[source] Broken),
    /// Compressed with LZ4, which nothing here unpacks.
    #[error("a field compressed with LZ4, which nothing here unpacks")]
    Lz4,
    /// Compressed by more than one algorithm at once, which journald never
    /// writes.
    #[error("a field compressed as {flags:#b}, which is none")]
    Compressions {
        /// The object's compression flags.
        flags: u8,
    },
    /// Compressed, and does not unpack.
    #[error("a compressed field that does not unpack")]
    Unpacked(#[source] std::io::Error),
    /// Unpacked to more than any field is read to.
    #[error("a field unpacked to more than {LARGEST} bytes, which is not read")]
    UnpackedOversized,
    /// Unpacked past what one entry's fields are read to.
    #[error(
        "a field unpacked past the {ENTRY_LARGEST} bytes the fields of one entry are read to, \
         which is not read"
    )]
    UnpackedPastTheEntry,
    /// No `=` between its name and its value.
    #[error("a field with no `=` in it")]
    Unnamed,
    /// A name that is not text.
    #[error("a field whose name is not text")]
    NameNotText,
}

/// One entry, its fields as journald stored them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The sequence its number is of (`seqnum_id`): one per journal, which
    /// an entry copied from the volatile journal to the persistent one keeps
    /// -- so that it and [`Entry::seqnum`] name the entry wherever it lies.
    pub sequence: [u8; 16],
    /// Its sequence number, in that sequence (`seqnum`).
    pub seqnum: u64,
    /// When journald received it, in microseconds since 1970.
    pub realtime: u64,
    /// When, in microseconds since its boot began.
    pub monotonic: u64,
    /// The boot it was written in.
    pub boot_id: [u8; 16],
    /// Its fields, `NAME` and value, in the order the entry lists them.
    pub fields: Vec<(String, Vec<u8>)>,
    /// The fields that could not be read, each with why: a data object not
    /// as the format says, compressed as no library here unpacks, larger
    /// than [`LARGEST`] or past [`ENTRY_LARGEST`], or not `NAME=value`.
    pub unread: Vec<String>,
}

impl Entry {
    /// The bytes of its fields, names and values: what it holds in memory,
    /// near enough.
    #[must_use]
    pub fn size(&self) -> usize {
        self.fields
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum()
    }

    /// The value of its field `name`, the first where several are named so.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_slice())
    }
}

/// An entry read as far as its selection needs: whether it leaves the
/// machine, and what reading it cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// The entry: every field where it leaves, its small fields alone --
    /// those it was selected by -- where it does not.
    pub entry: Entry,
    /// Whether it leaves the machine.
    pub shipped: bool,
    /// The bytes read and unpacked for it, and said of the fields not
    /// read: its object's, and at most [`ENTRY_LARGEST`] for its fields.
    pub cost: u64,
}

/// What one entry's fields may still take of [`ENTRY_LARGEST`], and what
/// reading the entry took.
#[derive(Debug)]
struct Budget {
    /// What its fields may still be read, unpacked and said to.
    left: u64,
    /// What reading it took: its object, and what was charged for its
    /// fields.
    spent: u64,
    /// Fields past the bound, neither read nor said yet.
    past: u64,
}

impl Budget {
    /// The budget of an entry whose object is `object` bytes.
    fn of_an_entry(object: u64) -> Self {
        Self {
            left: ENTRY_LARGEST,
            spent: object,
            past: 0,
        }
    }

    /// Whether nothing more of the entry is read: what is left is less
    /// than the header that is read of any field.
    fn spent_out(&self) -> bool {
        self.left < OBJECT_HEADER
    }

    /// `read` bytes read and unpacked of a field, charged at least the
    /// [`OBJECT_HEADER`] read of it: at most what was left, as no read is
    /// asked for more and none is made where less than a header is left.
    fn charge(&mut self, read: u64) {
        let charged = read.max(OBJECT_HEADER);
        self.left = self.left.saturating_sub(charged);
        self.spent += charged;
    }

    /// `why` a field was not read, said among `unread` where what is left
    /// holds it, and charged; otherwise the field is one past the bound.
    fn say(&mut self, why: String, unread: &mut Vec<String>) {
        let size = why.len() as u64;
        if size > self.left {
            self.past += 1;
            return;
        }
        self.left -= size;
        self.spent += size;
        unread.push(why);
    }

    /// The fields past the bound, said among `unread` as one line where
    /// there are any.
    fn said(&mut self, unread: &mut Vec<String>) {
        if self.past > 0 {
            unread.push(format!(
                "fields past the {ENTRY_LARGEST} bytes the fields of one entry are read to, \
                 which are not read: {}",
                std::mem::take(&mut self.past)
            ));
        }
    }
}

/// A journal file, read where it lies.
#[derive(Debug)]
pub struct File<S> {
    /// What it is read from.
    source: S,
    /// Its header, as it was last read.
    header: Header,
    /// The entry array the last entry was found in: a reader that reads
    /// one entry after another reads each array once. Every item of an
    /// entry the header counts was written before it was read, and the
    /// header is not read again, so what was read of it holds -- and where
    /// the file is opened again, its place in the chain without its bytes
    /// ([`File::resume`]).
    array: Option<Array>,
    /// Whether it is known put away whatever its header says: a file
    /// journald put aside as damaged.
    put_away: bool,
}

/// An entry array, read.
#[derive(Debug)]
struct Array {
    /// Where it is.
    offset: u64,
    /// The index of the entry its first item is.
    first: u64,
    /// Its bytes, where they were read since the header was.
    bytes: Option<Vec<u8>>,
}

impl<S: Source> File<S> {
    /// The file `source` holds, its header read and checked.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where it cannot be read, [`Error::Unreadable`]
    /// where its header is no journal file's.
    pub fn open(source: S) -> Result<Self, Error> {
        let header = header_of(&source)?;
        Ok(Self {
            source,
            header,
            array: None,
            put_away: false,
        })
    }

    /// Its header, as it was last read.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// What it is read from.
    #[must_use]
    pub fn source(&self) -> &S {
        &self.source
    }

    /// The identity journald gave it when it made it (`file_id`), which
    /// stays with it when it is put away under another name.
    #[must_use]
    pub fn id(&self) -> [u8; 16] {
        let mut id = [0u8; 16];
        id.copy_from_slice(self.header.header_bytes(at::FILE_ID, at::FILE_ID + 16));
        id
    }

    /// Whether journald may still write it: a file put away is not --
    /// archived, or [`File::put_away`].
    #[must_use]
    pub fn written(&self) -> bool {
        !self.put_away && self.header.state() != State::Archived
    }

    /// Read on from where `earlier` -- this file opened before, its header
    /// read then -- last found an entry: the entry array it was in, where
    /// the chain is the same, so that a file opened again at every look
    /// is not followed from its head each time. An array linked into the
    /// chain never moves, nor does the index of its first entry; its bytes
    /// are read again, as journald may have written items into it since.
    pub fn resume(&mut self, earlier: Self) {
        let same = earlier.header.entry_array_offset() == self.header.entry_array_offset()
            && earlier.entries() <= self.entries();
        if same {
            self.array = earlier.array.map(|array| Array {
                bytes: None,
                ..array
            });
        }
    }

    /// Known put away, whatever its header says: a file journald put
    /// aside as damaged (`*.journal~`), which it renamed without closing,
    /// so that its header may still say it is online. What of it cannot be
    /// read never mends, and is not waited for.
    pub fn put_away(&mut self) {
        self.put_away = true;
    }

    /// How many entries its header counts.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.header.entries()
    }

    /// Entry `index`, from nought, of those its header counts, whole.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] past them; [`Error::Unread`], [`Error::Broken`] or
    /// [`Error::Oversized`] where an entry array or the entry itself cannot
    /// be had. A field that cannot is said among the entry's
    /// [`Entry::unread`].
    pub fn entry(&mut self, index: u64) -> Result<Entry, Error> {
        Ok(self.selected(index, &|_| true)?.entry)
    }

    /// Entry `index`, selected by `shipped` before anything large of it is
    /// read: its fields of up to [`SMALL`] bytes read first -- what decides
    /// whether an entry leaves the machine -- and `shipped` asked of the
    /// entry they make; the larger ones read only where it says yes. A
    /// field that cannot be read is said among the entry's
    /// [`Entry::unread`], and one of the small fields so said is one
    /// `shipped` sees.
    ///
    /// # Errors
    ///
    /// As [`File::entry`]; and [`Error::Broken`] where a field of a file
    /// journald still writes is not as the format says: an object it has
    /// not linked yet reads as broken, and the entry is waited for whole,
    /// not shipped without the field.
    pub fn selected(
        &mut self,
        index: u64,
        shipped: &dyn Fn(&Entry) -> bool,
    ) -> Result<Selected, Error> {
        let (offset, bytes) = self.entry_object(index)?;
        let object = self.checked(offset, &bytes, Kind::Entry)?;
        let mut boot_id = [0u8; 16];
        boot_id.copy_from_slice(&object.bytes()[entry::BOOT_ID..entry::BOOT_ID + 16]);
        let mut sequence = [0u8; 16];
        sequence.copy_from_slice(self.header.header_bytes(at::SEQNUM_ID, at::SEQNUM_ID + 16));
        let mut budget = Budget::of_an_entry(bytes.len() as u64);
        // The small fields, each read to SMALL at most, in the entry's
        // order; each larger one kept by the number of small fields before
        // it, where it goes among them.
        let mut fields = Vec::new();
        let mut deferred: Vec<(usize, u64)> = Vec::new();
        let mut unread = Vec::new();
        for item in object.entry_items() {
            if budget.spent_out() {
                budget.past += 1;
                continue;
            }
            let most = SMALL.min(budget.left);
            let mut left = most;
            let field = self.field(item, &mut left)?;
            budget.charge(most - left);
            match field {
                Ok(field) => fields.push(field),
                // Larger than SMALL, or than anything is read: no field
                // that decides the selection, read -- or said -- only
                // where the entry leaves.
                Err(
                    Unread::PastTheEntry { .. }
                    | Unread::UnpackedPastTheEntry
                    | Unread::Oversized { .. },
                ) if most == SMALL => deferred.push((fields.len(), item)),
                // Larger than what is left, which is less than SMALL: it may
                // be one the selection decides by, and it is said unread.
                Err(
                    Unread::PastTheEntry { .. }
                    | Unread::UnpackedPastTheEntry
                    | Unread::Oversized { .. },
                ) => budget.past += 1,
                Err(why) => self.unread(why, &mut unread, &mut budget)?,
            }
        }
        // Past the bound among the small ones: less than SMALL is left, so
        // the larger ones are past it too, and the selection sees that
        // fields went unread.
        if budget.past > 0 {
            budget.past += deferred.len() as u64;
            deferred.clear();
        }
        budget.said(&mut unread);
        let mut read = Entry {
            sequence,
            seqnum: object.field(entry::SEQNUM),
            realtime: object.field(entry::REALTIME),
            monotonic: object.field(entry::MONOTONIC),
            boot_id,
            fields,
            unread,
        };
        if !shipped(&read) {
            return Ok(Selected {
                entry: read,
                shipped: false,
                cost: budget.spent,
            });
        }
        // Where it leaves, the larger fields too, from what the small ones
        // left of the one budget, each moved into its place.
        let mut small = std::mem::take(&mut read.fields).into_iter();
        let mut whole = Vec::with_capacity(small.len() + deferred.len());
        let mut placed = 0;
        for (before, item) in deferred {
            whole.extend(small.by_ref().take(before - placed));
            placed = before;
            if budget.spent_out() {
                budget.past += 1;
                continue;
            }
            let most = budget.left;
            let mut left = most;
            let field = self.field(item, &mut left)?;
            budget.charge(most - left);
            match field {
                Ok(field) => whole.push(field),
                Err(why) => self.unread(why, &mut read.unread, &mut budget)?,
            }
        }
        whole.extend(small);
        budget.said(&mut read.unread);
        read.fields = whole;
        Ok(Selected {
            entry: read,
            shipped: true,
            cost: budget.spent,
        })
    }

    /// A field that could not be read for `why`, said among `unread` and
    /// charged to `budget`; in a file journald still writes, one whose
    /// object is not as the format says is an object not linked yet, and
    /// the entry is waited for.
    fn unread(
        &self,
        why: Unread,
        unread: &mut Vec<String>,
        budget: &mut Budget,
    ) -> Result<(), Error> {
        match why {
            Unread::Broken(broken) if self.written() => Err(Error::Broken(broken)),
            why => {
                budget.say(atomos_error::said(&why), unread);
                Ok(())
            }
        }
    }

    /// When journald received entry `index`, in microseconds since 1970,
    /// and its number: what orders it among the entries of other files,
    /// read from the entry object alone, none of its fields.
    ///
    /// # Errors
    ///
    /// As [`File::entry`], but for its fields.
    pub fn received(&mut self, index: u64) -> Result<(u64, u64), Error> {
        let (offset, bytes) = self.entry_object(index)?;
        let object = self.checked(offset, &bytes, Kind::Entry)?;
        Ok((object.field(entry::REALTIME), object.field(entry::SEQNUM)))
    }

    /// The offset and the bytes of entry `index`'s object, of those the
    /// header counts.
    fn entry_object(&mut self, index: u64) -> Result<(u64, Vec<u8>), Error> {
        let entries = self.header.entries();
        if index >= entries {
            return Err(Error::Beyond { index, entries });
        }
        let offset = self.entry_offset(index)?;
        Ok((offset, self.object_bytes(offset, LARGEST)?))
    }

    /// The offset of entry `index`, followed along the chain of entry
    /// arrays from the header's, or from the array the last entry was in
    /// where `index` is not before it.
    fn entry_offset(&mut self, index: u64) -> Result<u64, Error> {
        let (mut offset, mut first, mut read) = match self.array.take() {
            Some(array) if array.first <= index => (array.offset, array.first, array.bytes),
            _ => (self.header.entry_array_offset(), 0, None),
        };
        loop {
            let bytes = match read.take() {
                Some(bytes) => bytes,
                None => self.object_bytes(offset, LARGEST)?,
            };
            let object = self.checked(offset, &bytes, Kind::EntryArray)?;
            let held = object.entry_array_len();
            let next = object.field(entry_array::NEXT);
            if index < first + held {
                let item = object.entry_array_item(index - first);
                self.array = Some(Array {
                    offset,
                    first,
                    bytes: Some(bytes),
                });
                if item == 0 {
                    return Err(Error::Broken(Broken {
                        at: offset,
                        why: format!("entry {index} is counted and not in its array"),
                    }));
                }
                return Ok(item);
            }
            if next == 0 {
                return Err(Error::Broken(Broken {
                    at: offset,
                    why: format!("the arrays end before entry {index}, which is counted"),
                }));
            }
            first += held;
            offset = next;
        }
    }

    /// The field whose data object is at `offset`: its name and value, or
    /// why it could not be read where the entry goes on without it. What
    /// it reads is taken from `left`, what the entry's fields may still be
    /// read to.
    fn field(
        &mut self,
        offset: u64,
        left: &mut u64,
    ) -> Result<Result<(String, Vec<u8>), Unread>, Error> {
        let bytes = match self.object_bytes(offset, LARGEST.min(*left)) {
            Ok(bytes) => bytes,
            Err(Error::Oversized { size, .. }) if size > LARGEST => {
                return Ok(Err(Unread::Oversized { size }));
            }
            Err(Error::Oversized { size, .. }) => return Ok(Err(Unread::PastTheEntry { size })),
            Err(Error::Broken(error)) => return Ok(Err(Unread::Broken(error))),
            Err(error) => return Err(error),
        };
        *left = left.saturating_sub(bytes.len() as u64);
        let object = match self.header.object(offset, &bytes, Some(Kind::Data)) {
            Ok(object) => object,
            Err(error) => return Ok(Err(Unread::Broken(error))),
        };
        let payload = match unpacked(&object, left) {
            Ok(payload) => payload,
            Err(why) => return Ok(Err(why)),
        };
        let Some(equals) = payload.iter().position(|byte| *byte == b'=') else {
            return Ok(Err(Unread::Unnamed));
        };
        let Ok(name) = std::str::from_utf8(&payload[..equals]) else {
            return Ok(Err(Unread::NameNotText));
        };
        Ok(Ok((name.to_owned(), payload[equals + 1..].to_vec())))
    }

    /// The object at `offset` held to its kind and every check of it.
    fn checked<'a>(&self, offset: u64, bytes: &'a [u8], kind: Kind) -> Result<Object<'a>, Error> {
        self.header
            .object(offset, bytes, Some(kind))
            .map_err(Error::Broken)
    }

    /// The bytes of the object at `offset`, as many as its header says it
    /// holds, or fewer where the file ends before them -- which the format's
    /// checks then refuse; [`Error::Oversized`] where that is more than
    /// `most`, at most [`LARGEST`].
    fn object_bytes(&self, offset: u64, most: u64) -> Result<Vec<u8>, Error> {
        self.header.placed(offset, None).map_err(Error::Broken)?;
        // Past the file's length as it was opened, nothing of an entry it
        // counts lies: no byte, which the format says as beyond its end --
        // never a read at an offset the kernel refuses.
        if offset >= self.header.length() {
            return Ok(Vec::new());
        }
        let mut first = [0u8; OBJECT_HEADER_BYTES];
        let held = read_at(&self.source, &mut first, offset)?;
        if held < first.len() {
            return Ok(first[..held].to_vec());
        }
        let size = object_size(&first);
        if size > most {
            return Err(Error::Oversized { at: offset, size });
        }
        // At most `most`, at most LARGEST, so within a usize; its header
        // read once, so that what is read of an object is its size. One
        // that says it is shorter than its header is as many of its bytes
        // as it says, which the format's checks refuse.
        let mut bytes = first.to_vec();
        bytes.resize(usize::try_from(size).unwrap_or(0), 0);
        let rest = bytes.get_mut(first.len()..).unwrap_or_default();
        let held = read_at(&self.source, rest, offset + OBJECT_HEADER)?;
        bytes.truncate(first.len() + held);
        Ok(bytes)
    }
}

/// The header of the file `source` holds, read before its length: journald
/// grows a file before its header says the arena is larger, so the length
/// read after the header holds all the header counts.
fn header_of(source: &impl Source) -> Result<Header, Error> {
    let mut bytes = [0u8; HEADER];
    let held = read_at(source, &mut bytes, 0)?;
    let length = source.length().map_err(Error::Unread)?;
    Header::read(&bytes[..held], length).map_err(Error::Unreadable)
}

/// As many bytes at `offset` as `buffer` holds, or as the file has there.
fn read_at(source: &impl Source, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    let mut held = 0;
    while held < buffer.len() {
        match source.read_at(&mut buffer[held..], offset + held as u64) {
            Ok(0) => break,
            Ok(read) => held += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Unread(error)),
        }
    }
    Ok(held)
}

/// A data object's payload, unpacked where journald compressed it; why not,
/// where it cannot be. What it unpacks is taken from `left`, what the
/// entry's fields may still be read to, whether it unpacks whole or not.
fn unpacked(object: &Object<'_>, left: &mut u64) -> Result<Vec<u8>, Unread> {
    let payload = object.payload();
    // At most `most` unpacked and held: the one bounded decoder refuses the
    // byte past it, and says which bound it was by the one it was given.
    let most = LARGEST.min(*left);
    let bounds = Bounds {
        expanded_bytes: most,
        memory_bytes: PRESET_MEMORY,
    };
    let mut decoder = match object.flags() & COMPRESSED {
        0 => return Ok(payload.to_vec()),
        ZSTD => Decoder::new(Zstd, payload, bounds),
        XZ => Decoder::new(Xz, payload, bounds),
        LZ4 => return Err(Unread::Lz4),
        // More than one flag: no object journald writes.
        flags => return Err(Unread::Compressions { flags }),
    };
    let mut out = Vec::new();
    let read = decoder.read_to_end(&mut out);
    *left -= decoder.expanded();
    let Err(error) = read else {
        return Ok(out);
    };
    let expanded = matches!(
        atomos_archive_decoder::Error::of(&error),
        Some(atomos_archive_decoder::Error::Expanded { .. })
    );
    Err(match (expanded, most == LARGEST) {
        (true, true) => Unread::UnpackedOversized,
        (true, false) => Unread::UnpackedPastTheEntry,
        (false, _) => Unread::Unpacked(error),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::Read as _;

    use atomos_journal::file::OBJECT_HEADER;
    use proptest::prelude::{ProptestConfig, any, prop_assert, proptest};

    use super::super::source::Source;
    use super::super::tests::forging::{
        ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE, appended, compact, counting, data, entries,
        id, items, naming, number, point, put,
    };
    use super::{ENTRY_LARGEST, Entry, Error, File, LARGEST, LZ4, SMALL, Selected, XZ, ZSTD};

    /// The sequence journald numbered the archived, active and restarted
    /// files' entries in; the wide and unsealed files' is another.
    const SEQUENCE: &str = "77c488be7b9c42bc8b069af0f5affad2";
    const WIDE_SEQUENCE: &str = "245f71371b704b20982b3c559762bc7d";

    /// The boot every fixture's entries were written in.
    const BOOT: &str = "c298ab766dfb4538aaa5daf966032d95";

    /// A fixture, the sequence its entries are numbered in, and what
    /// journalctl says of each entry.
    type Fixture = (&'static [u8], &'static str, &'static [Said]);

    /// What journalctl says of an entry, as [`SAID`] lists it.
    type Said = (u64, u64, u64, usize, &'static str);

    /// What `journalctl --file=<copy> -o export` (systemd 257.13) says of
    /// each entry of each fixture: its sequence number, its wall-clock and
    /// monotonic times, how many fields it has beside those journalctl adds
    /// (`__*`) -- the entry's own `_BOOT_ID` among them, which journalctl
    /// lists with those and not in its place -- and its `MESSAGE`: the
    /// archived file's last is 4,096 `a`, compressed with Zstandard in the
    /// file.
    const SAID: [Fixture; 5] = [
        (
            ARCHIVED,
            SEQUENCE,
            &[
                (
                    1,
                    1_797_381_804_492_353,
                    504_794_647_845,
                    21,
                    "Journal started",
                ),
                (
                    2,
                    1_797_381_804_492_382,
                    504_794_647_874,
                    35,
                    SYSTEM_JOURNAL,
                ),
                (
                    3,
                    1_797_381_805_493_303,
                    504_795_648_795,
                    14,
                    "atomos-sealed-line 1",
                ),
                (
                    4,
                    1_797_381_806_197_940,
                    504_796_353_432,
                    15,
                    "atomos-sealed-line 2",
                ),
                (
                    5,
                    1_797_381_806_902_138,
                    504_797_057_630,
                    14,
                    "atomos-sealed-line 3",
                ),
                (
                    6,
                    1_797_381_807_606_810,
                    504_797_762_301,
                    18,
                    "atomos-sealed-line 4",
                ),
                (
                    7,
                    1_797_381_808_311_614,
                    504_798_467_106,
                    14,
                    "atomos-sealed-line 5",
                ),
                (8, 1_797_381_809_015_836, 504_799_171_328, 15, "a"),
            ],
        ),
        (
            ACTIVE,
            SEQUENCE,
            &[
                (
                    9,
                    1_797_381_810_022_552,
                    504_800_178_043,
                    35,
                    SYSTEM_JOURNAL,
                ),
                (
                    10,
                    1_797_381_810_027_382,
                    504_800_182_874,
                    14,
                    "atomos-line-after",
                ),
                (
                    11,
                    1_797_381_812_031_744,
                    504_802_187_236,
                    21,
                    "Journal stopped",
                ),
            ],
        ),
        (
            RESTARTED,
            SEQUENCE,
            &[
                (
                    12,
                    1_797_381_812_064_425,
                    504_802_219_916,
                    21,
                    "Journal started",
                ),
                (
                    13,
                    1_797_381_812_064_454,
                    504_802_219_946,
                    35,
                    SYSTEM_JOURNAL,
                ),
            ],
        ),
        (
            WIDE,
            WIDE_SEQUENCE,
            &[
                (
                    1,
                    1_797_381_814_127_889,
                    504_804_283_380,
                    21,
                    "Journal started",
                ),
                (
                    2,
                    1_797_381_814_127_919,
                    504_804_283_410,
                    35,
                    SYSTEM_JOURNAL,
                ),
                (
                    3,
                    1_797_381_815_128_351,
                    504_805_283_842,
                    13,
                    "atomos-wide-line 1",
                ),
                (
                    4,
                    1_797_381_815_833_297,
                    504_805_988_788,
                    14,
                    "atomos-wide-line 2",
                ),
                (
                    5,
                    1_797_381_816_538_120,
                    504_806_693_612,
                    14,
                    "atomos-wide-line 3",
                ),
            ],
        ),
        (
            UNSEALED,
            WIDE_SEQUENCE,
            &[
                (
                    8,
                    1_797_381_818_295_157,
                    504_808_450_648,
                    21,
                    "Journal started",
                ),
                (
                    9,
                    1_797_381_818_295_183,
                    504_808_450_675,
                    35,
                    SYSTEM_JOURNAL,
                ),
                (
                    10,
                    1_797_381_819_295_708,
                    504_809_451_200,
                    14,
                    "atomos-unsealed-line",
                ),
            ],
        ),
    ];

    /// journald's line of its own journal's use.
    const SYSTEM_JOURNAL: &str = "System Journal (/var/log/journal/0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5) \
                                  is 512K, max 3G, 3G free.";

    /// The fields journalctl lists of the archived file's third entry, in
    /// its order, with its `_BOOT_ID` where the entry holds it.
    const ARCHIVED_THIRD: [(&str, &str); 14] = [
        ("PRIORITY", "6"),
        ("_UID", "0"),
        ("_GID", "0"),
        ("_CAP_EFFECTIVE", "1ffffffffff"),
        ("_BOOT_ID", BOOT),
        ("_MACHINE_ID", "0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5"),
        ("_HOSTNAME", "atomos-fixtures"),
        ("_RUNTIME_SCOPE", "system"),
        ("_TRANSPORT", "stdout"),
        ("_STREAM_ID", "0ebecda55cf648d5b647054b873d9e81"),
        ("SYSLOG_IDENTIFIER", "atomos"),
        ("MESSAGE", "atomos-sealed-line 1"),
        ("_PID", "17"),
        ("_COMM", "cat"),
    ];

    /// And of the wide file's, whose items are of 64 bits.
    const WIDE_THIRD: [(&str, &str); 13] = [
        ("PRIORITY", "6"),
        ("_UID", "0"),
        ("_GID", "0"),
        ("_BOOT_ID", BOOT),
        ("_MACHINE_ID", "0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5"),
        ("_HOSTNAME", "atomos-fixtures"),
        ("_RUNTIME_SCOPE", "system"),
        ("_TRANSPORT", "stdout"),
        ("_STREAM_ID", "97bc7936038e4ea3ad0f2854933b38ff"),
        ("SYSLOG_IDENTIFIER", "atomos"),
        ("MESSAGE", "atomos-wide-line 1"),
        ("_PID", "63"),
        ("_COMM", "cat"),
    ];

    /// The file `bytes` opened.
    fn opened(bytes: &[u8]) -> File<&[u8]> {
        File::open(bytes).unwrap_or_else(|error| panic!("opened: {}", atomos_error::said(&error)))
    }

    /// Entry `index` of `bytes`.
    fn entry(bytes: &[u8], index: u64) -> Entry {
        opened(bytes)
            .entry(index)
            .unwrap_or_else(|error| panic!("entry {index}: {}", atomos_error::said(&error)))
    }

    /// Why entry `index` of `bytes` cannot be read, said whole.
    fn refused(bytes: &[u8], index: u64) -> String {
        atomos_error::said(&opened(bytes).entry(index).expect_err("refused"))
    }

    /// `fields` as an entry holds them.
    fn fields(fields: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
            .collect()
    }

    /// The archived file with its last entry's first item pointed at a data
    /// object of its own, compressed as `flags` say, holding `payload`.
    fn with_field(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = ARCHIVED.to_vec();
        // The header says each compression its objects use.
        bytes[12] |= 1 | 2;
        let object = data(&bytes, flags, payload);
        let at = appended(&mut bytes, &object);
        let last = entries(ARCHIVED)[7];
        point(&mut bytes, last, 0, at);
        bytes
    }

    /// The first field of the archived file's last entry, as `with_field`
    /// made it: the field, or why it was not read.
    fn first_field(bytes: &[u8]) -> Result<(String, Vec<u8>), String> {
        let read = entry(bytes, 7);
        assert_eq!(read.fields.len() + read.unread.len(), 15, "the others read");
        match read.unread.as_slice() {
            [] => Ok(read.fields[0].clone()),
            [why] => Err(why.clone()),
            more => panic!("more than one field unread: {more:?}"),
        }
    }

    /// `bytes` compressed with Zstandard, as journald compresses a field.
    fn zstd(bytes: &[u8]) -> Vec<u8> {
        zstd::bulk::compress(bytes, 0).expect("compressed")
    }

    /// `bytes` compressed with XZ, as journald compresses a field.
    fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        liblzma::read::XzEncoder::new(bytes, 6)
            .read_to_end(&mut out)
            .expect("compressed");
        out
    }

    #[test]
    fn every_entry_of_every_fixture_reads_as_journalctl_says_it() {
        for (bytes, sequence, said) in SAID {
            let mut file = opened(bytes);
            assert_eq!(file.entries(), said.len() as u64);
            for (index, (seqnum, realtime, monotonic, count, message)) in said.iter().enumerate() {
                let read = file.entry(index as u64).expect("an entry");
                assert_eq!(hex::encode(read.sequence), sequence);
                assert_eq!(hex::encode(read.boot_id), BOOT);
                assert_eq!(
                    (
                        read.seqnum,
                        read.realtime,
                        read.monotonic,
                        read.fields.len()
                    ),
                    (*seqnum, *realtime, *monotonic, *count),
                    "entry {index} of {sequence}"
                );
                assert!(read.unread.is_empty(), "{:?}", read.unread);
                let text = read.field("MESSAGE").expect("a message");
                if *message == "a" {
                    assert_eq!(text, [b'a'; 4096]);
                } else {
                    assert_eq!(text, message.as_bytes());
                }
            }
            assert!(matches!(
                file.entry(said.len() as u64),
                Err(Error::Beyond { .. })
            ));
        }
    }

    #[test]
    fn an_entry_s_fields_are_those_journalctl_lists_in_its_order() {
        assert_eq!(entry(ARCHIVED, 2).fields, fields(&ARCHIVED_THIRD));
        assert_eq!(entry(WIDE, 2).fields, fields(&WIDE_THIRD));
        let third = entry(ARCHIVED, 2);
        assert_eq!(third.field("_PID"), Some(b"17".as_slice()));
        assert_eq!(third.field("ABSENT"), None);
        // The first of two fields of one name.
        let mut twice = third.clone();
        twice.fields.push(("_PID".to_owned(), b"18".to_vec()));
        assert_eq!(twice.field("_PID"), Some(b"17".as_slice()));
    }

    #[test]
    fn a_file_says_its_identity_whether_journald_writes_it_and_what_it_counts() {
        for (bytes, written) in [(ARCHIVED, false), (ACTIVE, true), (WIDE, false)] {
            let file = opened(bytes);
            assert_eq!(file.id(), id(bytes));
            assert_eq!(file.written(), written);
            assert_eq!(file.header().length(), bytes.len() as u64);
            assert_eq!(*file.source(), bytes);
        }
        let mut online = ARCHIVED.to_vec();
        online[16] = 1;
        assert!(opened(&online).written());
        assert_eq!(
            hex::encode(opened(ACTIVE).id()),
            "3ce75642ab594a20adde176d606950a7"
        );
    }

    #[test]
    fn entries_are_found_along_a_chain_of_arrays_read_in_any_order() {
        // The archived and the wide file each chain two arrays.
        for (bytes, count) in [(ARCHIVED, 8u64), (WIDE, 5)] {
            let mut file = opened(bytes);
            let forward: Vec<u64> = (0..count)
                .map(|index| file.entry(index).expect("an entry").seqnum)
                .collect();
            let backward: Vec<u64> = (0..count)
                .rev()
                .map(|index| file.entry(index).expect("an entry").seqnum)
                .collect();
            assert_eq!(forward, backward.into_iter().rev().collect::<Vec<_>>());
            for index in [count - 1, 0, count / 2, count / 2, 1] {
                assert_eq!(
                    file.entry(index).expect("an entry"),
                    entry(bytes, index),
                    "entry {index} again"
                );
            }
        }
        // Three arrays, of one, one and two items: the active file's first
        // array cut to one item, the others put after the tail.
        let mut chained = ACTIVE.to_vec();
        let first = number(ACTIVE, 176);
        let entries = entries(ACTIVE);
        let array = |items: &[u64], next: u64| {
            let mut object = vec![0u8; 24];
            object[0] = 6;
            for item in items {
                object.extend_from_slice(&u32::try_from(*item).expect("32 bits").to_le_bytes());
            }
            let size = object.len() as u64;
            put(&mut object, 8, size);
            put(&mut object, 16, next);
            object
        };
        let at = (chained.len() as u64).next_multiple_of(8);
        let second = at;
        let third = at + 32;
        appended(&mut chained, &array(&[entries[1]], third));
        assert_eq!(appended(&mut chained, &array(&[entries[2], 0], 0)), third);
        let cut = array(&[entries[0]], second);
        let first_at = usize::try_from(first).expect("an offset");
        chained[first_at..first_at + cut.len()].copy_from_slice(&cut);
        let mut file = opened(&chained);
        let numbers: Vec<u64> = [2, 0, 1, 2, 1]
            .into_iter()
            .map(|index| file.entry(index).expect("an entry").seqnum)
            .collect();
        assert_eq!(numbers, [11, 9, 10, 11, 10]);
    }

    /// Bytes read, and the offset of every read.
    #[derive(Debug)]
    struct Counted<'a> {
        bytes: &'a [u8],
        reads: RefCell<Vec<u64>>,
    }

    impl Source for Counted<'_> {
        fn length(&self) -> std::io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
            self.reads.borrow_mut().push(offset);
            Source::read_at(&self.bytes, buffer, offset)
        }
    }

    #[test]
    fn entries_read_one_after_another_read_each_array_once() {
        let arrays = [number(ARCHIVED, 176), number(ARCHIVED, 256) & 0xffff_ffff];
        let mut file = File::open(Counted {
            bytes: ARCHIVED,
            reads: RefCell::new(Vec::new()),
        })
        .expect("opened");
        for index in 0..8 {
            file.entry(index).expect("an entry");
        }
        let reads = file.source().reads.borrow().clone();
        for array in arrays {
            // Its header, then the rest of it: once each.
            for at in [array, array + 16] {
                assert_eq!(
                    reads.iter().filter(|offset| **offset == at).count(),
                    1,
                    "the array at {array}, read at {at}"
                );
            }
        }
        // Back to the first entry: the chain followed again from its head.
        file.source().reads.borrow_mut().clear();
        file.entry(0).expect("an entry");
        assert!(file.source().reads.borrow().contains(&arrays[0]));
    }

    /// The file `bytes` holds, every read of it counted.
    fn counted(bytes: &[u8]) -> File<Counted<'_>> {
        File::open(Counted {
            bytes,
            reads: RefCell::new(Vec::new()),
        })
        .expect("opened")
    }

    #[test]
    fn a_file_opened_again_reads_on_from_the_array_it_was_in() {
        let arrays = [number(ARCHIVED, 176), number(ARCHIVED, 256) & 0xffff_ffff];
        let mut earlier = counted(ARCHIVED);
        earlier.entry(7).expect("the last");
        // Opened again, as every look opens it: on from the array the last
        // entry was in, which is read again, and not from the chain's head.
        let mut again = counted(ARCHIVED);
        again.resume(earlier);
        again.entry(7).expect("the last, again");
        let reads = again.source().reads.borrow().clone();
        assert!(!reads.contains(&arrays[0]), "from the head: {reads:?}");
        assert!(
            reads.contains(&arrays[1]),
            "its array not read again: {reads:?}"
        );
        // Earlier than it was -- counting fewer entries: not the same file,
        // and followed from the head.
        let earlier_bytes = counting(ARCHIVED, 4);
        let mut fewer = counted(&earlier_bytes);
        fewer.resume(again);
        fewer.entry(3).expect("an entry");
        assert!(fewer.source().reads.borrow().contains(&arrays[0]));
    }

    #[test]
    fn a_field_compressed_with_xz_or_zstd_is_unpacked_and_one_with_lz4_said_unread() {
        let field = b"MESSAGE=unpacked \xff\x00 bytes".as_slice();
        for flags in [XZ, ZSTD] {
            let packed = if flags == XZ { xz(field) } else { zstd(field) };
            assert_eq!(
                first_field(&with_field(flags, &packed)),
                Ok(("MESSAGE".to_owned(), b"unpacked \xff\x00 bytes".to_vec())),
                "flags {flags}"
            );
        }
        assert_eq!(
            first_field(&with_field(LZ4, field)),
            Err("a field compressed with LZ4, which nothing here unpacks".to_owned())
        );
        assert_eq!(
            first_field(&with_field(XZ | ZSTD, field)),
            Err("a field compressed as 0b101, which is none".to_owned())
        );
        // A flag outside the compressions is none of them.
        assert_eq!(
            first_field(&with_field(0x80, field)),
            Ok(("MESSAGE".to_owned(), b"unpacked \xff\x00 bytes".to_vec()))
        );
    }

    #[test]
    fn a_field_that_does_not_unpack_or_unpacks_too_large_is_said_unread() {
        for (flags, library) in [(XZ, "XZ"), (ZSTD, "Zstandard")] {
            let why = first_field(&with_field(flags, b"MESSAGE=not packed")).expect_err(library);
            assert!(
                why.starts_with("a compressed field that does not unpack: "),
                "{library}: {why}"
            );
        }
        // Exactly the largest a field may be, and a byte more.
        let mut largest = b"MESSAGE=".to_vec();
        largest.resize(usize::try_from(LARGEST).expect("a size"), b'a');
        let (name, value) = first_field(&with_field(ZSTD, &zstd(&largest))).expect("read");
        assert_eq!(
            (name.as_str(), value.len() as u64),
            ("MESSAGE", LARGEST - 8)
        );
        largest.push(b'a');
        for flags in [XZ, ZSTD] {
            let packed = if flags == XZ {
                xz(&largest)
            } else {
                zstd(&largest)
            };
            assert_eq!(
                first_field(&with_field(flags, &packed)),
                Err(format!(
                    "a field unpacked to more than {LARGEST} bytes, which is not read"
                ))
            );
        }
    }

    #[test]
    fn a_field_whose_object_is_not_as_the_format_says_is_left_out_and_the_entry_read() {
        let last = entries(ARCHIVED)[7];
        let pointed = |offset: u64| {
            let mut bytes = ARCHIVED.to_vec();
            point(&mut bytes, last, 0, offset);
            first_field(&bytes)
        };
        let why = |at: u64, what: &str| {
            Err(format!(
                "a field whose object is not as the format says: {at:06x}: {what}"
            ))
        };
        assert_eq!(
            pointed(last),
            why(last, "a entry object where a data object is expected")
        );
        assert_eq!(
            pointed(last + 4),
            why(last + 4, "any object at a non-64-bit boundary")
        );
        assert_eq!(pointed(8), why(8, "any object located in the file header"));
        let end = ARCHIVED.len() as u64;
        assert_eq!(
            pointed(end),
            why(end, "an object beyond the end of the file")
        );
        assert_eq!(
            pointed(end - 8),
            why(end - 8, "an object beyond the end of the file")
        );
        // An offset of 64 bits at the end of the address space, in the
        // wide file's items: no object of any size there.
        let mut wide = WIDE.to_vec();
        let third = entries(WIDE)[2];
        let far = u64::MAX - 7;
        point(&mut wide, third, 0, far);
        let read = entry(&wide, 2);
        assert_eq!(
            read.unread,
            [format!(
                "a field whose object is not as the format says: {far:06x}: an object larger \
                 than any file"
            )]
        );
        assert_eq!(read.fields, fields(&WIDE_THIRD[1..]));
        // A data object whose last bytes the file does not hold.
        let mut cut = ARCHIVED.to_vec();
        let object = data(&cut, 0, b"MESSAGE=cut");
        let at = cut.len() as u64;
        cut.extend_from_slice(&object[..object.len() - 3]);
        point(&mut cut, last, 0, at);
        assert_eq!(
            first_field(&cut),
            why(at, "an object beyond the end of the file")
        );
        // Larger than any field read.
        let mut large = ARCHIVED.to_vec();
        let mut object = data(&large, 0, b"MESSAGE=x");
        put(&mut object, 8, LARGEST + 8);
        let at = appended(&mut large, &object);
        point(&mut large, last, 0, at);
        assert_eq!(
            first_field(&large),
            Err(format!(
                "a field of {} bytes, which is not read",
                LARGEST + 8
            ))
        );
        // No field: no `=`, or a name that is no text.
        assert_eq!(
            first_field(&with_field(0, b"MESSAGE")),
            Err("a field with no `=` in it".to_owned())
        );
        assert_eq!(
            first_field(&with_field(0, b"MESS\xffAGE=x")),
            Err("a field whose name is not text".to_owned())
        );
        assert_eq!(
            first_field(&with_field(0, b"=")),
            Ok((String::new(), Vec::new()))
        );
    }

    #[test]
    fn an_entry_is_selected_by_its_small_fields_before_a_large_one_is_unpacked() {
        // The first entry's first field one of 16 MiB, compressed: what a
        // person may write, which journald stores in a few kilobytes.
        let mut bytes = ACTIVE.to_vec();
        let mut largest = b"MESSAGE=".to_vec();
        largest.resize(usize::try_from(LARGEST).expect("a size"), b'a');
        let packed = data(&bytes, ZSTD, &zstd(&largest));
        let large = appended(&mut bytes, &packed);
        let first = entries(ACTIVE)[0];
        point(&mut bytes, first, 0, large);
        let count = items(ACTIVE, first).len() as u64;
        let mut file = opened(&bytes);
        // Kept on the machine: what it was selected by is the small
        // fields alone, and its cost theirs.
        let asked = RefCell::new(Vec::new());
        let kept = file
            .selected(0, &|entry| {
                asked.borrow_mut().push(entry.clone());
                false
            })
            .expect("selected");
        assert!(!kept.shipped);
        let asked = asked.into_inner();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0], kept.entry);
        assert_eq!(kept.entry.fields.len() as u64, count - 1);
        assert!(kept.entry.unread.is_empty(), "{:?}", kept.entry.unread);
        assert!(
            kept.entry
                .fields
                .iter()
                .all(|(_, value)| (value.len() as u64) < SMALL)
        );
        assert!(kept.cost < count * SMALL, "{}", kept.cost);
        // Shipped: the large field read too, in its place, and its cost.
        let shipped = file.selected(0, &|_| true).expect("selected");
        assert!(shipped.shipped);
        assert_eq!(shipped.entry.fields.len() as u64, count);
        assert_eq!(shipped.entry.fields[0].1.len() as u64, LARGEST - 8);
        assert!(shipped.cost > LARGEST, "{}", shipped.cost);
        assert_eq!(file.entry(0).expect("whole"), shipped.entry);
    }

    #[test]
    fn the_fields_of_one_entry_are_read_to_a_bound_and_the_rest_said() {
        // One field unpacked to the largest a field may be, named again
        // and again; one too large for what is left; and a small one --
        // read first, to select the entry by, from the one budget the large
        // ones are read from after it.
        let mut bytes = ACTIVE.to_vec();
        let mut largest = b"MESSAGE=".to_vec();
        largest.resize(usize::try_from(LARGEST).expect("a size"), b'a');
        let packed = data(&bytes, ZSTD, &zstd(&largest));
        let size = packed.len() as u64;
        let large = appended(&mut bytes, &packed);
        let mut plain = vec![b'P', b'='];
        plain.resize(usize::try_from(LARGEST - 72).expect("a size"), b'p');
        let plain = data(&bytes, 0, &plain);
        let plain = appended(&mut bytes, &plain);
        let small = data(&bytes, 0, b"SMALL=1");
        let small = appended(&mut bytes, &small);
        let first = entries(ACTIVE)[0];
        let count = items(ACTIVE, first).len();
        assert!(count >= 9, "the first entry has {count} items");
        let named = [
            large, large, large, plain, small, large, large, small, small,
        ];
        for (item, offset) in named.iter().enumerate() {
            point(&mut bytes, first, item as u64, *offset);
        }
        let selected = opened(&bytes).selected(0, &|_| true).expect("selected");
        let read = selected.entry;
        // Before the selection, each large one unpacked to SMALL and the
        // plain one's header read; then three large ones whole, which leave
        // less than the plain one: it is said, and the fourth large one
        // unpacks what is left, with no room to say it.
        assert!(size < SMALL, "{size}");
        assert_eq!(
            read.unread,
            [
                format!(
                    "a field of {LARGEST} bytes, past the {ENTRY_LARGEST} bytes the fields of \
                     one entry are read to, which is not read"
                ),
                format!(
                    "fields past the {ENTRY_LARGEST} bytes the fields of one entry are read to, \
                     which are not read: 2"
                ),
            ]
        );
        // The three large ones, the three small ones, and the entry's own
        // after them, in the entry's order.
        assert_eq!(read.fields.len(), 3 + 3 + (count - 9));
        assert_eq!(read.field("SMALL"), Some(b"1".as_slice()));
        let order: Vec<&str> = read.fields[..6]
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            order,
            ["MESSAGE", "MESSAGE", "MESSAGE", "SMALL", "SMALL", "SMALL"]
        );
        assert_eq!(read.fields[0].1.len() as u64, LARGEST - 8);
        // Every byte of the bound spent, and no more.
        assert_eq!(selected.cost, number(&bytes, first + 8) + ENTRY_LARGEST);
    }

    /// A file whose bytes read are metered: what reading an entry took of
    /// it.
    #[derive(Debug)]
    struct Metered<'a> {
        bytes: &'a [u8],
        read: Cell<u64>,
    }

    impl Source for Metered<'_> {
        fn length(&self) -> std::io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
            let held = Source::read_at(&self.bytes, buffer, offset)?;
            self.read.set(self.read.get() + held as u64);
            Ok(held)
        }
    }

    /// The size of the object of the first entry of `bytes`, as the first
    /// entry array's first item names it.
    fn first_object(bytes: &[u8]) -> u64 {
        let item = number(bytes, number(bytes, 176) + 24);
        let first = if compact(bytes) {
            item & 0xffff_ffff
        } else {
            item
        };
        number(bytes, first + 8)
    }

    /// The first entry of `bytes` selected by `shipped`, and the bytes read
    /// of the file for its fields: its array and its object read before, so
    /// that what is counted is its object read again and its fields.
    fn first_selected(bytes: &[u8], shipped: bool) -> (Selected, u64) {
        let mut file = File::open(Metered {
            bytes,
            read: Cell::new(0),
        })
        .expect("opened");
        file.received(0).expect("its array and its object");
        file.source.read.set(0);
        let selected = file.selected(0, &|_| shipped).expect("selected");
        (selected, file.source.read.get() - first_object(bytes))
    }

    #[test]
    fn an_entry_naming_one_small_field_again_and_again_is_read_to_its_bound() {
        // Strand F's entry (archreview-r18 R18-21): each item names a field
        // of SMALL bytes -- read before the selection, each to SMALL -- and
        // there are more of them than the bound holds. Boundary analysis,
        // the oracle the module's bound: ENTRY_LARGEST / SMALL of them read,
        // to the byte, and the rest said in one line.
        let mut bytes = ACTIVE.to_vec();
        let mut payload = b"A=".to_vec();
        payload.resize(usize::try_from(SMALL - 72).expect("a size"), b'a');
        let object = data(&bytes, 0, &payload);
        assert_eq!(object.len() as u64, SMALL);
        let at = appended(&mut bytes, &object);
        let named = 20_000u64;
        naming(
            &mut bytes,
            &vec![at; usize::try_from(named).expect("a count")],
        );
        let read_whole = ENTRY_LARGEST / SMALL;
        for shipped in [false, true] {
            let (selected, read) = first_selected(&bytes, shipped);
            assert_eq!(read, ENTRY_LARGEST, "shipped: {shipped}");
            assert_eq!(selected.entry.fields.len() as u64, read_whole);
            assert_eq!(
                selected.entry.unread,
                [format!(
                    "fields past the {ENTRY_LARGEST} bytes the fields of one entry are read to, \
                     which are not read: {}",
                    named - read_whole
                )]
            );
        }
    }

    #[test]
    fn fields_that_take_exactly_an_entry_s_bound_are_read_whole_and_a_byte_more_is_not() {
        // Boundary analysis, the oracle the module's bound: three fields of
        // LARGEST and a fourth of what is left of ENTRY_LARGEST once each
        // of the four had its header read before the selection -- read
        // whole; the fourth a byte larger -- said, the three read.
        let rest = ENTRY_LARGEST - 3 * LARGEST - 4 * OBJECT_HEADER;
        for (fourth, whole) in [(rest, true), (rest + 1, false)] {
            let mut bytes = ACTIVE.to_vec();
            let object = |bytes: &[u8], size: u64| {
                let mut payload = b"L=".to_vec();
                payload.resize(usize::try_from(size - 72).expect("a size"), b'l');
                data(bytes, 0, &payload)
            };
            let large = object(&bytes, LARGEST);
            let large = appended(&mut bytes, &large);
            let last = object(&bytes, fourth);
            let last = appended(&mut bytes, &last);
            naming(&mut bytes, &[large, large, large, last]);
            let (selected, read) = first_selected(&bytes, true);
            assert!(read <= ENTRY_LARGEST, "{read}");
            let sizes: Vec<u64> = selected
                .entry
                .fields
                .iter()
                .map(|(_, value)| value.len() as u64 + 2)
                .collect();
            if whole {
                assert_eq!(read, ENTRY_LARGEST);
                assert_eq!(sizes, [LARGEST - 72, LARGEST - 72, LARGEST - 72, rest - 72]);
                assert_eq!(selected.entry.unread, Vec::<String>::new());
            } else {
                assert_eq!(sizes, [LARGEST - 72; 3]);
                assert_eq!(
                    selected.entry.unread,
                    [format!(
                        "a field of {fourth} bytes, past the {ENTRY_LARGEST} bytes the fields \
                         of one entry are read to, which is not read"
                    )]
                );
            }
        }
    }

    #[test]
    fn a_small_field_past_what_is_left_is_said_for_the_selection_to_see() {
        // State transition: once less than SMALL is left before the
        // selection, a field that does not fit may be one the selection
        // decides by -- it is said, so that the entry counts as a person's
        // where it cannot be told; and the larger ones are past it too.
        let mut bytes = ACTIVE.to_vec();
        let mut payload = b"A=".to_vec();
        payload.resize(usize::try_from(SMALL - 72).expect("a size"), b'a');
        let small = data(&bytes, 0, &payload);
        let small = appended(&mut bytes, &small);
        let mut payload = b"B=".to_vec();
        payload.resize(usize::try_from(2 * SMALL).expect("a size"), b'b');
        let large = data(&bytes, 0, &payload);
        let large = appended(&mut bytes, &large);
        let tiny = data(&bytes, 0, b"T=1");
        let tiny_size = tiny.len() as u64;
        let tiny = appended(&mut bytes, &tiny);
        // The large one's header first, then as many small ones as fit
        // whole, a small one that does not fit in what is left then, and a
        // tiny one that still does.
        let fitting = (ENTRY_LARGEST - OBJECT_HEADER) / SMALL;
        let left = ENTRY_LARGEST - OBJECT_HEADER - fitting * SMALL;
        // The small one that does not fit is charged its header read.
        assert!(
            left < SMALL && left - OBJECT_HEADER >= tiny_size,
            "{left} left"
        );
        let mut items = vec![large];
        items.extend(std::iter::repeat_n(
            small,
            usize::try_from(fitting).expect("a count"),
        ));
        items.extend([small, tiny]);
        naming(&mut bytes, &items);
        let asked = RefCell::new(Vec::new());
        let mut file = opened(&bytes);
        let selected = file
            .selected(0, &|entry| {
                asked.borrow_mut().push(entry.unread.clone());
                true
            })
            .expect("selected");
        let past = vec![format!(
            "fields past the {ENTRY_LARGEST} bytes the fields of one entry are read to, which \
             are not read: 2"
        )];
        assert_eq!(asked.into_inner(), std::slice::from_ref(&past));
        assert_eq!(selected.entry.unread, past);
        assert_eq!(selected.entry.fields.len() as u64, fitting + 1);
        assert_eq!(
            selected.entry.fields.last().map(|(name, _)| name.as_str()),
            Some("T")
        );
    }

    /// A data object of the property's pool, as the file `bytes` holds it.
    fn pooled(bytes: &[u8], which: usize) -> Vec<u8> {
        let sized = |name: &[u8], size: u64| {
            let mut payload = name.to_vec();
            payload.resize(usize::try_from(size).expect("a size"), b'v');
            payload
        };
        match which {
            0 => data(bytes, 0, b"TINY=1"),
            1 => data(bytes, 0, &sized(b"SMALL=", SMALL - 72)),
            2 => data(bytes, 0, &sized(b"ABOVE=", SMALL + 1)),
            3 => data(bytes, 0, &sized(b"LARGE=", LARGEST - 72)),
            4 => data(bytes, ZSTD, &zstd(&sized(b"PACKED=", LARGEST))),
            5 => data(bytes, XZ, &xz(&sized(b"XZ=", SMALL + 100))),
            6 => {
                let mut object = data(bytes, 0, b"OVERSIZED=x");
                put(&mut object, 8, LARGEST + 8);
                object
            }
            _ => data(bytes, 0, b"UNNAMED"),
        }
    }

    proptest! {
        // Fewer than the tier's count: each case reads an entry of up to
        // 64 MiB of fields three times over, as an entry, kept and shipped.
        #![proptest_config(ProptestConfig::with_cases(24))]

        #[test]
        fn no_entry_is_read_past_its_bound(
            wide in any::<bool>(),
            named in proptest::collection::vec((0..9usize, 1..600usize), 1..12),
            flood in proptest::option::of((0..12usize, 16_420..16_600usize)),
        ) {
            // Property, over entries whose items name fields of every size
            // and kind -- small, deferred, large, unpacked, too large,
            // broken, unnamed -- each named up to hundreds of times, and
            // in half of them a run of small ones, among the first items,
            // that alone takes the bound before the selection -- some of
            // them then said past it: the invariant the module's bound
            // (ENTRY_LARGEST), measured by the bytes read of the file, apart
            // from the reader's own count; and metamorphic, the entry kept
            // reads no more and costs no more than the entry shipped, and
            // its fields are among the shipped one's, in their order.
            let mut bytes = if wide { WIDE } else { ARCHIVED }.to_vec();
            // The header says XZ is among its compressions.
            bytes[12] |= 1;
            let mut pool = Vec::new();
            for which in 0..8 {
                let object = pooled(&bytes, which);
                pool.push(appended(&mut bytes, &object));
            }
            // Broken: an object in the file's header.
            pool.push(8);
            let mut items = Vec::new();
            for (which, times) in named {
                items.extend(std::iter::repeat_n(pool[which], times));
            }
            if let Some((at, times)) = flood {
                let at = at.min(items.len());
                items.splice(at..at, std::iter::repeat_n(pool[1], times));
            }
            naming(&mut bytes, &items);
            if opened(&bytes).entry(0).is_ok() {
                let (kept, kept_read) = first_selected(&bytes, false);
                let (shipped, read) = first_selected(&bytes, true);
                let fields = shipped.cost - first_object(&bytes);
                prop_assert!(read <= fields, "{read} read, {fields} charged");
                prop_assert!(fields <= ENTRY_LARGEST, "{fields}");
                prop_assert!(kept_read <= read && kept.cost <= shipped.cost);
                prop_assert!(shipped.entry.size() as u64 <= ENTRY_LARGEST);
                if flood.is_some() {
                    prop_assert!(
                        shipped
                            .entry
                            .unread
                            .iter()
                            .any(|said| said.starts_with("fields past the ")),
                        "{:?}",
                        shipped.entry.unread
                    );
                }
                let mut among = shipped.entry.fields.iter();
                for field in &kept.entry.fields {
                    prop_assert!(among.any(|shipped| shipped == field), "{field:?}");
                }
            }
        }
    }

    /// A file whose reads fail as `failure` says, after `good` of them.
    #[derive(Debug)]
    struct Failing {
        bytes: &'static [u8],
        good: Cell<usize>,
        failure: std::io::ErrorKind,
        length: bool,
    }

    impl Source for Failing {
        fn length(&self) -> std::io::Result<u64> {
            if self.length {
                Ok(self.bytes.len() as u64)
            } else {
                Err(std::io::Error::other("no length"))
            }
        }

        fn read_at(&self, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
            match self.good.get() {
                0 => Err(std::io::Error::from(self.failure)),
                good => {
                    self.good.set(good - 1);
                    Source::read_at(&self.bytes, buffer, offset)
                }
            }
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_said_as_the_kernel_says_it() {
        let failing = |good, failure, length| Failing {
            bytes: ARCHIVED,
            good: Cell::new(good),
            failure,
            length,
        };
        let said = |error: Error| atomos_error::said(&error);
        assert_eq!(
            said(File::open(failing(1, std::io::ErrorKind::Other, false)).expect_err("no length")),
            "the file could not be read: no length"
        );
        assert_eq!(
            said(
                File::open(failing(0, std::io::ErrorKind::PermissionDenied, true))
                    .expect_err("no header")
            ),
            "the file could not be read: permission denied"
        );
        let mut file =
            File::open(failing(1, std::io::ErrorKind::PermissionDenied, true)).expect("opened");
        assert_eq!(
            said(file.entry(0).expect_err("no array")),
            "the file could not be read: permission denied"
        );
        // A field that cannot be read is no field left out: the entry
        // cannot be read.
        let mut file =
            File::open(failing(5, std::io::ErrorKind::PermissionDenied, true)).expect("opened");
        assert!(matches!(file.entry(0), Err(Error::Unread(_))));
    }

    /// A file whose every read is interrupted once before it is made.
    #[derive(Debug)]
    struct Interrupted<'a> {
        bytes: &'a [u8],
        interrupted: Cell<bool>,
    }

    impl Source for Interrupted<'_> {
        fn length(&self) -> std::io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
            if self.interrupted.replace(!self.interrupted.get()) {
                Source::read_at(&self.bytes, buffer, offset)
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            }
        }
    }

    #[test]
    fn a_read_a_signal_interrupts_is_made_again() {
        let mut file = File::open(Interrupted {
            bytes: ARCHIVED,
            interrupted: Cell::new(false),
        })
        .expect("opened");
        assert_eq!(file.entry(2).expect("an entry"), entry(ARCHIVED, 2));
    }

    #[test]
    fn an_entry_that_cannot_be_had_says_where_and_why() {
        // No journal file.
        assert_eq!(
            atomos_error::said(&File::open(b"LPKSHHRH".as_slice()).expect_err("refused")),
            "its header is not one journalctl reads: shorter than a header (No data available)"
        );
        // Past what the header counts.
        assert_eq!(
            refused(ARCHIVED, 8),
            "entry 8 was asked of a file whose header counts 8"
        );
        // Counted, and not in the arrays: the second's first empty item,
        // and past the last array's end.
        let second = number(ARCHIVED, 256) & 0xffff_ffff;
        assert_eq!(
            refused(&counting(ARCHIVED, 9), 8),
            format!(
                "an object in it is not as the format says: {second:06x}: entry 8 is counted \
                 and not in its array"
            )
        );
        assert_eq!(
            refused(&counting(ARCHIVED, 13), 12),
            format!(
                "an object in it is not as the format says: {second:06x}: the arrays end before \
                 entry 12, which is counted"
            )
        );
        // An entry counted where the header names no array.
        let mut headless = ARCHIVED.to_vec();
        put(&mut headless, 176, 0);
        put(&mut headless, 256, 0);
        assert_eq!(
            refused(&headless, 0),
            "an object in it is not as the format says: 000000: any object located in the file \
             header"
        );
        // An array's item that names no entry, and an entry too large.
        let first = number(ARCHIVED, 176);
        let mut elsewhere = ARCHIVED.to_vec();
        put(&mut elsewhere, first + 24, first);
        assert_eq!(
            refused(&elsewhere, 0),
            format!(
                "an object in it is not as the format says: {first:06x}: a entry array object \
                 where a entry object is expected"
            )
        );
        let entry = entries(ARCHIVED)[0];
        let mut large = ARCHIVED.to_vec();
        put(&mut large, entry + 8, LARGEST + 1);
        assert_eq!(
            refused(&large, 0),
            format!(
                "the object at {entry:#x} says it is {} bytes long, more than {LARGEST} are read",
                LARGEST + 1
            )
        );
        let mut large = ARCHIVED.to_vec();
        put(&mut large, first + 8, LARGEST + 8);
        assert!(matches!(
            opened(&large).entry(0),
            Err(Error::Oversized { at, size }) if at == first && size == LARGEST + 8
        ));
    }

    #[test]
    fn a_file_cut_short_after_it_was_opened_reads_as_ending_there() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("system.journal");
        std::fs::write(&path, ARCHIVED).expect("written");
        let mut file = File::open(std::fs::File::open(&path).expect("opened")).expect("a journal");
        assert_eq!(file.entry(0).expect("an entry").seqnum, 1);
        // Cut inside the archived file's last entry, after its array.
        let last = entries(ARCHIVED)[7];
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|cut| cut.set_len(last + 8))
            .expect("cut");
        assert_eq!(
            atomos_error::said(&file.entry(7).expect_err("cut")),
            format!(
                "an object in it is not as the format says: {last:06x}: an object beyond the \
                 end of the file"
            )
        );
        // Cut before the first array.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|cut| cut.set_len(1000))
            .expect("cut");
        let first = number(ARCHIVED, 176);
        let mut file_again = file;
        assert_eq!(
            atomos_error::said(&file_again.entry(0).expect_err("cut")),
            format!(
                "an object in it is not as the format says: {first:06x}: an object beyond the \
                 end of the file"
            )
        );
    }

    /// Every entry of `bytes` that reads, as many as it counts and at most
    /// a few hundred.
    fn read_every_entry(bytes: &[u8]) {
        if let Ok(mut file) = File::open(bytes) {
            let _ = (file.id(), file.written());
            for index in 0..file.entries().min(256) {
                if let Ok(read) = file.entry(index) {
                    let _ = read.field("MESSAGE");
                }
            }
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_as_a_journal_file_or_refused_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        ) {
            read_every_entry(&bytes);
        }

        #[test]
        fn a_fixture_with_bytes_changed_is_read_or_refused_never_a_panic(
            fixture in 0..5usize,
            changes in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..16),
            header in any::<bool>(),
        ) {
            let mut bytes = [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED][fixture].to_vec();
            // Where journald wrote: the header, or its objects up to the
            // tail and a little past it.
            let span = if header { 272 } else { usize::try_from(number(&bytes, 136)).expect("an offset") + 4096 };
            for (at, byte) in changes {
                let at = at.index(span);
                bytes[at] ^= byte;
            }
            read_every_entry(&bytes);
        }
    }
}
