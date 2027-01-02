// SPDX-License-Identifier: Apache-2.0

//! One journal file, read an entry at a time where it lies -- one journald
//! may still be writing -- by the journal's one reader of the format
//! ([`crate::reader`]): the header read as the file is opened,
//! which the journal does again at every look, each object read at its
//! offset and held to every check systemd makes before it trusts a byte;
//! and here, an entry's fields taken from its data objects, unpacked where
//! journald compressed them, which the shared reader leaves to the readers
//! of whole entries, behind this module's feature.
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

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::{Xz, Zstd};

use crate::file::compression::{LZ4, XZ, ZSTD};
use crate::file::{Broken, COMPRESSED, Header, Kind, OBJECT_HEADER, Object, State, at, entry};
use crate::reader::{Error, LARGEST, Reader, SMALL, Source, Stamp};

/// The most bytes the fields of one entry are read to: the data objects
/// read and, where compressed, what they unpack to, and what is said of a
/// field not read -- room for a few fields as large as [`LARGEST`], and a
/// bound on an entry whose items name one field again and again, or more
/// fields than journald ever writes to one entry. One budget for the
/// fields read to select the entry and those read where it is shipped;
/// each item is charged at least its object's header, [`OBJECT_HEADER`]
/// bytes, which is read of it whatever it holds.
pub const ENTRY_LARGEST: u64 = 4 * LARGEST;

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

/// The identity journald gives a file when it makes it (`file_id`),
/// which stays with it under every name it is put away under: what the
/// cursor counts a file's entries shipped by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub [u8; 16]);

/// When journald received an entry, in microseconds since 1970, and its
/// number (`seqnum`): what orders it among the entries of other files,
/// the instant first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Received {
    /// The instant.
    pub realtime: u64,
    /// The number, which orders entries received at one instant.
    pub seqnum: u64,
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

/// A journal file, read where it lies: the journal's one reader of it,
/// and what this program knows of it beside.
#[derive(Debug)]
pub struct File<S> {
    /// The file, read.
    reader: Reader<S>,
    /// Whether it is known put away whatever its header says: a file
    /// journald put aside as damaged.
    put_away: bool,
}

impl<S: Source> File<S> {
    /// The file `source` holds, its header read and checked.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where it cannot be read, [`Error::Unreadable`]
    /// where its header is no journal file's.
    pub fn open(source: S) -> Result<Self, Error> {
        Ok(Self {
            reader: Reader::open(source)?,
            put_away: false,
        })
    }

    /// Its header, as it was last read.
    #[must_use]
    pub fn header(&self) -> &Header {
        self.reader.header()
    }

    /// What it is read from.
    #[must_use]
    pub fn source(&self) -> &S {
        self.reader.source()
    }

    /// The identity journald gave it when it made it (`file_id`), which
    /// stays with it when it is put away under another name.
    #[must_use]
    pub fn id(&self) -> FileId {
        FileId(self.reader.id())
    }

    /// Whether journald may still write it: a file put away is not --
    /// archived, or [`File::put_away`].
    #[must_use]
    pub fn written(&self) -> bool {
        !self.put_away && self.header().state() != State::Archived
    }

    /// Read on from where `earlier` -- this file opened before -- last
    /// found an entry ([`Reader::resume`]).
    pub fn resume(&mut self, earlier: Self) {
        self.reader.resume(earlier.reader);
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
        self.reader.entries()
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
        let object = self.reader.checked(offset, &bytes, Kind::Entry)?;
        let mut boot_id = [0u8; 16];
        boot_id.copy_from_slice(&object.bytes()[entry::BOOT_ID..entry::BOOT_ID + 16]);
        let mut sequence = [0u8; 16];
        sequence.copy_from_slice(
            self.header()
                .header_bytes(at::SEQNUM_ID, at::SEQNUM_ID + 16),
        );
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
    pub fn received(&mut self, index: u64) -> Result<Received, Error> {
        let offset = self.reader.entry_offset(index)?;
        let stamp = self.reader.stamp(offset)?;
        Ok(Received {
            realtime: stamp.realtime,
            seqnum: stamp.seqnum,
        })
    }

    /// Where entry `index` lies in time and in journald's numbering, and
    /// the boot it was written in, read from the entry object alone, none
    /// of its fields.
    ///
    /// # Errors
    ///
    /// As [`File::entry`], but for its fields.
    pub fn stamp(&mut self, index: u64) -> Result<Stamp, Error> {
        let offset = self.reader.entry_offset(index)?;
        self.reader.stamp(offset)
    }

    /// Where the entry at `offset` lies, as [`File::stamp`] says it.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`], [`Error::Broken`] or [`Error::Oversized`] where
    /// no entry object can be had there.
    pub fn stamp_at(&self, offset: u64) -> Result<Stamp, Error> {
        self.reader.stamp(offset)
    }

    /// The offsets of the entries holding exactly the field `field`,
    /// `NAME=value`, in the order the file holds them, found through its
    /// hash table ([`Reader::holding`]).
    ///
    /// # Errors
    ///
    /// As [`Reader::holding`]: [`Error::Unkeyed`] for a file whose hash
    /// tables are not keyed by its identity.
    pub fn holding(&self, field: &[u8]) -> Result<Vec<u64>, Error> {
        self.reader.holding(field)
    }

    /// The offset and the bytes of entry `index`'s object, of those the
    /// header counts.
    fn entry_object(&mut self, index: u64) -> Result<(u64, Vec<u8>), Error> {
        let offset = self.reader.entry_offset(index)?;
        Ok((offset, self.reader.object_bytes(offset, LARGEST)?))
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
        let bytes = match self.reader.object_bytes(offset, LARGEST.min(*left)) {
            Ok(bytes) => bytes,
            Err(Error::Oversized { size, .. }) if size > LARGEST => {
                return Ok(Err(Unread::Oversized { size }));
            }
            Err(Error::Oversized { size, .. }) => return Ok(Err(Unread::PastTheEntry { size })),
            Err(Error::Broken(error)) => return Ok(Err(Unread::Broken(error))),
            Err(error) => return Err(error),
        };
        *left = left.saturating_sub(bytes.len() as u64);
        let object = match self.header().object(offset, &bytes, Some(Kind::Data)) {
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
        ZSTD => Decoder::new(Zstd::default(), payload, bounds),
        XZ => Decoder::new(Xz::default(), payload, bounds),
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
    use std::io::Write as _;
    use std::sync::OnceLock;

    use atomos_archive_encoder::{Encoder, Encoding, zstd_frame};
    use atomos_archive_methods::{Xz, Zstd};
    use proptest::prelude::{any, prop_assert, proptest};

    use super::super::tests::forging::{
        ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE, appended, compact, data, entries, id, items,
        naming, number, point, put,
    };
    use super::{ENTRY_LARGEST, Entry, Error, File, LARGEST, LZ4, SMALL, Selected, XZ, ZSTD};
    use crate::file::OBJECT_HEADER;
    use crate::reader::{Reader, Source, Stamp};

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
        zstd_frame(Zstd(0), bytes).expect("compressed")
    }

    /// `bytes` compressed with XZ, as journald compresses a field.
    fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut encoder =
            Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("compressed");
        encoder.finish().expect("compressed")
    }

    #[test]
    fn every_entry_of_every_fixture_reads_as_journalctl_says_it() {
        for (bytes, sequence, said) in SAID {
            let mut file = opened(bytes);
            assert_eq!(file.entries(), said.len() as u64);
            for (index, (seqnum, realtime, monotonic, count, message)) in said.iter().enumerate() {
                let read = file.entry(index as u64).expect("an entry");
                assert_eq!(atomos_hexadecimal::encode(read.sequence), sequence);
                assert_eq!(atomos_hexadecimal::encode(read.boot_id), BOOT);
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
    fn the_entries_the_shared_reader_finds_by_a_field_are_those_read_holding_it() {
        // Every field of every entry looked up by the shared reader's hash
        // tables: the entries it finds stamped as this file reads those
        // holding the field, and their fields read alike.
        let (mut looked_up, mut packed) = (0, 0);
        for (bytes, _, _) in SAID {
            let mut file = opened(bytes);
            let read: Vec<Entry> = (0..file.entries())
                .map(|index| file.entry(index).expect("an entry"))
                .collect();
            let reader = Reader::open(bytes).expect("a journal");
            for (name, value) in read.iter().flat_map(|entry| entry.fields.iter()) {
                let field = [name.as_bytes(), b"=", value].concat();
                let mut holding: Vec<Stamp> = read
                    .iter()
                    .filter(|entry| entry.field(name) == Some(value.as_slice()))
                    .map(|entry| Stamp {
                        sequence: entry.sequence,
                        seqnum: entry.seqnum,
                        realtime: entry.realtime,
                        monotonic: entry.monotonic,
                        boot_id: entry.boot_id,
                    })
                    .collect();
                let offsets = match reader.holding(&field) {
                    // journald compresses only what is long.
                    Err(Error::Packed { .. }) => {
                        assert!(field.len() > 512, "{name} packed");
                        continue;
                    }
                    found => found.expect("looked up"),
                };
                let mut found: Vec<Stamp> = offsets
                    .iter()
                    .map(|offset| reader.stamp(*offset).expect("stamped"))
                    .collect();
                holding.sort_by_key(|stamp| stamp.seqnum);
                found.sort_by_key(|stamp| stamp.seqnum);
                assert_eq!(found, holding, "{name}");
                for offset in offsets {
                    match reader.field(offset, name) {
                        // A compressed field before it, which may be of
                        // its name: the entry holds a long one.
                        Err(Error::Packed { .. }) => {
                            let seqnum = reader.stamp(offset).expect("stamped").seqnum;
                            let long = read
                                .iter()
                                .filter(|entry| entry.seqnum == seqnum)
                                .flat_map(|entry| entry.fields.iter())
                                .any(|(_, value)| value.len() > 512);
                            assert!(long, "{name} of entry {seqnum} packed");
                            packed += 1;
                        }
                        read_alone => {
                            assert_eq!(read_alone.expect("read"), Some(value.clone()), "{name}");
                        }
                    }
                }
                looked_up += 1;
            }
        }
        assert!(looked_up > 300, "{looked_up}");
        // The archived file's last entry holds a compressed message, which
        // its fields after it are not read past.
        assert!(packed > 0);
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
            atomos_hexadecimal::encode(opened(ACTIVE).id().0),
            "3ce75642ab594a20adde176d606950a7"
        );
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
        file.source().read.set(0);
        let selected = file.selected(0, &|_| shipped).expect("selected");
        (selected, file.source().read.get() - first_object(bytes))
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

    /// A data object of the property's pool, as the file `bytes` holds it,
    /// each at a bound of the reader's: 0 a field of a few bytes; 1 one
    /// whose object is [`SMALL`] bytes in a compact file, the most a field
    /// is read to before the selection, and 2 one past it; 3 one whose
    /// object is [`LARGEST`] bytes in a compact file, the largest read; 4
    /// one packed by Zstandard that unpacks to [`LARGEST`] bytes, and 5 one
    /// packed by XZ that unpacks past [`SMALL`]; 6 one whose object says it
    /// is past [`LARGEST`], which is not read; 7 one with no `=`.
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

    /// The file the property's entries are made in, `wide` or not, and
    /// where its pool lies: its header saying XZ is among its compressions,
    /// the pool's eight objects ([`pooled`]) appended, and a broken one --
    /// an offset in the file's header -- last. The cases of one kind of
    /// file name the same pool, and making it is most of a case's work --
    /// two of its objects repeat a byte to about [`LARGEST`] bytes, and one
    /// of them is then packed by Zstandard -- so each pool is made once a
    /// run and held to the program's end, a little over 16 MiB each, and
    /// each case copies it; the cases differ in the entry that names the
    /// pool, which each makes anew.
    fn pooled_file(wide: bool) -> &'static (Vec<u8>, Vec<u64>) {
        static ARCHIVED_POOL: OnceLock<(Vec<u8>, Vec<u64>)> = OnceLock::new();
        static WIDE_POOL: OnceLock<(Vec<u8>, Vec<u64>)> = OnceLock::new();
        let made = if wide { &WIDE_POOL } else { &ARCHIVED_POOL };
        made.get_or_init(|| {
            let mut bytes = if wide { WIDE } else { ARCHIVED }.to_vec();
            bytes[12] |= 1;
            let mut pool = Vec::new();
            for which in 0..8 {
                let object = pooled(&bytes, which);
                pool.push(appended(&mut bytes, &object));
            }
            pool.push(8);
            (bytes, pool)
        })
    }

    proptest! {
        // Fewer than the tier's count: each case reads an entry of up to
        // 64 MiB of fields three times over, as an entry, kept and shipped.
        #![proptest_config(atomos_testkit::properties::with_cases(24))]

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
            let (file, pool) = pooled_file(wide);
            let mut bytes = file.clone();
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

    /// A file whose reads are refused after `good` of them.
    #[derive(Debug)]
    struct Failing {
        bytes: &'static [u8],
        good: Cell<usize>,
    }

    impl Source for Failing {
        fn length(&self) -> std::io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
            match self.good.get() {
                0 => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
                good => {
                    self.good.set(good - 1);
                    Source::read_at(&self.bytes, buffer, offset)
                }
            }
        }
    }

    #[test]
    fn a_field_that_cannot_be_read_is_no_field_left_out_and_the_entry_unread() {
        // The header, the array's and the entry's reads made, the first
        // field's not: the entry cannot be read.
        let mut file = File::open(Failing {
            bytes: ARCHIVED,
            good: Cell::new(5),
        })
        .expect("opened");
        assert_eq!(
            atomos_error::said(&file.entry(0).expect_err("unread")),
            "the file could not be read: permission denied"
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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
