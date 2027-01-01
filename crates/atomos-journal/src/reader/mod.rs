// SPDX-License-Identifier: Apache-2.0

//! One journal file read where it lies -- one journald may still be
//! writing -- by the journal's one reader of the format
//! ([`crate::file`]), an object at a time, from any [`Source`]: the header
//! read as the file is opened, each object read at its offset and held to
//! every check systemd makes before it trusts a byte.
//!
//! What every reader of journald's files shares, and nothing more:
//!
//! - an entry found by its index along the chain of entry arrays, the
//!   array the last one was in kept, so that entries read one after
//!   another read each array once ([`Reader::entry_offset`]), and a file
//!   opened again reads on from there ([`Reader::resume`]);
//! - an entry's place in time -- its sequence, number, wall-clock and
//!   monotonic times and boot -- from the entry object alone
//!   ([`Reader::stamp`]);
//! - the entries holding one exact field, `NAME=value`, found as
//!   `journalctl NAME=value` finds them: through the file's data hash
//!   table, keyed with SipHash-2-4 by the file's identity, to the one data
//!   object of that payload, and along that object's own list of entries
//!   ([`Reader::holding`]) -- never by reading every entry;
//! - a small field of an entry, as journald stores it unpacked
//!   ([`Reader::field`]).
//!
//! Nothing here unpacks a compressed field: journald compresses a payload
//! of 512 bytes and more, which no lookup here asks for, and the shipper
//! (`atomos-node`), which reads every field, unpacks them itself with
//! Debian's libraries -- which no other program that links this crate
//! links (decision 0039). A compressed object met where its payload
//! matters is said ([`Error::Packed`]), never guessed at.
//!
//! Nothing is read that the header does not count: an entry is followed
//! only once the header says it is there (`n_entries`), which journald
//! raises once the entry's data objects and the entry object are written
//! and the entry is in the file's array of entries. The header is read
//! before the file's length, which journald grows before it writes into
//! what it added, so that every object of an entry counted lies within
//! that length. Every offset and every length comes from a file whoever
//! was root could write, and is checked before a byte is read at it; an
//! object larger than [`LARGEST`] is not read at all, and every chain --
//! of arrays, of a hash bucket's objects -- moves forward through the file
//! or is refused, so that no crafted loop holds a reader.

mod siphash;
mod source;

use crate::file::{
    Broken, COMPRESSED, HEADER, Header, Kind, OBJECT_HEADER, Object, Unreadable, at, data, entry,
    entry_array, incompatible, number, object_size, valid_count,
};

pub use source::Source;

/// The most bytes one object may take to be read: a field of 16 MiB is a
/// core dump's, never a line, and nothing larger is read into memory.
/// journald itself takes a field of up to 768 MiB.
pub const LARGEST: u64 = 16 << 20;

/// The most bytes of a value [`Reader::field`] reads: the fields a reader
/// looks an entry up by -- a unit's name, a priority, a line a program of
/// atomos's said -- are a few bytes each, which journald never compresses
/// (it compresses from 512 bytes).
pub const SMALL: u64 = 4 << 10;

/// An object's header in bytes, as an array is sized: [`OBJECT_HEADER`],
/// which the format fixes at 16.
const OBJECT_HEADER_BYTES: usize = 16;
const _: () = assert!(OBJECT_HEADER == OBJECT_HEADER_BYTES as u64);

/// The bytes of a hash table's item: the offsets of the first and the last
/// object of its bucket (`HashItem`).
const HASH_ITEM: u64 = 16;

atomos_error::error! {
    /// Why a journal file, or what was asked of it, could not be read.
    #[derive(Debug)]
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
        /// An object larger than [`LARGEST`], or a value larger than
        /// [`SMALL`] where a small field is asked, which is not read.
        #[error("the object at {at:#x} says it is {size} bytes long, more than {most} are read")]
        Oversized {
            /// Where it is.
            at: u64,
            /// The size it says.
            size: u64,
            /// The most that is read of it.
            most: u64,
        },
        /// An entry beyond those the header counts.
        #[error("entry {index} was asked of a file whose header counts {entries}")]
        Beyond {
            /// The entry asked.
            index: u64,
            /// How many the header counts.
            entries: u64,
        },
        /// A file whose hash tables are not keyed by its identity, which
        /// systemd 257 never writes: its Jenkins hashes are not looked up here.
        #[error("its hash tables are not keyed by its identity, as systemd 257 keys every file's")]
        Unkeyed,
        /// A compressed data object where its payload is to be compared or
        /// read, which this reader does not unpack.
        #[error("the data object at {at:#x} is compressed ({flags:#b}), which is not unpacked here")]
        Packed {
            /// Where it is.
            at: u64,
            /// Its compression flags.
            flags: u8,
        },
    }
}

/// Where an entry lies in time and in journald's numbering, read from the
/// entry object alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The sequence its number is of (`seqnum_id`): one per journal, which
    /// an entry copied from the volatile journal to the persistent one
    /// keeps.
    pub sequence: [u8; 16],
    /// Its sequence number, in that sequence (`seqnum`).
    pub seqnum: u64,
    /// When journald received it, in microseconds since 1970, by the
    /// machine's clock as it was then.
    pub realtime: u64,
    /// When, in microseconds since its boot began (`CLOCK_MONOTONIC`).
    pub monotonic: u64,
    /// The boot it was written in.
    pub boot_id: [u8; 16],
}

/// A journal file, read where it lies.
#[derive(Debug)]
pub struct Reader<S> {
    /// What it is read from.
    source: S,
    /// Its header, as it was read when the file was opened.
    header: Header,
    /// The entry array the last entry was found in: a reader that reads
    /// one entry after another reads each array once. Every item of an
    /// entry the header counts was written before it was read, and the
    /// header is not read again, so what was read of it holds -- and where
    /// the file is opened again, its place in the chain without its bytes
    /// ([`Reader::resume`]).
    array: Option<Array>,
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

impl<S: Source> Reader<S> {
    /// The file `source` holds, its header read and checked.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where it cannot be read, [`Error::Unreadable`]
    /// where its header is no journal file's.
    pub fn open(source: S) -> Result<Self, Error> {
        let mut bytes = [0u8; HEADER];
        let held = read_at(&source, &mut bytes, 0)?;
        let length = source.length().map_err(Error::Unread)?;
        let header = Header::read(&bytes[..held], length).map_err(Error::Unreadable)?;
        Ok(Self {
            source,
            header,
            array: None,
        })
    }

    /// Its header, as it was read when the file was opened.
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
    /// stays with it when it is put away under another name -- and which
    /// keys its hash tables.
    #[must_use]
    pub fn id(&self) -> [u8; 16] {
        let mut id = [0u8; 16];
        id.copy_from_slice(self.header.header_bytes(at::FILE_ID, at::FILE_ID + 16));
        id
    }

    /// How many entries its header counts.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.header.entries()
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

    /// The offset of entry `index`, from nought, of those its header
    /// counts: followed along the chain of entry arrays from the header's,
    /// or from the array the last entry was in where `index` is not before
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] past them; [`Error::Unread`], [`Error::Broken`] or
    /// [`Error::Oversized`] where an array cannot be had.
    pub fn entry_offset(&mut self, index: u64) -> Result<u64, Error> {
        let entries = self.header.entries();
        if index >= entries {
            return Err(Error::Beyond { index, entries });
        }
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
                    return broken(
                        offset,
                        format!("entry {index} is counted and not in its array"),
                    );
                }
                return Ok(item);
            }
            if next == 0 {
                return broken(
                    offset,
                    format!("the arrays end before entry {index}, which is counted"),
                );
            }
            first += held;
            offset = next;
        }
    }

    /// Where the entry at `offset` lies in time and in journald's
    /// numbering, from its entry object alone.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`], [`Error::Broken`] or [`Error::Oversized`] where
    /// no entry object can be had there.
    pub fn stamp(&self, offset: u64) -> Result<Stamp, Error> {
        let bytes = self.object_bytes(offset, LARGEST)?;
        let object = self.checked(offset, &bytes, Kind::Entry)?;
        let mut sequence = [0u8; 16];
        sequence.copy_from_slice(self.header.header_bytes(at::SEQNUM_ID, at::SEQNUM_ID + 16));
        let mut boot_id = [0u8; 16];
        boot_id.copy_from_slice(&object.bytes()[entry::BOOT_ID..entry::BOOT_ID + 16]);
        Ok(Stamp {
            sequence,
            seqnum: object.field(entry::SEQNUM),
            realtime: object.field(entry::REALTIME),
            monotonic: object.field(entry::MONOTONIC),
            boot_id,
        })
    }

    /// The offsets of the entries that hold exactly the field `field`,
    /// `NAME=value`, in the order the file holds them: its data object
    /// found through the data hash table, as journald finds it
    /// (`journal_file_find_data_object_with_hash`), and that object's own
    /// list of the entries naming it followed -- its first entry, then the
    /// chain of entry arrays it heads, as many as it counts. None where no
    /// entry holds it.
    ///
    /// A data object of the same hash that journald compressed is no
    /// payload compared here: journald compresses a payload of 512 bytes
    /// and more, and a hash equal to one of a short field's is said
    /// ([`Error::Packed`]) rather than taken for a different field.
    ///
    /// # Errors
    ///
    /// [`Error::Unkeyed`] for a file whose hash tables are not keyed;
    /// [`Error::Unread`], [`Error::Broken`] or [`Error::Oversized`] where
    /// the table, a bucket's object or an array cannot be had, or where a
    /// chain does not move forward through the file.
    pub fn holding(&self, field: &[u8]) -> Result<Vec<u64>, Error> {
        if self.header.incompatible() & incompatible::KEYED_HASH == 0 {
            return Err(Error::Unkeyed);
        }
        let Some(found) = self.data_object(field)? else {
            return Ok(Vec::new());
        };
        self.entries_naming(found)
    }

    /// The data object of the payload `field`, where the file holds one:
    /// its bucket in the data hash table, and the objects of the bucket
    /// followed, each after the last.
    fn data_object(&self, field: &[u8]) -> Result<Option<u64>, Error> {
        let table = self.header.field(at::DATA_HASH_TABLE_OFFSET);
        let items = self.header.field(at::DATA_HASH_TABLE_SIZE) / HASH_ITEM;
        if items == 0 {
            return Ok(None);
        }
        let hash = siphash::siphash24(&self.id(), field);
        let bucket = table + (hash % items) * HASH_ITEM;
        let mut item = [0u8; 8];
        if read_at(&self.source, &mut item, bucket)? < item.len() {
            return broken(bucket, "a hash table item beyond the end of the file");
        }
        let mut offset = u64::from_le_bytes(item);
        let mut previous = 0;
        let payload_at = self.header.data_payload_offset();
        while offset != 0 {
            if offset <= previous {
                return broken(
                    previous,
                    format!("a hash chain that goes back to {offset:#x}"),
                );
            }
            let head = self.bytes_at(offset, payload_at)?;
            Self::checked_head(offset, &head, Kind::Data)?;
            let size = object_size(&head);
            if number::<8>(&head, data::HASH) == hash && head[1] & COMPRESSED != 0 {
                return Err(Error::Packed {
                    at: offset,
                    flags: head[1],
                });
            }
            if number::<8>(&head, data::HASH) == hash
                && size.checked_sub(payload_at) == Some(field.len() as u64)
            {
                let bytes = self.object_bytes(offset, LARGEST)?;
                if self.checked(offset, &bytes, Kind::Data)?.payload() == field {
                    return Ok(Some(offset));
                }
            }
            previous = offset;
            offset = number::<8>(&head, data::NEXT_HASH_OFFSET);
        }
        Ok(None)
    }

    /// The entries the data object at `offset` names: its first, then the
    /// items of the arrays it heads, as many as it counts. In a file
    /// journald still writes, an entry may be named since the header was
    /// read: journald writes an entry before it names it, and counts it
    /// once it is named, so every entry counted is there.
    fn entries_naming(&self, offset: u64) -> Result<Vec<u64>, Error> {
        let head = self.bytes_at(offset, self.header.data_payload_offset())?;
        let counted = number::<8>(&head, data::ENTRIES);
        if !valid_count(counted) {
            return broken(offset, format!("a data object naming {counted} entries"));
        }
        let mut found = Vec::new();
        let first = number::<8>(&head, data::ENTRY_OFFSET);
        if first != 0 {
            found.push(first);
        }
        let mut array = number::<8>(&head, data::ENTRY_ARRAY_OFFSET);
        while (found.len() as u64) < counted {
            if array == 0 {
                return broken(
                    offset,
                    format!(
                        "the arrays of a data object end after {} of the {counted} entries it \
                         names",
                        found.len()
                    ),
                );
            }
            let bytes = self.object_bytes(array, LARGEST)?;
            let object = self.checked(array, &bytes, Kind::EntryArray)?;
            let length = object.entry_array_len();
            let wanted = counted - found.len() as u64;
            found.extend(
                (0..length.min(wanted))
                    .map(|index| object.entry_array_item(index))
                    .take_while(|item| *item != 0),
            );
            array = object.field(entry_array::NEXT);
        }
        Ok(found)
    }

    /// The value of the first field `name` of the entry at `entry`, as
    /// journald stores it, unpacked: none where the entry names no field
    /// of that name.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`], [`Error::Broken`] or [`Error::Oversized`] where
    /// the entry or one of its data objects cannot be had;
    /// [`Error::Oversized`] for a value of that name larger than [`SMALL`];
    /// [`Error::Packed`] for a compressed field met before it, which may
    /// be of that name.
    pub fn field(&self, entry: u64, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let bytes = self.object_bytes(entry, LARGEST)?;
        let items: Vec<u64> = self
            .checked(entry, &bytes, Kind::Entry)?
            .entry_items()
            .collect();
        let payload_at = self.header.data_payload_offset();
        let named = [name.as_bytes(), b"="].concat();
        let named_end = payload_at + named.len() as u64;
        for item in items {
            let head = self.bytes_at(item, payload_at)?;
            Self::checked_head(item, &head, Kind::Data)?;
            if head[1] & COMPRESSED != 0 {
                return Err(Error::Packed {
                    at: item,
                    flags: head[1],
                });
            }
            let size = object_size(&head);
            if size < named_end || !self.bytes_at(item, named_end)?.ends_with(&named) {
                continue;
            }
            let most = named_end + SMALL;
            if size > most {
                return Err(Error::Oversized {
                    at: item,
                    size,
                    most,
                });
            }
            let bytes = self.object_bytes(item, most)?;
            let payload = self.checked(item, &bytes, Kind::Data)?.payload();
            return Ok(Some(payload[named.len()..].to_vec()));
        }
        Ok(None)
    }

    /// The object at `offset` held to its kind and every check of it.
    ///
    /// # Errors
    ///
    /// [`Error::Broken`] where it is not as the format says.
    pub fn checked<'a>(
        &self,
        offset: u64,
        bytes: &'a [u8],
        kind: Kind,
    ) -> Result<Object<'a>, Error> {
        self.header
            .object(offset, bytes, Some(kind))
            .map_err(Error::Broken)
    }

    /// The first bytes of the object at `offset`, `head` of them read where
    /// an object may lie ([`Reader::bytes_at`]): its kind, and that it is no
    /// shorter than they are, held to the format before more of it is read.
    fn checked_head(offset: u64, head: &[u8], kind: Kind) -> Result<(), Error> {
        let size = object_size(head);
        match Kind::of(head[0]) {
            Some(found) if found != kind => broken(
                offset,
                format!(
                    "a {} object where a {} object is expected",
                    found.word(),
                    kind.word()
                ),
            ),
            Some(_) if size < head.len() as u64 => broken(
                offset,
                format!(
                    "a {} object of size {size}, smaller than its fields",
                    kind.word()
                ),
            ),
            Some(_) => Ok(()),
            None => broken(offset, format!("an object of invalid type ({})", head[0])),
        }
    }

    /// `length` bytes at `offset`, all of them: an object that ends before
    /// them lies beyond the end of the file.
    fn bytes_at(&self, offset: u64, length: u64) -> Result<Vec<u8>, Error> {
        self.header.placed(offset, None).map_err(Error::Broken)?;
        if offset
            .checked_add(length)
            .is_none_or(|end| end > self.header.length())
        {
            return broken(offset, "an object beyond the end of the file");
        }
        // Within the file's length, which was read as a u64 of a file in
        // memory or on disk: within a usize where a reader holds it.
        let mut bytes = vec![0u8; usize::try_from(length).unwrap_or(0)];
        if read_at(&self.source, &mut bytes, offset)? < bytes.len() {
            return broken(offset, "an object beyond the end of the file");
        }
        Ok(bytes)
    }

    /// The bytes of the object at `offset`, as many as its header says it
    /// holds, or fewer where the file ends before them -- which the
    /// format's checks then refuse; [`Error::Oversized`] where that is
    /// more than `most`, at most [`LARGEST`].
    ///
    /// # Errors
    ///
    /// [`Error::Broken`] for an offset no object may lie at;
    /// [`Error::Unread`] where the bytes cannot be read;
    /// [`Error::Oversized`] as said.
    pub fn object_bytes(&self, offset: u64, most: u64) -> Result<Vec<u8>, Error> {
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
        let most = most.min(LARGEST);
        if size > most {
            return Err(Error::Oversized {
                at: offset,
                size,
                most,
            });
        }
        // At most `most`, at most LARGEST, so within a usize; its header
        // read once, so that what is read of an object is its size. One
        // that says it is shorter than its header is as many of its bytes
        // as it says, which the format's checks refuse.
        let size = usize::try_from(size).unwrap_or(0);
        // Zeroed as it is allocated, not byte by byte as `Vec::resize`
        // writes them: an object may say up to LARGEST bytes where the file
        // holds far fewer, and Rust 1.101's `resize` checks each byte it
        // writes in a build with debug assertions -- five times slower on
        // read_journal_entries's largest seed, in the instrumented build the
        // fuzz stage measures.
        let mut bytes = vec![0; size.max(first.len())];
        let (prefix, rest) = bytes.split_at_mut(first.len());
        prefix.copy_from_slice(&first);
        let held = read_at(&self.source, rest, offset + OBJECT_HEADER)?;
        bytes.truncate(size.min(first.len() + held));
        Ok(bytes)
    }
}

/// An error of an object not as the format says.
fn broken<T>(at: u64, why: impl Into<String>) -> Result<T, Error> {
    Err(Error::Broken(Broken {
        at,
        why: why.into(),
    }))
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

#[cfg(test)]
mod tests {
    //! The reader held to journald's own files (`atomos_testkit::journal_files`,
    //! systemd 257.13), to what `journalctl` says of them, and to every file
    //! changed where it is not as the format says. Requirements: decision
    //! 0095 (one reader of the format, every byte untrusted), roadmap M7.5
    //! (the shipper reads an entry at a time where it lies) and the journal's
    //! retention by true time (its first entry, and the entries of one field
    //! found without reading every entry).

    use std::cell::{Cell, RefCell};

    use atomos_testkit::journal_files::{ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE};
    use proptest::prelude::{any, proptest};

    use super::siphash::siphash24;
    use super::{Error, LARGEST, Reader, SMALL, Source, Stamp};

    /// The sequence journald numbered the archived, active and restarted
    /// files' entries in; the wide and unsealed files' is another.
    const SEQUENCE: &str = "77c488be7b9c42bc8b069af0f5affad2";
    const WIDE_SEQUENCE: &str = "245f71371b704b20982b3c559762bc7d";

    /// The boot every fixture's entries were written in.
    const BOOT: &str = "c298ab766dfb4538aaa5daf966032d95";

    /// A fixture, the sequence its entries are numbered in, and each entry's
    /// sequence number and wall-clock and monotonic times.
    type Stamped = (&'static [u8], &'static str, &'static [(u64, u64, u64)]);

    /// What `journalctl --file=<copy> -o export` (systemd 257.13) says of each
    /// entry of each fixture.
    const STAMPED: [Stamped; 5] = [
        (
            ARCHIVED,
            SEQUENCE,
            &[
                (1, 1_797_381_804_492_353, 504_794_647_845),
                (2, 1_797_381_804_492_382, 504_794_647_874),
                (3, 1_797_381_805_493_303, 504_795_648_795),
                (4, 1_797_381_806_197_940, 504_796_353_432),
                (5, 1_797_381_806_902_138, 504_797_057_630),
                (6, 1_797_381_807_606_810, 504_797_762_301),
                (7, 1_797_381_808_311_614, 504_798_467_106),
                (8, 1_797_381_809_015_836, 504_799_171_328),
            ],
        ),
        (
            ACTIVE,
            SEQUENCE,
            &[
                (9, 1_797_381_810_022_552, 504_800_178_043),
                (10, 1_797_381_810_027_382, 504_800_182_874),
                (11, 1_797_381_812_031_744, 504_802_187_236),
            ],
        ),
        (
            RESTARTED,
            SEQUENCE,
            &[
                (12, 1_797_381_812_064_425, 504_802_219_916),
                (13, 1_797_381_812_064_454, 504_802_219_946),
            ],
        ),
        (
            WIDE,
            WIDE_SEQUENCE,
            &[
                (1, 1_797_381_814_127_889, 504_804_283_380),
                (2, 1_797_381_814_127_919, 504_804_283_410),
                (3, 1_797_381_815_128_351, 504_805_283_842),
                (4, 1_797_381_815_833_297, 504_805_988_788),
                (5, 1_797_381_816_538_120, 504_806_693_612),
            ],
        ),
        (
            UNSEALED,
            WIDE_SEQUENCE,
            &[
                (8, 1_797_381_818_295_157, 504_808_450_648),
                (9, 1_797_381_818_295_183, 504_808_450_675),
                (10, 1_797_381_819_295_708, 504_809_451_200),
            ],
        ),
    ];

    /// A fixture, and the sequence number and `MESSAGE` of entries in it.
    type Said = (&'static [u8], &'static [(u64, &'static str)]);

    /// The lines `make-fixtures.sh` had `systemd-cat -t atomos` say, by file.
    const SAID_AS_ATOMOS: [Said; 5] = [
        (
            ARCHIVED,
            &[
                (3, "atomos-sealed-line 1"),
                (4, "atomos-sealed-line 2"),
                (5, "atomos-sealed-line 3"),
                (6, "atomos-sealed-line 4"),
                (7, "atomos-sealed-line 5"),
            ],
        ),
        (ACTIVE, &[(10, "atomos-line-after")]),
        (RESTARTED, &[]),
        (
            WIDE,
            &[
                (3, "atomos-wide-line 1"),
                (4, "atomos-wide-line 2"),
                (5, "atomos-wide-line 3"),
            ],
        ),
        (UNSEALED, &[(10, "atomos-unsealed-line")]),
    ];

    /// The field those lines hold, and no other entry.
    const AS_ATOMOS: &[u8] = b"SYSLOG_IDENTIFIER=atomos";

    // What a test changes in a file in memory, at the offsets
    // `journal-def.h` lays out.

    /// `at` as an index into a file in memory.
    fn index(at: u64) -> usize {
        usize::try_from(at).expect("an offset in memory")
    }

    /// The little-endian number of eight bytes at `at`.
    fn number(bytes: &[u8], at: u64) -> u64 {
        let at = index(at);
        u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
    }

    /// `value` written as eight little-endian bytes at `at`.
    fn put(bytes: &mut [u8], at: u64, value: u64) {
        let at = index(at);
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// `value` written as four little-endian bytes at `at`.
    fn put32(bytes: &mut [u8], at: u64, value: u32) {
        let at = index(at);
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Whether the file's offsets in entries and arrays are of 32 bits.
    fn compact(bytes: &[u8]) -> bool {
        bytes[12] & 16 != 0
    }

    /// Where a data object's payload begins in the file.
    fn payload_at(bytes: &[u8]) -> u64 {
        if compact(bytes) { 72 } else { 64 }
    }

    /// The offsets of every object of `kind` in the file, in the order it
    /// holds them: every object from the header to the tail walked, as
    /// journald appended them.
    fn objects(bytes: &[u8], kind: u8) -> Vec<u64> {
        let tail = number(bytes, 136);
        let mut at = number(bytes, 88);
        let mut found = Vec::new();
        while at <= tail {
            if bytes[index(at)] == kind {
                found.push(at);
            }
            at += (number(bytes, at + 8) + 7) & !7;
        }
        found
    }

    /// The offsets of the file's entries.
    fn entries(bytes: &[u8]) -> Vec<u64> {
        objects(bytes, 3)
    }

    /// The item `item` of the entry at `entry` pointed at `offset`.
    fn point(bytes: &mut [u8], entry: u64, item: u64, offset: u64) {
        if compact(bytes) {
            put32(
                bytes,
                entry + 64 + 4 * item,
                u32::try_from(offset).expect("32 bits"),
            );
        } else {
            put(bytes, entry + 64 + 16 * item, offset);
        }
    }

    /// `object` put at the end of the file, at a multiple of eight, and where
    /// it is: beyond the tail, where only an offset that names it reaches it.
    fn appended(bytes: &mut Vec<u8>, object: &[u8]) -> u64 {
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let at = bytes.len() as u64;
        bytes.extend_from_slice(object);
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        at
    }

    /// A data object of the file `bytes` holding `payload`, compressed as
    /// `flags` say, its hash `hash`.
    fn data(bytes: &[u8], flags: u8, payload: &[u8], hash: u64) -> Vec<u8> {
        let mut object = vec![0u8; index(payload_at(bytes))];
        object[0] = 1;
        object[1] = flags;
        object.extend_from_slice(payload);
        let size = object.len() as u64;
        put(&mut object, 8, size);
        put(&mut object, 16, hash);
        object
    }

    /// The file as its header was when it counted `count` of its entries:
    /// journald writes an entry and links it, then counts it.
    fn counting(bytes: &[u8], count: u64) -> Vec<u8> {
        let mut earlier = bytes.to_vec();
        put(&mut earlier, 152, count);
        let tail_array = number(bytes, 256) >> 32;
        put32(
            &mut earlier,
            260,
            u32::try_from(tail_array.min(count)).expect("32 bits"),
        );
        earlier
    }

    /// The file's identity, which keys its hashes.
    fn id(bytes: &[u8]) -> [u8; 16] {
        bytes[24..40].try_into().expect("sixteen bytes")
    }

    /// The offset in the data hash table of the bucket `field` falls in.
    fn bucket(bytes: &[u8], field: &[u8]) -> u64 {
        let (table, size) = (number(bytes, 104), number(bytes, 112));
        table + (siphash24(&id(bytes), field) % (size / 16)) * 16
    }

    /// The file `bytes` opened.
    fn opened(bytes: &[u8]) -> Reader<&[u8]> {
        Reader::open(bytes).unwrap_or_else(|error| panic!("opened: {}", atomos_error::said(&error)))
    }

    /// The stamp of entry `index` of `file`.
    fn stamp_of<S: Source>(file: &mut Reader<S>, index: u64) -> Stamp {
        let offset = file.entry_offset(index).expect("an entry");
        file.stamp(offset).expect("a stamp")
    }

    /// Why entry `index` of `bytes` cannot be had, said whole.
    fn refused(bytes: &[u8], index: u64) -> String {
        let mut file = opened(bytes);
        let found = file
            .entry_offset(index)
            .and_then(|offset| file.stamp(offset));
        atomos_error::said(&found.expect_err("refused"))
    }

    /// Why looking `field` up in `bytes` fails, said whole.
    fn lookup_refused(bytes: &[u8], field: &[u8]) -> String {
        atomos_error::said(&opened(bytes).holding(field).expect_err("refused"))
    }

    #[test]
    fn every_entry_of_every_fixture_is_stamped_as_journalctl_says_it() {
        for (bytes, sequence, said) in STAMPED {
            let mut file = opened(bytes);
            assert_eq!(file.entries(), said.len() as u64);
            for (index, (seqnum, realtime, monotonic)) in said.iter().enumerate() {
                let stamp = stamp_of(&mut file, index as u64);
                assert_eq!(atomos_hexadecimal::encode(stamp.sequence), sequence);
                assert_eq!(atomos_hexadecimal::encode(stamp.boot_id), BOOT);
                assert_eq!(
                    (stamp.seqnum, stamp.realtime, stamp.monotonic),
                    (*seqnum, *realtime, *monotonic),
                    "entry {index} of {sequence}"
                );
            }
            let past = said.len() as u64;
            assert!(matches!(
                file.entry_offset(past),
                Err(Error::Beyond { index, entries }) if index == past && entries == past
            ));
        }
    }

    #[test]
    fn a_file_says_its_identity_its_source_and_what_it_counts() {
        for bytes in [ARCHIVED, ACTIVE, WIDE] {
            let file = opened(bytes);
            assert_eq!(file.id(), id(bytes));
            assert_eq!(file.header().length(), bytes.len() as u64);
            assert_eq!(*file.source(), bytes);
        }
        assert_eq!(
            atomos_hexadecimal::encode(opened(ACTIVE).id()),
            "3ce75642ab594a20adde176d606950a7"
        );
    }

    #[test]
    fn entries_are_found_along_a_chain_of_arrays_read_in_any_order() {
        // The archived and the wide file each chain two arrays.
        for (bytes, count) in [(ARCHIVED, 8u64), (WIDE, 5)] {
            let mut file = opened(bytes);
            let forward: Vec<u64> = (0..count)
                .map(|index| stamp_of(&mut file, index).seqnum)
                .collect();
            let backward: Vec<u64> = (0..count)
                .rev()
                .map(|index| stamp_of(&mut file, index).seqnum)
                .collect();
            assert_eq!(forward, backward.into_iter().rev().collect::<Vec<_>>());
            for index in [count - 1, 0, count / 2, count / 2, 1] {
                assert_eq!(
                    stamp_of(&mut file, index),
                    stamp_of(&mut opened(bytes), index),
                    "entry {index} again"
                );
            }
        }
        // Three arrays, of one, one and two items: the active file's first
        // array cut to one item, the others put after the tail.
        let mut chained = ACTIVE.to_vec();
        let first = number(ACTIVE, 176);
        let found = entries(ACTIVE);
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
        appended(&mut chained, &array(&[found[1]], third));
        assert_eq!(appended(&mut chained, &array(&[found[2], 0], 0)), third);
        let cut = array(&[found[0]], second);
        let first_at = index(first);
        chained[first_at..first_at + cut.len()].copy_from_slice(&cut);
        let mut file = opened(&chained);
        let numbers: Vec<u64> = [2, 0, 1, 2, 1]
            .into_iter()
            .map(|index| stamp_of(&mut file, index).seqnum)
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

    /// The file `bytes` holds, every read of it counted.
    fn counted(bytes: &[u8]) -> Reader<Counted<'_>> {
        Reader::open(Counted {
            bytes,
            reads: RefCell::new(Vec::new()),
        })
        .expect("opened")
    }

    /// The two arrays the archived file's entries are chained in.
    fn archived_arrays() -> [u64; 2] {
        [number(ARCHIVED, 176), number(ARCHIVED, 256) & 0xffff_ffff]
    }

    #[test]
    fn entries_read_one_after_another_read_each_array_once() {
        let mut file = counted(ARCHIVED);
        for index in 0..8 {
            file.entry_offset(index).expect("an entry");
        }
        let reads = file.source().reads.borrow().clone();
        for array in archived_arrays() {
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
        file.entry_offset(0).expect("an entry");
        assert!(file.source().reads.borrow().contains(&archived_arrays()[0]));
    }

    #[test]
    fn a_file_opened_again_reads_on_from_the_array_it_was_in() {
        let arrays = archived_arrays();
        let mut earlier = counted(ARCHIVED);
        earlier.entry_offset(7).expect("the last");
        // Opened again, as every look opens it: on from the array the last
        // entry was in, which is read again, and not from the chain's head.
        let mut again = counted(ARCHIVED);
        again.resume(earlier);
        again.entry_offset(7).expect("the last, again");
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
        fewer.entry_offset(3).expect("an entry");
        assert!(fewer.source().reads.borrow().contains(&arrays[0]));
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
            said(
                Reader::open(failing(1, std::io::ErrorKind::Other, false)).expect_err("no length")
            ),
            "the file could not be read: no length"
        );
        assert_eq!(
            said(
                Reader::open(failing(0, std::io::ErrorKind::PermissionDenied, true))
                    .expect_err("no header")
            ),
            "the file could not be read: permission denied"
        );
        let mut file =
            Reader::open(failing(1, std::io::ErrorKind::PermissionDenied, true)).expect("opened");
        assert_eq!(
            said(file.entry_offset(0).expect_err("no array")),
            "the file could not be read: permission denied"
        );
        // A lookup's bucket, and a field's data object, that cannot be read.
        let file =
            Reader::open(failing(1, std::io::ErrorKind::PermissionDenied, true)).expect("opened");
        assert!(matches!(file.holding(AS_ATOMOS), Err(Error::Unread(_))));
        let third = entries(ARCHIVED)[2];
        let file =
            Reader::open(failing(3, std::io::ErrorKind::PermissionDenied, true)).expect("opened");
        assert!(matches!(
            file.field(third, "MESSAGE"),
            Err(Error::Unread(_))
        ));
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
        let mut file = Reader::open(Interrupted {
            bytes: ARCHIVED,
            interrupted: Cell::new(false),
        })
        .expect("opened");
        assert_eq!(stamp_of(&mut file, 2), stamp_of(&mut opened(ARCHIVED), 2));
    }

    #[test]
    fn an_entry_that_cannot_be_had_says_where_and_why() {
        // No journal file.
        assert_eq!(
            atomos_error::said(&Reader::open(b"LPKSHHRH".as_slice()).expect_err("refused")),
            "its header is not one journalctl reads: shorter than a header (No data available)"
        );
        // Past what the header counts.
        assert_eq!(
            refused(ARCHIVED, 8),
            "entry 8 was asked of a file whose header counts 8"
        );
        // Counted, and not in the arrays: the second's first empty item, and
        // past the last array's end.
        let second = archived_arrays()[1];
        assert_eq!(
            refused(&counting(ARCHIVED, 9), 8),
            format!(
                "an object in it is not as the format says: {second:06x}: entry 8 is counted and \
                 not in its array"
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
            "an object in it is not as the format says: 000000: any object located in the file header"
        );
        // An array's item that names no entry, and an entry too large.
        let first = number(ARCHIVED, 176);
        let mut elsewhere = ARCHIVED.to_vec();
        put(&mut elsewhere, first + 24, first);
        assert_eq!(
            refused(&elsewhere, 0),
            format!(
                "an object in it is not as the format says: {first:06x}: a entry array object where \
                 a entry object is expected"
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
            opened(&large).entry_offset(0),
            Err(Error::Oversized { at, size, most }) if at == first && size == LARGEST + 8 && most == LARGEST
        ));
    }

    #[test]
    fn a_file_cut_short_after_it_was_opened_reads_as_ending_there() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("system.journal");
        std::fs::write(&path, ARCHIVED).expect("written");
        let mut file =
            Reader::open(std::fs::File::open(&path).expect("opened")).expect("a journal");
        assert_eq!(stamp_of(&mut file, 0).seqnum, 1);
        let cut = |length: u64| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|cut| cut.set_len(length))
                .expect("cut");
        };
        // Cut inside the archived file's last entry, after its array.
        let last = entries(ARCHIVED)[7];
        cut(last + 8);
        let found = file.entry_offset(7).expect("its array");
        assert_eq!(
            atomos_error::said(&file.stamp(found).expect_err("cut")),
            format!(
                "an object in it is not as the format says: {last:06x}: an object beyond the end of \
                 the file"
            )
        );
        // Cut after the hash tables: a lookup's bucket is there, the object it
        // heads is not, nor is an entry a field is asked of -- what the file
        // held when it was opened says how far it goes, and the bytes that are
        // not there are said as an object beyond its end.
        cut(number(ARCHIVED, 104) + number(ARCHIVED, 112));
        for said in [
            atomos_error::said(&file.holding(AS_ATOMOS).expect_err("cut")),
            atomos_error::said(
                &file
                    .field(entries(ARCHIVED)[2], "MESSAGE")
                    .expect_err("cut"),
            ),
        ] {
            assert!(
                said.ends_with("an object beyond the end of the file"),
                "{said}"
            );
        }
        // Cut before the hash table: its bucket is not there.
        cut(1000);
        assert!(
            atomos_error::said(&file.holding(AS_ATOMOS).expect_err("cut"))
                .ends_with("a hash table item beyond the end of the file")
        );
        // Cut before the first array.
        let first = number(ARCHIVED, 176);
        assert_eq!(
            atomos_error::said(&file.entry_offset(0).expect_err("cut")),
            format!(
                "an object in it is not as the format says: {first:06x}: an object beyond the end of \
                 the file"
            )
        );
        // An entry asked for past the end the file had when it was opened:
        // said as beyond it, and never read there.
        let beyond = (ARCHIVED.len() as u64).next_multiple_of(8);
        let file = counted(ARCHIVED);
        let said = atomos_error::said(&file.field(beyond, "MESSAGE").expect_err("beyond"));
        assert!(
            said.ends_with("an object beyond the end of the file"),
            "{said}"
        );
        let reads = file.source().reads.borrow();
        assert!(reads.iter().all(|&at| at < beyond), "{reads:?}");
    }

    #[test]
    fn the_entries_holding_a_field_are_those_journalctl_finds_by_it() {
        // `journalctl --file=<copy> SYSLOG_IDENTIFIER=atomos`: the lines
        // `systemd-cat -t atomos` said, in compact and wide files alike, in
        // the order the file holds them, and none of journald's own.
        for (bytes, said) in SAID_AS_ATOMOS {
            let file = opened(bytes);
            let found = file.holding(AS_ATOMOS).expect("looked up");
            let read: Vec<(u64, Vec<u8>)> = found
                .iter()
                .map(|offset| {
                    (
                        file.stamp(*offset).expect("a stamp").seqnum,
                        file.field(*offset, "MESSAGE")
                            .expect("its message")
                            .expect("one"),
                    )
                })
                .collect();
            let wanted: Vec<(u64, Vec<u8>)> = said
                .iter()
                .map(|(seqnum, message)| (*seqnum, message.as_bytes().to_vec()))
                .collect();
            assert_eq!(read, wanted);
            // Each is where the file's own list of its entries has it.
            let all = entries(bytes);
            assert!(found.iter().all(|offset| all.contains(offset)));
        }
    }

    #[test]
    fn a_field_no_entry_holds_is_found_in_none() {
        for field in [
            b"SYSLOG_IDENTIFIER=absent".as_slice(),
            // A prefix of a field, and a field with more after it: a field is
            // matched whole.
            b"SYSLOG_IDENTIFIER=atomo",
            b"SYSLOG_IDENTIFIER=atomoss",
            b"",
        ] {
            for bytes in [ARCHIVED, WIDE] {
                assert_eq!(
                    opened(bytes).holding(field).expect("looked up"),
                    Vec::<u64>::new()
                );
            }
        }
        // A file with no data hash table holds no field.
        let mut tableless = ARCHIVED.to_vec();
        put(&mut tableless, 104, 0);
        put(&mut tableless, 112, 0);
        assert_eq!(
            opened(&tableless).holding(AS_ATOMOS).expect("looked up"),
            Vec::<u64>::new()
        );
    }

    #[test]
    fn every_unpacked_data_object_s_hash_is_siphash_of_its_payload_keyed_by_the_file() {
        // journald's own hashes (`journal_file_hash_data`), stored in each
        // data object, are the oracle: every one of every fixture.
        for bytes in [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED] {
            let mut checked = 0;
            for at in objects(bytes, 1) {
                if bytes[index(at) + 1] != 0 {
                    continue;
                }
                let size = number(bytes, at + 8);
                let payload = &bytes[index(at + payload_at(bytes))..index(at + size)];
                assert_eq!(
                    siphash24(&id(bytes), payload),
                    number(bytes, at + 16),
                    "{at:#x}"
                );
                checked += 1;
            }
            assert!(checked > 20, "{checked} data objects");
        }
    }

    #[test]
    fn a_file_whose_hashes_are_not_keyed_is_refused_for_lookup() {
        let mut unkeyed = ARCHIVED.to_vec();
        unkeyed[12] &= !4;
        assert_eq!(
            lookup_refused(&unkeyed, AS_ATOMOS),
            "its hash tables are not keyed by its identity, as systemd 257 keys every file's"
        );
    }

    #[test]
    fn a_compressed_object_of_the_same_hash_is_said_never_compared() {
        // The archived file's last line, 4,096 `a`, journald compressed with
        // Zstandard: found by its hash, and said rather than unpacked.
        let mut long = b"MESSAGE=".to_vec();
        long.resize(8 + 4096, b'a');
        let packed = objects(ARCHIVED, 1)
            .into_iter()
            .find(|at| ARCHIVED[index(*at) + 1] != 0)
            .expect("a compressed object");
        assert!(matches!(
            opened(ARCHIVED).holding(&long),
            Err(Error::Packed { at, flags: 4 }) if at == packed
        ));
        assert_eq!(
            lookup_refused(ARCHIVED, &long),
            format!(
                "the data object at {packed:#x} is compressed (0b100), which is not unpacked here"
            )
        );
        // A field asked of that entry after the compressed one may be it, and
        // is said; one before it is read.
        let last = entries(ARCHIVED)[7];
        let file = opened(ARCHIVED);
        assert!(matches!(file.field(last, "_PID"), Err(Error::Packed { at, .. }) if at == packed));
        assert_eq!(
            file.field(last, "PRIORITY").expect("read"),
            Some(b"6".to_vec())
        );
    }

    #[test]
    fn a_bucket_s_objects_are_followed_forward_and_matched_by_payload_not_hash_alone() {
        let field = b"SYSLOG_IDENTIFIER=nobody";
        let hash = siphash24(&id(ARCHIVED), field);
        let head = bucket(ARCHIVED, field);
        // A forged object of the same hash and length but another payload,
        // heading the bucket: passed over for the real one after it.
        let mut forged = ARCHIVED.to_vec();
        let other = data(&forged, 0, b"SYSLOG_IDENTIFIER=nobodx", hash);
        let first = appended(&mut forged, &other);
        let real = data(&forged, 0, field, hash);
        let second = appended(&mut forged, &real);
        put(&mut forged, first + 24, second);
        put(&mut forged, head, first);
        // The real one names no entry yet.
        assert_eq!(
            opened(&forged).holding(field).expect("found"),
            Vec::<u64>::new()
        );
        // It names the third entry, and an array the fourth.
        let third = entries(ARCHIVED)[2];
        put(&mut forged, second + 40, third);
        put(&mut forged, second + 56, 1);
        assert_eq!(opened(&forged).holding(field).expect("found"), [third]);
        let fourth = entries(ARCHIVED)[3];
        let mut array = vec![0u8; 24];
        array[0] = 6;
        array.extend_from_slice(&u32::try_from(fourth).expect("32 bits").to_le_bytes());
        array.extend_from_slice(&[0; 4]);
        put(&mut array, 8, 32);
        let at = appended(&mut forged, &array);
        put(&mut forged, second + 48, at);
        put(&mut forged, second + 56, 2);
        assert_eq!(
            opened(&forged).holding(field).expect("found"),
            [third, fourth]
        );
        // Counting more than its arrays hold.
        put(&mut forged, second + 56, 3);
        assert_eq!(
            lookup_refused(&forged, field),
            format!(
                "an object in it is not as the format says: {second:06x}: the arrays of a data \
                 object end after 2 of the 3 entries it names"
            )
        );
        put(&mut forged, second + 56, 1 << 60);
        assert_eq!(
            lookup_refused(&forged, field),
            format!(
                "an object in it is not as the format says: {second:06x}: a data object naming {} \
                 entries",
                1u64 << 60
            )
        );
        // A chain that goes back, which would never end.
        put(&mut forged, second + 24, first);
        put(&mut forged, head, first);
        put(&mut forged, first + 16, hash ^ 1);
        let mut looping = forged.clone();
        put(&mut looping, second + 16, hash ^ 1);
        assert_eq!(
            lookup_refused(&looping, field),
            format!(
                "an object in it is not as the format says: {second:06x}: a hash chain that goes \
                 back to {first:#x}"
            )
        );
    }

    #[test]
    fn a_bucket_s_object_that_is_no_data_object_says_where_and_why() {
        let field = b"SYSLOG_IDENTIFIER=nobody";
        let head = bucket(ARCHIVED, field);
        let pointed = |offset: u64, bytes: &mut Vec<u8>| {
            put(bytes, head, offset);
            lookup_refused(bytes, field)
        };
        let why = |at: u64, what: &str| {
            format!("an object in it is not as the format says: {at:06x}: {what}")
        };
        let entry = entries(ARCHIVED)[0];
        let mut bytes = ARCHIVED.to_vec();
        assert_eq!(
            pointed(entry, &mut bytes),
            why(entry, "a entry object where a data object is expected")
        );
        assert_eq!(
            pointed(entry + 4, &mut bytes),
            why(entry + 4, "any object at a non-64-bit boundary")
        );
        assert_eq!(
            pointed(8, &mut bytes),
            why(8, "any object located in the file header")
        );
        let mut zeros = ARCHIVED.to_vec();
        let at = appended(&mut zeros, &[0u8; 80]);
        assert_eq!(
            pointed(at, &mut zeros),
            why(at, "an object of invalid type (0)")
        );
        let mut short = ARCHIVED.to_vec();
        let mut object = data(&short, 0, b"", 0);
        put(&mut object, 8, 16);
        let at = appended(&mut short, &object);
        assert_eq!(
            pointed(at, &mut short),
            why(at, "a data object of size 16, smaller than its fields")
        );
        let end = ARCHIVED.len() as u64;
        let mut bytes = ARCHIVED.to_vec();
        assert_eq!(
            pointed(end, &mut bytes),
            why(end, "an object beyond the end of the file")
        );
        let mut bytes = ARCHIVED.to_vec();
        assert_eq!(
            pointed(u64::MAX - 7, &mut bytes),
            why(u64::MAX - 7, "an object beyond the end of the file")
        );
        // Of the same hash and length, and broken past its head.
        let hash = siphash24(&id(ARCHIVED), field);
        let mut broken = ARCHIVED.to_vec();
        let mut object = data(&broken, 0, field, hash);
        put(&mut object, 40, 8);
        let at = appended(&mut broken, &object);
        assert_eq!(pointed(at, &mut broken), why(at, "bad data n_entries: 0"));
    }

    #[test]
    fn a_small_field_is_read_whole_and_a_large_or_broken_one_said() {
        let third = entries(ARCHIVED)[2];
        let file = opened(ARCHIVED);
        assert_eq!(
            file.field(third, "_PID").expect("read"),
            Some(b"17".to_vec())
        );
        assert_eq!(
            file.field(third, "_COMM").expect("read"),
            Some(b"cat".to_vec())
        );
        assert_eq!(file.field(third, "ABSENT").expect("read"), None);
        // A name the end of another's: matched whole.
        assert_eq!(file.field(third, "ID").expect("read"), None);
        // The wide file's items, of 64 bits.
        let wide = entries(WIDE)[2];
        assert_eq!(
            opened(WIDE).field(wide, "MESSAGE").expect("read"),
            Some(b"atomos-wide-line 1".to_vec())
        );
        // A value of exactly SMALL bytes, and one a byte longer.
        let with_message = |length: u64| {
            let mut bytes = ARCHIVED.to_vec();
            let mut payload = b"MESSAGE=".to_vec();
            payload.resize(index(8 + length), b'm');
            let object = data(&bytes, 0, &payload, 0);
            let at = appended(&mut bytes, &object);
            point(&mut bytes, third, 0, at);
            (bytes, at)
        };
        let (bytes, _) = with_message(SMALL);
        let read = opened(&bytes)
            .field(third, "MESSAGE")
            .expect("read")
            .expect("one");
        assert_eq!(read.len() as u64, SMALL);
        let (bytes, at) = with_message(SMALL + 1);
        let most = 72 + 8 + SMALL;
        assert_eq!(
            atomos_error::said(&opened(&bytes).field(third, "MESSAGE").expect_err("large")),
            format!(
                "the object at {at:#x} says it is {} bytes long, more than {most} are read",
                most + 1
            )
        );
        // An item that is no data object, and an entry that is none.
        let mut bytes = ARCHIVED.to_vec();
        point(&mut bytes, third, 0, third);
        assert_eq!(
            atomos_error::said(&opened(&bytes).field(third, "MESSAGE").expect_err("broken")),
            format!(
                "an object in it is not as the format says: {third:06x}: a entry object where a data \
                 object is expected"
            )
        );
        let first_array = number(ARCHIVED, 176);
        assert_eq!(
            atomos_error::said(
                &opened(ARCHIVED)
                    .field(first_array, "MESSAGE")
                    .expect_err("none")
            ),
            format!(
                "an object in it is not as the format says: {first_array:06x}: a entry array object \
                 where a entry object is expected"
            )
        );
        // Of that name, and broken past its head.
        let mut bytes = ARCHIVED.to_vec();
        let mut object = data(&bytes, 0, b"MESSAGE=x", 0);
        put(&mut object, 40, 8);
        let at = appended(&mut bytes, &object);
        point(&mut bytes, third, 0, at);
        assert_eq!(
            atomos_error::said(&opened(&bytes).field(third, "MESSAGE").expect_err("broken")),
            format!("an object in it is not as the format says: {at:06x}: bad data n_entries: 0")
        );
    }

    /// Everything a reader does with `bytes`: every entry counted stamped, its
    /// message read, and a few fields looked up, at most a few hundred.
    fn read_every_way(bytes: &[u8]) {
        if let Ok(mut file) = Reader::open(bytes) {
            let _ = file.id();
            for index in 0..file.entries().min(256) {
                if let Ok(offset) = file.entry_offset(index) {
                    let _ = file.stamp(offset);
                    let _ = file.field(offset, "MESSAGE");
                }
            }
            for field in [AS_ATOMOS, b"MESSAGE=Journal started".as_slice()] {
                if let Ok(found) = file.holding(field) {
                    for offset in found.into_iter().take(256) {
                        let _ = file.stamp(offset);
                    }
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
            read_every_way(&bytes);
        }

        #[test]
        fn a_fixture_with_bytes_changed_is_read_or_refused_never_a_panic(
            fixture in 0..5usize,
            changes in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..16),
            header in any::<bool>(),
        ) {
            let mut bytes = [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED][fixture].to_vec();
            // Where journald wrote: the header, or its objects up to the tail
            // and a little past it.
            let span = if header { 272 } else { index(number(&bytes, 136)) + 4096 };
            for (at, byte) in changes {
                let at = at.index(span);
                bytes[at] ^= byte;
            }
            read_every_way(&bytes);
        }

        #[test]
        fn every_truncation_of_a_fixture_is_read_or_refused_never_a_panic(
            fixture in 0..5usize,
            length in any::<proptest::sample::Index>(),
        ) {
            let bytes = [ARCHIVED, ACTIVE, RESTARTED, WIDE, UNSEALED][fixture];
            read_every_way(&bytes[..length.index(bytes.len() + 1)]);
        }
    }
}
