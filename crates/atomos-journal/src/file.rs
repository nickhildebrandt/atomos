// SPDX-License-Identifier: Apache-2.0

//! The journal's file format, as systemd's `journal-def.h` lays it out
//! (systemd's `docs/JOURNAL_FILE_FORMAT.md`), with the checks systemd
//! 257.13's reader makes before it trusts a byte: the header's
//! (`journal_file_verify_header`, and the size `journal_file_open` asks of
//! a file), and an object's wherever one is read
//! (`journal_file_move_to_object`, `check_object_header`, `check_object`).
//!
//! One reader of the format, for both of its readers: the verifier of a
//! sealed journal (`atomos_vault::sealing`, decision 0095), which holds a
//! whole file in memory, and the shipper of a machine's journal
//! (`atomos-node`), which reads a file journald is still writing, an
//! object at a time, where it is. Neither keeps a second copy of a rule:
//! the [`Header`] is read from a file's first bytes and its length, and an
//! [`Object`] from the bytes at its offset, however they were had.
//!
//! Every byte of the file is untrusted -- whoever was root on the machine
//! wrote it -- so every offset and every length is checked against the
//! file before anything is read at it, and a field is only read inside an
//! object whose size was checked to hold it. Nothing here panics; a file
//! that is not as the format says is refused with where and why.
//!
//! Numbers are little-endian. An object starts at a multiple of eight
//! bytes after the header, with a header of its own: its type, its flags
//! and its size.

/// What a journal file starts with: `HEADER_SIGNATURE`.
pub const SIGNATURE: &[u8; 8] = b"LPKSHHRH";

/// How long the header of systemd 257 is (`sizeof(Header)`): as many bytes
/// of the file are read as its header, as journald maps them, and a field
/// beyond the size the header says is read only where the header holds it
/// ([`Header::contains`]).
pub const HEADER: usize = 272;

/// The least a header holds: up to `n_data`, the first field added after
/// the first format (`HEADER_SIZE_MIN`).
const HEADER_MIN: u64 = 208;

/// How long an object's own header is (`sizeof(ObjectHeader)`).
pub const OBJECT_HEADER: u64 = 16;

/// The compatible flags (`HEADER_COMPATIBLE_*`).
pub mod compatible {
    /// Sealed: the file carries tags.
    pub const SEALED: u32 = 1 << 0;
    /// The tail entry's boot ID is refreshed with every entry.
    pub const TAIL_ENTRY_BOOT_ID: u32 = 1 << 1;
    /// Sealed epoch after epoch, with no epoch left out (systemd 255).
    pub const SEALED_CONTINUOUS: u32 = 1 << 2;
    /// Every flag systemd 257 knows and verifies
    /// (`HEADER_COMPATIBLE_SUPPORTED`).
    pub const SUPPORTED: u32 = SEALED | TAIL_ENTRY_BOOT_ID | SEALED_CONTINUOUS;
}

/// The incompatible flags (`HEADER_INCOMPATIBLE_*`).
pub mod incompatible {
    /// Data objects may be compressed with XZ.
    pub const COMPRESSED_XZ: u32 = 1 << 0;
    /// With LZ4.
    pub const COMPRESSED_LZ4: u32 = 1 << 1;
    /// Hashes keyed with the file's ID.
    pub const KEYED_HASH: u32 = 1 << 2;
    /// With Zstandard.
    pub const COMPRESSED_ZSTD: u32 = 1 << 3;
    /// Offsets in entries and entry arrays of 32 bits.
    pub const COMPACT: u32 = 1 << 4;
    /// Every flag Debian's systemd 257 reads, built with XZ, LZ4 and
    /// Zstandard (`HEADER_INCOMPATIBLE_SUPPORTED`).
    pub const SUPPORTED: u32 =
        COMPRESSED_XZ | COMPRESSED_LZ4 | KEYED_HASH | COMPRESSED_ZSTD | COMPACT;
}

/// An object's compression flags (`OBJECT_COMPRESSED_*`), and the
/// incompatible flag of the header each needs.
pub const COMPRESSIONS: [(u8, u32, &str); 3] = [
    (1 << 0, incompatible::COMPRESSED_XZ, "XZ"),
    (1 << 1, incompatible::COMPRESSED_LZ4, "LZ4"),
    (1 << 2, incompatible::COMPRESSED_ZSTD, "ZSTD"),
];

/// Every compression flag of an object (`_OBJECT_COMPRESSED_MASK`).
pub const COMPRESSED: u8 = 0b111;

/// A file's state, as its header says it (`STATE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Closed, not put away: the file journald wrote last as it stopped.
    Offline,
    /// Being written.
    Online,
    /// Put away: journald writes nothing more to it, and sealed it as it
    /// closed it.
    Archived,
}

impl State {
    /// The word `journalctl --header` says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Offline => "OFFLINE",
            Self::Online => "ONLINE",
            Self::Archived => "ARCHIVED",
        }
    }
}

/// An object's type (`ObjectType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A field's value, `FIELD=value`.
    Data = 1,
    /// A field's name.
    Field = 2,
    /// An entry: its times and the data it is made of.
    Entry = 3,
    /// The hash table of the data objects.
    DataHashTable = 4,
    /// The hash table of the field objects.
    FieldHashTable = 5,
    /// An array of entries' offsets.
    EntryArray = 6,
    /// A seal: the HMAC of everything since the seal before it.
    Tag = 7,
}

impl Kind {
    /// The type a byte says, where it says one.
    #[must_use]
    pub fn of(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Data,
            2 => Self::Field,
            3 => Self::Entry,
            4 => Self::DataHashTable,
            5 => Self::FieldHashTable,
            6 => Self::EntryArray,
            7 => Self::Tag,
            _ => return None,
        })
    }

    /// Its name, as systemd's messages say it
    /// (`journal_object_type_to_string`).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Field => "field",
            Self::Entry => "entry",
            Self::DataHashTable => "data hash table",
            Self::FieldHashTable => "field hash table",
            Self::EntryArray => "entry array",
            Self::Tag => "tag",
        }
    }
}

/// Where in a file it is not as the format says, and why: the offset
/// systemd says it at, and its words.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{at:06x}: {why}")]
pub struct Broken {
    /// The offset in the file.
    pub at: u64,
    /// What is wrong there.
    pub why: String,
}

/// A refusal at `at`, saying `why`.
///
/// # Errors
///
/// Always: [`Broken`], at `at`, saying `why`.
pub fn broken<T>(at: u64, why: impl Into<String>) -> Result<T, Broken> {
    Err(Broken {
        at,
        why: why.into(),
    })
}

/// The little-endian number of `N` bytes at `at` in `bytes`, nought where
/// `bytes` end before it: the header of a file shorter than a page reads as
/// nought beyond its end, and every other read is of a field whose object
/// was checked to hold it.
#[must_use]
pub fn number<const N: usize>(bytes: &[u8], at: usize) -> u64 {
    let mut field = [0u8; 8];
    if let Some(read) = at.checked_add(N).and_then(|end| bytes.get(at..end)) {
        field[..N].copy_from_slice(read);
    }
    u64::from_le_bytes(field)
}

/// Whether `offset` is a multiple of eight (`VALID64`).
#[must_use]
pub fn aligned(offset: u64) -> bool {
    offset.trailing_zeros() >= 3
}

/// `size` up to the next multiple of eight (`ALIGN64`): every size here is
/// at most the file's, so it cannot overflow.
#[must_use]
pub fn padded(size: u64) -> u64 {
    size.saturating_add(7) & !7
}

/// Whether `time` is a wall-clock time a journal holds: after 1970 and
/// before the year 3112 (`VALID_REALTIME`).
#[must_use]
pub fn valid_realtime(time: u64) -> bool {
    time > 0 && time < 1 << 55
}

/// Whether `time` is a monotonic time a journal holds (`VALID_MONOTONIC`),
/// and an epoch one of its tags does (`VALID_EPOCH`).
#[must_use]
pub fn valid_count(count: u64) -> bool {
    count < 1 << 55
}

/// A journal file's header, read and checked, and the length of the file
/// it was read from.
#[derive(Debug, Clone)]
pub struct Header {
    /// The header, padded with noughts to systemd 257's size.
    header: [u8; HEADER],
    /// How long the file is, in bytes.
    length: u64,
}

/// The offsets of the header's fields (`struct Header`).
pub mod at {
    /// `signature`.
    pub const SIGNATURE: usize = 0;
    /// `compatible_flags`.
    pub const COMPATIBLE: usize = 8;
    /// `incompatible_flags`.
    pub const INCOMPATIBLE: usize = 12;
    /// `state`.
    pub const STATE: usize = 16;
    /// `reserved`, seven bytes.
    pub const RESERVED: usize = 17;
    /// `file_id`.
    pub const FILE_ID: usize = 24;
    /// `machine_id`.
    pub const MACHINE_ID: usize = 40;
    /// `tail_entry_boot_id`.
    pub const TAIL_ENTRY_BOOT_ID: usize = 56;
    /// `seqnum_id`.
    pub const SEQNUM_ID: usize = 72;
    /// `header_size`.
    pub const HEADER_SIZE: usize = 88;
    /// `arena_size`.
    pub const ARENA_SIZE: usize = 96;
    /// `data_hash_table_offset`.
    pub const DATA_HASH_TABLE_OFFSET: usize = 104;
    /// `data_hash_table_size`.
    pub const DATA_HASH_TABLE_SIZE: usize = 112;
    /// `field_hash_table_offset`.
    pub const FIELD_HASH_TABLE_OFFSET: usize = 120;
    /// `field_hash_table_size`.
    pub const FIELD_HASH_TABLE_SIZE: usize = 128;
    /// `tail_object_offset`.
    pub const TAIL_OBJECT_OFFSET: usize = 136;
    /// `n_objects`.
    pub const OBJECTS: usize = 144;
    /// `n_entries`.
    pub const ENTRIES: usize = 152;
    /// `tail_entry_seqnum`.
    pub const TAIL_ENTRY_SEQNUM: usize = 160;
    /// `head_entry_seqnum`.
    pub const HEAD_ENTRY_SEQNUM: usize = 168;
    /// `entry_array_offset`.
    pub const ENTRY_ARRAY_OFFSET: usize = 176;
    /// `head_entry_realtime`.
    pub const HEAD_ENTRY_REALTIME: usize = 184;
    /// `tail_entry_realtime`.
    pub const TAIL_ENTRY_REALTIME: usize = 192;
    /// `tail_entry_monotonic`.
    pub const TAIL_ENTRY_MONOTONIC: usize = 200;
    /// `n_data`.
    pub const DATA: usize = 208;
    /// `n_fields`.
    pub const FIELDS: usize = 216;
    /// `n_tags`.
    pub const TAGS: usize = 224;
    /// `n_entry_arrays`.
    pub const ENTRY_ARRAYS: usize = 232;
    /// `tail_entry_array_offset`, four bytes.
    pub const TAIL_ENTRY_ARRAY_OFFSET: usize = 256;
    /// `tail_entry_array_n_entries`, four bytes.
    pub const TAIL_ENTRY_ARRAY_ENTRIES: usize = 260;
    /// `tail_entry_offset`.
    pub const TAIL_ENTRY_OFFSET: usize = 264;
}

/// Why a file is not one journalctl opens: the errno `journal_file_open`
/// fails with, as its words, and the check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why} ({errno})")]
pub struct Unreadable {
    /// What is wrong with it.
    pub why: &'static str,
    /// The words of the error systemd fails with.
    pub errno: &'static str,
}

/// `EBADMSG`'s words: the file is not as the format says.
const BAD_MESSAGE: &str = "Bad message";
/// `ENODATA`'s: an offset or a count beyond what the file holds.
const NO_DATA: &str = "No data available";
/// `EPROTONOSUPPORT`'s: a flag systemd 257 does not know.
const UNSUPPORTED: &str = "Protocol not supported";

/// A refusal of a file to open.
fn unreadable<T>(why: &'static str, errno: &'static str) -> Result<T, Unreadable> {
    Err(Unreadable { why, errno })
}

impl Header {
    /// The header of a journal file `length` bytes long, which begins with
    /// `bytes` -- its first [`HEADER`] bytes, or all of it where it is
    /// shorter -- checked as journalctl checks it before it reads anything
    /// else (`journal_file_open` reading a file it does not write).
    ///
    /// # Errors
    ///
    /// [`Unreadable`], saying which check it fails.
    pub fn read(bytes: &[u8], length: u64) -> Result<Self, Unreadable> {
        if length < HEADER_MIN || (bytes.len() as u64) < HEADER_MIN.min(length) {
            return unreadable("shorter than a header", NO_DATA);
        }
        let mut header = [0u8; HEADER];
        let held = bytes.len().min(HEADER);
        header[..held].copy_from_slice(&bytes[..held]);
        let read = Self { header, length };
        read.checked()?;
        Ok(read)
    }

    /// The header's checks (`journal_file_verify_header`, for a file read
    /// and not written).
    fn checked(&self) -> Result<(), Unreadable> {
        if self.header[..8] != SIGNATURE[..] {
            return unreadable("no journal file's signature", BAD_MESSAGE);
        }
        if self.incompatible() & !incompatible::SUPPORTED != 0 {
            return unreadable(
                "an incompatible flag systemd 257 does not read",
                UNSUPPORTED,
            );
        }
        if self.header[at::STATE] > 2 {
            return unreadable("a state that is none", BAD_MESSAGE);
        }
        let header_size = self.header_size();
        if header_size < HEADER_MIN {
            return unreadable("a header shorter than the least one holds", BAD_MESSAGE);
        }
        if self.sealed() && !self.contains(at::ENTRY_ARRAYS, 8) {
            return unreadable(
                "sealed, with a header that counts no entry arrays",
                BAD_MESSAGE,
            );
        }
        let arena_size = self.field(at::ARENA_SIZE);
        let Some(end) = header_size
            .checked_add(arena_size)
            .filter(|end| *end <= self.length)
        else {
            return unreadable("a header and arena larger than the file", NO_DATA);
        };
        let tail = self.tail_object_offset();
        if !offset_is_valid(tail, header_size, u64::MAX) || end < tail || end - tail < OBJECT_HEADER
        {
            return unreadable("a tail object outside the arena", NO_DATA);
        }
        for (offset, size) in [
            (at::DATA_HASH_TABLE_OFFSET, at::DATA_HASH_TABLE_SIZE),
            (at::FIELD_HASH_TABLE_OFFSET, at::FIELD_HASH_TABLE_SIZE),
        ] {
            if !hash_table_is_valid(self.field(offset), self.field(size), header_size, end, tail) {
                return unreadable("a hash table outside the arena", NO_DATA);
            }
        }
        let entry_array = self.entry_array_offset();
        if !offset_is_valid(entry_array, header_size, tail) {
            return unreadable("an entry array outside the arena", NO_DATA);
        }
        self.tail_entry_array_checked(entry_array, (header_size, end, tail))?;
        self.tail_entry_checked(header_size, tail)?;
        self.counts_checked(arena_size)
    }

    /// The tail entry array's offset and count, where the header holds
    /// them (systemd 252).
    fn tail_entry_array_checked(
        &self,
        entry_array: u64,
        (header_size, end, tail): (u64, u64, u64),
    ) -> Result<(), Unreadable> {
        if !self.contains(at::TAIL_ENTRY_ARRAY_OFFSET, 4) {
            return Ok(());
        }
        let offset = number::<4>(&self.header, at::TAIL_ENTRY_ARRAY_OFFSET);
        let entries = number::<4>(&self.header, at::TAIL_ENTRY_ARRAY_ENTRIES);
        if !offset_is_valid(offset, header_size, tail)
            || entry_array > offset
            || (entry_array == 0 && offset != 0)
            || (offset == 0) != (entries == 0)
            || entries * self.entry_array_item_size() > end - offset
        {
            return unreadable("a tail entry array outside the arena", NO_DATA);
        }
        Ok(())
    }

    /// The tail entry's offset, where the header holds it (systemd 254),
    /// and the fields an entry fills.
    fn tail_entry_checked(&self, header_size: u64, tail: u64) -> Result<(), Unreadable> {
        if !self.contains(at::TAIL_ENTRY_OFFSET, 8) {
            return Ok(());
        }
        let offset = self.field(at::TAIL_ENTRY_OFFSET);
        if !offset_is_valid(offset, header_size, tail) {
            return unreadable("a tail entry outside the arena", NO_DATA);
        }
        let filled = if offset > 0 {
            self.header[at::TAIL_ENTRY_BOOT_ID..at::SEQNUM_ID] != [0; 16]
                && valid_realtime(self.head_entry_realtime())
                && valid_realtime(self.tail_entry_realtime())
                && valid_count(self.tail_entry_monotonic())
        } else {
            (!self.has_compatible(compatible::TAIL_ENTRY_BOOT_ID)
                || self.header[at::TAIL_ENTRY_BOOT_ID..at::SEQNUM_ID] == [0; 16])
                && self.head_entry_realtime() == 0
                && self.tail_entry_realtime() == 0
                && self.tail_entry_monotonic() == 0
        };
        if filled {
            Ok(())
        } else {
            unreadable(
                "an entry's times in the header that do not say its tail entry",
                NO_DATA,
            )
        }
    }

    /// The counts of objects, each at most what the arena holds.
    fn counts_checked(&self, arena_size: u64) -> Result<(), Unreadable> {
        let objects = self.field(at::OBJECTS);
        let within = objects <= arena_size / OBJECT_HEADER
            && self.entries() <= objects
            && [at::DATA, at::FIELDS, at::TAGS, at::ENTRY_ARRAYS]
                .into_iter()
                .all(|count| !self.contains(count, 8) || self.field(count) <= objects)
            && (!self.contains(at::TAIL_ENTRY_ARRAY_ENTRIES, 4)
                || number::<4>(&self.header, at::TAIL_ENTRY_ARRAY_ENTRIES) <= self.entries());
        if within {
            Ok(())
        } else {
            unreadable("a count of objects beyond what the arena holds", NO_DATA)
        }
    }

    /// The header's field of eight bytes at `offset`.
    #[must_use]
    pub fn field(&self, offset: usize) -> u64 {
        number::<8>(&self.header, offset)
    }

    /// Whether the header holds the field of `length` bytes at `offset`
    /// (`JOURNAL_HEADER_CONTAINS`).
    #[must_use]
    pub fn contains(&self, offset: usize, length: usize) -> bool {
        self.header_size() >= (offset + length) as u64
    }

    /// The header's bytes from `from` to `to`.
    #[must_use]
    pub fn header_bytes(&self, from: usize, to: usize) -> &[u8] {
        &self.header[from..to]
    }

    /// How long the header says it is.
    #[must_use]
    pub fn header_size(&self) -> u64 {
        self.field(at::HEADER_SIZE)
    }

    /// The compatible flags.
    #[must_use]
    pub fn compatible(&self) -> u32 {
        // Four bytes: a u32.
        u32::try_from(number::<4>(&self.header, at::COMPATIBLE)).unwrap_or(u32::MAX)
    }

    /// The incompatible flags.
    #[must_use]
    pub fn incompatible(&self) -> u32 {
        u32::try_from(number::<4>(&self.header, at::INCOMPATIBLE)).unwrap_or(u32::MAX)
    }

    /// Whether the compatible flag `flag` is set.
    #[must_use]
    pub fn has_compatible(&self, flag: u32) -> bool {
        self.compatible() & flag == flag
    }

    /// Whether the file is sealed (`JOURNAL_HEADER_SEALED`).
    #[must_use]
    pub fn sealed(&self) -> bool {
        self.has_compatible(compatible::SEALED)
    }

    /// Whether it was sealed epoch after epoch from its first entry
    /// (`JOURNAL_HEADER_SEALED_CONTINUOUS`).
    #[must_use]
    pub fn sealed_continuously(&self) -> bool {
        self.has_compatible(compatible::SEALED_CONTINUOUS)
    }

    /// Whether offsets in its entries and entry arrays are of 32 bits.
    #[must_use]
    pub fn compact(&self) -> bool {
        self.incompatible() & incompatible::COMPACT != 0
    }

    /// Its state, as its header says it: outside its seal, whoever was root
    /// on the machine can set it.
    #[must_use]
    pub fn state(&self) -> State {
        match self.header[at::STATE] {
            0 => State::Offline,
            1 => State::Online,
            // `read` refused any state above 2.
            _ => State::Archived,
        }
    }

    /// The offset of its last object.
    #[must_use]
    pub fn tail_object_offset(&self) -> u64 {
        self.field(at::TAIL_OBJECT_OFFSET)
    }

    /// How many entries it says it holds.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.field(at::ENTRIES)
    }

    /// The offset of its main entry array.
    #[must_use]
    pub fn entry_array_offset(&self) -> u64 {
        self.field(at::ENTRY_ARRAY_OFFSET)
    }

    /// Its first entry's wall-clock time, in microseconds since 1970;
    /// nought where it holds none.
    #[must_use]
    pub fn head_entry_realtime(&self) -> u64 {
        self.field(at::HEAD_ENTRY_REALTIME)
    }

    /// Its last entry's.
    #[must_use]
    pub fn tail_entry_realtime(&self) -> u64 {
        self.field(at::TAIL_ENTRY_REALTIME)
    }

    /// Its last entry's monotonic time.
    #[must_use]
    pub fn tail_entry_monotonic(&self) -> u64 {
        self.field(at::TAIL_ENTRY_MONOTONIC)
    }

    /// How long an item of an entry array is: an offset of 32 or 64 bits.
    #[must_use]
    pub fn entry_array_item_size(&self) -> u64 {
        if self.compact() { 4 } else { 8 }
    }

    /// Where a data object's payload starts: after the tail entry array's
    /// offset and count in a compact file.
    #[must_use]
    pub fn data_payload_offset(&self) -> u64 {
        if self.compact() { 72 } else { 64 }
    }

    /// How long the file is, in bytes, as it was when the header was read.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    /// Whether an object may begin at `offset`, of the kind `wanted` where
    /// one is wanted: at a multiple of eight, after the header
    /// (`journal_file_move_to_object`'s first checks). A reader that reads
    /// an object where it is asks this before it reads a byte there.
    ///
    /// # Errors
    ///
    /// [`Broken`] at `offset`, saying why no object can be there.
    pub fn placed(&self, offset: u64, wanted: Option<Kind>) -> Result<(), Broken> {
        let named = wanted.map_or("any", Kind::word);
        if !aligned(offset) {
            return broken(offset, format!("{named} object at a non-64-bit boundary"));
        }
        if offset < self.header_size() {
            return broken(offset, format!("{named} object located in the file header"));
        }
        Ok(())
    }

    /// The object at `offset`, of the kind `wanted` where one is wanted,
    /// from `from` -- the file's bytes from `offset` on, all of them or as
    /// many as the object holds, however they were read -- checked as
    /// systemd checks every object it moves to
    /// (`journal_file_move_to_object`). Where `from` ends before the
    /// object, the file does.
    ///
    /// # Errors
    ///
    /// [`Broken`] at `offset`: no object there, or one that is not as the
    /// format says.
    pub fn object<'a>(
        &self,
        offset: u64,
        from: &'a [u8],
        wanted: Option<Kind>,
    ) -> Result<Object<'a>, Broken> {
        self.placed(offset, wanted)?;
        within(offset, OBJECT_HEADER, from)?;
        let size = object_size(from);
        let kind = self.object_header_checked(offset, from[0], size, wanted)?;
        let end = within(offset, size, from)?;
        let object = Object {
            offset,
            kind,
            flags: from[1],
            bytes: &from[..end],
            compact: self.compact(),
        };
        object.checked()?;
        Ok(object)
    }

    /// The kind an object's header says, checked (`check_object_header`).
    fn object_header_checked(
        &self,
        offset: u64,
        type_byte: u8,
        size: u64,
        wanted: Option<Kind>,
    ) -> Result<Kind, Broken> {
        if size == 0 {
            return broken(offset, "an uninitialised object");
        }
        if size < OBJECT_HEADER {
            return broken(offset, format!("an overly short object of size {size}"));
        }
        let Some(kind) = Kind::of(type_byte) else {
            return broken(offset, format!("an object of invalid type ({type_byte})"));
        };
        if let Some(wanted) = wanted.filter(|wanted| *wanted != kind) {
            return broken(
                offset,
                format!(
                    "a {} object where a {} object is expected",
                    kind.word(),
                    wanted.word()
                ),
            );
        }
        let minimum = match kind {
            Kind::Data => self.data_payload_offset(),
            Kind::Field => 40,
            Kind::Entry | Kind::Tag => 64,
            Kind::DataHashTable | Kind::FieldHashTable => OBJECT_HEADER,
            Kind::EntryArray => 24,
        };
        if size < minimum {
            return broken(
                offset,
                format!(
                    "a {} object of size {size}, smaller than the least one ({minimum})",
                    kind.word()
                ),
            );
        }
        Ok(kind)
    }
}

/// The size an object's header says it is, from the object's first
/// [`OBJECT_HEADER`] bytes: what a reader that reads an object where it is
/// reads before it reads the rest. Nought where `bytes` are fewer.
#[must_use]
pub fn object_size(bytes: &[u8]) -> u64 {
    number::<8>(bytes, 8)
}

/// How many bytes of `from`, the file from `offset` on, `size` bytes at
/// `offset` are, where `from` holds them all (`journal_file_move_to`).
fn within(offset: u64, size: u64, from: &[u8]) -> Result<usize, Broken> {
    match offset.checked_add(size) {
        None => broken(offset, "an object larger than any file"),
        Some(_) if size > from.len() as u64 => {
            broken(offset, "an object beyond the end of the file")
        }
        // Within `from`, so within a usize.
        Some(_) => Ok(usize::try_from(size).unwrap_or(usize::MAX)),
    }
}

/// Whether `offset` is nought, or inside the arena after the header and no
/// further than `tail`, at a multiple of eight (`offset_is_valid`).
fn offset_is_valid(offset: u64, header_size: u64, tail: u64) -> bool {
    offset == 0 || (aligned(offset) && offset >= header_size && offset <= tail)
}

/// Whether a hash table at `offset` of `size` bytes lies in the arena, which
/// ends at `end` (`hash_table_is_valid`).
fn hash_table_is_valid(offset: u64, size: u64, header_size: u64, end: u64, tail: u64) -> bool {
    if (offset == 0) != (size == 0) {
        return false;
    }
    if offset == 0 {
        return true;
    }
    if offset <= OBJECT_HEADER {
        return false;
    }
    let object = offset - OBJECT_HEADER;
    offset_is_valid(object, header_size, tail) && size <= end - object
}

/// An object of a journal file, checked to be as its kind says.
#[derive(Debug, Clone, Copy)]
pub struct Object<'a> {
    /// Where it is.
    offset: u64,
    /// Its kind.
    kind: Kind,
    /// Its flags: how a data object is compressed.
    flags: u8,
    /// Its bytes, its header first.
    bytes: &'a [u8],
    /// Whether the file is compact.
    compact: bool,
}

impl<'a> Object<'a> {
    /// Where it is in its file.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Its flags: how a data object is compressed ([`COMPRESSED`]).
    #[must_use]
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Its bytes, its own header first.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// A data object's payload, `FIELD=value` as journald stored it --
    /// compressed where [`Self::flags`] say so; nothing for any other
    /// kind.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        match self.kind {
            Kind::Data => &self.bytes[if self.compact { 72 } else { 64 }..],
            _ => &[],
        }
    }

    /// Its size, as its header says it.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Its field of eight bytes at `offset` within it.
    #[must_use]
    pub fn field(&self, offset: usize) -> u64 {
        number::<8>(self.bytes, offset)
    }

    /// Its field of four bytes at `offset` within it.
    fn word32(&self, offset: usize) -> u64 {
        number::<4>(self.bytes, offset)
    }

    /// How many items of `size` bytes follow its fixed fields, which end at
    /// `start`.
    fn items(&self, start: u64, size: u64) -> u64 {
        self.size().saturating_sub(start) / size
    }

    /// An entry's items: the offsets of its data objects
    /// (`journal_file_entry_item_object_offset`).
    pub fn entry_items(&self) -> impl Iterator<Item = u64> + '_ {
        let size = if self.compact { 4 } else { 16 };
        (0..self.items(64, size)).map(move |index| {
            let at = usize::try_from(64 + index * size).unwrap_or(usize::MAX);
            if self.compact {
                self.word32(at)
            } else {
                self.field(at)
            }
        })
    }

    /// How many items an entry array holds
    /// (`journal_file_entry_array_n_items`).
    #[must_use]
    pub fn entry_array_len(&self) -> u64 {
        self.items(24, if self.compact { 4 } else { 8 })
    }

    /// An entry array's item `index` (`journal_file_entry_array_item`).
    #[must_use]
    pub fn entry_array_item(&self, index: u64) -> u64 {
        let size = if self.compact { 4 } else { 8 };
        let at = usize::try_from(24 + index * size).unwrap_or(usize::MAX);
        if self.compact {
            self.word32(at)
        } else {
            self.field(at)
        }
    }

    /// A hash table's items: each bucket's head and tail
    /// (`journal_file_hash_table_n_items`).
    pub fn hash_items(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        (0..self.items(OBJECT_HEADER, 16)).map(|index| {
            let at = usize::try_from(OBJECT_HEADER + index * 16).unwrap_or(usize::MAX);
            (self.field(at), self.field(at + 8))
        })
    }

    /// The checks systemd makes of every object it reads (`check_object`).
    fn checked(&self) -> Result<(), Broken> {
        let size = self.size();
        let bad = |why: String| broken(self.offset, why);
        match self.kind {
            Kind::Data => {
                if (self.field(data::ENTRY_OFFSET) == 0) != (self.field(data::ENTRIES) == 0) {
                    return bad(format!("bad data n_entries: {}", self.field(data::ENTRIES)));
                }
                let payload = if self.compact { 72 } else { 64 };
                if size <= payload {
                    return bad(format!("bad data size (<= {payload}): {size}"));
                }
                if ![
                    data::NEXT_HASH_OFFSET,
                    data::NEXT_FIELD_OFFSET,
                    data::ENTRY_OFFSET,
                    data::ENTRY_ARRAY_OFFSET,
                ]
                .into_iter()
                .all(|offset| aligned(self.field(offset)))
                {
                    return bad("invalid offset in a data object".to_owned());
                }
            }
            Kind::Field => {
                if size <= 40 {
                    return bad(format!("bad field size (<= 40): {size}"));
                }
                if !aligned(self.field(field::NEXT_HASH_OFFSET))
                    || !aligned(self.field(field::HEAD_DATA_OFFSET))
                {
                    return bad("invalid offset in a field object".to_owned());
                }
            }
            Kind::Entry => self.entry_checked()?,
            Kind::DataHashTable | Kind::FieldHashTable => {
                if !(size - OBJECT_HEADER).is_multiple_of(16) || size == OBJECT_HEADER {
                    return bad(format!("invalid {} size: {size}", self.kind.word()));
                }
            }
            Kind::EntryArray => {
                let item = if self.compact { 4 } else { 8 };
                if !(size - 24).is_multiple_of(item) || size == 24 {
                    return bad(format!("invalid object entry array size: {size}"));
                }
                let next = self.field(entry_array::NEXT);
                if !aligned(next) || (next > 0 && next <= self.offset) {
                    return bad(format!(
                        "invalid object entry array next_entry_array_offset: {next}"
                    ));
                }
            }
            Kind::Tag => {
                if size != 64 {
                    return bad(format!("invalid object tag size: {size}"));
                }
                if !valid_count(self.field(tag::EPOCH)) {
                    return bad(format!(
                        "invalid object tag epoch: {}",
                        self.field(tag::EPOCH)
                    ));
                }
            }
        }
        Ok(())
    }

    /// An entry's checks, of `check_object`.
    fn entry_checked(&self) -> Result<(), Broken> {
        let size = self.size();
        let item = if self.compact { 4 } else { 16 };
        let bad = |why: String| broken(self.offset, why);
        if !(size - 64).is_multiple_of(item) {
            return bad(format!("bad entry size (<= 64): {size}"));
        }
        if size == 64 {
            return bad("invalid number of items in an entry: 0".to_owned());
        }
        if self.field(entry::SEQNUM) == 0 {
            return bad("invalid entry seqnum: 0".to_owned());
        }
        if !valid_realtime(self.field(entry::REALTIME)) {
            return bad(format!(
                "invalid entry realtime timestamp: {}",
                self.field(entry::REALTIME)
            ));
        }
        if !valid_count(self.field(entry::MONOTONIC)) {
            return bad(format!(
                "invalid entry monotonic timestamp: {}",
                self.field(entry::MONOTONIC)
            ));
        }
        if self.bytes[entry::BOOT_ID..entry::BOOT_ID + 16] == [0; 16] {
            return bad("an entry with an empty boot ID".to_owned());
        }
        Ok(())
    }
}

/// The offsets of a data object's fields (`DataObject`).
pub mod data {
    /// `hash`.
    pub const HASH: usize = 16;
    /// `next_hash_offset`.
    pub const NEXT_HASH_OFFSET: usize = 24;
    /// `next_field_offset`.
    pub const NEXT_FIELD_OFFSET: usize = 32;
    /// `entry_offset`: the first entry, kept in the object itself.
    pub const ENTRY_OFFSET: usize = 40;
    /// `entry_array_offset`: the array of the others.
    pub const ENTRY_ARRAY_OFFSET: usize = 48;
    /// `n_entries`.
    pub const ENTRIES: usize = 56;
}

/// The offsets of a field object's fields (`FieldObject`).
pub mod field {
    /// `hash`.
    pub const HASH: usize = 16;
    /// `next_hash_offset`.
    pub const NEXT_HASH_OFFSET: usize = 24;
    /// `head_data_offset`.
    pub const HEAD_DATA_OFFSET: usize = 32;
    /// `payload`.
    pub const PAYLOAD: u64 = 40;
}

/// The offsets of an entry's fields (`EntryObject`).
pub mod entry {
    /// `seqnum`.
    pub const SEQNUM: usize = 16;
    /// `realtime`.
    pub const REALTIME: usize = 24;
    /// `monotonic`.
    pub const MONOTONIC: usize = 32;
    /// `boot_id`, sixteen bytes.
    pub const BOOT_ID: usize = 40;
}

/// The offsets of an entry array's fields (`EntryArrayObject`).
pub mod entry_array {
    /// `next_entry_array_offset`.
    pub const NEXT: usize = 16;
}

/// The offsets of a tag's fields (`TagObject`).
pub mod tag {
    /// `seqnum`.
    pub const SEQNUM: usize = 16;
    /// `epoch`.
    pub const EPOCH: usize = 24;
    /// `tag`: the HMAC-SHA-256, 32 bytes.
    pub const MAC: usize = 32;
}
