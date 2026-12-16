// SPDX-License-Identifier: Apache-2.0

//! A journal file, read as systemd's `journal-def.h` lays it out
//! (systemd's `docs/JOURNAL_FILE_FORMAT.md`), with the checks systemd
//! 257.13's reader makes before it trusts a byte: the header's
//! (`journal_file_verify_header`, and the size `journal_file_open` asks of
//! a file), and an object's wherever one is read
//! (`journal_file_move_to_object`, `check_object_header`, `check_object`).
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
pub(super) const SIGNATURE: &[u8; 8] = b"LPKSHHRH";

/// How long the header of systemd 257 is (`sizeof(Header)`): as many bytes
/// of the file are read as its header, as journald maps them, and a field
/// beyond the size the header says is read only where the header holds it
/// ([`Journal::contains`]).
const HEADER: usize = 272;

/// The least a header holds: up to `n_data`, the first field added after
/// the first format (`HEADER_SIZE_MIN`).
const HEADER_MIN: u64 = 208;

/// How long an object's own header is (`sizeof(ObjectHeader)`).
pub(super) const OBJECT_HEADER: u64 = 16;

/// The compatible flags (`HEADER_COMPATIBLE_*`).
pub(super) mod compatible {
    /// Sealed: the file carries tags.
    pub(in super::super) const SEALED: u32 = 1 << 0;
    /// The tail entry's boot ID is refreshed with every entry.
    pub(in super::super) const TAIL_ENTRY_BOOT_ID: u32 = 1 << 1;
    /// Sealed epoch after epoch, with no epoch left out (systemd 255).
    pub(in super::super) const SEALED_CONTINUOUS: u32 = 1 << 2;
    /// Every flag systemd 257 knows and verifies
    /// (`HEADER_COMPATIBLE_SUPPORTED`).
    pub(in super::super) const SUPPORTED: u32 = SEALED | TAIL_ENTRY_BOOT_ID | SEALED_CONTINUOUS;
}

/// The incompatible flags (`HEADER_INCOMPATIBLE_*`).
pub(super) mod incompatible {
    /// Data objects may be compressed with XZ.
    pub(in super::super) const COMPRESSED_XZ: u32 = 1 << 0;
    /// With LZ4.
    pub(in super::super) const COMPRESSED_LZ4: u32 = 1 << 1;
    /// Hashes keyed with the file's ID.
    pub(in super::super) const KEYED_HASH: u32 = 1 << 2;
    /// With Zstandard.
    pub(in super::super) const COMPRESSED_ZSTD: u32 = 1 << 3;
    /// Offsets in entries and entry arrays of 32 bits.
    pub(in super::super) const COMPACT: u32 = 1 << 4;
    /// Every flag Debian's systemd 257 reads, built with XZ, LZ4 and
    /// Zstandard (`HEADER_INCOMPATIBLE_SUPPORTED`).
    pub(in super::super) const SUPPORTED: u32 =
        COMPRESSED_XZ | COMPRESSED_LZ4 | KEYED_HASH | COMPRESSED_ZSTD | COMPACT;
}

/// An object's compression flags (`OBJECT_COMPRESSED_*`), and the
/// incompatible flag of the header each needs.
pub(super) const COMPRESSIONS: [(u8, u32, &str); 3] = [
    (1 << 0, incompatible::COMPRESSED_XZ, "XZ"),
    (1 << 1, incompatible::COMPRESSED_LZ4, "LZ4"),
    (1 << 2, incompatible::COMPRESSED_ZSTD, "ZSTD"),
];

/// Every compression flag of an object (`_OBJECT_COMPRESSED_MASK`).
pub(super) const COMPRESSED: u8 = 0b111;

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
pub(super) enum Kind {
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
    fn of(byte: u8) -> Option<Self> {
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
    pub(super) fn word(self) -> &'static str {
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
pub(super) struct Broken {
    /// The offset in the file.
    pub(super) at: u64,
    /// What is wrong there.
    pub(super) why: String,
}

/// A refusal at `at`, saying `why`.
pub(super) fn broken<T>(at: u64, why: impl Into<String>) -> Result<T, Broken> {
    Err(Broken {
        at,
        why: why.into(),
    })
}

/// The little-endian number of `N` bytes at `at` in `bytes`, nought where
/// `bytes` end before it: the header of a file shorter than a page reads as
/// nought beyond its end, and every other read is of a field whose object
/// was checked to hold it.
fn number<const N: usize>(bytes: &[u8], at: usize) -> u64 {
    let mut field = [0u8; 8];
    if let Some(read) = at.checked_add(N).and_then(|end| bytes.get(at..end)) {
        field[..N].copy_from_slice(read);
    }
    u64::from_le_bytes(field)
}

/// Whether `offset` is a multiple of eight (`VALID64`).
pub(super) fn aligned(offset: u64) -> bool {
    offset.trailing_zeros() >= 3
}

/// `size` up to the next multiple of eight (`ALIGN64`): every size here is
/// at most the file's, so it cannot overflow.
pub(super) fn padded(size: u64) -> u64 {
    size.saturating_add(7) & !7
}

/// Whether `time` is a wall-clock time a journal holds: after 1970 and
/// before the year 3112 (`VALID_REALTIME`).
pub(super) fn valid_realtime(time: u64) -> bool {
    time > 0 && time < 1 << 55
}

/// Whether `time` is a monotonic time a journal holds (`VALID_MONOTONIC`),
/// and an epoch one of its tags does (`VALID_EPOCH`).
pub(super) fn valid_count(count: u64) -> bool {
    count < 1 << 55
}

/// A journal file, its header read and checked.
#[derive(Debug)]
pub struct Journal<'a> {
    /// The whole file.
    bytes: &'a [u8],
    /// Its header, padded with noughts to systemd 257's size.
    header: [u8; HEADER],
}

/// The offsets of the header's fields (`struct Header`).
pub(super) mod at {
    /// `signature`.
    pub(in super::super) const SIGNATURE: usize = 0;
    /// `compatible_flags`.
    pub(in super::super) const COMPATIBLE: usize = 8;
    /// `incompatible_flags`.
    pub(in super::super) const INCOMPATIBLE: usize = 12;
    /// `state`.
    pub(in super::super) const STATE: usize = 16;
    /// `reserved`, seven bytes.
    pub(in super::super) const RESERVED: usize = 17;
    /// `file_id`.
    pub(in super::super) const FILE_ID: usize = 24;
    /// `tail_entry_boot_id`.
    pub(in super::super) const TAIL_ENTRY_BOOT_ID: usize = 56;
    /// `seqnum_id`.
    pub(in super::super) const SEQNUM_ID: usize = 72;
    /// `header_size`.
    pub(in super::super) const HEADER_SIZE: usize = 88;
    /// `arena_size`.
    pub(in super::super) const ARENA_SIZE: usize = 96;
    /// `data_hash_table_offset`.
    pub(in super::super) const DATA_HASH_TABLE_OFFSET: usize = 104;
    /// `data_hash_table_size`.
    pub(in super::super) const DATA_HASH_TABLE_SIZE: usize = 112;
    /// `field_hash_table_offset`.
    pub(in super::super) const FIELD_HASH_TABLE_OFFSET: usize = 120;
    /// `field_hash_table_size`.
    pub(in super::super) const FIELD_HASH_TABLE_SIZE: usize = 128;
    /// `tail_object_offset`.
    pub(in super::super) const TAIL_OBJECT_OFFSET: usize = 136;
    /// `n_objects`.
    pub(in super::super) const OBJECTS: usize = 144;
    /// `n_entries`.
    pub(in super::super) const ENTRIES: usize = 152;
    /// `tail_entry_seqnum`.
    pub(in super::super) const TAIL_ENTRY_SEQNUM: usize = 160;
    /// `head_entry_seqnum`.
    pub(in super::super) const HEAD_ENTRY_SEQNUM: usize = 168;
    /// `entry_array_offset`.
    pub(in super::super) const ENTRY_ARRAY_OFFSET: usize = 176;
    /// `head_entry_realtime`.
    pub(in super::super) const HEAD_ENTRY_REALTIME: usize = 184;
    /// `tail_entry_realtime`.
    pub(in super::super) const TAIL_ENTRY_REALTIME: usize = 192;
    /// `tail_entry_monotonic`.
    pub(in super::super) const TAIL_ENTRY_MONOTONIC: usize = 200;
    /// `n_data`.
    pub(in super::super) const DATA: usize = 208;
    /// `n_fields`.
    pub(in super::super) const FIELDS: usize = 216;
    /// `n_tags`.
    pub(in super::super) const TAGS: usize = 224;
    /// `n_entry_arrays`.
    pub(in super::super) const ENTRY_ARRAYS: usize = 232;
    /// `tail_entry_array_offset`, four bytes.
    pub(in super::super) const TAIL_ENTRY_ARRAY_OFFSET: usize = 256;
    /// `tail_entry_array_n_entries`, four bytes.
    pub(in super::super) const TAIL_ENTRY_ARRAY_ENTRIES: usize = 260;
    /// `tail_entry_offset`.
    pub(in super::super) const TAIL_ENTRY_OFFSET: usize = 264;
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

impl<'a> Journal<'a> {
    /// The journal file `bytes`, its header checked as journalctl checks it
    /// before it reads anything else (`journal_file_open` reading a file it
    /// does not write).
    ///
    /// # Errors
    ///
    /// [`Unreadable`], saying which check it fails.
    pub fn read(bytes: &'a [u8]) -> Result<Self, Unreadable> {
        if (bytes.len() as u64) < HEADER_MIN {
            return unreadable("shorter than a header", NO_DATA);
        }
        let mut header = [0u8; HEADER];
        let length = bytes.len().min(HEADER);
        header[..length].copy_from_slice(&bytes[..length]);
        let journal = Self { bytes, header };
        journal.checked()?;
        Ok(journal)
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
            .filter(|end| *end <= self.bytes.len() as u64)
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
    pub(super) fn field(&self, offset: usize) -> u64 {
        number::<8>(&self.header, offset)
    }

    /// Whether the header holds the field of `length` bytes at `offset`
    /// (`JOURNAL_HEADER_CONTAINS`).
    pub(super) fn contains(&self, offset: usize, length: usize) -> bool {
        self.header_size() >= (offset + length) as u64
    }

    /// The header's bytes from `from` to `to`.
    pub(super) fn header_bytes(&self, from: usize, to: usize) -> &[u8] {
        &self.header[from..to]
    }

    /// The whole file.
    pub(super) fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// How long the header says it is.
    pub(super) fn header_size(&self) -> u64 {
        self.field(at::HEADER_SIZE)
    }

    /// The compatible flags.
    pub(super) fn compatible(&self) -> u32 {
        // Four bytes: a u32.
        u32::try_from(number::<4>(&self.header, at::COMPATIBLE)).unwrap_or(u32::MAX)
    }

    /// The incompatible flags.
    pub(super) fn incompatible(&self) -> u32 {
        u32::try_from(number::<4>(&self.header, at::INCOMPATIBLE)).unwrap_or(u32::MAX)
    }

    /// Whether the compatible flag `flag` is set.
    pub(super) fn has_compatible(&self, flag: u32) -> bool {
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
    pub(super) fn compact(&self) -> bool {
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
    pub(super) fn tail_object_offset(&self) -> u64 {
        self.field(at::TAIL_OBJECT_OFFSET)
    }

    /// How many entries it says it holds.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.field(at::ENTRIES)
    }

    /// The offset of its main entry array.
    pub(super) fn entry_array_offset(&self) -> u64 {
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
    pub(super) fn tail_entry_monotonic(&self) -> u64 {
        self.field(at::TAIL_ENTRY_MONOTONIC)
    }

    /// How long an item of an entry array is: an offset of 32 or 64 bits.
    pub(super) fn entry_array_item_size(&self) -> u64 {
        if self.compact() { 4 } else { 8 }
    }

    /// Where a data object's payload starts: after the tail entry array's
    /// offset and count in a compact file.
    pub(super) fn data_payload_offset(&self) -> u64 {
        if self.compact() { 72 } else { 64 }
    }

    /// The object at `offset`, of the kind `wanted` where one is wanted,
    /// checked as systemd checks every object it moves to
    /// (`journal_file_move_to_object`).
    ///
    /// # Errors
    ///
    /// [`Broken`] at `offset`: no object there, or one that is not as the
    /// format says.
    pub(super) fn object(&self, offset: u64, wanted: Option<Kind>) -> Result<Object<'a>, Broken> {
        let named = wanted.map_or("any", Kind::word);
        if !aligned(offset) {
            return broken(offset, format!("{named} object at a non-64-bit boundary"));
        }
        if offset < self.header_size() {
            return broken(offset, format!("{named} object located in the file header"));
        }
        let start = self.within(offset, OBJECT_HEADER)?;
        let size = number::<8>(&self.bytes[start..], 8);
        let kind = self.object_header_checked(offset, self.bytes[start], size, wanted)?;
        let start = self.within(offset, size)?;
        let object = Object {
            offset,
            kind,
            flags: self.bytes[start + 1],
            bytes: &self.bytes[start..start + usize::try_from(size).unwrap_or(usize::MAX)],
            compact: self.compact(),
        };
        object.checked()?;
        Ok(object)
    }

    /// Where `size` bytes at `offset` start in the file, where the file
    /// holds them all (`journal_file_move_to`).
    fn within(&self, offset: u64, size: u64) -> Result<usize, Broken> {
        match offset.checked_add(size) {
            None => broken(offset, "an object larger than any file"),
            Some(end) if end > self.bytes.len() as u64 => {
                broken(offset, "an object beyond the end of the file")
            }
            // Inside the file, so inside a usize.
            Some(_) => Ok(usize::try_from(offset).unwrap_or(usize::MAX)),
        }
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
pub(super) struct Object<'a> {
    /// Where it is.
    pub(super) offset: u64,
    /// Its kind.
    pub(super) kind: Kind,
    /// Its flags: how a data object is compressed.
    pub(super) flags: u8,
    /// Its bytes, its header first.
    pub(super) bytes: &'a [u8],
    /// Whether the file is compact.
    pub(super) compact: bool,
}

impl Object<'_> {
    /// Its size, as its header says it.
    pub(super) fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Its field of eight bytes at `offset` within it.
    pub(super) fn field(&self, offset: usize) -> u64 {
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
    pub(super) fn entry_items(&self) -> impl Iterator<Item = u64> + '_ {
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
    pub(super) fn entry_array_len(&self) -> u64 {
        self.items(24, if self.compact { 4 } else { 8 })
    }

    /// An entry array's item `index` (`journal_file_entry_array_item`).
    pub(super) fn entry_array_item(&self, index: u64) -> u64 {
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
    pub(super) fn hash_items(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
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
pub(super) mod data {
    /// `hash`.
    pub(in super::super) const HASH: usize = 16;
    /// `next_hash_offset`.
    pub(in super::super) const NEXT_HASH_OFFSET: usize = 24;
    /// `next_field_offset`.
    pub(in super::super) const NEXT_FIELD_OFFSET: usize = 32;
    /// `entry_offset`: the first entry, kept in the object itself.
    pub(in super::super) const ENTRY_OFFSET: usize = 40;
    /// `entry_array_offset`: the array of the others.
    pub(in super::super) const ENTRY_ARRAY_OFFSET: usize = 48;
    /// `n_entries`.
    pub(in super::super) const ENTRIES: usize = 56;
}

/// The offsets of a field object's fields (`FieldObject`).
pub(super) mod field {
    /// `hash`.
    pub(in super::super) const HASH: usize = 16;
    /// `next_hash_offset`.
    pub(in super::super) const NEXT_HASH_OFFSET: usize = 24;
    /// `head_data_offset`.
    pub(in super::super) const HEAD_DATA_OFFSET: usize = 32;
    /// `payload`.
    pub(in super::super) const PAYLOAD: u64 = 40;
}

/// The offsets of an entry's fields (`EntryObject`).
pub(super) mod entry {
    /// `seqnum`.
    pub(in super::super) const SEQNUM: usize = 16;
    /// `realtime`.
    pub(in super::super) const REALTIME: usize = 24;
    /// `monotonic`.
    pub(in super::super) const MONOTONIC: usize = 32;
    /// `boot_id`, sixteen bytes.
    pub(in super::super) const BOOT_ID: usize = 40;
}

/// The offsets of an entry array's fields (`EntryArrayObject`).
pub(super) mod entry_array {
    /// `next_entry_array_offset`.
    pub(in super::super) const NEXT: usize = 16;
}

/// The offsets of a tag's fields (`TagObject`).
pub(super) mod tag {
    /// `seqnum`.
    pub(in super::super) const SEQNUM: usize = 16;
    /// `epoch`.
    pub(in super::super) const EPOCH: usize = 24;
    /// `tag`: the HMAC-SHA-256, 32 bytes.
    pub(in super::super) const MAC: usize = 32;
}

#[cfg(test)]
mod tests {
    use super::super::tests::forging::{ACTIVE, ARCHIVED, Forged, UNSEALED, WIDE, number, of_kind};
    use super::{Journal, Kind, State, at, data, entry, entry_array, field, number as read, tag};

    /// The offset of a header's field.
    fn header(offset: usize) -> u64 {
        offset as u64
    }

    /// Why `bytes` are no journal file systemd reads.
    fn unread(bytes: &[u8]) -> String {
        Journal::read(bytes).expect_err("read").to_string()
    }

    /// Why the object at `offset` of `bytes` is not one, as `wanted`.
    fn refused(bytes: &[u8], offset: u64, wanted: Option<Kind>) -> String {
        Journal::read(bytes)
            .expect("a header")
            .object(offset, wanted)
            .expect_err("an object")
            .to_string()
    }

    /// Each of `cases` is no journal file, saying what its line says.
    fn each_unread(cases: Vec<(&str, Vec<u8>)>) {
        for (said, bytes) in cases {
            let unread = unread(&bytes);
            assert!(unread.starts_with(said), "said {unread:?}, not {said:?}");
        }
    }

    #[test]
    fn a_header_is_held_to_what_systemd_checks_before_it_reads_a_file() {
        let file = || Forged::of(ARCHIVED);
        let length = ARCHIVED.len() as u64;
        each_unread(vec![
            (
                "shorter than a header (No data available)",
                ARCHIVED[..200].to_vec(),
            ),
            (
                "no journal file's signature (Bad message)",
                file().byte(0, b'X').0,
            ),
            (
                "an incompatible flag systemd 257 does not read (Protocol not supported)",
                file()
                    .changed(header(at::INCOMPATIBLE), |flags| flags | 1 << 5)
                    .0,
            ),
            ("a state that is none", file().byte(header(at::STATE), 3).0),
            (
                "a header shorter than the least one holds",
                file().put(header(at::HEADER_SIZE), 200).0,
            ),
            (
                "sealed, with a header that counts no entry arrays",
                file().put(header(at::HEADER_SIZE), 232).0,
            ),
            (
                "a header and arena larger than the file",
                file().put(header(at::ARENA_SIZE), u64::MAX).0,
            ),
            (
                "a header and arena larger than the file",
                file().put(header(at::ARENA_SIZE), length).0,
            ),
            (
                "a tail object outside the arena",
                file().put(header(at::TAIL_OBJECT_OFFSET), 3).0,
            ),
            (
                "a tail object outside the arena",
                file().put(header(at::TAIL_OBJECT_OFFSET), length - 8).0,
            ),
            (
                "a hash table outside the arena",
                file().put(header(at::DATA_HASH_TABLE_SIZE), 0).0,
            ),
            (
                "a hash table outside the arena",
                file()
                    .put(header(at::FIELD_HASH_TABLE_OFFSET), 8)
                    .put(header(at::FIELD_HASH_TABLE_SIZE), 8)
                    .0,
            ),
            (
                "a hash table outside the arena",
                file().put(header(at::DATA_HASH_TABLE_SIZE), length).0,
            ),
            (
                "an entry array outside the arena",
                file().put(header(at::ENTRY_ARRAY_OFFSET), 3).0,
            ),
        ]);
    }

    #[test]
    fn every_offset_and_count_of_a_header_lies_inside_its_file() {
        let file = || Forged::of(ARCHIVED);
        let length = ARCHIVED.len() as u64;
        let tail_array = number(ARCHIVED, header(at::TAIL_ENTRY_ARRAY_OFFSET), 4);
        each_unread(vec![
            (
                "a tail entry array outside the arena",
                file().set(header(at::TAIL_ENTRY_ARRAY_OFFSET), 4, 3).0,
            ),
            (
                "a tail entry array outside the arena",
                file().put(header(at::ENTRY_ARRAY_OFFSET), tail_array + 8).0,
            ),
            (
                "a tail entry array outside the arena",
                file().put(header(at::ENTRY_ARRAY_OFFSET), 0).0,
            ),
            (
                "a tail entry array outside the arena",
                file().set(header(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, 0).0,
            ),
            (
                "a tail entry array outside the arena",
                file()
                    .set(header(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, u64::from(u32::MAX))
                    .0,
            ),
            (
                "a tail entry outside the arena",
                file().put(header(at::TAIL_ENTRY_OFFSET), 3).0,
            ),
            (
                "an entry's times in the header that do not say its tail entry",
                file()
                    .put(header(at::TAIL_ENTRY_BOOT_ID), 0)
                    .put(header(at::TAIL_ENTRY_BOOT_ID) + 8, 0)
                    .0,
            ),
            (
                "an entry's times in the header that do not say its tail entry",
                Forged::of(UNSEALED)
                    .emptied()
                    .put(header(at::HEAD_ENTRY_REALTIME), 1)
                    .0,
            ),
            (
                "a count of objects beyond what the arena holds",
                file().put(header(at::OBJECTS), length).0,
            ),
            (
                "a count of objects beyond what the arena holds",
                file()
                    .changed(header(at::DATA), |count| count + 1_000_000)
                    .0,
            ),
        ]);
        // A header shorter than systemd 257's: what it does not hold is not
        // asked of it.
        for size in [256, 264] {
            assert!(Journal::read(&file().put(header(at::HEADER_SIZE), size).0).is_ok());
        }
        // A file of no object at all, its hash tables none.
        assert!(Journal::read(&Forged::of(UNSEALED).emptied().0).is_ok());
    }

    #[test]
    fn an_object_is_read_only_where_the_file_holds_it_whole_and_as_its_kind_says() {
        let tags = of_kind(ARCHIVED, Kind::Tag);
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let length = ARCHIVED.len() as u64;
        // Nothing past the last object but noughts: room to write one.
        let free = number(ARCHIVED, header(at::TAIL_OBJECT_OFFSET), 8) + 64;
        let file = || Forged::of(ARCHIVED);
        for (said, bytes, offset, wanted) in [
            ("any object at a non-64-bit boundary", file().0, 3, None),
            ("any object located in the file header", file().0, 8, None),
            (
                "an object beyond the end of the file",
                file().0,
                length - 8,
                None,
            ),
            (
                "an object larger than any file",
                file().byte(free, 7).put(free + 8, u64::MAX).0,
                free,
                None,
            ),
            (
                "an object beyond the end of the file",
                file().byte(free, 7).put(free + 8, length).0,
                free,
                None,
            ),
            ("an uninitialised object", file().0, free, None),
            (
                "an overly short object of size 8",
                file().put(free + 8, 8).0,
                free,
                None,
            ),
            (
                "an object of invalid type (9)",
                file().byte(free, 9).put(free + 8, 16).0,
                free,
                None,
            ),
            (
                "a tag object where a entry object is expected",
                file().0,
                tags[0],
                Some(Kind::Entry),
            ),
            (
                "a entry object of size 40, smaller than the least one (64)",
                file().put(entries[0] + 8, 40).0,
                entries[0],
                None,
            ),
        ] {
            let refused = refused(&bytes, offset, wanted);
            assert!(refused.ends_with(said), "said {refused:?}, not {said:?}");
        }
    }

    #[test]
    fn each_kind_of_object_is_held_to_what_systemd_checks_of_it() {
        let file = || Forged::of(ARCHIVED);
        let first = |kind| of_kind(ARCHIVED, kind)[0];
        let (data_object, field_object, entry_object) =
            (first(Kind::Data), first(Kind::Field), first(Kind::Entry));
        let field_at = |object: u64, offset: usize| object + offset as u64;
        each_refused(vec![
            (
                "bad data n_entries: 0",
                file().put(field_at(data_object, data::ENTRIES), 0),
                data_object,
            ),
            (
                "bad data size (<= 72): 72",
                file().put(data_object + 8, 72),
                data_object,
            ),
            (
                "invalid offset in a data object",
                file().put(field_at(data_object, data::NEXT_HASH_OFFSET), 3),
                data_object,
            ),
            (
                "bad field size (<= 40): 40",
                file().put(field_object + 8, 40),
                field_object,
            ),
            (
                "invalid offset in a field object",
                file().put(field_at(field_object, field::HEAD_DATA_OFFSET), 3),
                field_object,
            ),
            (
                "bad entry size (<= 64): 66",
                file().put(entry_object + 8, 66),
                entry_object,
            ),
            (
                "invalid number of items in an entry: 0",
                file().put(entry_object + 8, 64),
                entry_object,
            ),
            (
                "invalid entry seqnum: 0",
                file().put(field_at(entry_object, entry::SEQNUM), 0),
                entry_object,
            ),
            (
                "invalid entry realtime timestamp: 0",
                file().put(field_at(entry_object, entry::REALTIME), 0),
                entry_object,
            ),
            (
                "invalid entry monotonic timestamp: 36028797018963968",
                file().put(field_at(entry_object, entry::MONOTONIC), 1 << 55),
                entry_object,
            ),
            (
                "an entry with an empty boot ID",
                file()
                    .put(field_at(entry_object, entry::BOOT_ID), 0)
                    .put(field_at(entry_object, entry::BOOT_ID) + 8, 0),
                entry_object,
            ),
        ]);
    }

    #[test]
    fn tables_arrays_and_tags_are_held_to_what_systemd_checks_of_them() {
        let file = || Forged::of(ARCHIVED);
        let first = |kind| of_kind(ARCHIVED, kind)[0];
        let (array, tag_object) = (first(Kind::EntryArray), first(Kind::Tag));
        let table = first(Kind::DataHashTable);
        let field_at = |object: u64, offset: usize| object + offset as u64;
        each_refused(vec![
            (
                "invalid data hash table size: 24",
                file().put(table + 8, 24),
                table,
            ),
            (
                "invalid data hash table size: 16",
                file().put(table + 8, 16),
                table,
            ),
            (
                "invalid object entry array size: 26",
                file().put(array + 8, 26),
                array,
            ),
            (
                "invalid object entry array size: 24",
                file().put(array + 8, 24),
                array,
            ),
            (
                "invalid object entry array next_entry_array_offset: 3",
                file().put(field_at(array, entry_array::NEXT), 3),
                array,
            ),
            (
                &format!("invalid object entry array next_entry_array_offset: {array}"),
                file().put(field_at(array, entry_array::NEXT), array),
                array,
            ),
            (
                "invalid object tag size: 72",
                file().put(tag_object + 8, 72),
                tag_object,
            ),
            (
                "invalid object tag epoch: 36028797018963968",
                file().put(field_at(tag_object, tag::EPOCH), 1 << 55),
                tag_object,
            ),
        ]);
    }

    #[test]
    fn every_object_of_a_wide_file_reads_as_one_its_items_of_64_bits() {
        let wide = Journal::read(WIDE).expect("a header");
        assert!(!wide.compact() && wide.data_payload_offset() == 64);
        for offset in of_kind(WIDE, Kind::EntryArray) {
            let array = wide
                .object(offset, Some(Kind::EntryArray))
                .expect("an array");
            assert_eq!(array.entry_array_len(), (array.size() - 24) / 8);
        }
    }

    /// Each of `cases` -- a forged file and an offset in it -- holds no
    /// object there, saying what its line says.
    fn each_refused(cases: Vec<(&str, Forged, u64)>) {
        for (said, forged, offset) in cases {
            let refused = refused(&forged.0, offset, None);
            assert!(refused.ends_with(said), "said {refused:?}, not {said:?}");
        }
    }

    #[test]
    fn every_state_and_kind_is_said_as_systemd_says_it() {
        let states =
            [ARCHIVED, ACTIVE].map(|bytes| Journal::read(bytes).expect("a header").state().word());
        assert_eq!(states, ["ARCHIVED", "OFFLINE"]);
        let online = Forged::of(ACTIVE).byte(header(at::STATE), 1);
        let state = Journal::read(&online.0).expect("a header").state();
        assert_eq!((state, state.word()), (State::Online, "ONLINE"));
        let words: Vec<&str> = (0..=8).filter_map(Kind::of).map(Kind::word).collect();
        assert_eq!(
            words,
            [
                "data",
                "field",
                "entry",
                "data hash table",
                "field hash table",
                "entry array",
                "tag"
            ]
        );
        // A number past the end of what holds it reads as nought.
        assert_eq!(read::<8>(&[1, 2], 0), 0);
        assert_eq!(read::<2>(&[1, 2], 0), 0x0201);
    }
}
