// SPDX-License-Identifier: Apache-2.0

//! TIFF's structure (TIFF 6.0, part 1, section 2): the one reader and
//! writer of it in atomos, below both an EXIF block -- which is a TIFF
//! structure (EXIF 3.0, CIPA DC-008-2023, section 4.5) -- and a TIFF file,
//! and so below the TIFF-based camera containers that read their
//! directories through it.
//!
//! A structure begins with its byte order (`II` little-endian, `MM`
//! big-endian), the number 42 and the offset of the first image file
//! directory. A directory is a count, twelve-byte entries -- tag, kind,
//! count, and the value itself where it fits four bytes or else its offset
//! -- and the offset of the next directory, nought for the last. Offsets
//! are measured from the structure's first byte.
//!
//! Three kinds of entry are not values but where other things are, and a
//! writer that moves anything must write them anew: a *pointer* to further
//! directories (the Exif, GPS and interoperability directories, a TIFF's
//! `SubIFDs`, any entry of kind `IFD`), whose directories the reader reads
//! into the tree ([`Pointer`]); and a pair of *offsets and counts* of the
//! pieces a directory's image is stored in (strips, tiles, a thumbnail's
//! JPEG; [`PAIRS`]), whose pieces the reader names by where they are in the
//! source ([`Pieces`]) and the writer copies to their new places. Every
//! other entry is a value ([`Entry`]), kept in the structure's own byte
//! order so that it is written back as it was read.
//!
//! One value may not move: a maker note whose maker measures its own
//! offsets from the structure's start, as most do (exiv2's maker note
//! page; `ExifTool`'s FAQ 15). The reader marks its place ([`Entry::place`])
//! and the writer puts it back there, laying everything else around it, so
//! that the maker's offsets stay true; a maker note whose maker measures
//! from the note itself (Nikon's third form, which carries a structure of
//! its own, Fujifilm, Olympus, OM System, Apple) moves freely.
//!
//! The reader is bounded: each directory is read once (a pointer or a
//! `next` that leads back is refused), at most [`MOST_DIRECTORIES`] in all
//! and [`DEEPEST`] pointers deep; every offset and count is held to the
//! bytes; and the values it copies -- which may overlap in a hostile
//! structure -- are held to a budget of twice the input. The writer pads
//! with zeros alone: what it writes is the plan's values and nothing else.

use std::collections::BTreeSet;
use std::ops::Range;

/// The most directories a structure may hold, all chains and pointers
/// together.
pub const MOST_DIRECTORIES: usize = 1024;

/// The deepest pointers may lead: IFD0 to the Exif directory to the
/// interoperability directory is two.
pub const DEEPEST: usize = 8;

/// The kind number of a pointer to directories (TIFF Technical Note 1).
pub const KIND_DIRECTORY: u16 = 13;

/// The kind number of unsigned 32-bit numbers.
pub const KIND_LONG: u16 = 4;

/// The tag of a maker note, in the Exif directory.
pub const MAKER_NOTE: u16 = 0x927c;

/// The tags that point to directories whatever their kind: the Exif, GPS
/// and interoperability directories (EXIF 3.0, 4.6.3) and TIFF's
/// `SubIFDs` (Technical Note 1).
pub const POINTERS: [u16; 4] = [0x8769, 0x8825, 0xa005, 0x014a];

/// The pairs of tags giving the offsets and the byte counts of a
/// directory's pieces: strips (273, 279), tiles (324, 325) and a
/// thumbnail's JPEG (513, 514).
pub const PAIRS: [(u16, u16); 3] = [(0x0111, 0x0117), (0x0144, 0x0145), (0x0201, 0x0202)];

/// Free space's offsets and byte counts (TIFF 6.0, 288 and 289): what they
/// name holds no data -- often old data, which no rewrite may carry -- so
/// the reader leaves them out, and a structure written names none.
pub const FREE: [u16; 2] = [0x0120, 0x0121];

/// The tags of old-style JPEG compression's tables (TIFF 6.0 section 22,
/// 519 to 521): offsets with no byte counts beside them, which no writer
/// can lay anew, so that a structure holding one is not written.
pub const UNMOVABLE: [u16; 3] = [0x0207, 0x0208, 0x0209];

/// What begins a maker note whose maker measures its offsets from the note
/// itself, or which carries a structure of its own: such a note moves
/// freely.
const RELATIVE_MAKER_NOTES: [&[u8]; 5] = [
    b"Nikon\0\x02",
    b"FUJIFILM",
    b"OLYMPUS\0",
    b"OM SYSTEM\0",
    b"Apple iOS\0",
];

atomos_error::error! {
    /// Why a structure could not be read or written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No TIFF header.
        #[error("the TIFF structure has no header of a byte order and 42")]
        Header,
        /// A directory, an entry or a value runs past the bytes.
        #[error("the TIFF structure is broken at its byte {0}")]
        Broken(usize),
        /// A directory read a second time: a pointer or a chain that leads
        /// back.
        #[error("the TIFF structure leads back to its directory at byte {0}")]
        Loop(usize),
        /// More directories, or deeper, than a structure may hold.
        #[error("the TIFF structure holds more directories, or deeper, than it may")]
        Crowded,
        /// Values that overlap past the budget.
        #[error("the TIFF structure's values overlap past twice its size")]
        Overlapping,
        /// Offsets of pieces without their counts, or counts of another
        /// number.
        #[error("the TIFF structure's offsets in tag {0} have no counts to match")]
        Unpaired(u16),
        /// Two values that may not move lie over one another, or over the
        /// header; or a value is one no writer can lay anew, an old-style
        /// JPEG table ([`UNMOVABLE`]).
        #[error("the TIFF structure's value of tag {0} cannot keep its place")]
        Unplaceable(u16),
        /// A written structure larger than its offsets can address.
        #[error("the TIFF structure written would be larger than 4 GiB")]
        Large,
    }
}

/// A byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Order {
    /// `II`: least significant byte first.
    Little,
    /// `MM`: most significant byte first.
    Big,
}

impl Order {
    /// The number the two bytes are in this order.
    #[must_use]
    pub fn short(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    /// The number the four bytes are in this order.
    #[must_use]
    pub fn long(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    /// `number` as two bytes in this order.
    #[must_use]
    pub fn short_bytes(self, number: u16) -> [u8; 2] {
        match self {
            Self::Little => number.to_le_bytes(),
            Self::Big => number.to_be_bytes(),
        }
    }

    /// `number` as four bytes in this order.
    #[must_use]
    pub fn long_bytes(self, number: u32) -> [u8; 4] {
        match self {
            Self::Little => number.to_le_bytes(),
            Self::Big => number.to_be_bytes(),
        }
    }

    /// The header a structure in this order begins with, its first
    /// directory at byte 8.
    #[must_use]
    pub fn header(self) -> [u8; 8] {
        let mut header = [0; 8];
        header[..2].copy_from_slice(match self {
            Self::Little => b"II",
            Self::Big => b"MM",
        });
        header[2..4].copy_from_slice(&self.short_bytes(42));
        header[4..].copy_from_slice(&self.long_bytes(8));
        header
    }
}

/// The bytes one element of a value of `kind` takes (TIFF 6.0, section 2;
/// TIFF Technical Note 1 for `IFD`, 13; EXIF 3.0 for `UTF-8`, 129); none
/// for a kind neither defines.
#[must_use]
pub fn unit(kind: u16) -> Option<usize> {
    match kind {
        1 | 2 | 6 | 7 | 129 => Some(1),
        3 | 8 => Some(2),
        4 | 9 | 11 | KIND_DIRECTORY => Some(4),
        5 | 10 | 12 => Some(8),
        _ => None,
    }
}

/// An entry that is a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its tag.
    pub tag: u16,
    /// Its kind's number: 1 to 12, 13 or 129, or one no standard defines.
    pub kind: u16,
    /// Its count of elements.
    pub count: u32,
    /// Its value, in the structure's byte order: `count` elements of its
    /// kind's [`unit()`]; for a kind no standard defines, the four bytes the
    /// entry holds, which TIFF tells a reader to pass over.
    pub value: Vec<u8>,
    /// Where its value must lie, measured from the structure's start: a
    /// maker note that measures its offsets from there; none for every
    /// value that may move.
    pub place: Option<u32>,
}

/// A pointer to directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    /// Its tag.
    pub tag: u16,
    /// Its kind's number as read: `LONG` or `IFD`.
    pub kind: u16,
    /// The directories it points to, in its order.
    pub directories: Vec<Directory>,
}

/// The pieces a directory's image is stored in, named by a pair of tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pieces {
    /// The tag of their offsets.
    pub offsets: u16,
    /// The tag of their byte counts.
    pub counts: u16,
    /// Where each piece is in the source, in order.
    pub ranges: Vec<Range<usize>>,
}

/// A directory: its values, pointers and pieces.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Directory {
    /// Its values, in the order read.
    pub entries: Vec<Entry>,
    /// Its pointers to further directories.
    pub pointers: Vec<Pointer>,
    /// Its pieces.
    pub pieces: Vec<Pieces>,
}

impl Directory {
    /// Its value of `tag`.
    #[must_use]
    pub fn entry(&self, tag: u16) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.tag == tag)
    }

    /// Its value of `tag`, to change.
    pub(crate) fn entry_mut(&mut self, tag: u16) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|entry| entry.tag == tag)
    }

    /// `entry` set: in place of its tag's, or added in the order of tags.
    pub(crate) fn set(&mut self, entry: Entry) {
        if let Some(found) = self.entry_mut(entry.tag) {
            *found = entry;
        } else {
            let at = self
                .entries
                .iter()
                .position(|other| other.tag > entry.tag)
                .unwrap_or(self.entries.len());
            self.entries.insert(at, entry);
        }
    }

    /// Its value of `tag` taken out.
    pub(crate) fn remove(&mut self, tag: u16) -> Option<Entry> {
        let at = self.entries.iter().position(|entry| entry.tag == tag)?;
        let first = self.entries.remove(at);
        // A tag written twice is taken out twice: a second copy is no less
        // the value.
        self.entries.retain(|entry| entry.tag != tag);
        Some(first)
    }

    /// The first directory its pointer `tag` points to.
    #[must_use]
    pub fn pointed(&self, tag: u16) -> Option<&Self> {
        self.pointers
            .iter()
            .find(|pointer| pointer.tag == tag)
            .and_then(|pointer| pointer.directories.first())
    }

    /// Its pointer `tag` to `directory`, made where it has none: the
    /// directory it points to, to change.
    pub(crate) fn pointed_or_made(&mut self, tag: u16) -> &mut Self {
        let at = if let Some(at) = self.pointers.iter().position(|pointer| pointer.tag == tag) {
            at
        } else {
            self.pointers.push(Pointer {
                tag,
                kind: KIND_LONG,
                directories: Vec::new(),
            });
            self.pointers.len() - 1
        };
        let directories = &mut self.pointers[at].directories;
        if directories.is_empty() {
            directories.push(Self::default());
        }
        &mut directories[0]
    }

    /// Its pointer `tag` taken out, with the directories it points to --
    /// every pointer of the tag, the first returned.
    pub(crate) fn unpoint(&mut self, tag: u16) -> Option<Pointer> {
        let at = self
            .pointers
            .iter()
            .position(|pointer| pointer.tag == tag)?;
        let first = self.pointers.remove(at);
        // A tag pointing twice is taken out twice: a reader that finds the
        // first gone reads the second.
        self.pointers.retain(|pointer| pointer.tag != tag);
        Some(first)
    }

    /// Whether it holds nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.pointers.is_empty() && self.pieces.is_empty()
    }
}

/// A structure: its byte order and its chain of directories, IFD0 first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Structure {
    /// Its byte order.
    pub order: Order,
    /// Its directories, each the next of the one before.
    pub chain: Vec<Directory>,
}

/// A structure written: its bytes, and where each piece of the source
/// went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    /// The bytes.
    pub(crate) bytes: Vec<u8>,
    /// Each piece copied: where it was in the source, and where it begins
    /// in the bytes.
    pub(crate) copies: Vec<(Range<usize>, usize)>,
}

/// The byte order a structure at the start of `input` is in, where it
/// begins with a TIFF header.
#[must_use]
pub fn order(input: &[u8]) -> Option<Order> {
    match input.get(..4)? {
        b"II*\0" => Some(Order::Little),
        b"MM\0*" => Some(Order::Big),
        _ => None,
    }
}

/// What IFD0's table alone tells of the orientation (CIPA DC-008, tag
/// 0x0112) in a structure that need not read whole ([`orientation_alone`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alone {
    /// The table's first orientation entry that is one SHORT of 1 to 8.
    Told(u16),
    /// None: the table, read to its end, holds no such entry, or there is
    /// no table a reader finds -- no TIFF header, an IFD0 past the end.
    Untold,
    /// The table is cut short before such an entry: the orientation may lie
    /// in what is cut, and cannot be told.
    Cut,
}

/// What IFD0's table alone tells of the orientation in `input`, a
/// structure that need not read whole: nothing else is read -- no value
/// laid outside an entry, no pointer, no next directory -- so that a broken
/// entry beside the orientation, a loop or a piece past the end does not
/// hide it, as it does not from the readers that show the picture
/// (norms-r25-1).
pub(crate) fn orientation_alone(input: &[u8]) -> Alone {
    const ORIENTATION: u16 = 0x0112;
    let Some(order) = order(input) else {
        return Alone::Untold;
    };
    let two = |at: usize| -> Option<u16> {
        let bytes = input.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(order.short(bytes))
    };
    let four = |at: usize| -> Option<u32> {
        let bytes = input.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(order.long(bytes))
    };
    let Some(at) = four(4).and_then(|offset| usize::try_from(offset).ok()) else {
        return Alone::Untold;
    };
    let Some(count) = two(at) else {
        return Alone::Untold;
    };
    for place in 0..usize::from(count) {
        let Some(start) = place
            .checked_mul(12)
            .and_then(|offset| offset.checked_add(2))
            .and_then(|offset| at.checked_add(offset))
            .filter(|start| start.checked_add(12).is_some_and(|end| end <= input.len()))
        else {
            return Alone::Cut;
        };
        let (Some(tag), Some(kind), Some(number), Some(value)) =
            (two(start), two(start + 2), four(start + 4), two(start + 8))
        else {
            return Alone::Cut;
        };
        if tag == ORIENTATION && kind == 3 && number == 1 && (1..=8).contains(&value) {
            return Alone::Told(value);
        }
    }
    Alone::Untold
}

/// A structure being read, and what has been read of it.
struct Reading<'a> {
    input: &'a [u8],
    order: Order,
    visited: BTreeSet<usize>,
    budget: usize,
    /// Where each directory's table and each value laid outside its entry
    /// are.
    tables: Vec<Range<usize>>,
    /// Where each piece is, with the tag of its offsets.
    pieces: Vec<(Range<usize>, u16)>,
}

impl Reading<'_> {
    /// The two bytes at `at`, as a number.
    fn short(&self, at: usize) -> Result<u16, Error> {
        self.input
            .get(at..at.checked_add(2).ok_or(Error::Broken(at))?)
            .and_then(|bytes| bytes.try_into().ok())
            .map(|bytes| self.order.short(bytes))
            .ok_or(Error::Broken(at))
    }

    /// The four bytes at `at`, as a number.
    fn long(&self, at: usize) -> Result<u32, Error> {
        self.input
            .get(at..at.checked_add(4).ok_or(Error::Broken(at))?)
            .and_then(|bytes| bytes.try_into().ok())
            .map(|bytes| self.order.long(bytes))
            .ok_or(Error::Broken(at))
    }

    /// The numbers of the value of an entry, a pointer's offsets or a
    /// pair's: `SHORT` or `LONG` elements.
    fn numbers(&self, entry: &Entry) -> Vec<usize> {
        let unit = if entry.kind == 3 { 2 } else { 4 };
        entry
            .value
            .chunks_exact(unit)
            .map(|bytes| {
                let number = if unit == 2 {
                    u32::from(self.order.short([bytes[0], bytes[1]]))
                } else {
                    self.order.long([bytes[0], bytes[1], bytes[2], bytes[3]])
                };
                usize::try_from(number).unwrap_or(usize::MAX)
            })
            .collect()
    }

    /// The directory at `at`, `depth` pointers deep, and the offset of the
    /// next.
    fn directory(&mut self, at: usize, depth: usize) -> Result<(Directory, usize), Error> {
        if !self.visited.insert(at) {
            return Err(Error::Loop(at));
        }
        if self.visited.len() > MOST_DIRECTORIES || depth > DEEPEST {
            return Err(Error::Crowded);
        }
        let count = usize::from(self.short(at)?);
        // A table is charged to the budget like a value, so that tables
        // laid over one another cannot multiply what is read.
        self.spend(2 + 12 * count + 4)?;
        self.tables.push(at..at + 2 + 12 * count + 4);
        let mut entries = Vec::with_capacity(count);
        for place in 0..count {
            entries.push(self.entry(at + 2 + 12 * place)?);
        }
        let next_at = at + 2 + 12 * count;
        let next = usize::try_from(self.long(next_at)?).map_err(|_| Error::Broken(next_at))?;
        let mut directory = Directory::default();
        for (offsets, counts) in PAIRS {
            let found = entries.iter().position(|entry| entry.tag == offsets);
            let Some(found) = found else { continue };
            let offsets_entry = entries.remove(found);
            let counts_entry = entries
                .iter()
                .position(|entry| entry.tag == counts)
                .map(|place| entries.remove(place))
                .ok_or(Error::Unpaired(offsets))?;
            let starts = self.numbers(&offsets_entry);
            let lengths = self.numbers(&counts_entry);
            if starts.len() != lengths.len() || !matches!(offsets_entry.kind, 3 | 4) {
                return Err(Error::Unpaired(offsets));
            }
            let mut ranges = Vec::with_capacity(starts.len());
            for (start, length) in starts.into_iter().zip(lengths) {
                let end = start.checked_add(length).ok_or(Error::Broken(start))?;
                if end > self.input.len() {
                    return Err(Error::Broken(start));
                }
                self.spend(length)?;
                self.pieces.push((start..end, offsets));
                ranges.push(start..end);
            }
            directory.pieces.push(Pieces {
                offsets,
                counts,
                ranges,
            });
        }
        entries.retain(|entry| !FREE.contains(&entry.tag));
        for entry in entries {
            if POINTERS.contains(&entry.tag) || entry.kind == KIND_DIRECTORY {
                if !matches!(entry.kind, 4 | KIND_DIRECTORY) {
                    // A pointer of another kind is no pointer a reader can
                    // follow: kept as the value it is.
                    directory.entries.push(entry);
                    continue;
                }
                let mut directories = Vec::new();
                for offset in self.numbers(&entry) {
                    directories.push(self.directory(offset, depth + 1)?.0);
                }
                directory.pointers.push(Pointer {
                    tag: entry.tag,
                    kind: entry.kind,
                    directories,
                });
            } else {
                directory.entries.push(entry);
            }
        }
        Ok((directory, next))
    }

    /// Takes `length` bytes copied from the budget.
    fn spend(&mut self, length: usize) -> Result<(), Error> {
        self.budget = self.budget.checked_sub(length).ok_or(Error::Overlapping)?;
        Ok(())
    }

    /// The entry at `at`.
    fn entry(&mut self, at: usize) -> Result<Entry, Error> {
        let tag = self.short(at)?;
        let kind = self.short(at + 2)?;
        let count = self.long(at + 4)?;
        let Some(unit) = unit(kind) else {
            let value = self.input.get(at + 8..at + 12).ok_or(Error::Broken(at))?;
            return Ok(Entry {
                tag,
                kind,
                count,
                value: value.to_vec(),
                place: None,
            });
        };
        let length = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(unit))
            .ok_or(Error::Broken(at))?;
        let (start, place) = if length <= 4 {
            (at + 8, None)
        } else {
            let offset = self.long(at + 8)?;
            (
                usize::try_from(offset).map_err(|_| Error::Broken(at))?,
                Some(offset),
            )
        };
        let end = start.checked_add(length).ok_or(Error::Broken(at))?;
        let value = self.input.get(start..end).ok_or(Error::Broken(at))?;
        if place.is_some() {
            self.spend(length)?;
            self.tables.push(start..end);
        }
        let place = place.filter(|_| tag == MAKER_NOTE && !moves_freely(value));
        Ok(Entry {
            tag,
            kind,
            count,
            value: value.to_vec(),
            place,
        })
    }
}

/// Whether a maker note of `value` measures its offsets from itself, or
/// carries a structure of its own, so that it may move.
#[must_use]
pub fn moves_freely(value: &[u8]) -> bool {
    RELATIVE_MAKER_NOTES
        .iter()
        .any(|beginning| value.starts_with(beginning))
}

/// The structure `input` holds, begun at its first byte.
///
/// # Errors
///
/// [`Error::Header`] for no TIFF header; [`Error::Broken`] at the first
/// byte that breaks it; [`Error::Loop`], [`Error::Crowded`],
/// [`Error::Overlapping`] and [`Error::Unpaired`] for a structure past
/// the reader's bounds.
pub fn read(input: &[u8]) -> Result<Structure, Error> {
    Ok(reading(input)?.0)
}

/// The structure `input` holds, and what reading it saw.
fn reading(input: &[u8]) -> Result<(Structure, Reading<'_>), Error> {
    let order = order(input).ok_or(Error::Header)?;
    let mut reading = Reading {
        input,
        order,
        visited: BTreeSet::new(),
        budget: input.len().saturating_mul(2),
        tables: Vec::new(),
        pieces: Vec::new(),
    };
    let mut chain = Vec::new();
    let mut at = usize::try_from(reading.long(4)?).map_err(|_| Error::Broken(4))?;
    while at != 0 {
        let (directory, next) = reading.directory(at, 0)?;
        chain.push(directory);
        at = next;
    }
    Ok((Structure { order, chain }, reading))
}

/// The tag of the offsets of the first piece of the structure `input` holds
/// -- a strip, a tile, a thumbnail -- that lies over one of its directories'
/// tables or values: a piece the writer copies as it is, and so with it
/// what metadata lies under it. None for a structure whose pieces lie apart
/// from its metadata, or that does not read.
pub(crate) fn overlaid(input: &[u8]) -> Option<u16> {
    let (_, reading) = reading(input).ok()?;
    reading.pieces.iter().find_map(|(piece, tag)| {
        reading
            .tables
            .iter()
            .any(|table| piece.start < table.end && table.start < piece.end)
            .then_some(*tag)
    })
}

/// Where the writer puts each directory, value and piece.
#[derive(Debug, Default)]
struct Placed {
    /// The directory's table.
    at: usize,
    /// Each entry's value, where it does not fit the entry.
    values: Vec<Option<usize>>,
    /// Each pointer's array of offsets, where it does not fit the entry,
    /// and its directories.
    pointers: Vec<(Option<usize>, Vec<Placed>)>,
    /// Each pieces' arrays of offsets and counts, where they do not fit,
    /// and each piece.
    pieces: Vec<(Option<usize>, Option<usize>, Vec<usize>)>,
}

/// The places taken while writing: what is laid so far, and the places
/// that may not move.
struct Laying {
    end: usize,
    fixed: Vec<Range<usize>>,
}

impl Laying {
    /// A place for `length` bytes, on a word boundary, past every fixed
    /// place it would lie over.
    fn take(&mut self, length: usize) -> usize {
        let mut at = self.end + self.end % 2;
        while let Some(fixed) = self
            .fixed
            .iter()
            .find(|fixed| at < fixed.end && fixed.start < at + length.max(1))
        {
            at = fixed.end + fixed.end % 2;
        }
        self.end = at + length;
        at
    }

    /// Places for `directory` and what it holds but its pieces, and for
    /// the directories its pointers point to.
    fn directory(&mut self, directory: &Directory) -> Placed {
        let count = entry_count(directory);
        let mut placed = Placed {
            at: self.take(2 + 12 * count + 4),
            ..Placed::default()
        };
        for entry in &directory.entries {
            placed.values.push(match entry.place {
                Some(place) => Some(usize::try_from(place).unwrap_or(usize::MAX)),
                None if entry.value.len() > 4 => Some(self.take(entry.value.len())),
                None => None,
            });
        }
        for pointer in &directory.pointers {
            let array =
                (pointer.directories.len() > 1).then(|| self.take(4 * pointer.directories.len()));
            placed.pointers.push((array, Vec::new()));
        }
        for pieces in &directory.pieces {
            let many = pieces.ranges.len() > 1;
            let offsets = many.then(|| self.take(4 * pieces.ranges.len()));
            let counts = many.then(|| self.take(4 * pieces.ranges.len()));
            placed.pieces.push((offsets, counts, Vec::new()));
        }
        for (pointer, (_, directories)) in directory.pointers.iter().zip(&mut placed.pointers) {
            for pointed in &pointer.directories {
                directories.push(self.directory(pointed));
            }
        }
        placed
    }

    /// Places for the pieces of `directory` and of the directories its
    /// pointers point to.
    fn pieces(&mut self, directory: &Directory, placed: &mut Placed) {
        for (pieces, (_, _, starts)) in directory.pieces.iter().zip(&mut placed.pieces) {
            for range in &pieces.ranges {
                starts.push(self.take(range.len()));
            }
        }
        for (pointer, (_, directories)) in directory.pointers.iter().zip(&mut placed.pointers) {
            for (pointed, placed) in pointer.directories.iter().zip(directories) {
                self.pieces(pointed, placed);
            }
        }
    }
}

/// How many entries `directory` is written with: its values, its
/// pointers and two for each pair of pieces.
fn entry_count(directory: &Directory) -> usize {
    directory.entries.len() + directory.pointers.len() + 2 * directory.pieces.len()
}

/// The places of the values that may not move in `directory` and below
/// it, each with its tag.
fn fixed(directory: &Directory, found: &mut Vec<(Range<usize>, u16)>) {
    for entry in &directory.entries {
        // An old-style JPEG table cannot be laid anew: it is pinned over
        // the header, where nothing may be, and so refused by name.
        if UNMOVABLE.contains(&entry.tag) {
            found.push((0..0, entry.tag));
        }
        if let Some(place) = entry.place {
            let start = usize::try_from(place).unwrap_or(usize::MAX);
            found.push((start..start.saturating_add(entry.value.len()), entry.tag));
        }
    }
    for pointer in &directory.pointers {
        for pointed in &pointer.directories {
            fixed(pointed, found);
        }
    }
}

/// A structure being written: its bytes so far, zeros where nothing is
/// laid.
struct Writing<'a> {
    order: Order,
    bytes: Vec<u8>,
    source: &'a [u8],
    copies: Vec<(Range<usize>, usize)>,
}

impl Writing<'_> {
    /// `bytes` laid at `at`.
    fn lay(&mut self, at: usize, bytes: &[u8]) {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// An offset as four bytes.
    fn offset(&self, at: usize) -> Result<[u8; 4], Error> {
        Ok(self
            .order
            .long_bytes(u32::try_from(at).map_err(|_| Error::Large)?))
    }

    /// `directory` written where `placed` says, and its next `next`.
    fn directory(
        &mut self,
        directory: &Directory,
        placed: &Placed,
        next: usize,
    ) -> Result<(), Error> {
        // The entries, each its twelve bytes, laid in the order of tags.
        let mut table: Vec<(u16, [u8; 12])> = Vec::with_capacity(entry_count(directory));
        let order = self.order;
        let head = |tag: u16, kind: u16, count: usize| -> Result<[u8; 12], Error> {
            let mut entry = [0; 12];
            entry[..2].copy_from_slice(&order.short_bytes(tag));
            entry[2..4].copy_from_slice(&order.short_bytes(kind));
            entry[4..8].copy_from_slice(
                &order.long_bytes(u32::try_from(count).map_err(|_| Error::Large)?),
            );
            Ok(entry)
        };
        for (entry, place) in directory.entries.iter().zip(&placed.values) {
            let mut bytes = head(entry.tag, entry.kind, 0)?;
            bytes[4..8].copy_from_slice(&order.long_bytes(entry.count));
            match place {
                Some(at) => {
                    bytes[8..].copy_from_slice(&self.offset(*at)?);
                    self.lay(*at, &entry.value);
                }
                None => bytes[8..8 + entry.value.len()].copy_from_slice(&entry.value),
            }
            table.push((entry.tag, bytes));
        }
        for (pointer, (array, directories)) in directory.pointers.iter().zip(&placed.pointers) {
            let mut bytes = head(pointer.tag, pointer.kind, directories.len())?;
            let mut offsets = Vec::with_capacity(4 * directories.len());
            for placed in directories {
                offsets.extend_from_slice(&self.offset(placed.at)?);
            }
            match array {
                Some(at) => {
                    bytes[8..].copy_from_slice(&self.offset(*at)?);
                    self.lay(*at, &offsets);
                }
                None => bytes[8..8 + offsets.len()].copy_from_slice(&offsets),
            }
            table.push((pointer.tag, bytes));
        }
        for (pieces, (offsets_at, counts_at, starts)) in directory.pieces.iter().zip(&placed.pieces)
        {
            let mut offsets = Vec::with_capacity(4 * starts.len());
            let mut counts = Vec::with_capacity(4 * starts.len());
            for (range, start) in pieces.ranges.iter().zip(starts) {
                offsets.extend_from_slice(&self.offset(*start)?);
                counts.extend_from_slice(&self.offset(range.len())?);
                let piece = &self.source[range.clone()];
                self.bytes[*start..*start + piece.len()].copy_from_slice(piece);
                self.copies.push((range.clone(), *start));
            }
            for (tag, array, at) in [
                (pieces.offsets, offsets, offsets_at),
                (pieces.counts, counts, counts_at),
            ] {
                let mut bytes = head(tag, KIND_LONG, starts.len())?;
                match at {
                    Some(at) => {
                        bytes[8..].copy_from_slice(&self.offset(*at)?);
                        self.lay(*at, &array);
                    }
                    None => bytes[8..8 + array.len()].copy_from_slice(&array),
                }
                table.push((tag, bytes));
            }
        }
        table.sort_by_key(|(tag, _)| *tag);
        let count = u16::try_from(table.len()).map_err(|_| Error::Large)?;
        let mut at = placed.at;
        self.lay(at, &order.short_bytes(count));
        at += 2;
        for (_, entry) in &table {
            self.lay(at, entry);
            at += 12;
        }
        let next = if next == 0 {
            [0; 4]
        } else {
            self.offset(next)?
        };
        self.lay(at, &next);
        for (pointer, (_, directories)) in directory.pointers.iter().zip(&placed.pointers) {
            for (pointed, placed) in pointer.directories.iter().zip(directories) {
                self.directory(pointed, placed, 0)?;
            }
        }
        Ok(())
    }
}

impl Structure {
    /// The structure written: its header, then every directory followed
    /// by its values and the directories it points to, then every piece,
    /// copied from `source`, the structure it was read from; each value
    /// that may not move at its place, and zeros wherever nothing lies.
    ///
    /// # Errors
    ///
    /// [`Error::Unplaceable`] for two values that may not move lying over
    /// one another or over the header, [`Error::Large`] for a structure
    /// its offsets cannot address, [`Error::Broken`] for a piece that is
    /// not in `source`.
    pub(crate) fn written(&self, source: &[u8]) -> Result<Written, Error> {
        let mut found = Vec::new();
        for directory in &self.chain {
            fixed(directory, &mut found);
        }
        found.sort_by_key(|(range, _)| range.start);
        let mut end = 8;
        for (range, tag) in &found {
            if range.start < end {
                return Err(Error::Unplaceable(*tag));
            }
            end = range.end;
        }
        let mut laying = Laying {
            end: 8,
            fixed: found.into_iter().map(|(range, _)| range).collect(),
        };
        let mut placed: Vec<Placed> = self
            .chain
            .iter()
            .map(|directory| laying.directory(directory))
            .collect();
        for (directory, placed) in self.chain.iter().zip(&mut placed) {
            laying.pieces(directory, placed);
        }
        for pieces in self.chain.iter().flat_map(all_pieces) {
            if pieces.ranges.iter().any(|range| range.end > source.len()) {
                return Err(Error::Broken(source.len()));
            }
        }
        let length = laying
            .fixed
            .iter()
            .map(|fixed| fixed.end)
            .fold(laying.end, usize::max);
        if u32::try_from(length).is_err() {
            return Err(Error::Large);
        }
        let mut writing = Writing {
            order: self.order,
            bytes: vec![0; length],
            source,
            copies: Vec::new(),
        };
        let mut header = self.order.header();
        let first = placed.first().map_or(0, |placed| placed.at);
        header[4..].copy_from_slice(&writing.offset(first)?);
        writing.lay(0, &header);
        for (place, directory) in self.chain.iter().enumerate() {
            let next = placed.get(place + 1).map_or(0, |next| next.at);
            writing.directory(directory, &placed[place], next)?;
        }
        Ok(Written {
            bytes: writing.bytes,
            copies: writing.copies,
        })
    }
}

/// Every [`Pieces`] of `directory` and of the directories below it.
fn all_pieces(directory: &Directory) -> Vec<&Pieces> {
    let mut found: Vec<&Pieces> = directory.pieces.iter().collect();
    for pointer in &directory.pointers {
        for pointed in &pointer.directories {
            found.extend(all_pieces(pointed));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{
        Directory, Entry, Error, KIND_LONG, MAKER_NOTE, Order, Pieces, Pointer, Structure, read,
        unit,
    };

    /// A value entry of `tag` holding `value` as `UNDEFINED` bytes.
    fn undefined(tag: u16, value: &[u8]) -> Entry {
        Entry {
            tag,
            kind: 7,
            count: u32::try_from(value.len()).expect("short"),
            value: value.to_vec(),
            place: None,
        }
    }

    /// Verifies: REQ-METADATA-9. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_kind_has_the_unit_tiff_and_exif_give_it() {
        // TIFF 6.0 section 2's table, Technical Note 1's IFD and EXIF
        // 3.0's UTF-8.
        let expected = [
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 4),
            (5, 8),
            (6, 1),
            (7, 1),
            (8, 2),
            (9, 4),
            (10, 8),
            (11, 4),
            (12, 8),
            (13, 4),
            (129, 1),
        ];
        for kind in 0..=u16::MAX {
            let wanted = expected
                .iter()
                .find(|(number, _)| *number == kind)
                .map(|(_, unit)| *unit);
            assert_eq!(unit(kind), wanted, "kind {kind}");
        }
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_big_endian_structure_of_hand_written_bytes_reads_as_tiff_defines_it() {
        // MM 42, IFD0 at 8: two entries -- Make "Cam" inline (ASCII, 4
        // with its zero) and an UNDEFINED of six bytes at 38 -- next 0.
        let bytes = [
            b'M', b'M', 0, 42, 0, 0, 0, 8, // header
            0, 2, // two entries
            0x01, 0x0f, 0, 2, 0, 0, 0, 4, b'C', b'a', b'm', 0, // Make
            0x9c, 0x9b, 0, 7, 0, 0, 0, 6, 0, 0, 0, 38, // six bytes at 38
            0, 0, 0, 0, // no next
            1, 2, 3, 4, 5, 6,
        ];
        let structure = read(&bytes).expect("a structure");
        assert_eq!(
            structure,
            Structure {
                order: Order::Big,
                chain: vec![Directory {
                    entries: vec![
                        Entry {
                            tag: 0x010f,
                            kind: 2,
                            count: 4,
                            value: b"Cam\0".to_vec(),
                            place: None,
                        },
                        undefined(0x9c9b, &[1, 2, 3, 4, 5, 6]),
                    ],
                    pointers: Vec::new(),
                    pieces: Vec::new(),
                }],
            }
        );
        // Written again, it is the same bytes: the order kept, IFD0 at 8,
        // the long value after it on a word boundary.
        assert_eq!(structure.written(&bytes).expect("written").bytes, bytes);
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_broken_structure_is_refused_where_it_breaks() {
        assert_eq!(read(b"XX*\0"), Err(Error::Header));
        assert_eq!(read(b"II*\0\x08\0"), Err(Error::Broken(4)));
        assert_eq!(read(b"II*\0\x08\0\0\0"), Err(Error::Broken(8)));
        // One entry promised, eleven of its bytes there.
        let cut = [b"II*\0\x08\0\0\0\x01\0".as_slice(), &[0; 11]].concat();
        assert_eq!(read(&cut), Err(Error::Broken(10)));
        // A value whose offset runs past the end.
        let past = [
            b"II*\0\x08\0\0\0\x01\0".as_slice(),
            &[0x0f, 0x01, 2, 0, 9, 0, 0, 0, 0xff, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        assert_eq!(read(&past), Err(Error::Broken(10)));
        // A count whose bytes cannot be counted.
        let huge = [
            b"II*\0\x08\0\0\0\x01\0".as_slice(),
            &[0x0f, 0x01, 5, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        assert!(matches!(read(&huge), Err(Error::Broken(10))));
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_structure_that_leads_back_is_refused() {
        // IFD0 at 8 whose next is itself.
        let looped = [b"II*\0\x08\0\0\0\0\0".as_slice(), &[8, 0, 0, 0]].concat();
        assert_eq!(read(&looped), Err(Error::Loop(8)));
        // IFD0 pointing to an Exif directory that is IFD0.
        let pointed = [
            b"II*\0\x08\0\0\0\x01\0".as_slice(),
            &[0x69, 0x87, 4, 0, 1, 0, 0, 0, 8, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        assert_eq!(read(&pointed), Err(Error::Loop(8)));
    }

    /// A chain of `count` empty directories, each the next of the one
    /// before, little-endian.
    fn chain(count: usize) -> Vec<u8> {
        let mut bytes = b"II*\0\x08\0\0\0".to_vec();
        for place in 0..count {
            let next = if place + 1 == count {
                0
            } else {
                8 + 6 * (place + 1)
            };
            bytes.extend_from_slice(&[0, 0]);
            bytes.extend_from_slice(&u32::try_from(next).expect("small").to_le_bytes());
        }
        bytes
    }

    /// Verifies: REQ-METADATA-20. Technique: boundary. Oracle: specification.
    #[test]
    fn a_chain_is_read_up_to_its_bound_and_refused_past_it() {
        assert_eq!(read(&chain(1024)).map(|read| read.chain.len()), Ok(1024));
        assert_eq!(read(&chain(1025)), Err(Error::Crowded));
    }

    /// A little-endian structure whose IFD0 holds nine pointers deep: each
    /// directory one pointer to the next.
    fn deep(depth: usize) -> Vec<u8> {
        let mut bytes = b"II*\0\x08\0\0\0".to_vec();
        for level in 0..=depth {
            if level == depth {
                bytes.extend_from_slice(&[0; 6]);
            } else {
                let next = 8 + 18 * (level + 1);
                bytes.extend_from_slice(&[1, 0, 0x4a, 0x01, 13, 0, 1, 0, 0, 0]);
                bytes.extend_from_slice(&u32::try_from(next).expect("small").to_le_bytes());
                bytes.extend_from_slice(&[0; 4]);
            }
        }
        bytes
    }

    /// Verifies: REQ-METADATA-20. Technique: boundary. Oracle: specification.
    #[test]
    fn pointers_are_followed_to_their_depth_and_refused_past_it() {
        let read_deep = read(&deep(8)).expect("eight deep");
        let mut directory = &read_deep.chain[0];
        let mut depth = 0;
        while let Some(pointer) = directory.pointers.first() {
            assert_eq!((pointer.tag, pointer.kind), (0x014a, 13));
            directory = &pointer.directories[0];
            depth += 1;
        }
        assert_eq!(depth, 8);
        assert_eq!(read(&deep(9)), Err(Error::Crowded));
    }

    /// Verifies: REQ-METADATA-20. Technique: boundary. Oracle: specification.
    #[test]
    fn overlapping_values_are_read_within_twice_the_bytes_and_refused_past_them() {
        // `count` entries each naming the same 64 bytes at the end.
        let overlapping = |count: u16| {
            let data = 8 + 2 + 12 * usize::from(count) + 4;
            let mut bytes = b"II*\0\x08\0".to_vec();
            bytes.extend_from_slice(&[0, 0]);
            bytes.extend_from_slice(&count.to_le_bytes());
            for tag in 0..count {
                bytes.extend_from_slice(&tag.to_le_bytes());
                bytes.extend_from_slice(&[7, 0, 64, 0, 0, 0]);
                bytes.extend_from_slice(&u32::try_from(data).expect("small").to_le_bytes());
            }
            bytes.extend_from_slice(&[0; 4]);
            bytes.extend_from_slice(&[9; 64]);
            bytes
        };
        // The table is charged too, 2 + 12 * count + 4 bytes: 40 entries
        // take 486 + 40 * 64 bytes of the 2 * 558 allowed, refused; 2 take
        // 30 + 128 = 158 of 2 * 102; 3 take 42 + 192 = 234 of 2 * 114,
        // refused.
        assert_eq!(read(&overlapping(40)), Err(Error::Overlapping));
        assert_eq!(
            read(&overlapping(2)).map(|read| read.chain[0].entries.len()),
            Ok(2)
        );
        assert_eq!(read(&overlapping(3)), Err(Error::Overlapping));
    }

    /// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn strips_are_read_as_pieces_and_written_where_their_new_offsets_say() {
        // IFD0: StripOffsets SHORT [38, 42], StripByteCounts SHORT [4, 2].
        let bytes = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x11, 0x01, 3, 0, 2, 0, 0, 0, 38, 0, 42, 0],
            &[0x17, 0x01, 3, 0, 2, 0, 0, 0, 4, 0, 2, 0],
            &[0; 4],
            b"abcdXYZZ",
        ]
        .concat();
        let structure = read(&bytes).expect("a structure");
        assert_eq!(
            structure.chain[0].pieces,
            vec![Pieces {
                offsets: 0x0111,
                counts: 0x0117,
                ranges: vec![38..42, 42..44],
            }]
        );
        let written = structure.written(&bytes).expect("written");
        // The directory at 8, its two arrays of LONGs at 38 and 46, the
        // strips at 54 and 58.
        let expected = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x11, 0x01, 4, 0, 2, 0, 0, 0, 38, 0, 0, 0],
            &[0x17, 0x01, 4, 0, 2, 0, 0, 0, 46, 0, 0, 0],
            &[0; 4],
            &[54, 0, 0, 0, 58, 0, 0, 0],
            &[4, 0, 0, 0, 2, 0, 0, 0],
            b"abcdXY",
        ]
        .concat();
        assert_eq!(written.bytes, expected);
        assert_eq!(written.copies, vec![(38..42, 54), (42..44, 58)]);
        assert_eq!(
            read(&written.bytes).map(|read| read.chain[0].pieces[0].ranges.clone()),
            Ok(vec![54..58, 58..60])
        );
    }

    /// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn offsets_without_their_counts_are_refused() {
        let unpaired = [
            b"II*\0\x08\0\0\0\x01\0".as_slice(),
            &[0x01, 0x02, 4, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        assert_eq!(read(&unpaired), Err(Error::Unpaired(0x0201)));
        let mismatched = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x11, 0x01, 3, 0, 2, 0, 0, 0, 0, 0, 0, 0],
            &[0x17, 0x01, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        assert_eq!(read(&mismatched), Err(Error::Unpaired(0x0111)));
        let past = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x01, 0x02, 4, 0, 1, 0, 0, 0, 30, 0, 0, 0],
            &[0x02, 0x02, 4, 0, 1, 0, 0, 0, 9, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        assert_eq!(read(&past), Err(Error::Broken(30)));
    }

    /// Verifies: REQ-METADATA-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_maker_note_keeps_its_offset_where_its_maker_measures_from_the_header() {
        let note = b"Canon...note".to_vec();
        let structure = Structure {
            order: Order::Little,
            chain: vec![Directory {
                entries: vec![
                    undefined(0x010e, &[b'x'; 40]),
                    Entry {
                        place: Some(100),
                        ..undefined(MAKER_NOTE, &note)
                    },
                ],
                ..Directory::default()
            }],
        };
        let written = structure.written(&[]).expect("written");
        assert_eq!(&written.bytes[100..112], note.as_slice());
        let read_back = read(&written.bytes).expect("read back");
        assert_eq!(read_back, structure);
        // The 40 bytes of the description go before it; were they 80, they
        // would go after it, and the note stays.
        let longer = Structure {
            chain: vec![Directory {
                entries: vec![
                    undefined(0x010e, &[b'x'; 80]),
                    Entry {
                        place: Some(40),
                        ..undefined(MAKER_NOTE, &note)
                    },
                ],
                ..Directory::default()
            }],
            ..structure.clone()
        };
        let written = longer.written(&[]).expect("written");
        assert_eq!(&written.bytes[40..52], note.as_slice());
        assert_eq!(read(&written.bytes), Ok(longer));
        // Over the header it cannot be kept, and is named.
        let over = Structure {
            chain: vec![Directory {
                entries: vec![Entry {
                    place: Some(4),
                    ..undefined(MAKER_NOTE, &note)
                }],
                ..Directory::default()
            }],
            ..structure
        };
        assert_eq!(over.written(&[]), Err(Error::Unplaceable(MAKER_NOTE)));
    }

    /// Verifies: REQ-METADATA-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_maker_note_measured_from_itself_moves_and_another_is_pinned() {
        let entry = |value: &[u8], offset: u8| {
            [
                b"II*\0\x08\0\0\0\x01\0".as_slice(),
                &[0x7c, 0x92, 7, 0, 12, 0, 0, 0, offset, 0, 0, 0],
                &[0; 4],
                &[0; 2],
                value,
            ]
            .concat()
        };
        let nikon = read(&entry(b"Nikon\0\x02\0\0\0II", 28)).expect("a structure");
        assert_eq!(nikon.chain[0].entries[0].place, None);
        let canon = read(&entry(b"canon-note-x", 28)).expect("a structure");
        assert_eq!(canon.chain[0].entries[0].place, Some(28));
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn pointers_to_several_directories_and_a_pointer_of_another_kind_are_kept() {
        let structure = Structure {
            order: Order::Big,
            chain: vec![
                Directory {
                    entries: vec![undefined(0x0100, &[1, 2])],
                    pointers: vec![Pointer {
                        tag: 0x014a,
                        kind: 13,
                        directories: vec![
                            Directory {
                                entries: vec![undefined(1, &[1; 9])],
                                ..Directory::default()
                            },
                            Directory {
                                entries: vec![undefined(2, &[2; 3])],
                                ..Directory::default()
                            },
                        ],
                    }],
                    pieces: Vec::new(),
                },
                Directory {
                    entries: vec![undefined(3, &[3; 5])],
                    ..Directory::default()
                },
            ],
        };
        let written = structure.written(&[]).expect("written");
        assert_eq!(read(&written.bytes), Ok(structure));
        // An Exif pointer of kind SHORT is no pointer: kept as a value.
        let short = [
            b"II*\0\x08\0\0\0\x01\0".as_slice(),
            &[0x69, 0x87, 3, 0, 1, 0, 0, 0, 8, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        let read_short = read(&short).expect("a structure");
        assert_eq!(read_short.chain[0].entries[0].kind, 3);
        assert_eq!(read_short.chain[0].pointers, []);
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_of_a_kind_no_standard_defines_keeps_its_four_bytes() {
        let bytes = [
            b"II*\0\x08\0\0\0\x01\0".as_slice(),
            &[0x34, 0x12, 99, 0, 7, 0, 0, 0, 1, 2, 3, 4],
            &[0; 4],
        ]
        .concat();
        let structure = read(&bytes).expect("a structure");
        assert_eq!(
            structure.chain[0].entries,
            vec![Entry {
                tag: 0x1234,
                kind: 99,
                count: 7,
                value: vec![1, 2, 3, 4],
                place: None,
            }]
        );
        assert_eq!(structure.written(&bytes).expect("written").bytes, bytes);
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_directory_s_entries_are_set_taken_and_pointed_to() {
        let mut directory = Directory::default();
        assert!(directory.is_empty());
        directory.set(undefined(5, b"five!"));
        directory.set(undefined(2, b"two"));
        directory.set(undefined(9, b"nine"));
        directory.set(undefined(5, b"FIVE"));
        let tags: Vec<u16> = directory.entries.iter().map(|entry| entry.tag).collect();
        assert_eq!(tags, vec![2, 5, 9]);
        assert_eq!(
            directory.entry(5).map(|entry| entry.value.clone()),
            Some(b"FIVE".to_vec())
        );
        assert_eq!(directory.remove(2).map(|entry| entry.tag), Some(2));
        assert_eq!(directory.remove(2), None);
        directory.pointed_or_made(0x8825).set(undefined(1, b"N\0"));
        directory.pointed_or_made(0x8825).set(undefined(2, b"x"));
        assert_eq!(
            directory.pointed(0x8825).map(|gps| gps.entries.len()),
            Some(2)
        );
        assert_eq!(directory.pointers[0].kind, KIND_LONG);
        // A second GPS pointer goes with the first.
        directory.pointers.push(directory.pointers[0].clone());
        assert!(directory.unpoint(0x8825).is_some());
        assert!(directory.pointed(0x8825).is_none());
        assert!(directory.unpoint(0x8825).is_none());
        // A pointer read with no directories gets one when it is asked for.
        directory.pointers.push(Pointer {
            tag: 0x8769,
            kind: KIND_LONG,
            directories: Vec::new(),
        });
        directory.pointed_or_made(0x8769).set(undefined(3, b"z"));
        assert_eq!(directory.pointers.len(), 1);
        assert_eq!(
            directory.pointed(0x8769).map(|exif| exif.entries.len()),
            Some(1)
        );
    }

    /// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_piece_outside_its_source_is_refused_when_written() {
        let structure = Structure {
            order: Order::Little,
            chain: vec![Directory {
                pieces: vec![Pieces {
                    offsets: 0x0201,
                    counts: 0x0202,
                    ranges: std::iter::once(0..10).collect(),
                }],
                ..Directory::default()
            }],
        };
        assert_eq!(structure.written(&[0; 4]), Err(Error::Broken(4)));
        assert!(structure.written(&[0; 10]).is_ok());
    }

    /// Verifies: REQ-METADATA-21. Technique: boundary. Oracle: specification.
    #[test]
    fn a_structure_past_what_its_offsets_address_is_refused_before_it_is_laid() {
        // TIFF 6.0 section 2: offsets are 32 bits, so no byte lies past
        // 2^32 - 1. A maker note pinned at 2^32 - 4 ends 8 bytes past
        // that: refused, and nothing of 4 GiB is laid.
        let structure = Structure {
            order: Order::Little,
            chain: vec![Directory {
                entries: vec![Entry {
                    place: Some(u32::MAX - 3),
                    ..undefined(MAKER_NOTE, b"Canon...note")
                }],
                ..Directory::default()
            }],
        };
        assert_eq!(structure.written(&[]), Err(Error::Large));
    }
}
