// SPDX-License-Identifier: Apache-2.0

//! EXIF (CIPA DC-008-2023, EXIF 3.0), the native model: every directory
//! of an EXIF block read and kept -- IFD0, the Exif, GPS and
//! interoperability directories, and IFD1 with its thumbnail -- every
//! entry with its kind and its bytes, a maker note at its place, and the
//! block written again from them.
//!
//! The model is a TIFF structure ([`crate::tiff`]) and the bytes it was
//! read from, which its pieces (the thumbnail's JPEG) are copied out of
//! when it is written. Nothing is dropped for being unknown: an entry no
//! table here names is carried with its kind and bytes as read. Text is
//! read from ASCII entries (kind 2) and from EXIF 3.0's UTF-8 (kind 129),
//! and written as UTF-8 into the kind the entry already had: kind 129
//! only where the file already used it, so that a reader of EXIF 2.x is
//! never handed a kind it does not know (REQ-METADATA-10). Windows' own
//! tags (`XPTitle` and its siblings) hold UTF-16 in bytes and are read and
//! written as such.
//!
//! The same model reads a TIFF file, whose directories are the file's:
//! its IFD1 is then the file's second page, never a thumbnail. The tags
//! TIFF/EP places in IFD0 that EXIF places in the Exif directory
//! ([`TIFF_EP`]) are read, written and taken out as the Exif directory's.

use crate::container::{Part, jpeg};
use crate::tiff::{self, Directory, Entry, KIND_LONG, Order, Pieces, Structure, Written};

/// The tag of IFD0's pointer to the Exif directory.
pub const EXIF_POINTER: u16 = 0x8769;

/// The tag of IFD0's pointer to the GPS directory.
pub const GPS_POINTER: u16 = 0x8825;

/// The tag of the Exif directory's pointer to the interoperability
/// directory.
pub const INTEROPERABILITY_POINTER: u16 = 0xa005;

/// The tag of IFD1's offset of the thumbnail's JPEG,
/// `JPEGInterchangeFormat` (EXIF 3.0, 4.6.4), whose length 0x0202 gives.
const JPEG_THUMBNAIL: u16 = 0x0201;

/// The tags TIFF/EP (ISO 12234-2:2001, 5.2) places in IFD0 that EXIF 3.0
/// (4.6.5) places in the Exif directory, under the same number and
/// meaning: the exposure time, the f-number, the exposure program, the
/// spectral sensitivity, the ISO speed, the OECF, the capture time, the
/// compressed bits per pixel, and the APEX values 0x9201 to 0x920A from
/// the shutter speed to the focal length. A raw file -- a DNG among them --
/// holds them in IFD0, where they are read, written and taken out as the
/// Exif directory's.
pub const TIFF_EP: [u16; 18] = [
    0x829a, 0x829d, 0x8822, 0x8824, 0x8827, 0x8828, 0x9003, 0x9102, 0x9201, 0x9202, 0x9203, 0x9204,
    0x9205, 0x9206, 0x9207, 0x9208, 0x9209, 0x920a,
];

/// Whether the entry `tag` of `ifd` may stand in IFD0 as TIFF/EP places it
/// ([`TIFF_EP`]).
fn placed_first(ifd: Ifd, tag: u16) -> bool {
    ifd == Ifd::Photo && TIFF_EP.contains(&tag)
}

/// Kind 2: ASCII.
pub const KIND_ASCII: u16 = 2;

/// Kind 3: unsigned 16-bit numbers.
pub const KIND_SHORT: u16 = 3;

/// Kind 5: fractions of two unsigned 32-bit numbers.
pub const KIND_RATIONAL: u16 = 5;

/// Kind 10: fractions of two signed 32-bit numbers.
pub const KIND_SIGNED_RATIONAL: u16 = 10;

/// Kind 1: bytes.
pub const KIND_BYTE: u16 = 1;

/// Kind 129: UTF-8 (EXIF 3.0).
pub const KIND_UTF8: u16 = 129;

atomos_error::error! {
    /// Why an EXIF block could not be read or written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Its TIFF structure.
        #[error("the EXIF block's TIFF structure")]
        Structure(#[source] tiff::Error),
    }
}

/// A directory of an EXIF block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ifd {
    /// IFD0, the image's.
    Image,
    /// The Exif directory, the photograph's.
    Photo,
    /// The GPS directory, the place's.
    Location,
    /// The interoperability directory.
    Interoperability,
    /// IFD1: the thumbnail's in an EXIF block.
    Thumbnail,
}

impl Ifd {
    /// Every directory, in the order a block is read.
    pub const ALL: [Self; 5] = [
        Self::Image,
        Self::Photo,
        Self::Location,
        Self::Interoperability,
        Self::Thumbnail,
    ];

    /// Its name, as EXIF 3.0 writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Image => "0th IFD",
            Self::Photo => "Exif IFD",
            Self::Location => "GPS Info IFD",
            Self::Interoperability => "Interoperability IFD",
            Self::Thumbnail => "1st IFD",
        }
    }
}

/// TIFF's `SubIFDs` (Technical Note 1): an image directory's child image
/// directories.
const SUB_IFDS: u16 = 0x014a;

/// The bytes of `pieces`, all of them.
fn piece_bytes(pieces: &Pieces) -> usize {
    pieces.ranges.iter().map(ExactSizeIterator::len).sum()
}

/// Whether `bytes`, a TIFF's strip or tile, are a JPEG (TIFF Technical
/// Note 2) that holds a segment of metadata -- any but its frame, scans,
/// tables, profile and Adobe's colour transform: an application segment,
/// EXIF, XMP, Photoshop's resources, a comment, bytes after its end -- or
/// that does not read, so that what it holds cannot be told. A raw file's
/// preview is such a JPEG, its EXIF with the place the camera recorded.
fn holds_metadata(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xff, 0xd8])
        && jpeg::regions(bytes).map_or(true, |regions| {
            regions
                .iter()
                .any(|region| !matches!(region.part, Part::Content | Part::Framing | Part::Icc))
        })
}

/// Where a directory stands, which says the pointers EXIF 3.0 (4.6.3) and
/// TIFF Technical Note 1 place in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// IFD0.
    First,
    /// A TIFF's further page, or a child image directory (`SubIFDs`).
    Page,
    /// IFD1 of an EXIF block, the thumbnail's.
    Thumbnail,
    /// The Exif directory IFD0 points to.
    Photo,
    /// The GPS or the interoperability directory.
    Leaf,
}

impl Standing {
    /// Where the directory at `index` of the chain stands: IFD0 first; a
    /// TIFF's every other a page; an EXIF block's IFD1 the thumbnail's,
    /// and none after it, which EXIF does not define.
    fn of_chain(index: usize, tiff: bool) -> Option<Self> {
        match (index, tiff) {
            (0, _) => Some(Self::First),
            (_, true) => Some(Self::Page),
            (1, false) => Some(Self::Thumbnail),
            _ => None,
        }
    }

    /// Where the directories its pointer `tag` points to stand, and how
    /// many of them a model reads -- all of `SubIFDs`, one of any other --
    /// where EXIF or TIFF places the pointer here; none where neither does.
    fn pointing(self, tag: u16, tiff: bool) -> Option<(Self, usize)> {
        match (self, tag) {
            (Self::First, EXIF_POINTER) => Some((Self::Photo, 1)),
            (Self::First, GPS_POINTER) | (Self::Photo, INTEROPERABILITY_POINTER) => {
                Some((Self::Leaf, 1))
            }
            (Self::First | Self::Page, SUB_IFDS) if tiff => Some((Self::Page, usize::MAX)),
            _ => None,
        }
    }

    /// Where the directories of each of `directory`'s pointers stand, and
    /// how many of them a model reads ([`Standing::pointing`]), for the
    /// first pointer of each tag; none for a further one of a tag, which
    /// no model reads and which taking the first out would bring forward.
    fn placing(self, directory: &Directory, tiff: bool) -> Vec<Option<(Self, usize)>> {
        directory
            .pointers
            .iter()
            .enumerate()
            .map(|(at, pointer)| {
                let first = directory
                    .pointers
                    .iter()
                    .take(at)
                    .all(|each| each.tag != pointer.tag);
                self.pointing(pointer.tag, tiff).filter(|_| first)
            })
            .collect()
    }

    /// Whether it is an image directory, whose private tags no model reads.
    pub(crate) fn is_image(self) -> bool {
        matches!(self, Self::First | Self::Page | Self::Thumbnail)
    }

    /// Whether a model reads `pieces` of a directory standing here, whose
    /// bytes are in `source`: in a TIFF an image directory's JPEG of
    /// `JPEGInterchangeFormat` (TIFF 6.0, section 22), a picture read as a
    /// record of its own, and its strips and tiles, its content, but one
    /// that is a JPEG holding metadata ([`holds_metadata`]); in an EXIF
    /// block IFD1's JPEG alone, the thumbnail (EXIF 3.0, 4.6.4). Any other
    /// piece -- a strip in IFD0 of a JPEG's EXIF, an uncompressed
    /// thumbnail's -- may hold anything.
    fn reads(self, pieces: &Pieces, tiff: bool, source: &[u8]) -> bool {
        if tiff {
            self.is_image()
                && (pieces.offsets == JPEG_THUMBNAIL
                    || !pieces
                        .ranges
                        .iter()
                        .any(|range| source.get(range.clone()).is_some_and(holds_metadata)))
        } else {
            self == Self::Thumbnail && pieces.offsets == JPEG_THUMBNAIL
        }
    }

    /// Whether a directory standing here goes whole where one of its
    /// pieces is read by no model: an image directory but IFD0, whose
    /// entries -- its compression, its dimensions -- describe the image the
    /// piece is; IFD0, the image, stays.
    fn goes_with_its_pieces(self) -> bool {
        self.is_image() && self != Self::First
    }
}

/// An EXIF block: its structure, and the bytes its pieces are in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exif {
    structure: Structure,
    source: Vec<u8>,
}

impl Exif {
    /// The model of the EXIF block `block`: a TIFF structure beginning at
    /// its first byte.
    ///
    /// # Errors
    ///
    /// [`Error::Structure`] for a structure that does not read.
    pub fn read(block: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            structure: tiff::read(block).map_err(Error::Structure)?,
            source: block.to_vec(),
        })
    }

    /// An empty block in `order`: an IFD0 of nothing.
    #[must_use]
    pub(crate) fn empty(order: Order) -> Self {
        Self {
            structure: Structure {
                order,
                chain: vec![Directory::default()],
            },
            source: Vec::new(),
        }
    }

    /// Its byte order.
    #[must_use]
    pub fn order(&self) -> Order {
        self.structure.order
    }

    /// Its structure.
    #[must_use]
    pub fn structure(&self) -> &Structure {
        &self.structure
    }

    /// The directory `ifd`, where the block has it.
    #[must_use]
    pub fn directory(&self, ifd: Ifd) -> Option<&Directory> {
        let image = self.structure.chain.first();
        match ifd {
            Ifd::Image => image,
            Ifd::Photo => image?.pointed(EXIF_POINTER),
            Ifd::Location => image?.pointed(GPS_POINTER),
            Ifd::Interoperability => image?
                .pointed(EXIF_POINTER)?
                .pointed(INTEROPERABILITY_POINTER),
            Ifd::Thumbnail => self.structure.chain.get(1),
        }
    }

    /// The directory `ifd`, to change: made, with the pointers that lead
    /// to it, where the block has none -- but IFD1, which a block without
    /// a thumbnail is never given.
    pub(crate) fn directory_mut(&mut self, ifd: Ifd) -> Option<&mut Directory> {
        if ifd == Ifd::Thumbnail {
            return self.structure.chain.get_mut(1);
        }
        if self.structure.chain.is_empty() {
            self.structure.chain.push(Directory::default());
        }
        let image = &mut self.structure.chain[0];
        Some(match ifd {
            Ifd::Photo => image.pointed_or_made(EXIF_POINTER),
            Ifd::Location => image.pointed_or_made(GPS_POINTER),
            Ifd::Interoperability => image
                .pointed_or_made(EXIF_POINTER)
                .pointed_or_made(INTEROPERABILITY_POINTER),
            Ifd::Image | Ifd::Thumbnail => image,
        })
    }

    /// The entry `tag` of `ifd`; one of the Exif directory's that TIFF/EP
    /// places in IFD0 ([`TIFF_EP`]) there, where the Exif directory holds
    /// none.
    #[must_use]
    pub fn entry(&self, ifd: Ifd, tag: u16) -> Option<&Entry> {
        self.own_entry(ifd, tag)
            .or_else(|| self.first_placed(ifd, tag))
    }

    /// The entry `tag` of the directory `ifd` itself.
    fn own_entry(&self, ifd: Ifd, tag: u16) -> Option<&Entry> {
        self.directory(ifd)?.entry(tag)
    }

    /// IFD0's entry `tag`, where TIFF/EP places there the Exif directory's
    /// `ifd` `tag` ([`TIFF_EP`]).
    fn first_placed(&self, ifd: Ifd, tag: u16) -> Option<&Entry> {
        if !placed_first(ifd, tag) {
            return None;
        }
        self.own_entry(Ifd::Image, tag)
    }

    /// The text of the entry `tag` of `ifd`: an ASCII or UTF-8 value up to
    /// its first zero, read as UTF-8 where it is, else as ISO 8859-1, as
    /// MWG 2.0 (section 5.2) has a reader take EXIF's text; none for an
    /// entry of another kind.
    #[must_use]
    pub fn text(&self, ifd: Ifd, tag: u16) -> Option<String> {
        let entry = self.entry(ifd, tag)?;
        if !matches!(entry.kind, KIND_ASCII | KIND_UTF8) {
            return None;
        }
        let end = entry
            .value
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(entry.value.len());
        let bytes = &entry.value[..end];
        Some(match std::str::from_utf8(bytes) {
            Ok(text) => text.to_owned(),
            Err(_) => bytes.iter().map(|byte| char::from(*byte)).collect(),
        })
    }

    /// The entry `tag` of `ifd` set to `text`, ending in a zero: of kind
    /// UTF-8 where the entry already was, else ASCII, whose bytes are
    /// UTF-8 where the text is not ASCII, as MWG 2.0 (section 5.2) has a
    /// writer do.
    pub(crate) fn set_text(&mut self, ifd: Ifd, tag: u16, text: &str) {
        let kind = match self.entry(ifd, tag) {
            Some(entry) if entry.kind == KIND_UTF8 => KIND_UTF8,
            _ => KIND_ASCII,
        };
        let value = [text.as_bytes(), &[0]].concat();
        self.set(ifd, tag, kind, value);
    }

    /// The text of a Windows tag (`XPTitle` 0x9C9B to `XPSubject` 0x9C9F in
    /// IFD0): bytes of UTF-16, least significant first, up to a zero
    /// character; none for an entry of another kind or no UTF-16.
    #[must_use]
    pub fn windows_text(&self, tag: u16) -> Option<String> {
        let entry = self.entry(Ifd::Image, tag)?;
        if entry.kind != KIND_BYTE {
            return None;
        }
        let units: Vec<u16> = entry
            .value
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16(&units).ok()
    }

    /// The Windows tag `tag` of IFD0 set to `text`, in UTF-16 ending in a
    /// zero character.
    pub(crate) fn set_windows_text(&mut self, tag: u16, text: &str) {
        let value: Vec<u8> = text
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        self.set(Ifd::Image, tag, KIND_BYTE, value);
    }

    /// The numbers of the entry `tag` of `ifd`: its `BYTE`, `SHORT` or
    /// `LONG` elements; none for an entry of another kind.
    #[must_use]
    pub fn numbers(&self, ifd: Ifd, tag: u16) -> Option<Vec<u32>> {
        let entry = self.entry(ifd, tag)?;
        let order = self.order();
        match entry.kind {
            KIND_BYTE => Some(entry.value.iter().map(|byte| u32::from(*byte)).collect()),
            KIND_SHORT => Some(
                entry
                    .value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u32::from(order.short(*pair)))
                    .collect(),
            ),
            KIND_LONG => Some(
                entry
                    .value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|four| order.long(*four))
                    .collect(),
            ),
            _ => None,
        }
    }

    /// The fractions of the entry `tag` of `ifd`, each its numerator and
    /// denominator: `RATIONAL` elements, or `SRATIONAL` ones as signed
    /// numbers; none for an entry of another kind.
    #[must_use]
    pub fn fractions(&self, ifd: Ifd, tag: u16) -> Option<Vec<(i64, i64)>> {
        let entry = self.entry(ifd, tag)?;
        let order = self.order();
        let signed = match entry.kind {
            KIND_RATIONAL => false,
            KIND_SIGNED_RATIONAL => true,
            _ => return None,
        };
        let number = |four: [u8; 4]| {
            let long = order.long(four);
            if signed {
                i64::from(i32::from_ne_bytes(long.to_ne_bytes()))
            } else {
                i64::from(long)
            }
        };
        Some(
            entry
                .value
                .as_chunks::<8>()
                .0
                .iter()
                .map(|eight| {
                    let (numerator, denominator) = eight.split_at(4);
                    (
                        number(numerator.try_into().unwrap_or_default()),
                        number(denominator.try_into().unwrap_or_default()),
                    )
                })
                .collect(),
        )
    }

    /// The entry `tag` of `ifd` set to one `SHORT`.
    pub(crate) fn set_short(&mut self, ifd: Ifd, tag: u16, number: u16) {
        let value = self.order().short_bytes(number).to_vec();
        self.set(ifd, tag, KIND_SHORT, value);
    }

    /// The entry `tag` of `ifd` set to one `LONG`.
    pub(crate) fn set_long(&mut self, ifd: Ifd, tag: u16, number: u32) {
        let value = self.order().long_bytes(number).to_vec();
        self.set(ifd, tag, KIND_LONG, value);
    }

    /// The entry `tag` of `ifd` set to `RATIONAL`s, each a numerator and a
    /// denominator.
    pub(crate) fn set_fractions(&mut self, ifd: Ifd, tag: u16, fractions: &[(u32, u32)]) {
        let order = self.order();
        let value: Vec<u8> = fractions
            .iter()
            .flat_map(|(numerator, denominator)| {
                [order.long_bytes(*numerator), order.long_bytes(*denominator)].concat()
            })
            .collect();
        self.set(ifd, tag, KIND_RATIONAL, value);
    }

    /// The entry `tag` of `ifd` set to the `BYTE`s `bytes`.
    pub(crate) fn set_bytes(&mut self, ifd: Ifd, tag: u16, bytes: &[u8]) {
        self.set(ifd, tag, KIND_BYTE, bytes.to_vec());
    }

    /// The entry `tag` of `ifd` set to `value`, of `kind`, its count the
    /// value's elements; a maker note keeps the place it had. One TIFF/EP
    /// places in IFD0 ([`TIFF_EP`]) is written where it is held -- IFD0, the
    /// Exif directory, or both -- and into the Exif directory where neither
    /// holds it.
    fn set(&mut self, ifd: Ifd, tag: u16, kind: u16, value: Vec<u8>) {
        let unit = tiff::unit(kind).unwrap_or(1);
        let count = u32::try_from(value.len() / unit).unwrap_or(u32::MAX);
        let place = self.entry(ifd, tag).and_then(|entry| entry.place);
        let entry = Entry {
            tag,
            kind,
            count,
            value,
            place,
        };
        let first = self.first_placed(ifd, tag).is_some();
        if first && let Some(image) = self.structure.chain.first_mut() {
            image.set(entry.clone());
        }
        if (!first || self.own_entry(ifd, tag).is_some())
            && let Some(directory) = self.directory_mut(ifd)
        {
            directory.set(entry);
        }
    }

    /// The entry `tag` of `ifd` taken out, and IFD0's of the same tag
    /// where TIFF/EP places it there ([`TIFF_EP`]); the one of `ifd` where
    /// both were held.
    pub(crate) fn remove(&mut self, ifd: Ifd, tag: u16) -> Option<Entry> {
        let first = if placed_first(ifd, tag) {
            self.structure
                .chain
                .first_mut()
                .and_then(|image| image.remove(tag))
        } else {
            None
        };
        let own = if self.directory(ifd).is_some() {
            self.directory_mut(ifd)
                .and_then(|directory| directory.remove(tag))
        } else {
            None
        };
        own.or(first)
    }

    /// Each directory a model reads, with where it stands, in the order
    /// read: IFD0, IFD1 or a TIFF's further pages, and below each the
    /// directories EXIF 3.0 (4.6.3) and TIFF Technical Note 1 place there.
    fn placed(&self, tiff: bool) -> Vec<(Standing, &Directory)> {
        fn below<'a>(
            directory: &'a Directory,
            standing: Standing,
            tiff: bool,
            into: &mut Vec<(Standing, &'a Directory)>,
        ) {
            into.push((standing, directory));
            let placing = standing.placing(directory, tiff);
            for (pointer, (pointed, count)) in directory
                .pointers
                .iter()
                .zip(placing)
                .filter_map(|(pointer, placed)| Some((pointer, placed?)))
            {
                for each in pointer.directories.iter().take(count) {
                    below(each, pointed, tiff, into);
                }
            }
        }
        let mut found = Vec::new();
        for (standing, directory) in self.chain_placed(tiff) {
            below(directory, standing, tiff, &mut found);
        }
        found
    }

    /// The directories of the chain a model reads, with where each stands:
    /// all of a TIFF's, an EXIF block's IFD0 and IFD1.
    fn chain_placed(&self, tiff: bool) -> impl Iterator<Item = (Standing, &Directory)> {
        self.structure
            .chain
            .iter()
            .enumerate()
            .map_while(move |(index, directory)| {
                Some((Standing::of_chain(index, tiff)?, directory))
            })
    }

    /// Every value of every directory a model reads -- all but those
    /// [`Exif::unplaced`] names -- each with where its directory stands, in
    /// the order read: an image directory (IFD0, IFD1, a TIFF's further
    /// pages and their `SubIFDs`) or the Exif, GPS or interoperability
    /// directory. `tiff` says whether the block is a TIFF file's own
    /// structure.
    #[must_use]
    pub(crate) fn entries(&self, tiff: bool) -> Vec<(Standing, &Entry)> {
        self.placed(tiff)
            .into_iter()
            .flat_map(|(standing, directory)| {
                directory.entries.iter().map(move |entry| (standing, entry))
            })
            .collect()
    }

    /// The directories no model reads, each with the bytes of the values
    /// and pieces in it and below it: one a pointer stands for where
    /// neither EXIF 3.0 (4.6.3) nor TIFF Technical Note 1 places such a
    /// pointer -- a GPS directory pointed to from IFD1 or from the Exif
    /// directory, a tag of kind IFD but theirs, a second pointer of a tag
    /// -- a pointer's further directories but those of `SubIFDs`, and an
    /// EXIF block's directories after IFD1. Every form is read from the
    /// directories EXIF names, so what these hold cannot be told.
    #[must_use]
    pub(crate) fn unplaced(&self, tiff: bool) -> Vec<usize> {
        fn bytes(directory: &Directory) -> usize {
            let own: usize = directory
                .entries
                .iter()
                .map(|entry| entry.value.len())
                .sum();
            let pieces: usize = directory.pieces.iter().map(piece_bytes).sum();
            own + pieces
                + directory
                    .pointers
                    .iter()
                    .flat_map(|pointer| &pointer.directories)
                    .map(bytes)
                    .sum::<usize>()
        }
        fn below(directory: &Directory, standing: Standing, tiff: bool, into: &mut Vec<usize>) {
            let placing = standing.placing(directory, tiff);
            for (pointer, pointed) in directory.pointers.iter().zip(placing) {
                for (place, each) in pointer.directories.iter().enumerate() {
                    match pointed {
                        Some((standing, placed)) if place < placed => {
                            below(each, standing, tiff, into);
                        }
                        _ => into.push(bytes(each)),
                    }
                }
            }
        }
        let mut found = Vec::new();
        let placed = self.chain_placed(tiff).count();
        for (standing, directory) in self.chain_placed(tiff) {
            below(directory, standing, tiff, &mut found);
        }
        found.extend(self.structure.chain.iter().skip(placed).map(bytes));
        found
    }

    /// The pieces of the directories a model reads that no model reads,
    /// each with its bytes: in a TIFF those of the Exif, GPS and
    /// interoperability directories, whose strips and tiles are no content,
    /// and an image directory's strip or tile that is a JPEG holding
    /// metadata, a raw file's preview; in an EXIF block every piece but
    /// IFD1's JPEG, the thumbnail (EXIF 3.0, 4.6.4) -- a strip in IFD0, an
    /// uncompressed thumbnail's.
    #[must_use]
    pub(crate) fn unread_pieces(&self, tiff: bool) -> Vec<usize> {
        self.placed(tiff)
            .into_iter()
            .flat_map(|(standing, directory)| {
                directory
                    .pieces
                    .iter()
                    .filter(move |pieces| !standing.reads(pieces, tiff, &self.source))
            })
            .map(piece_bytes)
            .collect()
    }

    /// The tag of the offsets of a TIFF's IFD0 piece no model reads -- a
    /// strip or a tile that is a JPEG holding metadata: IFD0 is the image,
    /// which a strip cannot leave out with the piece.
    #[must_use]
    pub(crate) fn unread_first_piece(&self, tiff: bool) -> Option<u16> {
        if !tiff {
            return None;
        }
        self.structure
            .chain
            .first()?
            .pieces
            .iter()
            .find(|pieces| !Standing::First.reads(pieces, tiff, &self.source))
            .map(|pieces| pieces.offsets)
    }

    /// Every directory [`Exif::unplaced`] names taken out -- a pointer
    /// EXIF and TIFF do not place in its directory with it -- every piece
    /// [`Exif::unread_pieces`] names, with its directory where that is an
    /// image directory but IFD0 (an uncompressed thumbnail's IFD1, a
    /// TIFF's page or child image of a JPEG holding metadata), and every
    /// value `taken` names -- given it and where its directory stands, as
    /// [`Exif::entries`] gives them -- taken out of every directory a model
    /// reads.
    pub(crate) fn remove_unread(&mut self, tiff: bool, taken: fn(&Entry, Standing) -> bool) {
        /// Whether `directory` stays.
        fn below(
            directory: &mut Directory,
            standing: Standing,
            tiff: bool,
            source: &[u8],
            taken: fn(&Entry, Standing) -> bool,
        ) -> bool {
            let unread = |pieces: &Pieces| !standing.reads(pieces, tiff, source);
            if standing.goes_with_its_pieces() && directory.pieces.iter().any(unread) {
                return false;
            }
            directory.entries.retain(|entry| !taken(entry, standing));
            directory.pieces.retain(|pieces| !unread(pieces));
            let mut placing = standing.placing(directory, tiff).into_iter();
            directory.pointers.retain_mut(|pointer| {
                let Some((pointed, placed)) = placing.next().flatten() else {
                    return false;
                };
                pointer.directories.truncate(placed);
                let held = pointer.directories.len();
                pointer
                    .directories
                    .retain_mut(|each| below(each, pointed, tiff, source, taken));
                // A pointer whose every directory went goes with them.
                held == 0 || !pointer.directories.is_empty()
            });
            true
        }
        let Self { structure, source } = self;
        // An EXIF block's directories after IFD1 go, and every page that
        // goes: the chain stays a chain, each the next of the one before.
        let mut index = 0;
        structure.chain.retain_mut(|directory| {
            let standing = Standing::of_chain(index, tiff);
            index += 1;
            standing.is_some_and(|standing| below(directory, standing, tiff, source, taken))
        });
    }

    /// `visit` given each image directory a model reads, to change, with
    /// where it stands: IFD0, IFD1 or a TIFF's further pages, and the
    /// child image directories of `SubIFDs` below them.
    fn each_image_mut(&mut self, tiff: bool, visit: &mut dyn FnMut(Standing, &mut Directory)) {
        fn below(
            directory: &mut Directory,
            standing: Standing,
            tiff: bool,
            visit: &mut dyn FnMut(Standing, &mut Directory),
        ) {
            if standing.is_image() {
                visit(standing, directory);
            }
            let placing = standing.placing(directory, tiff);
            for (pointer, (pointed, count)) in directory
                .pointers
                .iter_mut()
                .zip(placing)
                .filter_map(|(pointer, placed)| Some((pointer, placed?)))
            {
                for each in pointer.directories.iter_mut().take(count) {
                    below(each, pointed, tiff, visit);
                }
            }
        }
        let chain = self
            .structure
            .chain
            .iter_mut()
            .enumerate()
            .map_while(|(index, directory)| Some((Standing::of_chain(index, tiff)?, directory)));
        for (standing, directory) in chain {
            below(directory, standing, tiff, visit);
        }
    }

    /// The value `tag` taken out of every image directory a model reads --
    /// IFD0, IFD1, a TIFF's further pages, the child image directories of
    /// `SubIFDs` -- each of which may hold the image's own attributes (EXIF
    /// 3.0, 4.6.4).
    fn remove_from_images(&mut self, tiff: bool, tag: u16) {
        self.each_image_mut(tiff, &mut |_, directory| {
            directory.remove(tag);
        });
    }

    /// The entry `tag` of `ifd` taken out wherever a model reads it: an
    /// image's attribute out of every image directory
    /// ([`Exif::remove_from_images`]), another out of its directory and of
    /// IFD0 where TIFF/EP places it there ([`Exif::remove`]).
    pub(crate) fn remove_held(&mut self, tiff: bool, ifd: Ifd, tag: u16) {
        if ifd == Ifd::Image {
            self.remove_from_images(tiff, tag);
        } else {
            self.remove(ifd, tag);
        }
    }

    /// The entry `tag` of `ifd`, as it was just set, written into every
    /// other directory a model reads that holds it: an image's attribute
    /// into IFD1, a TIFF's further pages and the child image directories of
    /// `SubIFDs` (EXIF 3.0, 4.6.4), so that no copy keeps a value an edit
    /// replaced; each keeps the place it had. TIFF/EP's IFD0 copy of the
    /// Exif directory's is written by [`Exif::set`] itself.
    pub(crate) fn spread(&mut self, tiff: bool, ifd: Ifd, tag: u16) {
        let Some(entry) = self
            .own_entry(ifd, tag)
            .filter(|_| ifd == Ifd::Image)
            .cloned()
        else {
            return;
        };
        self.each_image_mut(tiff, &mut |standing, directory| {
            if standing != Standing::First
                && let Some(place) = directory.entry(tag).map(|held| held.place)
            {
                directory.set(Entry {
                    place,
                    ..entry.clone()
                });
            }
        });
    }

    /// How many image directories a model reads but IFD0 hold the value
    /// `tag`.
    #[must_use]
    pub(crate) fn further_images_with(&self, tiff: bool, tag: u16) -> usize {
        self.placed(tiff)
            .into_iter()
            .filter(|(standing, directory)| {
                standing.is_image()
                    && *standing != Standing::First
                    && directory.entry(tag).is_some()
            })
            .count()
    }

    /// The JPEGs of `JPEGInterchangeFormat` (TIFF 6.0, section 22) in the
    /// image directories a model reads of a TIFF's own structure -- an
    /// image's own, a raw file's preview -- each a picture with metadata of
    /// its own, which a strip strips as a record of its own. An EXIF
    /// block's IFD1 holds the thumbnail instead ([`Exif::thumbnail`]).
    #[must_use]
    pub(crate) fn image_jpegs(&self) -> Vec<&[u8]> {
        self.placed(true)
            .into_iter()
            .filter(|(standing, _)| standing.is_image())
            .flat_map(|(_, directory)| &directory.pieces)
            .filter(|pieces| pieces.offsets == JPEG_THUMBNAIL)
            .filter_map(|pieces| self.source.get(pieces.ranges.first()?.clone()))
            .collect()
    }

    /// Each of a TIFF's [`Exif::image_jpegs`], the block being a TIFF's own
    /// structure, set to what `stripped` makes
    /// of it, kept after the bytes the block was read from as
    /// [`Exif::set_thumbnail`] keeps a thumbnail; the image directory of
    /// one it makes nothing of taken out with everything below it, and a
    /// pointer whose every directory went with them. The offsets tag of
    /// IFD0's where `stripped` makes nothing of it: IFD0, the image, cannot
    /// go, and is left as it was.
    pub(crate) fn set_image_jpegs(
        &mut self,
        stripped: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<u16> {
        /// Whether `directory` stays.
        fn below(
            directory: &mut Directory,
            standing: Standing,
            source: &mut Vec<u8>,
            stripped: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
        ) -> bool {
            if standing.is_image() {
                for pieces in &mut directory.pieces {
                    let Some(jpeg) = pieces
                        .ranges
                        .first()
                        .filter(|_| pieces.offsets == JPEG_THUMBNAIL)
                        .and_then(|range| source.get(range.clone()))
                        .map(<[u8]>::to_vec)
                    else {
                        continue;
                    };
                    let Some(written) = stripped(&jpeg) else {
                        return false;
                    };
                    let start = source.len();
                    pieces.ranges = std::iter::once(start..start + written.len()).collect();
                    source.extend_from_slice(&written);
                }
            }
            let mut placing = standing.placing(directory, true).into_iter();
            directory.pointers.retain_mut(|pointer| {
                let Some((pointed, placed)) = placing.next().flatten() else {
                    return true;
                };
                let held = pointer.directories.len();
                let mut place = 0;
                pointer.directories.retain_mut(|each| {
                    place += 1;
                    place > placed || below(each, pointed, source, stripped)
                });
                held == 0 || !pointer.directories.is_empty()
            });
            true
        }
        let Self { structure, source } = self;
        let mut first = None;
        let mut standing = Standing::First;
        structure.chain.retain_mut(|directory| {
            let stays = below(directory, standing, source, stripped);
            let image = standing == Standing::First;
            if !stays && image {
                first = Some(JPEG_THUMBNAIL);
            }
            // A TIFF's every directory after IFD0 is a page.
            standing = Standing::Page;
            stays || image
        });
        first
    }

    /// The tag of the offsets of a piece of the block read -- a strip, a
    /// tile, a thumbnail -- that lies over its directories' tables or
    /// values, so that copying the piece copies them: [`crate::tiff::overlaid`].
    pub(crate) fn overlaid(&self) -> Option<u16> {
        crate::tiff::overlaid(&self.source)
    }

    /// The directory `ifd` taken out with everything in it and below it;
    /// IFD0 is emptied. Whether there was one.
    pub(crate) fn remove_directory(&mut self, ifd: Ifd) -> bool {
        if self.directory(ifd).is_none() {
            return false;
        }
        let image = &mut self.structure.chain[0];
        match ifd {
            Ifd::Image => *image = Directory::default(),
            Ifd::Photo => {
                image.unpoint(EXIF_POINTER);
            }
            Ifd::Location => {
                image.unpoint(GPS_POINTER);
            }
            Ifd::Interoperability => {
                // The Exif directory is there: the interoperability
                // directory, found above, is below it.
                image
                    .pointed_or_made(EXIF_POINTER)
                    .unpoint(INTEROPERABILITY_POINTER);
            }
            Ifd::Thumbnail => self.structure.chain.truncate(1),
        }
        true
    }

    /// The thumbnail's JPEG: IFD1's piece of `JPEGInterchangeFormat`.
    #[must_use]
    pub fn thumbnail(&self) -> Option<&[u8]> {
        let pieces: &Pieces = self
            .directory(Ifd::Thumbnail)?
            .pieces
            .iter()
            .find(|pieces| pieces.offsets == JPEG_THUMBNAIL)?;
        self.source.get(pieces.ranges.first()?.clone())
    }

    /// The thumbnail's JPEG set to `bytes`, where the block has one: kept
    /// after the bytes the block was read from, which its other pieces are
    /// still copied out of, and written where the thumbnail goes.
    pub(crate) fn set_thumbnail(&mut self, bytes: &[u8]) {
        let start = self.source.len();
        for pieces in self
            .structure
            .chain
            .iter_mut()
            .skip(1)
            .take(1)
            .flat_map(|directory| directory.pieces.iter_mut())
            .filter(|pieces| pieces.offsets == JPEG_THUMBNAIL)
        {
            pieces.ranges = std::iter::once(start..start + bytes.len()).collect();
        }
        self.source.extend_from_slice(bytes);
    }

    /// The maker note: the Exif directory's entry 0x927C.
    #[must_use]
    pub fn maker_note(&self) -> Option<&Entry> {
        self.entry(Ifd::Photo, tiff::MAKER_NOTE)
    }

    /// Whether it holds no entry at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.structure.chain.iter().all(Directory::is_empty)
    }

    /// The block written: its structure laid anew, a maker note at its
    /// place, its pieces copied from the bytes it was read from.
    ///
    /// # Errors
    ///
    /// [`Error::Structure`] where the structure cannot be written: a maker
    /// note that cannot keep its place.
    pub(crate) fn written(&self) -> Result<Written, Error> {
        self.structure
            .written(&self.source)
            .map_err(Error::Structure)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Exif, Ifd, KIND_ASCII, KIND_UTF8};
    use crate::tiff::{self, Entry, KIND_LONG, MAKER_NOTE, Order};

    /// A little-endian block of hand-written bytes (EXIF 3.0, 4.6), laid
    /// in the order the writer lays a block: IFD0 at 8 with Make inline,
    /// its Exif pointer to 50, its GPS pointer to 106 and IFD1 next at
    /// 124; the Exif directory with an exposure time of 1/250 at 80 and its
    /// interoperability pointer to 88; the interoperability directory with
    /// its index; GPS with its latitude's reference; IFD1 with a thumbnail
    /// of four bytes at 154.
    fn camera_whole() -> Vec<u8> {
        let mut block = b"II*\0\x08\0\0\0".to_vec();
        block.extend_from_slice(&[3, 0]);
        block.extend_from_slice(&[0x0f, 0x01, 2, 0, 4, 0, 0, 0, b'C', b'a', b'm', 0]);
        block.extend_from_slice(&[0x69, 0x87, 4, 0, 1, 0, 0, 0, 50, 0, 0, 0]);
        block.extend_from_slice(&[0x25, 0x88, 4, 0, 1, 0, 0, 0, 106, 0, 0, 0]);
        block.extend_from_slice(&[124, 0, 0, 0]);
        assert_eq!(block.len(), 50);
        block.extend_from_slice(&[2, 0]);
        block.extend_from_slice(&[0x9a, 0x82, 5, 0, 1, 0, 0, 0, 80, 0, 0, 0]);
        block.extend_from_slice(&[0x05, 0xa0, 4, 0, 1, 0, 0, 0, 88, 0, 0, 0]);
        block.extend_from_slice(&[0; 4]);
        block.extend_from_slice(&[1, 0, 0, 0, 250, 0, 0, 0]);
        assert_eq!(block.len(), 88);
        block.extend_from_slice(&[1, 0]);
        block.extend_from_slice(&[0x01, 0x00, 2, 0, 4, 0, 0, 0, b'R', b'9', b'8', 0]);
        block.extend_from_slice(&[0; 4]);
        assert_eq!(block.len(), 106);
        block.extend_from_slice(&[1, 0]);
        block.extend_from_slice(&[0x01, 0x00, 2, 0, 2, 0, 0, 0, b'N', 0, 0, 0]);
        block.extend_from_slice(&[0; 4]);
        assert_eq!(block.len(), 124);
        block.extend_from_slice(&[2, 0]);
        block.extend_from_slice(&[0x01, 0x02, 4, 0, 1, 0, 0, 0, 154, 0, 0, 0]);
        block.extend_from_slice(&[0x02, 0x02, 4, 0, 1, 0, 0, 0, 4, 0, 0, 0]);
        block.extend_from_slice(&[0; 4]);
        assert_eq!(block.len(), 154);
        block.extend_from_slice(&[0xff, 0xd8, 0xff, 0xd9]);
        block
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn every_directory_of_a_camera_s_block_is_read() {
        let exif = Exif::read(&camera_whole()).expect("a block");
        assert_eq!(exif.order(), Order::Little);
        assert_eq!(exif.text(Ifd::Image, 0x010f).as_deref(), Some("Cam"));
        assert_eq!(exif.fractions(Ifd::Photo, 0x829a), Some(vec![(1, 250)]));
        assert_eq!(exif.text(Ifd::Location, 0x0001).as_deref(), Some("N"));
        assert_eq!(
            exif.text(Ifd::Interoperability, 0x0001).as_deref(),
            Some("R98")
        );
        assert_eq!(exif.thumbnail(), Some(&[0xff, 0xd8, 0xff, 0xd9][..]));
        assert_eq!(
            exif.directory(Ifd::Thumbnail)
                .map(|thumbnail| thumbnail.entries.len()),
            Some(0)
        );
        let words: Vec<&str> = Ifd::ALL.iter().map(|ifd| ifd.word()).collect();
        assert_eq!(
            words,
            [
                "0th IFD",
                "Exif IFD",
                "GPS Info IFD",
                "Interoperability IFD",
                "1st IFD"
            ]
        );
        assert!(!exif.is_empty());
        assert_eq!(exif.maker_note(), None);
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: relation.
    #[test]
    fn a_block_written_reads_back_equal_and_its_thumbnail_follows_it() {
        let exif = Exif::read(&camera_whole()).expect("a block");
        let written = exif.written().expect("written");
        let again = Exif::read(&written.bytes).expect("read back");
        for ifd in Ifd::ALL {
            let entries = |exif: &Exif| {
                exif.directory(ifd)
                    .map(|directory| directory.entries.clone())
            };
            assert_eq!(entries(&again), entries(&exif), "{}", ifd.word());
        }
        assert_eq!(again.thumbnail(), exif.thumbnail());
        // Laid as the writer lays: the same places as the camera's, whose
        // order is the writer's, so the same bytes.
        assert_eq!(written.bytes, camera_whole());
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_block_that_does_not_read_is_refused_with_its_structure_s_reason() {
        assert_eq!(
            Exif::read(b"XX"),
            Err(Error::Structure(tiff::Error::Header))
        );
    }

    /// Verifies: REQ-METADATA-10. Technique: partition. Oracle: specification.
    #[test]
    fn text_is_written_as_utf8_only_where_the_file_already_used_it() {
        let mut exif = Exif::empty(Order::Big);
        assert!(exif.is_empty());
        exif.set_text(Ifd::Image, 0x013b, "Ren\u{e9}e");
        let artist = exif.entry(Ifd::Image, 0x013b).expect("set");
        assert_eq!(
            (artist.kind, artist.value.as_slice()),
            (KIND_ASCII, "Ren\u{e9}e\0".as_bytes())
        );
        assert_eq!(exif.text(Ifd::Image, 0x013b).as_deref(), Some("Ren\u{e9}e"));
        // An entry of kind 129 stays of it.
        exif.set(Ifd::Image, 0x010e, KIND_UTF8, b"old\0".to_vec());
        exif.set_text(Ifd::Image, 0x010e, "\u{65e5}\u{672c}");
        let description = exif.entry(Ifd::Image, 0x010e).expect("set");
        assert_eq!((description.kind, description.count), (KIND_UTF8, 7));
        assert_eq!(
            exif.text(Ifd::Image, 0x010e).as_deref(),
            Some("\u{65e5}\u{672c}")
        );
        // ISO 8859-1 bytes read as their characters; another kind reads no
        // text.
        exif.set(Ifd::Image, 0x8298, KIND_ASCII, b"\xa9 2026\0".to_vec());
        assert_eq!(
            exif.text(Ifd::Image, 0x8298).as_deref(),
            Some("\u{a9} 2026")
        );
        exif.set_short(Ifd::Image, 0x0112, 6);
        assert_eq!(exif.text(Ifd::Image, 0x0112), None);
        assert_eq!(exif.numbers(Ifd::Image, 0x0112), Some(vec![6]));
        // A value without its zero reads to its end.
        exif.set(Ifd::Image, 0x0131, KIND_ASCII, b"tool".to_vec());
        assert_eq!(exif.text(Ifd::Image, 0x0131).as_deref(), Some("tool"));
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn numbers_and_fractions_are_read_in_the_block_s_order() {
        let mut exif = Exif::empty(Order::Big);
        exif.set_long(Ifd::Photo, 0xa002, 4000);
        exif.set_short(Ifd::Photo, 0x8827, 400);
        exif.set(Ifd::Photo, 0xa404, 1, vec![7, 8]);
        exif.set_fractions(Ifd::Location, 0x0002, &[(52, 1), (31, 1), (1234, 100)]);
        exif.set(
            Ifd::Photo,
            0x9204,
            10,
            [0xff_u8, 0xff, 0xff, 0xfd, 0, 0, 0, 3].to_vec(),
        );
        assert_eq!(exif.numbers(Ifd::Photo, 0xa002), Some(vec![4000]));
        assert_eq!(
            exif.entry(Ifd::Photo, 0xa002)
                .map(|entry| (entry.kind, entry.value.clone())),
            Some((KIND_LONG, vec![0, 0, 0x0f, 0xa0]))
        );
        assert_eq!(exif.numbers(Ifd::Photo, 0x8827), Some(vec![400]));
        assert_eq!(exif.numbers(Ifd::Photo, 0xa404), Some(vec![7, 8]));
        assert_eq!(
            exif.fractions(Ifd::Location, 0x0002),
            Some(vec![(52, 1), (31, 1), (1234, 100)])
        );
        assert_eq!(exif.fractions(Ifd::Photo, 0x9204), Some(vec![(-3, 3)]));
        assert_eq!(exif.fractions(Ifd::Photo, 0x8827), None);
        assert_eq!(exif.numbers(Ifd::Location, 0x0002), None);
        assert_eq!(exif.numbers(Ifd::Photo, 0x0001), None);
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn windows_tags_hold_utf16() {
        let mut exif = Exif::empty(Order::Little);
        exif.set_windows_text(0x9c9b, "T\u{ed}tulo \u{1f600}");
        assert_eq!(
            exif.windows_text(0x9c9b).as_deref(),
            Some("T\u{ed}tulo \u{1f600}")
        );
        assert_eq!(
            &exif.entry(Ifd::Image, 0x9c9b).expect("set").value[..4],
            &[b'T', 0, 0xed, 0]
        );
        exif.set_text(Ifd::Image, 0x9c9c, "ascii");
        assert_eq!(exif.windows_text(0x9c9c), None);
        // A lone surrogate is no UTF-16.
        exif.set(Ifd::Image, 0x9c9d, 1, vec![0x00, 0xd8, 0, 0]);
        assert_eq!(exif.windows_text(0x9c9d), None);
    }

    /// Verifies: REQ-METADATA-17. Technique: state-transition. Oracle: specification.
    #[test]
    fn entries_and_directories_are_taken_out() {
        let mut exif = Exif::read(&camera_whole()).expect("a block");
        assert_eq!(
            exif.remove(Ifd::Image, 0x010f).map(|entry| entry.tag),
            Some(0x010f)
        );
        assert_eq!(exif.remove(Ifd::Image, 0x010f), None);
        assert!(exif.remove_directory(Ifd::Interoperability));
        assert!(exif.directory(Ifd::Interoperability).is_none());
        assert!(exif.directory(Ifd::Photo).is_some());
        assert!(exif.remove_directory(Ifd::Location));
        assert!(!exif.remove_directory(Ifd::Location));
        assert_eq!(exif.remove(Ifd::Location, 0x0001), None);
        assert!(exif.directory(Ifd::Location).is_none());
        assert!(exif.remove_directory(Ifd::Thumbnail));
        assert_eq!(exif.thumbnail(), None);
        assert!(exif.directory_mut(Ifd::Thumbnail).is_none());
        assert!(exif.remove_directory(Ifd::Photo));
        assert!(exif.remove_directory(Ifd::Image));
        assert!(exif.is_empty());
        // An interoperability directory asked for is made with its way.
        exif.set_text(Ifd::Interoperability, 0x0001, "R03");
        assert_eq!(
            exif.text(Ifd::Interoperability, 0x0001).as_deref(),
            Some("R03")
        );
        let written = exif.written().expect("written");
        assert_eq!(
            Exif::read(&written.bytes)
                .expect("read")
                .text(Ifd::Interoperability, 0x0001)
                .as_deref(),
            Some("R03")
        );
        // A structure without IFD0 is given one when written to.
        let mut bare = Exif::empty(Order::Little);
        bare.structure.chain.clear();
        assert!(bare.directory(Ifd::Photo).is_none());
        assert!(!bare.remove_directory(Ifd::Photo));
        bare.set_short(Ifd::Image, 0x0112, 1);
        assert_eq!(bare.numbers(Ifd::Image, 0x0112), Some(vec![1]));
    }

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_thumbnail_s_value_is_set_only_in_a_block_that_has_a_thumbnail() {
        // IFD1's Compression, 6 for a compressed thumbnail's JPEG (EXIF
        // 3.0): a block without IFD1 is not given one by it.
        let mut bare = Exif::empty(Order::Little);
        bare.set_short(Ifd::Thumbnail, 0x0103, 6);
        assert_eq!(bare, Exif::empty(Order::Little));
        let mut camera = Exif::read(&camera_whole()).expect("a block");
        camera.set_short(Ifd::Thumbnail, 0x0103, 6);
        assert_eq!(camera.numbers(Ifd::Thumbnail, 0x0103), Some(vec![6]));
    }

    /// Verifies: REQ-METADATA-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_maker_note_changed_keeps_its_place_and_one_that_cannot_is_named() {
        let mut exif = Exif::empty(Order::Little);
        exif.set(Ifd::Photo, MAKER_NOTE, 7, b"Canon.......".to_vec());
        exif.directory_mut(Ifd::Photo)
            .and_then(|photo| photo.entry_mut(MAKER_NOTE))
            .expect("set")
            .place = Some(200);
        exif.set(Ifd::Photo, MAKER_NOTE, 7, b"Canon!!!!!!!".to_vec());
        assert_eq!(exif.maker_note().and_then(|note| note.place), Some(200));
        let written = exif.written().expect("written");
        assert_eq!(&written.bytes[200..212], b"Canon!!!!!!!");
        exif.directory_mut(Ifd::Photo)
            .and_then(|photo| photo.entry_mut(MAKER_NOTE))
            .expect("set")
            .place = Some(2);
        assert_eq!(
            exif.written(),
            Err(Error::Structure(tiff::Error::Unplaceable(MAKER_NOTE)))
        );
    }

    /// A strategy of entries of every kind a value may have, with values of
    /// their kind's unit.
    fn entries() -> impl Strategy<Value = Vec<(u16, u16, Vec<u8>)>> {
        proptest::collection::vec(
            (
                (1_u16..0x8000).prop_filter(
                    "a value's tag, no pointer's, piece's or free space's",
                    |tag| {
                        !tiff::POINTERS.contains(tag)
                            && !tiff::FREE.contains(tag)
                            && !tiff::UNMOVABLE.contains(tag)
                            && tiff::PAIRS
                                .iter()
                                .all(|(offsets, counts)| tag != offsets && tag != counts)
                    },
                ),
                prop_oneof![
                    Just(1_u16),
                    Just(2),
                    Just(3),
                    Just(4),
                    Just(5),
                    Just(7),
                    Just(129)
                ],
                1_usize..12,
            ),
            0..10,
        )
        .prop_map(|chosen| {
            chosen
                .into_iter()
                .map(|(tag, kind, count)| {
                    let unit = tiff::unit(kind).expect("a kind");
                    let value: Vec<u8> = (0..unit * count)
                        .map(|at| u8::try_from(at % 200).expect("small"))
                        .collect();
                    (tag, kind, value)
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-9. Technique: property. Oracle: relation.
        #[test]
        fn every_entry_set_in_every_directory_reads_back_equal(
            big in any::<bool>(),
            image in entries(),
            photo in entries(),
            location in entries(),
            interoperability in entries(),
        ) {
            let order = if big { Order::Big } else { Order::Little };
            let mut exif = Exif::empty(order);
            for (ifd, chosen) in [
                (Ifd::Image, image),
                (Ifd::Photo, photo),
                (Ifd::Location, location),
                (Ifd::Interoperability, interoperability),
            ] {
                for (tag, kind, value) in chosen {
                    exif.set(ifd, tag, kind, value);
                }
            }
            let written = exif.written().expect("written");
            let again = Exif::read(&written.bytes).expect("read back");
            for ifd in [Ifd::Image, Ifd::Photo, Ifd::Location, Ifd::Interoperability] {
                let wanted: Vec<&Entry> = exif.directory(ifd).map_or_else(Vec::new, |directory| directory.entries.iter().collect());
                let found: Vec<&Entry> = again.directory(ifd).map_or_else(Vec::new, |directory| directory.entries.iter().collect());
                prop_assert_eq!(found, wanted);
            }
        }

        /// Verifies: REQ-METADATA-20. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_read_as_a_block_or_are_refused_and_what_reads_is_written(
            bytes in proptest::collection::vec(any::<u8>(), 0..400),
        ) {
            for input in [[&b"II*\0\x08\0\0\0"[..], &bytes].concat(), [&b"MM\0*\0\0\0\x08"[..], &bytes].concat()] {
                if let Ok(exif) = Exif::read(&input) {
                    // A structure that read is written, unless a maker note
                    // it holds cannot keep its place.
                    match exif.written() {
                        Ok(written) => prop_assert!(Exif::read(&written.bytes).is_ok()),
                        Err(error) => prop_assert!(matches!(error, Error::Structure(tiff::Error::Unplaceable(MAKER_NOTE)))),
                    }
                }
            }
        }
    }
}
