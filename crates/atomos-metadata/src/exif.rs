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
//! its IFD1 is then the file's second page, never a thumbnail.

use crate::tiff::{self, Directory, Entry, KIND_LONG, Order, Pieces, Structure, Written};

/// The tag of IFD0's pointer to the Exif directory.
pub const EXIF_POINTER: u16 = 0x8769;

/// The tag of IFD0's pointer to the GPS directory.
pub const GPS_POINTER: u16 = 0x8825;

/// The tag of the Exif directory's pointer to the interoperability
/// directory.
pub const INTEROPERABILITY_POINTER: u16 = 0xa005;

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

/// Why an EXIF block could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Its TIFF structure.
    #[error("the EXIF block's TIFF structure")]
    Structure(#[source] tiff::Error),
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

    /// The entry `tag` of `ifd`.
    #[must_use]
    pub fn entry(&self, ifd: Ifd, tag: u16) -> Option<&Entry> {
        self.directory(ifd)?.entry(tag)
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
    /// value's elements; a maker note keeps the place it had.
    fn set(&mut self, ifd: Ifd, tag: u16, kind: u16, value: Vec<u8>) {
        let unit = tiff::unit(kind).unwrap_or(1);
        let count = u32::try_from(value.len() / unit).unwrap_or(u32::MAX);
        let place = self.entry(ifd, tag).and_then(|entry| entry.place);
        if let Some(directory) = self.directory_mut(ifd) {
            directory.set(Entry {
                tag,
                kind,
                count,
                value,
                place,
            });
        }
    }

    /// The entry `tag` of `ifd` taken out.
    pub(crate) fn remove(&mut self, ifd: Ifd, tag: u16) -> Option<Entry> {
        self.directory(ifd)?;
        self.directory_mut(ifd)?.remove(tag)
    }

    /// Every value of an image directory -- IFD0, IFD1 and the further
    /// pages of a TIFF -- whose tag is `taken`, taken out.
    pub(crate) fn remove_entries(&mut self, taken: fn(u16) -> bool) {
        for directory in &mut self.structure.chain {
            directory.entries.retain(|entry| !taken(entry.tag));
        }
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
            .find(|pieces| pieces.offsets == 0x0201)?;
        self.source.get(pieces.ranges.first()?.clone())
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
