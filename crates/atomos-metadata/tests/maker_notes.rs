// SPDX-License-Identifier: Apache-2.0

//! Maker notes as the cameras' makers lay them, through the engine's
//! operations: each note built here byte by byte from its maker's
//! published layout, in an EXIF block and a JPEG built byte by byte too,
//! and each read back after the operation by a decoder of that layout
//! alone. Neither side is the engine's: the oracle is the published
//! layout, not the engine's reader, so that a note the engine writes where
//! its maker's offsets no longer resolve is found.
//!
//! No camera file stands in for these: the corpus asked for -- files
//! whose licence allows redistribution and which hold no person, serial
//! number or place of a real person -- was not found (a camera's note
//! nearly always holds its serial number), so the layouts are written from
//! the published descriptions, each cited at [`Maker`]:
//!
//! - `ExifTool`'s maker-note table (`lib/Image/ExifTool/MakerNotes.pm`):
//!   for each maker, what the note begins with (`Condition`), where its
//!   directory begins (`Start`, `OffsetPt`), what its offsets are measured
//!   from (`Base`; none given is the EXIF block's TIFF header) and its byte
//!   order (`ByteOrder`; `Unknown` is the order the directory reads in,
//!   the EXIF block's for a note without a header of its own);
//! - Exiv2's maker-note page (`exiv2.org/makernote.html`), its table of
//!   each format's header, offsets and byte order, which says the same.
//!
//! Every note holds the same recorded values in its own directory: three
//! shorts and a text laid outside the directory, at offsets measured as
//! its maker measures them, and a short inside it.

use std::ops::Range;

use atomos_metadata::exif::{Exif, Ifd};
use atomos_metadata::semantic::{Form, Property, Value};
use atomos_metadata::{Change, Content, Error, Record, edit, transform};

/// The tags the fixtures write (TIFF 6.0; EXIF 3.0, CIPA DC-008-2023).
const IMAGE_DESCRIPTION: u16 = 0x010e;
const MAKE: u16 = 0x010f;
const EXIF_POINTER: u16 = 0x8769;
const MAKER_NOTE: u16 = 0x927c;
const PIXEL_X_DIMENSION: u16 = 0xa002;

/// TIFF 6.0's kinds the fixtures write.
const ASCII: u16 = 2;
const SHORT: u16 = 3;
const LONG: u16 = 4;
const UNDEFINED: u16 = 7;

/// The recorded values every note holds: three shorts at tag 1, laid
/// outside the directory; a short at tag 2, inside its entry; a text at
/// tag 3, laid outside.
const RECORDED_SHORTS: [u16; 3] = [0x0102, 0x0304, 0x0506];
const RECORDED_SHORT: u16 = 42;
const RECORDED_TEXT: &[u8] = b"atomos maker note\0";

/// Where the fixtures lay the note, from the TIFF header: after IFD0's
/// table, before IFD0's values, as a camera lays it among its values.
const NOTE_AT: usize = 56;

/// The description an edit writes: longer than the room before the note,
/// so that the EXIF block grows past it.
const GROWN: &str = "A harbour at dawn, the boats still moored along the pier;";

/// The smallest JPEG: one scan of two bytes. The content a transform's
/// metadata is written into.
const CONTENT: [u8; 10] = [0xff, 0xd8, 0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9];

/// A byte order, as TIFF 6.0 section 2 marks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    Little,
    Big,
}

impl Order {
    /// The order a structure marked `mark` is in.
    fn of(mark: &[u8]) -> Self {
        match mark {
            b"II" => Self::Little,
            b"MM" => Self::Big,
            other => panic!("no byte order: {other:?}"),
        }
    }

    /// Its mark.
    fn mark(self) -> &'static [u8; 2] {
        match self {
            Self::Little => b"II",
            Self::Big => b"MM",
        }
    }

    /// The other order.
    fn other(self) -> Self {
        match self {
            Self::Little => Self::Big,
            Self::Big => Self::Little,
        }
    }

    fn short(self, number: u16) -> [u8; 2] {
        match self {
            Self::Little => number.to_le_bytes(),
            Self::Big => number.to_be_bytes(),
        }
    }

    fn long(self, number: u32) -> [u8; 4] {
        match self {
            Self::Little => number.to_le_bytes(),
            Self::Big => number.to_be_bytes(),
        }
    }

    fn read_short(self, bytes: &[u8], at: usize) -> u16 {
        let two: [u8; 2] = bytes
            .get(at..at + 2)
            .and_then(|two| two.try_into().ok())
            .unwrap_or_else(|| panic!("no short at byte {at}"));
        match self {
            Self::Little => u16::from_le_bytes(two),
            Self::Big => u16::from_be_bytes(two),
        }
    }

    fn read_long(self, bytes: &[u8], at: usize) -> usize {
        let four: [u8; 4] = bytes
            .get(at..at + 4)
            .and_then(|four| four.try_into().ok())
            .unwrap_or_else(|| panic!("no long at byte {at}"));
        let number = match self {
            Self::Little => u32::from_le_bytes(four),
            Self::Big => u32::from_be_bytes(four),
        };
        usize::try_from(number).expect("an offset")
    }
}

/// `number` as a TIFF offset.
fn offset(number: usize) -> u32 {
    u32::try_from(number).expect("an offset")
}

/// One entry of a directory to lay: its tag and kind, its count of
/// elements, its value's bytes, and the place its value is already laid
/// at, if it is.
struct Field {
    tag: u16,
    kind: u16,
    count: u32,
    value: Vec<u8>,
    place: Option<usize>,
}

impl Field {
    fn text(tag: u16, text: &str) -> Self {
        let mut value = text.as_bytes().to_vec();
        value.push(0);
        Self {
            tag,
            kind: ASCII,
            count: offset(value.len()),
            value,
            place: None,
        }
    }

    fn long(order: Order, tag: u16, number: u32) -> Self {
        Self {
            tag,
            kind: LONG,
            count: 1,
            value: order.long(number).to_vec(),
            place: None,
        }
    }

    fn shorts(order: Order, tag: u16, numbers: &[u16]) -> Self {
        Self {
            tag,
            kind: SHORT,
            count: offset(numbers.len()),
            value: numbers
                .iter()
                .flat_map(|number| order.short(*number))
                .collect(),
            place: None,
        }
    }
}

/// A directory's table of `fields` with each value longer than four bytes
/// laid right after it, the directory at `at` from its base, as a maker
/// lays its note's directory.
fn contiguous(order: Order, at: usize, fields: &[Field]) -> Vec<u8> {
    let mut table = order
        .short(u16::try_from(fields.len()).expect("a count"))
        .to_vec();
    let mut values = Vec::new();
    let mut next = at + 2 + 12 * fields.len() + 4;
    for field in fields {
        table.extend(order.short(field.tag));
        table.extend(order.short(field.kind));
        table.extend(order.long(field.count));
        if field.value.len() > 4 {
            table.extend(order.long(offset(next)));
            values.extend_from_slice(&field.value);
            next += field.value.len();
        } else {
            let mut inline = field.value.clone();
            inline.resize(4, 0);
            table.extend(inline);
        }
    }
    table.extend([0; 4]);
    table.extend(values);
    table
}

/// A note's directory of the recorded values, at `at` from the base its
/// maker measures from, in `order`.
fn recorded_directory(order: Order, at: usize) -> Vec<u8> {
    contiguous(
        order,
        at,
        &[
            Field::shorts(order, 1, &RECORDED_SHORTS),
            Field::shorts(order, 2, &[RECORDED_SHORT]),
            Field {
                tag: 3,
                kind: ASCII,
                count: offset(RECORDED_TEXT.len()),
                value: RECORDED_TEXT.to_vec(),
                place: None,
            },
        ],
    )
}

/// The makers whose layouts the fixtures follow, each as `ExifTool`'s
/// maker-note table and Exiv2's maker-note page describe it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Maker {
    /// Canon: no header, the directory at the note's first byte, offsets
    /// from the EXIF block's TIFF header, the block's byte order
    /// (`MakerNoteCanon`: `Start` the value, no `Base`).
    Canon,
    /// Nikon's second form (older Coolpix): `Nikon\0\x01\0`, the
    /// directory at byte 8, offsets from the TIFF header
    /// (`MakerNoteNikon2`: `Start` +8, no `Base`).
    Nikon2,
    /// Olympus's first form: `OLYMP\0\x01\0`, the directory at byte 8,
    /// offsets from the TIFF header (`MakerNoteOlympus`: `Start` +8, no
    /// `Base`).
    Olympus,
    /// Sony: `SONY DSC \0\0\0`, the directory at byte 12, offsets from the
    /// TIFF header (`MakerNoteSony`: `Start` +12, no `Base`).
    Sony,
    /// Panasonic: `Panasonic\0\0\0`, the directory at byte 12, offsets
    /// from the TIFF header (`MakerNotePanasonic`: `Start` +12, no
    /// `Base`).
    Panasonic,
    /// Nikon's third form: `Nikon\0`, a version (`\x02\x10\0\0`), then a
    /// TIFF header of its own in its own byte order, whose first offset
    /// names the directory; offsets from that header, the note's byte 10
    /// (`MakerNoteNikon`: `Start` +18, `Base` the start -8).
    Nikon3,
    /// Fujifilm: `FUJIFILM`, then the directory's offset as a
    /// little-endian long; offsets from the note's first byte, always
    /// little-endian (`MakerNoteFujiFilm`: `OffsetPt` +8, `Base` the note,
    /// `ByteOrder` `LittleEndian`).
    Fujifilm,
    /// Olympus's second form: `OLYMPUS\0`, its byte order's mark and a
    /// version (`\x03\0`), the directory at byte 12; offsets from the
    /// note's first byte (`MakerNoteOlympus2`: `Start` +12, `Base` the
    /// start -12).
    Olympus2,
    /// OM System: `OM SYSTEM\0\0\0`, its byte order's mark and a version
    /// (`\x04\0`), the directory at byte 16; offsets from the note's first
    /// byte (`MakerNoteOlympus3`: `Start` +16, `Base` the start -16).
    OmSystem,
    /// Apple: `Apple iOS\0`, a version (`\0\x01`) and `MM`, the directory
    /// at byte 14; offsets from the note's first byte, big-endian
    /// (`MakerNoteApple`: `Start` +14, `Base` the start -14, `ByteOrder`
    /// `BigEndian`).
    Apple,
}

impl Maker {
    /// The makers whose offsets are measured from the EXIF block's TIFF
    /// header: a note of theirs must keep its place.
    const FROM_THE_HEADER: [Self; 5] = [
        Self::Canon,
        Self::Nikon2,
        Self::Olympus,
        Self::Sony,
        Self::Panasonic,
    ];

    /// The makers whose offsets are measured from the note, or from a
    /// header of its own: a note of theirs may move.
    const FROM_THE_NOTE: [Self; 5] = [
        Self::Nikon3,
        Self::Fujifilm,
        Self::Olympus2,
        Self::OmSystem,
        Self::Apple,
    ];

    /// What the EXIF block's `Make` says.
    fn make(self) -> &'static str {
        match self {
            Self::Canon => "Canon",
            Self::Nikon2 | Self::Nikon3 => "NIKON",
            Self::Olympus | Self::Olympus2 => "OLYMPUS",
            Self::Sony => "SONY",
            Self::Panasonic => "Panasonic",
            Self::Fujifilm => "FUJIFILM",
            Self::OmSystem => "OM Digital Solutions",
            Self::Apple => "Apple",
        }
    }

    /// The note of the recorded values, laid at `at` from the TIFF header
    /// of an EXIF block in `exif`'s byte order.
    fn note(self, exif: Order, at: usize) -> Vec<u8> {
        let after = |prefix: &[u8], order: Order, at: usize| {
            [prefix, &recorded_directory(order, at)].concat()
        };
        match self {
            Self::Canon => recorded_directory(exif, at),
            Self::Nikon2 => after(b"Nikon\0\x01\0", exif, at + 8),
            Self::Olympus => after(b"OLYMP\0\x01\0", exif, at + 8),
            Self::Sony => after(b"SONY DSC \0\0\0", exif, at + 12),
            Self::Panasonic => after(b"Panasonic\0\0\0", exif, at + 12),
            Self::Nikon3 => {
                // Its own header in the other order than the block's, so
                // that a reader in the block's order would misread it.
                let own = exif.other();
                let prefix = [
                    b"Nikon\0\x02\x10\0\0".as_slice(),
                    own.mark(),
                    &own.short(42),
                    &own.long(8),
                ]
                .concat();
                after(&prefix, own, 8)
            }
            Self::Fujifilm => {
                let prefix = [b"FUJIFILM".as_slice(), &12_u32.to_le_bytes()].concat();
                after(&prefix, Order::Little, 12)
            }
            Self::Olympus2 => after(b"OLYMPUS\0II\x03\0", Order::Little, 12),
            Self::OmSystem => after(b"OM SYSTEM\0\0\0II\x04\0", Order::Little, 16),
            Self::Apple => after(b"Apple iOS\0\0\x01MM", Order::Big, 14),
        }
    }

    /// The recorded values of the note at `at` of the TIFF structure
    /// `tiff`, in `exif`'s byte order, read as the maker's layout says:
    /// its header checked, its directory found, its offsets measured from
    /// the maker's base.
    fn decoded(self, tiff: &[u8], exif: Order, at: usize) -> Recorded {
        let begins = |prefix: &[u8]| {
            assert!(
                tiff.get(at..).is_some_and(|note| note.starts_with(prefix)),
                "{self:?}: the note at {at} does not begin with its header"
            );
        };
        // (byte order, base, directory), each from the structure's start.
        let (order, base, directory) = match self {
            Self::Canon => (exif, 0, at),
            Self::Nikon2 => {
                begins(b"Nikon\0\x01\0");
                (exif, 0, at + 8)
            }
            Self::Olympus => {
                begins(b"OLYMP\0\x01\0");
                (exif, 0, at + 8)
            }
            Self::Sony => {
                begins(b"SONY DSC \0\0\0");
                (exif, 0, at + 12)
            }
            Self::Panasonic => {
                begins(b"Panasonic\0\0\0");
                (exif, 0, at + 12)
            }
            Self::Nikon3 => {
                begins(b"Nikon\0\x02");
                let own = at + 10;
                let order = Order::of(&tiff[own..own + 2]);
                assert_eq!(order.read_short(tiff, own + 2), 42, "Nikon's own header");
                (order, own, own + order.read_long(tiff, own + 4))
            }
            Self::Fujifilm => {
                begins(b"FUJIFILM");
                (
                    Order::Little,
                    at,
                    at + Order::Little.read_long(tiff, at + 8),
                )
            }
            Self::Olympus2 => {
                begins(b"OLYMPUS\0");
                (Order::of(&tiff[at + 8..at + 10]), at, at + 12)
            }
            Self::OmSystem => {
                begins(b"OM SYSTEM\0\0\0");
                (Order::of(&tiff[at + 12..at + 14]), at, at + 16)
            }
            Self::Apple => {
                begins(b"Apple iOS\0\0\x01MM");
                (Order::Big, at, at + 14)
            }
        };
        let entries = entries(tiff, order, base, directory);
        let shorts = |tag: u16| -> Vec<u16> {
            value(&entries, tag)
                .as_chunks::<2>()
                .0
                .iter()
                .map(|two| order.read_short(two, 0))
                .collect()
        };
        Recorded {
            shorts: shorts(1),
            short: shorts(2),
            text: value(&entries, 3).to_vec(),
        }
    }
}

/// The values read from a note.
#[derive(Debug, PartialEq, Eq)]
struct Recorded {
    shorts: Vec<u16>,
    short: Vec<u16>,
    text: Vec<u8>,
}

/// The values every note was built with.
fn recorded() -> Recorded {
    Recorded {
        shorts: RECORDED_SHORTS.to_vec(),
        short: vec![RECORDED_SHORT],
        text: RECORDED_TEXT.to_vec(),
    }
}

/// An EXIF block being laid: what is laid so far, which bytes are taken,
/// where the next value goes, and the place the note keeps.
struct Block {
    order: Order,
    bytes: Vec<u8>,
    taken: Vec<bool>,
    end: usize,
    note: Range<usize>,
}

impl Block {
    /// `bytes` laid at `at`, over nothing laid before but the same bytes.
    fn put(&mut self, at: usize, bytes: &[u8]) {
        if self.bytes.len() < at + bytes.len() {
            self.bytes.resize(at + bytes.len(), 0);
            self.taken.resize(at + bytes.len(), false);
        }
        for (index, byte) in bytes.iter().enumerate() {
            let place = at + index;
            assert!(
                !self.taken[place] || self.bytes[place] == *byte,
                "the fixture lays two values over byte {place}"
            );
            self.bytes[place] = *byte;
            self.taken[place] = true;
        }
    }

    /// A place for `length` bytes, on a word boundary, past the note if
    /// they would lie over it.
    fn take(&mut self, length: usize) -> usize {
        let mut at = self.end.next_multiple_of(2);
        if at < self.note.end && self.note.start < at + length {
            at = self.note.end.next_multiple_of(2);
        }
        self.end = at + length;
        at
    }

    /// The directory of `fields` laid, its values after its table: where
    /// its table is.
    fn directory(&mut self, fields: &[Field]) -> usize {
        let order = self.order;
        let table = self.take(2 + 12 * fields.len() + 4);
        let mut bytes = order
            .short(u16::try_from(fields.len()).expect("a count"))
            .to_vec();
        for field in fields {
            bytes.extend(order.short(field.tag));
            bytes.extend(order.short(field.kind));
            bytes.extend(order.long(field.count));
            match field.place {
                Some(place) => bytes.extend(order.long(offset(place))),
                None if field.value.len() > 4 => {
                    let at = self.take(field.value.len());
                    self.put(at, &field.value);
                    bytes.extend(order.long(offset(at)));
                }
                None => {
                    let mut inline = field.value.clone();
                    inline.resize(4, 0);
                    bytes.extend(inline);
                }
            }
        }
        bytes.extend([0; 4]);
        self.put(table, &bytes);
        table
    }
}

/// An EXIF block in `order` of `maker`'s note at `note_at` from the TIFF
/// header, IFD0 at `first` -- its description and make laid where there
/// is room around the note -- and the Exif directory with the note and a
/// width.
fn exif_block(maker: Maker, order: Order, note_at: usize, first: usize) -> Vec<u8> {
    let note = maker.note(order, note_at);
    let mut block = Block {
        order,
        bytes: Vec::new(),
        taken: Vec::new(),
        end: first,
        note: note_at..note_at + note.len(),
    };
    block.put(0, order.mark());
    block.put(2, &order.short(42));
    block.put(4, &order.long(offset(first)));
    block.put(note_at, &note);
    let image = block.directory(&[
        Field::text(IMAGE_DESCRIPTION, "A harbour, seen from the pier at dawn"),
        Field::text(MAKE, maker.make()),
        Field::long(order, EXIF_POINTER, 0),
    ]);
    let photo = block.directory(&[
        Field {
            tag: MAKER_NOTE,
            kind: UNDEFINED,
            count: offset(note.len()),
            value: note,
            place: Some(note_at),
        },
        Field::long(order, PIXEL_X_DIMENSION, 4_000),
    ]);
    // The Exif pointer, IFD0's third entry, names the Exif directory.
    let pointer = image + 2 + 12 * 2 + 8;
    block.bytes[pointer..pointer + 4].copy_from_slice(&order.long(offset(photo)));
    block.bytes
}

/// A JPEG of the EXIF block `exif` in one APP1 segment, then one scan of
/// two bytes (ITU-T T.81 annex B; EXIF 3.0 section 4.5.4).
fn jpeg_of_exif(exif: &[u8]) -> Vec<u8> {
    let payload = [b"Exif\0\0".as_slice(), exif].concat();
    let length = u16::try_from(payload.len() + 2).expect("one segment");
    [
        [0xff, 0xd8, 0xff, 0xe1].as_slice(),
        &length.to_be_bytes(),
        &payload,
        &CONTENT[2..],
    ]
    .concat()
}

/// The EXIF block of the JPEG `file`: the payload of its APP1 segment
/// that begins `Exif\0\0`, after those six bytes.
fn exif_of(file: &[u8]) -> &[u8] {
    let mut at = 2;
    loop {
        assert_eq!(file.get(at), Some(&0xff), "a marker at byte {at}");
        let marker = file[at + 1];
        assert_ne!(marker, 0xda, "no EXIF segment before the scan");
        let length = usize::from(u16::from_be_bytes([file[at + 2], file[at + 3]]));
        let payload = &file[at + 4..at + 2 + length];
        if marker == 0xe1
            && let Some(exif) = payload.strip_prefix(b"Exif\0\0")
        {
            return exif;
        }
        at += 2 + length;
    }
}

/// The bytes one element of `kind` takes (TIFF 6.0 section 2; TIFF
/// Technical Note 1 for `IFD`, 13).
fn unit(kind: u16) -> usize {
    match kind {
        SHORT | 8 => 2,
        LONG | 9 | 11 | 13 => 4,
        5 | 10 | 12 => 8,
        _ => 1,
    }
}

/// The entries of the directory at `at` of `bytes`, each its tag, its kind
/// and its value: the entry's own bytes where they hold it, else the bytes
/// at its offset measured from `base`.
fn entries(bytes: &[u8], order: Order, base: usize, at: usize) -> Vec<(u16, u16, Vec<u8>)> {
    let count = usize::from(order.read_short(bytes, at));
    (0..count)
        .map(|index| {
            let entry = at + 2 + 12 * index;
            let tag = order.read_short(bytes, entry);
            let kind = order.read_short(bytes, entry + 2);
            let length = unit(kind) * order.read_long(bytes, entry + 4);
            let start = if length <= 4 {
                entry + 8
            } else {
                base + order.read_long(bytes, entry + 8)
            };
            let value = bytes
                .get(start..start + length)
                .unwrap_or_else(|| panic!("tag {tag:#06x}'s value runs past the bytes"));
            (tag, kind, value.to_vec())
        })
        .collect()
}

/// The value of `tag` among `entries`.
fn value(entries: &[(u16, u16, Vec<u8>)], tag: u16) -> &[u8] {
    entries.iter().find(|(own, _, _)| *own == tag).map_or_else(
        || panic!("no tag {tag:#06x}"),
        |(_, _, value)| value.as_slice(),
    )
}

/// What the TIFF structure `tiff` (an EXIF block, or a TIFF file) says
/// of its note and the entries around it, read by TIFF 6.0 and EXIF 3.0
/// alone.
#[derive(Debug)]
struct Found {
    order: Order,
    /// IFD0's entries.
    image: Vec<(u16, u16, Vec<u8>)>,
    /// The Exif directory's entries.
    photo: Vec<(u16, u16, Vec<u8>)>,
    /// Where the note is, from the TIFF header.
    note_at: usize,
}

impl Found {
    fn of(tiff: &[u8]) -> Self {
        let order = Order::of(&tiff[..2]);
        assert_eq!(order.read_short(tiff, 2), 42, "a TIFF header");
        let image = entries(tiff, order, 0, order.read_long(tiff, 4));
        let photo_at = order.read_long(value(&image, EXIF_POINTER), 0);
        let photo = entries(tiff, order, 0, photo_at);
        let note_at = (0..usize::from(order.read_short(tiff, photo_at)))
            .map(|index| photo_at + 2 + 12 * index)
            .find(|entry| order.read_short(tiff, *entry) == MAKER_NOTE)
            .map(|entry| order.read_long(tiff, entry + 8))
            .expect("a maker note");
        Self {
            order,
            image,
            photo,
            note_at,
        }
    }

    /// The note's bytes.
    fn note(&self) -> &[u8] {
        value(&self.photo, MAKER_NOTE)
    }

    /// The text of `tag` in IFD0, without its closing zero.
    fn text(&self, tag: u16) -> &[u8] {
        value(&self.image, tag)
            .strip_suffix(b"\0")
            .expect("a text closed by a zero")
    }

    /// The width the Exif directory says, of whichever kind it is.
    fn width(&self) -> usize {
        let (_, kind, number) = self
            .photo
            .iter()
            .find(|(tag, _, _)| *tag == PIXEL_X_DIMENSION)
            .expect("a width");
        match *kind {
            SHORT => usize::from(self.order.read_short(number, 0)),
            _ => self.order.read_long(number, 0),
        }
    }
}

/// The record of `file`, every block of it read.
fn read(file: &[u8]) -> Record {
    let record = Record::read(file).expect("a record");
    assert_eq!(record.unreadable(), [], "a block did not read");
    record
}

/// A description of `length` bytes or a few more.
fn description(length: usize) -> String {
    GROWN.repeat(length.div_ceil(GROWN.len()))
}

/// `record` with its description grown to `length` bytes or a few more,
/// written.
fn grown(record: &Record, length: usize) -> Result<Vec<u8>, Error> {
    let edited = edit(
        record,
        &[(
            Property::Description,
            Some(Value::Text(description(length))),
        )],
    )
    .expect("edited");
    edited.written().map(|written| written.bytes)
}

/// The note `maker` laid in `file`, written by the engine into `written`,
/// read back by the maker's layout: its bytes as they were and its
/// recorded values reachable.
fn assert_decodes(maker: Maker, order: Order, file: &[u8], written: &Found, tiff: &[u8]) {
    let before = Found::of(exif_of(file));
    assert_eq!(
        written.note(),
        before.note(),
        "{maker:?} {order:?}: the note's bytes"
    );
    assert_eq!(
        maker.decoded(tiff, written.order, written.note_at),
        recorded(),
        "{maker:?} {order:?}: the note's values by its maker's layout"
    );
    assert_eq!(written.text(MAKE), maker.make().as_bytes());
}

/// Verifies: REQ-METADATA-8, REQ-METADATA-9. Technique: partition, one
/// note of each maker measuring from the TIFF header, in either byte
/// order. Oracle: specification (the makers' published layouts, by
/// `ExifTool`'s maker-note table and Exiv2's maker-note page: each note's
/// offsets resolved from the TIFF header).
#[test]
fn a_note_measured_from_the_header_keeps_its_offset_when_the_block_grows() {
    for maker in Maker::FROM_THE_HEADER {
        for order in [Order::Little, Order::Big] {
            let file = jpeg_of_exif(&exif_block(maker, order, NOTE_AT, 8));
            let record = read(&file);
            let note = record.exif().and_then(Exif::maker_note).expect("a note");
            assert_eq!(note.value, Found::of(exif_of(&file)).note());
            assert_eq!(record.value(Property::MakerNote), Some(Value::Present(1)));
            // Left alone, the file is written as it was read.
            assert_eq!(record.written().expect("written").bytes, file);
            let written = grown(&record, 600).expect("written");
            let tiff = exif_of(&written);
            let found = Found::of(tiff);
            assert!(
                tiff.len() > exif_of(&file).len(),
                "{maker:?}: the block grew"
            );
            assert_eq!(found.text(IMAGE_DESCRIPTION), description(600).as_bytes());
            assert_eq!(
                found.note_at, NOTE_AT,
                "{maker:?} {order:?}: the note moved"
            );
            assert_decodes(maker, order, &file, &found, tiff);
            assert_eq!(found.width(), 4_000);
        }
    }
}

/// Verifies: REQ-METADATA-8, REQ-METADATA-9. Technique: partition, one
/// note of each maker measuring from the note or from its own header, in
/// either byte order. Oracle: specification (the makers' published
/// layouts, by `ExifTool`'s maker-note table and Exiv2's maker-note page:
/// each note's offsets resolved from its own base, wherever it lies).
#[test]
fn a_note_measured_from_itself_moves_with_the_block_and_still_decodes() {
    for maker in Maker::FROM_THE_NOTE {
        for order in [Order::Little, Order::Big] {
            let file = jpeg_of_exif(&exif_block(maker, order, NOTE_AT, 8));
            let record = read(&file);
            assert_eq!(record.value(Property::MakerNote), Some(Value::Present(1)));
            let written = grown(&record, 600).expect("written");
            let tiff = exif_of(&written);
            let found = Found::of(tiff);
            // The class is a note that moved: decoded at its new place, its
            // offsets measured from its own base still resolve.
            assert_ne!(
                found.note_at, NOTE_AT,
                "{maker:?} {order:?}: the note stayed"
            );
            assert_decodes(maker, order, &file, &found, tiff);
        }
    }
}

/// Verifies: REQ-METADATA-8, REQ-METADATA-9. Technique: partition, every
/// maker's note through a transform encoding the content again and one
/// writing a copy. Oracle: specification (the makers' published layouts,
/// by `ExifTool`'s maker-note table and Exiv2's maker-note page).
#[test]
fn a_transform_carries_every_note_where_its_offsets_resolve() {
    let makers = Maker::FROM_THE_HEADER
        .into_iter()
        .chain(Maker::FROM_THE_NOTE);
    for maker in makers {
        let file = jpeg_of_exif(&exif_block(maker, Order::Big, NOTE_AT, 8));
        let record = read(&file);
        for changes in [[Change::Encoded].as_slice(), &[Change::Copied]] {
            let transformed = transform(
                &record,
                changes,
                Content {
                    bytes: &CONTENT,
                    width: 300,
                    height: 400,
                },
            )
            .expect("transformed");
            let written = transformed.written().expect("written").bytes;
            let tiff = exif_of(&written);
            let found = Found::of(tiff);
            // The width is corrected: the block was written anew.
            assert_eq!(found.width(), 300, "{maker:?} {changes:?}");
            if Maker::FROM_THE_HEADER.contains(&maker) {
                assert_eq!(
                    found.note_at, NOTE_AT,
                    "{maker:?} {changes:?}: the note moved"
                );
            }
            assert_decodes(maker, Order::Big, &file, &found, tiff);
        }
    }
}

/// A TIFF of one strip of four bytes, little-endian (TIFF 6.0 section
/// 2): the content of a transform into a TIFF.
fn plate() -> Vec<u8> {
    let mut file = b"II*\0\x08\0\0\0\x04\0".to_vec();
    for (tag, kind, number) in [
        (0x0100_u16, SHORT, 1_u32),
        (0x0101, SHORT, 1),
        (0x0111, LONG, 62),
        (0x0117, LONG, 4),
    ] {
        file.extend_from_slice(&tag.to_le_bytes());
        file.extend_from_slice(&kind.to_le_bytes());
        file.extend_from_slice(&1_u32.to_le_bytes());
        file.extend_from_slice(&number.to_le_bytes());
    }
    file.extend_from_slice(&[0, 0, 0, 0]);
    file.extend_from_slice(b"PIXL");
    file
}

/// Verifies: REQ-METADATA-8, REQ-METADATA-9. Technique: partition, every
/// maker's note carried from a JPEG into a TIFF of the same byte order.
/// Oracle: specification (the makers' published layouts, by `ExifTool`'s
/// maker-note table and Exiv2's maker-note page: a TIFF's offsets are
/// measured from the file's first byte, its header).
#[test]
fn a_note_carried_into_a_tiff_resolves_from_the_tiff_s_header() {
    let content = plate();
    let makers = Maker::FROM_THE_HEADER
        .into_iter()
        .chain(Maker::FROM_THE_NOTE);
    for maker in makers {
        let file = jpeg_of_exif(&exif_block(maker, Order::Little, NOTE_AT, 8));
        let transformed = transform(
            &read(&file),
            &[Change::Encoded],
            Content {
                bytes: &content,
                width: 1,
                height: 1,
            },
        )
        .expect("transformed");
        let written = transformed.written().expect("written").bytes;
        let found = Found::of(&written);
        if Maker::FROM_THE_HEADER.contains(&maker) {
            assert_eq!(found.note_at, NOTE_AT, "{maker:?}: the note moved");
        }
        let before = Found::of(exif_of(&file));
        assert_eq!(found.note(), before.note(), "{maker:?}: the note's bytes");
        assert_eq!(
            maker.decoded(&written, found.order, found.note_at),
            recorded(),
            "{maker:?}: the note's values by its maker's layout"
        );
    }
}

/// Verifies: REQ-METADATA-8. Technique: boundary, a note measured from
/// the header at the byte before the header's end, at its end and past
/// it. Oracle: specification (TIFF 6.0 section 2: the header's eight
/// bytes; Canon's published layout, by `ExifTool`'s maker-note table and
/// Exiv2's maker-note page).
#[test]
fn a_note_over_the_header_is_refused_by_name_and_one_past_it_kept() {
    for (note_at, kept) in [(7, false), (8, true), (9, true)] {
        // IFD0 at 256, after the note; the header's last byte, the low
        // byte of 256, is the note's first, the high byte of its count.
        let file = jpeg_of_exif(&exif_block(Maker::Canon, Order::Big, note_at, 256));
        let record = read(&file);
        assert_eq!(
            Maker::Canon.decoded(exif_of(&file), Order::Big, note_at),
            recorded()
        );
        assert_eq!(record.written().expect("written").bytes, file);
        let written = grown(&record, 600);
        if kept {
            let written = written.expect("written");
            let tiff = exif_of(&written);
            let found = Found::of(tiff);
            assert_eq!(found.note_at, note_at);
            assert_decodes(Maker::Canon, Order::Big, &file, &found, tiff);
        } else {
            assert!(
                matches!(
                    written,
                    Err(Error::Exif(atomos_metadata::exif::Error::Structure(
                        atomos_metadata::tiff::Error::Unplaceable(MAKER_NOTE)
                    )))
                ),
                "{note_at}: {written:?}"
            );
        }
    }
}

/// Verifies: REQ-METADATA-8, REQ-METADATA-9. Technique: partition, every
/// maker's note carried from a big-endian JPEG into a little-endian TIFF.
/// Oracle: specification (the published layouts: a note measured from the
/// header follows the structure's byte order and has no mark of its own,
/// so it cannot be turned; one measured from itself carries its own).
#[test]
fn a_note_into_a_tiff_of_the_other_order_is_carried_only_with_its_own_mark() {
    let content = plate();
    let makers = Maker::FROM_THE_HEADER
        .into_iter()
        .chain(Maker::FROM_THE_NOTE);
    for maker in makers {
        let file = jpeg_of_exif(&exif_block(maker, Order::Big, NOTE_AT, 8));
        let transformed = transform(
            &read(&file),
            &[Change::Encoded],
            Content {
                bytes: &content,
                width: 1,
                height: 1,
            },
        )
        .expect("transformed");
        let note = transformed.exif().and_then(Exif::maker_note);
        let named = transformed
            .not_carried()
            .contains(&Form::Exif(Ifd::Photo, MAKER_NOTE));
        if Maker::FROM_THE_HEADER.contains(&maker) {
            assert!(note.is_none(), "{maker:?}: carried unreadable");
            assert!(named, "{maker:?}: left out unnamed");
        } else {
            let written = transformed.written().expect("written").bytes;
            let found = Found::of(&written);
            let before = Found::of(exif_of(&file));
            assert_eq!(found.note(), before.note(), "{maker:?}: the note's bytes");
            assert!(!named, "{maker:?}");
        }
    }
}

/// Verifies: REQ-METADATA-8. Technique: boundary, a pinned note that
/// leaves no room in one APP1 segment for a block that would fit with the
/// note free. Oracle: specification (REQ-METADATA-8: the write is refused
/// naming the maker note).
#[test]
fn a_pinned_note_that_leaves_no_room_is_refused_by_name() {
    let note_at = 20_000;
    let order = Order::Big;
    let mut block = exif_block(Maker::Canon, order, note_at, 8);
    // The note padded to 20,000 bytes: its count, the Exif directory's
    // first entry's, grown, and zeros after its values.
    let image = entries(&block, order, 0, order.read_long(&block, 4));
    let photo = order.read_long(value(&image, EXIF_POINTER), 0);
    block[photo + 6..photo + 10].copy_from_slice(&order.long(20_000));
    block.resize(note_at + 20_000, 0);
    let file = jpeg_of_exif(&block);
    let record = Record::read(&file).expect("a record");
    let written = grown(&record, 30_000);
    assert!(
        matches!(
            written,
            Err(Error::Exif(atomos_metadata::exif::Error::Structure(
                atomos_metadata::tiff::Error::Unplaceable(MAKER_NOTE)
            )))
        ),
        "{:?}",
        written.as_ref().map(Vec::len)
    );
    // A block too large however the note lies is refused by its size.
    let too_large = grown(&record, 60_000);
    assert!(
        matches!(too_large, Err(Error::Container(_))),
        "{:?}",
        too_large.as_ref().map(Vec::len)
    );
}
