// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-METADATA-2, REQ-METADATA-16, REQ-METADATA-17, REQ-METADATA-18, REQ-METADATA-20. Technique: fuzz. Oracle: invariant.
//! A file's metadata changed and written by `atomos-metadata`'s engine,
//! for a JPEG, a PNG or a TIFF anyone may have made (section 7: every
//! parser boundary). The input is a choice, a script and the file: its
//! first byte chooses the operation -- an edit, a strip of the classes its
//! bits above the lowest two name, or a transform -- its second byte is
//! the script's length, the script names the changes (an edit's
//! properties and values within each one's shape, a transform's changes
//! and size), and the rest is the file.
//!
//! Every operation and every write ends in a record or a refusal, never
//! in a panic; the file written reads; and every content region (a JPEG's
//! frame and scans, a PNG's critical chunks, a TIFF's strips and tiles) is
//! written byte for byte. After an edit, the inverse delta rebuilds the
//! file read; each property changed reads as its last change set it, or
//! not at all once taken out; and every other property reads as before --
//! where IIM was read before XMP, the values read are written into XMP
//! (MWG 2.0, 4.1.2), so the values read stay too. After a strip, the
//! inverse delta rebuilds the file read; no form of a class stripped is
//! held, nor any carrier nobody read but media after the picture and a
//! profile; and no byte of a form stripped -- a text of four bytes or more,
//! an entry's value -- is anywhere in the file written, unless the bytes
//! the strip keeps hold it too: the content, a property not stripped, the
//! framing and the standards' own names, the regions kept taken together
//! where they adjoin, with each other segment's marker and length and
//! each other chunk's length, type and checksum -- looked for in the
//! thumbnails as well, each of which the strip keeps as a record of its
//! own stripped, XMP's decoded from base64. After a transform, the
//! dimensions are the content's, a turned picture is upright, converted
//! colours have no colour space but the profile, the instance is new, and
//! every other property reads as before, unless the record names it as
//! not carried.
//!
//! Its regression cases (metadatastripped, 2026-12-29): an IIM text with a
//! control character, which MWG's reconciling wrote into XMP as a packet
//! that did not read; an EXIF entry of a kind no standard defines, whose
//! count a strip kept, spelling a place; a thumbnail in EXIF, in
//! Photoshop's resources and in XMP that holds a place of its own; and two
//! the oracle once took for a place stripped: a thumbnail resource
//! copying the IIM a strip keeps, and a title across two adjoining scans.
//! From the block's review: a TIFF's preview JPEG of
//! `JPEGInterchangeFormat` and a TIFF page's JPEG strip that hold a place,
//! each stripped as a record of its own or left out with its directory (in
//! a TIFF, a piece that is a JPEG is looked into as a thumbnail is, and
//! after a strip its directory's content may be written anew or left
//! out); TIFF/EP's capture time in IFD0, kept by a strip of another class
//! and taken out by one of its own; an uncompressed thumbnail's strip; and
//! one the oracle once took for content lost: a JPEG of
//! `JPEGInterchangeFormat` that does not read, left out with its directory.
//!
//! Checksums: the CRC-32 of each PNG chunk, recomputed by `framed`:
//! after a PNG's signature, each chunk the bytes hold -- its length, its
//! type and as much of its data as there is -- is framed again by
//! `atomos-png`, so that the fuzzer's changes reach the engine and not
//! only the framing's check.

use std::ptr;

use atomos_metadata::container::{Format, Part, Role, jpeg, png};
use atomos_metadata::exif::{self, Ifd};
use atomos_metadata::iptc::resources;
use atomos_metadata::semantic::{
    Altitude, Angle, Class, Clock, Form, Moment, Position, Property, Value,
};
use atomos_metadata::tiff::{self, Directory};
use atomos_metadata::{Change, Content, Record, edit, strip, transform, xmp};

/// The letters an edit's texts are made of: ASCII, and the Latin-1 and
/// wider letters that the forms each encode their own way.
const LETTERS: &str =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -.\u{e4}\u{df}\u{142}\u{20ac}";

/// The longest text an edit writes, in bytes, where IIM allows no fewer.
const LONGEST_TEXT: usize = 32;

/// The widest latitude, longitude and altitude, in whole degrees and
/// millimetres, that every form of a place holds.
const LATITUDE: u64 = 90;
const LONGITUDE: u64 = 180;
const ALTITUDE: u64 = 4_294_967_295;

/// Every change a transform corrects for, each one bit of the script.
const CHANGES: [Change; 6] = [
    Change::Resized,
    Change::Turned,
    Change::Cropped,
    Change::Converted,
    Change::Encoded,
    Change::Copied,
];

/// A TIFF's IFD0 tags that carry its XMP packet, its IIM stream and
/// Photoshop's resources (XMP Part 3, 1.1.6; TIFF/EP).
const TIFF_XMP: u16 = 700;
const TIFF_CARRIERS: [u16; 3] = [TIFF_XMP, 33_723, 34_377];

/// The names the standards frame blocks with, which a file written holds
/// whatever was stripped.
const LITERALS: [&[u8]; 11] = [
    jpeg::EXIF,
    jpeg::XMP,
    jpeg::EXTENDED_XMP,
    jpeg::ICC,
    jpeg::MULTI_PICTURE,
    jpeg::RESOURCES,
    png::XMP_KEYWORD,
    &resources::PHOTOSHOP,
    b"eXIf",
    b"iTXt",
    b"tEXt",
];

/// How deep further images inside further images are followed.
const DEEPEST: usize = 4;

/// The bytes the changes are read from, one at a time: zero once they are
/// spent, so that every input names its changes.
struct Script<'a>(&'a [u8]);

impl Script<'_> {
    /// The next byte.
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    /// A number below `bound` of the next `count` bytes, at most eight,
    /// the least significant first.
    fn below(&mut self, count: usize, bound: u64) -> u64 {
        let mut number = 0_u64;
        for place in 0..count.min(8) {
            number |= u64::from(self.byte()) << (8 * place);
        }
        number % bound
    }
}

/// The classes the bits of `choice` above its lowest two name.
fn classes(choice: u8) -> Vec<Class> {
    Class::ALL
        .into_iter()
        .enumerate()
        .filter(|(place, _)| choice >> (place + 2) & 1 == 1)
        .map(|(_, class)| class)
        .collect()
}

/// The longest text `property` is given: what IIM holds of it, where it
/// has an IIM form.
fn longest(property: Property) -> usize {
    property
        .forms()
        .iter()
        .filter_map(|form| match form {
            Form::Iim(tag) => tag.maximum(),
            _ => None,
        })
        .fold(LONGEST_TEXT, usize::min)
}

/// A text of at most `longest` bytes, neither blank nor with blanks
/// around it, which every form reads back as written.
fn text(script: &mut Script<'_>, longest: usize) -> String {
    let letters: Vec<char> = LETTERS.chars().collect();
    let mut text = String::new();
    for _ in 0..=script.byte() % 24 {
        let letter = letters[usize::from(script.byte()) % letters.len()];
        if text.len() + letter.len_utf8() > longest {
            break;
        }
        text.push(letter);
    }
    match text.trim() {
        "" => "x".to_owned(),
        trimmed => trimmed.to_owned(),
    }
}

/// A number below `bound`, at most 2^32, of the script's next four bytes:
/// a part of an EXIF RATIONAL.
fn rational_part(script: &mut Script<'_>, bound: u64) -> i64 {
    i64::try_from(script.below(4, bound)).unwrap_or_default()
}

/// An angle of at most `limit` whole degrees to the side `positive` or
/// `negative` names, as EXIF holds it and the engine reads it: whole
/// degrees, whole minutes and seconds in units of 10^-7, which hold every
/// nanodegree.
fn angle(script: &mut Script<'_>, [positive, negative]: [&str; 2], limit: u64) -> Angle {
    let reference = if script.byte() & 1 == 1 {
        negative
    } else {
        positive
    };
    let degrees = rational_part(script, limit + 1);
    let (minutes, seconds) = if degrees.unsigned_abs() == limit {
        (0, 0)
    } else {
        (
            rational_part(script, 60),
            rational_part(script, 600_000_000),
        )
    };
    Angle::from_exif(
        reference,
        &[(degrees, 1), (minutes, 1), (seconds, 10_000_000)],
    )
    .expect("an angle within its bound")
}

/// An altitude of at most [`ALTITUDE`] millimetres either way, as EXIF
/// holds it and the engine reads it.
fn altitude(script: &mut Script<'_>) -> Altitude {
    let reference = script.byte() & 1;
    Altitude::from_exif(reference, (rational_part(script, ALTITUDE + 1), 1000))
        .expect("an altitude within its bound")
}

/// A moment to the second with its offset from UTC, which EXIF, XMP and
/// IIM each hold whole.
fn moment(script: &mut Script<'_>) -> Moment {
    let year = u16::try_from(script.below(2, 9999)).map_or(1, |year| year + 1);
    Moment {
        year,
        month: Some(script.byte() % 12 + 1),
        day: Some(script.byte() % 28 + 1),
        clock: Some(Clock {
            hour: script.byte() % 24,
            minute: script.byte() % 60,
            second: Some(script.byte() % 60),
            fraction: None,
        }),
        offset: i16::try_from(script.below(2, 2879))
            .ok()
            .map(|offset| offset - 1439),
    }
}

/// A place, with its altitude or without.
fn position(script: &mut Script<'_>) -> Position {
    Position {
        latitude: angle(script, ["N", "S"], LATITUDE),
        longitude: angle(script, ["E", "W"], LONGITUDE),
        altitude: (script.byte() & 1 == 1).then(|| altitude(script)),
    }
}

/// A value of `property`'s shape.
fn value(property: Property, script: &mut Script<'_>) -> Value {
    match property {
        Property::Rating => {
            Value::Rating(i8::try_from(script.byte() % 7).map_or(0, |rating| rating - 1))
        }
        Property::Orientation => Value::Number(u32::from(script.byte() % 8) + 1),
        Property::CaptureTime => Value::Moment(moment(script)),
        Property::Position => Value::Position(position(script)),
        Property::Keywords | Property::Creator => {
            let mut texts: Vec<String> = Vec::new();
            for _ in 0..=script.byte() % 3 {
                let each = text(script, longest(property));
                if !texts.contains(&each) {
                    texts.push(each);
                }
            }
            Value::Texts(texts)
        }
        _ => Value::Text(text(script, longest(property))),
    }
}

/// An edit's changes: one to eight, each an editable property given a
/// value or taken out; a property changed twice reads as its last change.
fn edits(script: &mut Script<'_>) -> Vec<(Property, Option<Value>)> {
    let editable: Vec<Property> = Property::ALL
        .into_iter()
        .filter(|property| property.is_editable())
        .collect();
    (0..=script.byte() % 8)
        .map(|_| {
            let selector = script.byte();
            let property = editable[usize::from(selector & 0x0f) % editable.len()];
            let value = (selector & 0x10 == 0).then(|| value(property, script));
            (property, value)
        })
        .collect()
}

/// A transform's changes, each a bit of one byte.
fn changes(script: &mut Script<'_>) -> Vec<Change> {
    let bits = script.byte();
    CHANGES
        .into_iter()
        .enumerate()
        .filter(|(place, _)| bits >> place & 1 == 1)
        .map(|(_, change)| change)
        .collect()
}

/// Whether `property` shows the content, which a strip keeps.
fn shows_the_content(property: Property) -> bool {
    matches!(property, Property::Orientation | Property::ColourSpace)
}

/// Whether `haystack` holds `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The bytes as they are, or, after a PNG's signature, as chunks each
/// framed again with its length and CRC-32.
fn framed(data: &[u8]) -> Vec<u8> {
    let Some(chunks) = data.strip_prefix(atomos_png::SIGNATURE.as_slice()) else {
        return data.to_vec();
    };
    let mut file = atomos_png::SIGNATURE.to_vec();
    let mut at = 0;
    while let Some(header) = chunks.get(at..at + 8) {
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let kind = [header[4], header[5], header[6], header[7]];
        let start = at + 8;
        let end = usize::try_from(length)
            .map_or(chunks.len(), |length| start.saturating_add(length))
            .min(chunks.len());
        let Some(chunk) = atomos_png::framed(kind, &chunks[start..end]) else {
            break;
        };
        file.extend(chunk);
        at = end + 4;
    }
    file
}

/// The bytes of `record`'s content regions in `bytes`, in order.
fn content<'a>(bytes: &'a [u8], record: &Record) -> Vec<&'a [u8]> {
    record
        .layout()
        .regions
        .iter()
        .filter(|region| region.part.role() == Role::Content)
        .map(|region| &bytes[region.range.clone()])
        .collect()
}

/// Whether `bytes` begin as a JPEG.
fn is_jpeg(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xff, 0xd8])
}

/// Every directory of `record`'s structure, below one another.
fn directories(record: &Record) -> Vec<&Directory> {
    let mut found = Vec::new();
    let mut pending: Vec<&Directory> = record
        .exif()
        .map(|exif| exif.structure().chain.iter().collect())
        .unwrap_or_default();
    while let Some(directory) = pending.pop() {
        found.push(directory);
        for pointer in &directory.pointers {
            pending.extend(&pointer.directories);
        }
    }
    found
}

/// TIFF's `JPEGInterchangeFormat` (TIFF 6.0, section 22): the tag of the
/// offset of a JPEG.
const JPEG_INTERCHANGE: u16 = 0x0201;

/// The pieces in `file` of each directory of a TIFF's `record` that holds
/// a JPEG -- one of `JPEGInterchangeFormat`, whatever its bytes, or a strip
/// or a tile that is one -- which a strip strips as a record of its own,
/// or leaves out with its directory where it does not read or holds
/// metadata.
fn jpeg_directories(file: &[u8], record: &Record) -> Vec<std::ops::Range<usize>> {
    directories(record)
        .into_iter()
        .filter(|directory| {
            directory.pieces.iter().any(|pieces| {
                pieces.offsets == JPEG_INTERCHANGE
                    || pieces
                        .ranges
                        .iter()
                        .any(|range| file.get(range.clone()).is_some_and(is_jpeg))
            })
        })
        .flat_map(|directory| directory.pieces.iter().flat_map(|pieces| &pieces.ranges))
        .cloned()
        .collect()
}

/// Every content region of `file` is in `written` byte for byte: in the
/// same order in a JPEG and a PNG; in a TIFF, whose writer lays each strip
/// and tile anew where it was laid over another, each region within a
/// strip or tile written, and each of those within `file` -- but, after a
/// strip, a directory's that holds a JPEG, which the strip strips as a
/// record of its own or leaves out ([`jpeg_directories`]).
fn content_kept(file: &[u8], record: &Record, written: &[u8], again: &Record, stripped: bool) {
    let after = content(written, again);
    if record.format() == Format::Tiff {
        let jpegs = if stripped {
            jpeg_directories(file, record)
        } else {
            Vec::new()
        };
        for region in &record.layout().regions {
            let range = region.range.clone();
            let rewritten = jpegs
                .iter()
                .any(|piece| piece.start < range.end && range.start < piece.end);
            assert!(
                region.part.role() != Role::Content
                    || rewritten
                    || after
                        .iter()
                        .any(|piece| contains(piece, &file[range.clone()])),
                "every content region is written byte for byte"
            );
        }
        for piece in &after {
            assert!(
                (stripped && is_jpeg(piece)) || contains(file, piece),
                "no content is written that the file did not hold"
            );
        }
    } else {
        assert_eq!(
            content(file, record),
            after,
            "every content region is written byte for byte"
        );
    }
}

/// The bytes of a JPEG's or a PNG's framing and content alone, as an
/// encoder writes them; a TIFF's structure is its content's, so a TIFF
/// whole.
fn bare(file: &[u8], record: &Record) -> Vec<u8> {
    if record.format() == Format::Tiff {
        return file.to_vec();
    }
    record
        .layout()
        .regions
        .iter()
        .filter(|region| region.part.role() == Role::Content || region.part == Part::Framing)
        .flat_map(|region| file[region.range.clone()].iter().copied())
        .collect()
}

/// `changed` written: its inverse delta rebuilds `file`, the bytes read
/// again, every content region kept. None where the write is refused by
/// name: a block grown past its framing, a maker note that cannot keep its
/// place.
fn written_again(
    file: &[u8],
    record: &Record,
    changed: &Record,
    stripped: bool,
) -> Option<(Vec<u8>, Record)> {
    let written = changed.written().ok()?;
    assert_eq!(
        written.inverse.applied(&written.bytes).as_deref(),
        Ok(file),
        "the inverse delta rebuilds the file read"
    );
    let again = Record::read(&written.bytes).expect("a file written reads");
    content_kept(file, record, &written.bytes, &again, stripped);
    Some((written.bytes, again))
}

/// Whether a block of `record` that does not read stands where an edit
/// would write: an EXIF or XMP block, which is carried as it is and never
/// doubled, so that a value for it is written nowhere.
fn blocked(record: &Record) -> bool {
    let unread = |part: Part| record.unreadable().iter().any(|block| block.part == part);
    (record.exif().is_none() && unread(Part::Exif)) || (record.xmp().is_none() && unread(Part::Xmp))
}

/// An edit of `record`: each property changed reads as its last change
/// set it, every other one as before.
fn edited(file: &[u8], record: &Record, changes: &[(Property, Option<Value>)]) {
    let Ok(changed) = edit(record, changes) else {
        return;
    };
    let Some((_, again)) = written_again(file, record, &changed, false) else {
        return;
    };
    let blocked = blocked(record);
    for property in Property::ALL {
        let read = again.value(property);
        match changes
            .iter()
            .rev()
            .find(|(changed, _)| *changed == property)
        {
            Some((_, None)) => assert_eq!(read, None, "{}: taken out", property.word()),
            Some((_, Some(value))) if !blocked => {
                assert_eq!(
                    read.as_ref(),
                    Some(value),
                    "{}: the change is present",
                    property.word()
                );
            }
            Some(_) => {}
            None => assert_eq!(
                read,
                record.value(property),
                "{}: the rest is as it was",
                property.word()
            ),
        }
    }
}

/// Every form of every property of `classes` a strip takes out, its
/// companions with it.
fn stripped_forms(classes: &[Class]) -> Vec<Form> {
    Property::ALL
        .into_iter()
        .filter(|property| classes.contains(&property.class()) && !shows_the_content(*property))
        .flat_map(|property| {
            property
                .forms()
                .iter()
                .chain(property.companions())
                .copied()
        })
        .collect()
}

/// Whether the entry `tag` of `ifd` is a form among `forms`: IFD0's is the
/// Exif directory's too where TIFF/EP places it there. A TIFF's second
/// directory is its next page, no thumbnail.
fn exif_stripped(forms: &[Form], format: Format, ifd: Ifd, tag: u16) -> bool {
    forms.iter().any(|form| match *form {
        Form::Exif(each, number) => {
            number == tag
                && (each == ifd
                    || (each == Ifd::Photo && ifd == Ifd::Image && exif::TIFF_EP.contains(&tag)))
        }
        Form::Windows(number) => ifd == Ifd::Image && number == tag,
        Form::Directory(each) => each == ifd && !(ifd == Ifd::Thumbnail && format == Format::Tiff),
        _ => false,
    })
}

/// Whether the top-level XMP property `local` of `namespace` is a form
/// among `forms`.
fn xmp_stripped(forms: &[Form], namespace: &str, local: &str) -> bool {
    forms.iter().any(|form| match *form {
        Form::Xmp(each, name) => each == namespace && name == local,
        Form::XmpPrefix(each, prefix) => each == namespace && local.starts_with(prefix),
        _ => false,
    })
}

/// Whether some property's text form has the keyword `keyword`, and that
/// form is not among `forms`.
fn kept_keyword(forms: &[Form], keyword: &[u8]) -> bool {
    let named = |form: &Form| matches!(form, Form::Text(word) if word.as_bytes() == keyword);
    Property::ALL
        .iter()
        .any(|property| property.forms().iter().any(named))
        && !forms.iter().any(named)
}

/// A PNG text chunk's keyword and text: before its first zero, and after
/// its last.
fn keyword_and_text(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let first = data.iter().position(|byte| *byte == 0)?;
    let last = data.iter().rposition(|byte| *byte == 0)?;
    Some((&data[..first], &data[last + 1..]))
}

/// Every text an XMP property holds, its fields', items' and qualifiers'.
fn strings(property: &xmp::Property, into: &mut Vec<Vec<u8>>) {
    let mut pending: Vec<(&xmp::Value, &[xmp::Property])> =
        vec![(&property.value, property.qualifiers.as_slice())];
    while let Some((value, qualifiers)) = pending.pop() {
        for qualifier in qualifiers {
            pending.push((&qualifier.value, qualifier.qualifiers.as_slice()));
        }
        match value {
            xmp::Value::Simple(text) | xmp::Value::Resource(text) => {
                into.push(text.as_bytes().to_vec());
            }
            xmp::Value::Structure(fields) => {
                for field in fields {
                    pending.push((&field.value, field.qualifiers.as_slice()));
                }
            }
            xmp::Value::Array(array) => {
                for item in &array.items {
                    pending.push((&item.value, item.qualifiers.as_slice()));
                }
            }
        }
    }
}

/// The further images a JPEG's Multi-Picture index names in `bytes`.
fn further(bytes: &[u8], record: &Record) -> Vec<std::ops::Range<usize>> {
    let Some(index) = record.layout().all(Part::MultiPicture).next() else {
        return Vec::new();
    };
    let mut pictures = jpeg::further_pictures(bytes, index.range.clone()).unwrap_or_default();
    pictures.sort_by_key(|picture| (picture.start, picture.end));
    pictures
}

/// Whether `block` is a thumbnail resource, a form of the thumbnails.
fn is_thumbnail(block: &resources::Block) -> bool {
    Property::Thumbnails
        .forms()
        .contains(&Form::Resource(block.id))
}

/// The thumbnails `record`, read from `file`, holds that hold a picture
/// of their own, which a strip that leaves them strips as records of their
/// own: EXIF's JPEG of IFD1 but in a TIFF, whose IFD1 is its next page; a
/// TIFF's every piece that is a JPEG, which a strip strips as a record of
/// its own or leaves out; the JPEGs of Photoshop's thumbnail resources, and
/// XMP's images, decoded.
fn thumbnails(file: &[u8], record: &Record) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    if record.format() == Format::Tiff {
        found.extend(
            directories(record)
                .into_iter()
                .flat_map(|directory| &directory.pieces)
                .flat_map(|pieces| &pieces.ranges)
                .filter_map(|range| file.get(range.clone()))
                .filter(|bytes| is_jpeg(bytes))
                .map(<[u8]>::to_vec),
        );
    } else {
        found.extend(
            record
                .exif()
                .and_then(|exif| exif.thumbnail())
                .map(<[u8]>::to_vec),
        );
    }
    if let Some(section) = record.resources() {
        found.extend(
            section
                .blocks
                .iter()
                .filter(|block| is_thumbnail(block))
                .filter_map(|block| resources::thumbnail(&block.data))
                .map(<[u8]>::to_vec),
        );
    }
    if let Some(packet) = record.xmp() {
        found.extend(packet.thumbnails().into_iter().filter_map(decoded));
    }
    found
}

/// The bytes of an XMP thumbnail's image, where it decodes.
fn decoded(image: xmp::Thumbnail<'_>) -> Option<Vec<u8>> {
    match image {
        xmp::Thumbnail::Decoded(bytes) => Some(bytes),
        xmp::Thumbnail::Undecoded(_) => None,
    }
}

/// How many byte values `bytes` holds.
fn distinct(bytes: &[u8]) -> usize {
    let mut seen = [false; 256];
    for byte in bytes {
        seen[usize::from(*byte)] = true;
    }
    seen.iter().filter(|seen| **seen).count()
}

/// Whether `bytes` are a text that tells a value: four bytes or more, of
/// no control character, not one byte repeated.
fn telling_text(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes.iter().all(|byte| *byte >= 0x20 && *byte != 0x7f)
        && distinct(bytes) >= 2
}

/// What of `source` is looked for after a strip: its bytes, where they
/// tell a value -- as a text, or as eight bytes or more of four values or
/// more -- and each text between its zeros, trimmed.
fn pieces(source: &[u8]) -> Vec<Vec<u8>> {
    let end = source
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    let whole = &source[..end];
    let mut found = Vec::new();
    if telling_text(whole) || (whole.len() >= 8 && distinct(whole) >= 4) {
        found.push(whole.to_vec());
    }
    for piece in whole.split(|byte| *byte == 0) {
        let piece = piece.trim_ascii();
        if piece != whole && telling_text(piece) {
            found.push(piece.to_vec());
        }
    }
    found
}

/// The bytes of every form of `forms` that `record`, read from `file`,
/// holds, and of its further images': the values read of each property
/// (in UTF-8, ISO 8859-1 and UTF-16), and each EXIF entry's, XMP
/// property's, IIM dataset's, resource's, PNG text's and comment's own.
fn needles(
    file: &[u8],
    record: &Record,
    classes: &[Class],
    forms: &[Form],
    depth: usize,
) -> Vec<Vec<u8>> {
    let mut sources: Vec<Vec<u8>> = Vec::new();
    for (property, _) in record.held(classes).properties {
        let texts = match record.value(property) {
            Some(Value::Text(text)) => vec![text],
            Some(Value::Texts(texts)) => texts,
            _ => Vec::new(),
        };
        for text in texts {
            let latin: Option<Vec<u8>> = text
                .chars()
                .map(|character| u8::try_from(u32::from(character)).ok())
                .collect();
            sources.extend(latin);
            sources.push(text.encode_utf16().flat_map(u16::to_le_bytes).collect());
            sources.push(text.into_bytes());
        }
    }
    let format = record.format();
    if let Some(exif) = record.exif() {
        for ifd in Ifd::ALL {
            for entry in exif
                .directory(ifd)
                .map_or(&[][..], |directory| directory.entries.as_slice())
            {
                if exif_stripped(forms, format, ifd, entry.tag) {
                    sources.push(entry.value.clone());
                }
            }
        }
        if format != Format::Tiff && forms.contains(&Form::Directory(Ifd::Thumbnail)) {
            sources.extend(exif.thumbnail().map(<[u8]>::to_vec));
        }
    }
    if let Some(packet) = record.xmp() {
        for property in &packet.properties {
            if xmp_stripped(forms, &property.name.namespace, &property.name.local) {
                strings(property, &mut sources);
            }
        }
    }
    if let Some(iim) = record.iim() {
        for dataset in &iim.datasets {
            if forms.contains(&Form::Iim(dataset.tag)) {
                sources.push(dataset.value.clone());
            }
        }
    }
    if let Some(section) = record.resources() {
        for block in &section.blocks {
            if forms.contains(&Form::Resource(block.id)) {
                sources.push(block.data.clone());
            }
        }
    }
    for region in &record.layout().regions {
        match region.part {
            Part::Text => {
                if let Some((keyword, text)) = keyword_and_text(png::data(file, region))
                    && forms
                        .iter()
                        .any(|form| matches!(form, Form::Text(word) if word.as_bytes() == keyword))
                {
                    sources.push(text.to_vec());
                }
            }
            Part::Comment if forms.contains(&Form::Part(Part::Comment)) => {
                sources.push(jpeg::payload(file, region).to_vec());
            }
            _ => {}
        }
    }
    let mut found: Vec<Vec<u8>> = sources.iter().flat_map(|source| pieces(source)).collect();
    if depth < DEEPEST {
        for picture in further(file, record) {
            if let Ok(image) = Record::read(&file[picture.clone()]) {
                found.extend(needles(&file[picture], &image, classes, forms, depth + 1));
            }
        }
        for thumbnail in thumbnails(file, record) {
            if let Ok(image) = Record::read(&thumbnail) {
                found.extend(needles(&thumbnail, &image, classes, forms, depth + 1));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// What the file `bytes`, read as `record` after a strip of `forms`, holds
/// that the strip keeps: its content, framing, profile, index of further
/// images, and comments and texts not stripped -- no proof, which a strip
/// breaks; the values of every
/// EXIF entry, IIM dataset and resource not stripped; its XMP packet,
/// whose names and values not stripped the strip writes anew; and the
/// media after the picture, each further image's of the same.
fn explaining(bytes: &[u8], record: &Record, forms: &[Form], depth: usize) -> Vec<Vec<u8>> {
    let mut found: Vec<Vec<u8>> = Vec::new();
    let format = record.format();
    // The regions kept, and the marker and length of each other JPEG
    // segment and the length, type and checksum of each other PNG chunk --
    // the framing a writer gives a block -- taken together where they
    // adjoin: a value may lie across them.
    let mut kept_ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for region in &record.layout().regions {
        // A TIFF's piece that is a JPEG the strip wrote as a record of its
        // own keeps what that record keeps.
        if format == Format::Tiff
            && region.part == Part::Content
            && is_jpeg(&bytes[region.range.clone()])
        {
            found.extend(explaining_thumbnail(
                &bytes[region.range.clone()],
                forms,
                depth,
            ));
            continue;
        }
        let kept = match region.part {
            Part::Content
            | Part::Framing
            | Part::Icc
            | Part::MultiPicture
            | Part::Xmp
            | Part::ExtendedXmp => true,
            Part::Comment => !forms.contains(&Form::Part(region.part)),
            Part::Text => keyword_and_text(png::data(bytes, region))
                .is_some_and(|(keyword, _)| kept_keyword(forms, keyword)),
            _ => false,
        };
        let range = region.range.clone();
        let framing = match format {
            _ if kept => vec![range],
            Format::Jpeg if bytes.get(range.start) == Some(&0xff) => {
                vec![range.start..range.end.min(range.start + 4)]
            }
            Format::Png => vec![
                range.start..range.end.min(range.start + 8),
                range.end.saturating_sub(4).max(range.start)..range.end,
            ],
            _ => Vec::new(),
        };
        for piece in framing {
            match kept_ranges.last_mut() {
                Some(last) if last.end == piece.start => last.end = piece.end,
                _ => kept_ranges.push(piece),
            }
        }
    }
    found.extend(kept_ranges.into_iter().map(|range| bytes[range].to_vec()));
    if let Some(exif) = record.exif() {
        let named: Vec<(Ifd, &Directory)> = Ifd::ALL
            .into_iter()
            .filter_map(|ifd| Some((ifd, exif.directory(ifd)?)))
            .collect();
        let mut pending: Vec<&Directory> = exif.structure().chain.iter().collect();
        while let Some(directory) = pending.pop() {
            let ifd = named
                .iter()
                .find(|(_, each)| ptr::eq(*each, directory))
                .map(|(ifd, _)| *ifd);
            for entry in &directory.entries {
                let carrier = format == Format::Tiff
                    && ifd == Some(Ifd::Image)
                    && TIFF_CARRIERS.contains(&entry.tag);
                let stripped = ifd.is_some_and(|ifd| exif_stripped(forms, format, ifd, entry.tag));
                // An entry of a kind no standard defines and a maker note,
                // wherever it stands, are carriers no model reads, which a
                // strip keeps none of.
                let unread = tiff::unit(entry.kind).is_none() || entry.tag == tiff::MAKER_NOTE;
                if (carrier && entry.tag == TIFF_XMP) || (!carrier && !stripped && !unread) {
                    found.push(entry.value.clone());
                }
            }
            for pointer in &directory.pointers {
                pending.extend(&pointer.directories);
            }
        }
        // A TIFF's IFD1 is its next page, whose pieces are its content,
        // explained with the regions; a thumbnail is stripped as a record
        // of its own.
        if format != Format::Tiff
            && let Some(thumbnail) = exif.thumbnail()
        {
            found.extend(explaining_thumbnail(thumbnail, forms, depth));
        }
    }
    if let Some(iim) = record.iim() {
        for dataset in &iim.datasets {
            if !forms.contains(&Form::Iim(dataset.tag)) {
                found.push(dataset.value.clone());
            }
        }
    }
    // An IIM of no dataset stripped is kept whole, its datasets' tags and
    // lengths with their values.
    if record.iim().is_some_and(|iim| {
        iim.datasets
            .iter()
            .all(|dataset| !forms.contains(&Form::Iim(dataset.tag)))
    }) {
        found.extend(
            record
                .resources()
                .and_then(resources::Section::iim)
                .map(<[u8]>::to_vec),
        );
    }
    if let Some(section) = record.resources() {
        for block in &section.blocks {
            let thumbnail = is_thumbnail(block)
                .then(|| resources::thumbnail(&block.data))
                .flatten();
            if let Some(thumbnail) = thumbnail {
                let header = block.data.len() - thumbnail.len();
                found.push(block.data[..header].to_vec());
                found.extend(explaining_thumbnail(thumbnail, forms, depth));
            } else if resources::shows_the_content(block)
                || (is_thumbnail(block)
                    && !forms.contains(&Form::Resource(block.id))
                    && resources::is_raw_thumbnail(&block.data))
            {
                found.push(block.data.clone());
            }
        }
    }
    if let Some(trailer) = record.layout().all(Part::Trailer).next() {
        let trailer = trailer.range.clone();
        let mut at = trailer.start;
        for picture in further(bytes, record) {
            if picture.start < at || picture.end > trailer.end {
                continue;
            }
            found.push(bytes[at..picture.start].to_vec());
            let image = &bytes[picture.clone()];
            match Record::read(image) {
                Ok(read) if depth < DEEPEST => {
                    found.extend(explaining(image, &read, forms, depth + 1))
                }
                _ => found.push(image.to_vec()),
            }
            at = picture.end;
        }
        found.push(bytes[at..trailer.end].to_vec());
    }
    found
}

/// What the thumbnail `thumbnail` a strip of `forms` wrote holds that it
/// keeps: what a record of its own keeps, its own derived copies stripped
/// too; the whole where it does not read, or lies past the deepest image
/// followed.
fn explaining_thumbnail(thumbnail: &[u8], forms: &[Form], depth: usize) -> Vec<Vec<u8>> {
    match Record::read(thumbnail) {
        Ok(read) if depth < DEEPEST => {
            let mut own = forms.to_vec();
            own.extend(stripped_forms(&[Class::Derived]));
            explaining(thumbnail, &read, &own, depth + 1)
        }
        _ => vec![thumbnail.to_vec()],
    }
}

/// A strip of `classes` from `record`: nothing of them is held, and no
/// byte of a form of them stays but what the strip keeps holds too.
fn stripped(file: &[u8], record: &Record, classes: &[Class]) {
    let Ok(changed) = strip(record, classes) else {
        return;
    };
    let Some((bytes, again)) = written_again(file, record, &changed, true) else {
        return;
    };
    let held = again.held(classes);
    let properties: Vec<Property> = held
        .properties
        .into_iter()
        .map(|(property, _)| property)
        .filter(|property| !shows_the_content(*property))
        .collect();
    assert_eq!(properties, [], "no form of a class stripped is held");
    // A video after the picture is kept and named, and a profile that does
    // not read shows the content.
    let unread: Vec<Part> = held
        .unread
        .into_iter()
        .map(|(part, _)| part)
        .filter(|part| !matches!(part, Part::Trailer | Part::Icc))
        .collect();
    assert_eq!(unread, [], "no carrier nobody read is kept");
    let forms = stripped_forms(classes);
    let mut kept = explaining(&bytes, &again, &forms, 0);
    // XMP's thumbnails are written in base64: what they hold is looked for
    // in them decoded, and what they keep explained there.
    let mut haystacks = vec![bytes.clone()];
    for image in xmp_thumbnails(&bytes, &again, 0) {
        kept.extend(explaining_thumbnail(&image, &forms, 0));
        haystacks.push(image);
    }
    for needle in needles(file, record, classes, &forms, 0) {
        let explained = LITERALS.iter().any(|literal| contains(literal, &needle))
            || kept.iter().any(|kept| contains(kept, &needle));
        assert!(
            explained || !haystacks.iter().any(|haystack| contains(haystack, &needle)),
            "no byte of a form stripped stays: {:?}",
            String::from_utf8_lossy(&needle)
        );
    }
}

/// The XMP thumbnails of `record`, read from `file`, decoded, and of its
/// further images and thumbnails, down to the deepest image followed.
fn xmp_thumbnails(file: &[u8], record: &Record, depth: usize) -> Vec<Vec<u8>> {
    let mut found: Vec<Vec<u8>> = record
        .xmp()
        .map(xmp::Packet::thumbnails)
        .unwrap_or_default()
        .into_iter()
        .filter_map(decoded)
        .collect();
    if depth < DEEPEST {
        for picture in further(file, record) {
            if let Ok(image) = Record::read(&file[picture.clone()]) {
                found.extend(xmp_thumbnails(&file[picture], &image, depth + 1));
            }
        }
        for thumbnail in thumbnails(file, record) {
            if let Ok(image) = Record::read(&thumbnail) {
                found.extend(xmp_thumbnails(&thumbnail, &image, depth + 1));
            }
        }
    }
    found
}

/// The text of the `xmpMM` property `local` of `record`'s packet.
fn media_text<'a>(record: &'a Record, local: &str) -> Option<&'a str> {
    record.xmp()?.text(xmp::XMP_MM, local)
}

/// A transform of `record` by `changes` into its own content, as an
/// encoder writes it, of the size the script names: the table's rows
/// hold, and every property no row names reads as before but what the
/// record names as not carried.
fn transformed(file: &[u8], record: &Record, changes: &[Change], script: &mut Script<'_>) {
    let content_file = bare(file, record);
    let width = u32::try_from(script.below(2, 1 << 16)).unwrap_or(1);
    let height = u32::try_from(script.below(2, 1 << 16)).unwrap_or(1);
    let content_given = Content {
        bytes: &content_file,
        width,
        height,
    };
    let Ok(changed) = transform(record, changes, content_given) else {
        return;
    };
    // The record is the corrected file's own, written as it was read.
    let Ok(written) = changed.written() else {
        return;
    };
    assert_eq!(
        written.inverse.applied(&written.bytes).as_deref(),
        Ok(written.bytes.as_slice()),
        "a file transformed is written as it was read"
    );
    let again = Record::read(&written.bytes).expect("a file written reads");
    content_kept(file, record, &written.bytes, &again, false);
    let not_carried = changed.not_carried();
    let carried = |property: Property| {
        !property
            .forms()
            .iter()
            .chain(property.companions())
            .any(|form| not_carried.contains(form))
    };
    for (property, size) in [(Property::Width, width), (Property::Height, height)] {
        if record.value(property).is_some() && carried(property) {
            assert_eq!(
                again.value(property),
                Some(Value::Number(size)),
                "{}: the content's",
                property.word()
            );
        }
    }
    let turned = changes.contains(&Change::Turned);
    if turned && record.value(Property::Orientation).is_some() && carried(Property::Orientation) {
        assert_eq!(
            again.value(Property::Orientation),
            Some(Value::Number(1)),
            "a turned picture is upright"
        );
    }
    let converted = changes.contains(&Change::Converted);
    if converted {
        assert_eq!(
            again.value(Property::ColourSpace),
            None,
            "converted colours are the profile's"
        );
    }
    if record.xmp().is_some() {
        let instance = media_text(&again, "InstanceID");
        assert!(
            instance.is_some() && instance != media_text(record, "InstanceID"),
            "a transform makes a new instance"
        );
    }
    let pixels = changes
        .iter()
        .any(|change| !matches!(change, Change::Encoded | Change::Copied));
    let moved = changes
        .iter()
        .any(|change| matches!(change, Change::Turned | Change::Cropped));
    for property in Property::ALL {
        let named = match property {
            Property::Width | Property::Height | Property::Identifiers => true,
            Property::Orientation => turned,
            Property::ColourSpace => converted,
            Property::Thumbnails | Property::AppendedMedia | Property::DevelopSettings => pixels,
            Property::People => moved,
            _ => false,
        };
        if !named && carried(property) {
            assert_eq!(
                again.value(property),
                record.value(property),
                "{}: what no row names is kept",
                property.word()
            );
        }
    }
}

/// One run: the operation the first byte chooses, with the changes the
/// script names, on the file the rest is.
fn exercise(data: &[u8]) {
    let [choice, length, rest @ ..] = data else {
        return;
    };
    let (script, rest) = rest.split_at(usize::from(*length).min(rest.len()));
    let mut script = Script(script);
    let file = framed(rest);
    let file = file.as_slice();
    let Ok(record) = Record::read(file) else {
        return;
    };
    match choice & 3 {
        0 | 1 => edited(file, &record, &edits(&mut script)),
        2 => stripped(file, &record, &classes(*choice)),
        _ => {
            let changes = changes(&mut script);
            transformed(file, &record, &changes, &mut script);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
